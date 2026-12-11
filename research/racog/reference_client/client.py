#!/usr/bin/env python3
"""
Independent RACOG Reference Validation Client (RVC).

Implements genuine asynchronous DNS resolution (A, AAAA, HTTPS) and dual-stack
non-blocking TCP connection racing over real OS sockets using a monotonic clock.
Strictly independent of research.racog.reference_simulator.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.reference_client.variants import RVC_VARIANTS, RvcVariantConfig

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_SVCB = 64
QTYPE_HTTPS = 65


def _encode_qname(hostname: str) -> bytes:
    parts = [p for p in hostname.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        enc = part.encode("ascii")
        out.append(len(enc))
        out.extend(enc)
    out.append(0)
    return bytes(out)


def build_dns_query(hostname: str, qtype: int, tx_id: int) -> bytes:
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = _encode_qname(hostname) + struct.pack("!HH", qtype, 1)
    return header + question


def _skip_dns_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def parse_dns_reply(data: bytes) -> Dict[str, Any]:
    if len(data) < 12:
        return {"valid": False}
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x0F
    off = 12
    qtype = None
    for _ in range(qdcount):
        off = _skip_dns_name(data, off)
        if off + 4 <= len(data):
            qtype, _ = struct.unpack("!HH", data[off : off + 4])
            off += 4
    addresses: List[str] = []
    for _ in range(ancount):
        off = _skip_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _, _, rdlength = struct.unpack("!HHIH", data[off : off + 10])
        off += 10
        rdata = data[off : off + rdlength]
        off += rdlength
        if rtype == QTYPE_A and len(rdata) == 4:
            addresses.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == QTYPE_AAAA and len(rdata) == 16:
            addresses.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return {"valid": True, "tx_id": tx_id, "rcode": rcode, "qtype": qtype, "ancount": ancount, "addresses": addresses}


class _UdpDnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_packet) -> None:
        self.on_packet = on_packet
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.on_packet(data, addr)


def sample_clock_bracket(label: str = "sample") -> Dict[str, Any]:
    """
    Captures a validated monotonic-realtime-monotonic clock bracket:
      mono_before_ns -> realtime_ns -> mono_after_ns
    Returns midpoint, bracket width (ms), offset (realtime - mono_mid), and half-width uncertainty.
    """
    mono_before = time.monotonic_ns()
    real_mid = time.time_ns()
    mono_after = time.monotonic_ns()
    width_ns = mono_after - mono_before
    mono_mid = 0.5 * (mono_before + mono_after)
    offset_ns = real_mid - mono_mid
    return {
        "label": label,
        "mono_before_ns": mono_before,
        "realtime_ns": real_mid,
        "mono_after_ns": mono_after,
        "bracket_width_ms": round(max(0, width_ns) / 1e6, 6),
        "uncertainty_half_width_ms": round(max(0, width_ns) / 2e6, 6),
        "offset_realtime_minus_mono_ns": round(offset_ns, 3),
        "bracket_monotonic_valid": mono_after >= mono_before,
    }


def _evaluate_clock_mapping(
    start_bracket: Dict[str, Any],
    end_bracket: Optional[Dict[str, Any]],
    discontinuity_threshold_ms: float = 2.0,
) -> Dict[str, Any]:
    if end_bracket is None:
        return {
            "start_bracket": start_bracket,
            "end_bracket": None,
            "monotonic_origin_ns": start_bracket["mono_before_ns"],
            "realtime_origin_ns": start_bracket["realtime_ns"],
            "monotonic_end_ns": start_bracket["mono_after_ns"],
            "realtime_end_ns": start_bracket["realtime_ns"],
            "offset_shift_ms": None,
            "clock_drift_bound_ms": start_bracket["uncertainty_half_width_ms"],
            "clock_discontinuity_detected": False,
            "cross_clock_supported": False,
            "comparison_rule": "WITHIN_CLOCK_INTERVALS_ONLY_INCOMPLETE_BRACKET",
        }

    offset_shift_ms = (
        end_bracket["offset_realtime_minus_mono_ns"] - start_bracket["offset_realtime_minus_mono_ns"]
    ) / 1e6
    mono_jump_back = end_bracket["mono_before_ns"] < start_bracket["mono_after_ns"]
    real_jump_back = end_bracket["realtime_ns"] < start_bracket["realtime_ns"]
    brackets_ok = start_bracket["bracket_monotonic_valid"] and end_bracket["bracket_monotonic_valid"]
    wide_bracket = (
        start_bracket["bracket_width_ms"] > discontinuity_threshold_ms
        or end_bracket["bracket_width_ms"] > discontinuity_threshold_ms
    )
    discontinuity = bool(
        not brackets_ok
        or mono_jump_back
        or real_jump_back
        or abs(offset_shift_ms) > discontinuity_threshold_ms
    )
    unc_ms = max(
        start_bracket["uncertainty_half_width_ms"],
        end_bracket["uncertainty_half_width_ms"],
    ) + abs(offset_shift_ms)
    cross_ok = bool(not discontinuity and not wide_bracket)
    return {
        "start_bracket": start_bracket,
        "end_bracket": end_bracket,
        "monotonic_origin_ns": start_bracket["mono_before_ns"],
        "realtime_origin_ns": start_bracket["realtime_ns"],
        "monotonic_end_ns": end_bracket["mono_after_ns"],
        "realtime_end_ns": end_bracket["realtime_ns"],
        "offset_shift_ms": round(offset_shift_ms, 6),
        "clock_drift_bound_ms": round(unc_ms, 6),
        "clock_discontinuity_detected": discontinuity,
        "cross_clock_supported": cross_ok,
        "comparison_rule": (
            "WITHIN_CLOCK_INTERVALS_AND_BRACKETED_CLOCK_MAPPING"
            if cross_ok
            else "WITHIN_CLOCK_INTERVALS_ONLY_CLOCK_DISCONTINUITY"
        ),
    }


async def run_rvc_trial(
    variant: RvcVariantConfig,
    hostname: str,
    dns_server: str,
    dns_port: int = 53,
    http_port: int = 80,
    http_path: str = "/",
    timeout_s: float = 10.0,
    seed: int = 20261204,
    *,
    expected_http_status: int = 200,
    expected_ref_rd_wait_ms: Optional[float] = None,
    expected_ref_progression_ms: Optional[float] = None,
    post_completion_dns_wait_ms: float = 0.0,
    query_svcb: bool = False,
    clock_bracket_sampler=sample_clock_bracket,
) -> Dict[str, Any]:
    """Executes one genuine dual-stack TCP racing attempt with bracketed clock mapping."""
    if post_completion_dns_wait_ms < 0.0:
        raise ValueError("post_completion_dns_wait_ms must be >= 0.0")
    loop = asyncio.get_running_loop()
    start_bracket = clock_bracket_sampler("trial_start")
    t0_ns = int(round(0.5 * (start_bracket["mono_before_ns"] + start_bracket["mono_after_ns"])))
    rng = random.Random(seed)
    events: List[Dict[str, Any]] = []
    realized: Dict[str, Any] = {
        "dns_first_query_ms": None,
        "dns_a_resp_ms": None,
        "dns_aaaa_resp_ms": None,
        "dns_https_resp_ms": None,
        "dns_svcb_resp_ms": None,
        "dns_a0_ms": None,
        "dns_settled_ms": None,
        "rd_timer_armed_ms": None,
        "rd_intended_deadline_ms": None,
        "rd_wakeup_ms": None,
        "rd_early_met_ms": None,
        "dispatch_armed_ms": None,
        "dispatch_intended_deadline_ms": None,
        "dispatch_wakeup_ms": None,
        "dispatch_ready_ms": None,
        "race_start_ms": None,
        "cad_timer_armed_ms": None,
        "cad_intended_deadline_ms": None,
        "cad_wakeup_ms": None,
        "fr_accelerated_launch_ms": None,
        "socket_connect_start_ms": {},
        "socket_connect_invoke_ms": {},
        "socket_connect_success_ms": {},
        "socket_connect_failed_ms": {},
        "first_socket_family": None,
        "winning_socket_start_ms": None,
        "winning_socket_connect_done_ms": None,
        "connection_completion_ms": None,
        "http_done_ms": None,
        "dns_observation_end_ms": None,
        "final_cleanup_ms": None,
    }

    def log_ev(kind: str, **kwargs: Any) -> float:
        rel_ms = (time.monotonic_ns() - t0_ns) / 1e6
        entry = {"t_ms": round(rel_ms, 4), "event": kind}
        entry.update(kwargs)
        events.append(entry)
        return rel_ms

    dns_state: Dict[str, Any] = {
        "A": None,
        "AAAA": None,
        "HTTPS": None,
        "SVCB": None,
        "A_done": False,
        "AAAA_done": False,
        "HTTPS_done": False,
        "SVCB_done": not query_svcb,
    }
    dns_settled_event = asyncio.Event()
    all_dns_done_event = asyncio.Event()
    first_pos_event = asyncio.Event()
    tx_map: Dict[int, str] = {}

    def on_dns_packet(data: bytes, _addr: Tuple[str, int]) -> None:
        parsed = parse_dns_reply(data)
        if not parsed.get("valid"):
            return
        tx_id = parsed["tx_id"]
        label = tx_map.get(tx_id)
        if not label:
            return
        addrs = parsed["addresses"]
        t_ev = log_ev("DNS_RESPONSE", qtype=label, tx_id=tx_id, rcode=parsed["rcode"], answers=addrs)
        if label == "A":
            dns_state["A_done"] = True
            realized["dns_a_resp_ms"] = round(t_ev, 4)
            if parsed["rcode"] == 0 and addrs:
                dns_state["A"] = addrs[0]
                if realized["dns_a0_ms"] is None:
                    realized["dns_a0_ms"] = round(t_ev, 4)
                first_pos_event.set()
        elif label == "AAAA":
            dns_state["AAAA_done"] = True
            realized["dns_aaaa_resp_ms"] = round(t_ev, 4)
            if parsed["rcode"] == 0 and addrs:
                dns_state["AAAA"] = addrs[0]
                if realized["dns_a0_ms"] is None:
                    realized["dns_a0_ms"] = round(t_ev, 4)
                first_pos_event.set()
        elif label == "HTTPS":
            dns_state["HTTPS_done"] = True
            dns_state["HTTPS"] = parsed["rcode"]
            realized["dns_https_resp_ms"] = round(t_ev, 4)
        elif label == "SVCB":
            dns_state["SVCB_done"] = True
            dns_state["SVCB"] = parsed["rcode"]
            realized["dns_svcb_resp_ms"] = round(t_ev, 4)

        if dns_state["A_done"] and dns_state["AAAA_done"] and dns_state["HTTPS_done"] and dns_state["SVCB_done"]:
            all_dns_done_event.set()

        if variant.wait_all_dns:
            if dns_state["A_done"] and dns_state["AAAA_done"] and dns_state["HTTPS_done"] and dns_state["SVCB_done"]:
                if realized["dns_settled_ms"] is None:
                    realized["dns_settled_ms"] = round(t_ev, 4)
                dns_settled_event.set()
        else:
            has_pos = bool(dns_state["A"] or dns_state["AAAA"])
            if has_pos and dns_state["AAAA_done"] and dns_state["HTTPS_done"] and dns_state["SVCB_done"]:
                if realized["dns_settled_ms"] is None:
                    realized["dns_settled_ms"] = round(t_ev, 4)
                dns_settled_event.set()

    active_sockets: List[socket.socket] = []
    active_tasks: List[asyncio.Task] = []
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UdpDnsProtocol(on_dns_packet),
        remote_addr=(dns_server, dns_port),
    )

    def _cleanup_resources() -> Dict[str, Any]:
        for tsk in active_tasks:
            if not tsk.done():
                tsk.cancel()
        closed_socks = 0
        open_rem = 0
        for s in active_sockets:
            try:
                if s.fileno() != -1:
                    s.close()
                    closed_socks += 1
            except Exception:
                pass
            try:
                if s.fileno() != -1:
                    open_rem += 1
            except Exception:
                pass
        if not transport.is_closing():
            transport.close()
        return {
            "tasks_total": len(active_tasks),
            "sockets_tracked": len(active_sockets),
            "sockets_closed_in_cleanup": closed_socks,
            "open_sockets_remaining": open_rem,
            "dns_transport_closing": bool(transport.is_closing()),
            "cleanup_ok": bool(open_rem == 0 and transport.is_closing()),
        }

    try:
        # Issue HTTPS, AAAA, A (and optional SVCB) queries concurrently
        used_ids = set()
        query_specs = [("HTTPS", QTYPE_HTTPS), ("AAAA", QTYPE_AAAA), ("A", QTYPE_A)]
        if query_svcb:
            query_specs.append(("SVCB", QTYPE_SVCB))
        for qlabel, qcode in query_specs:
            tid = rng.randint(1024, 65000)
            while tid in used_ids:
                tid = rng.randint(1024, 65000)
            used_ids.add(tid)
            tx_map[tid] = qlabel
            pkt = build_dns_query(hostname, qcode, tid)
            t_q = log_ev("DNS_QUERY_SENT", qtype=qlabel, tx_id=tid)
            if realized["dns_first_query_ms"] is None:
                realized["dns_first_query_ms"] = round(t_q, 4)
            transport.sendto(pkt)

        # Wait for first positive address within timeout
        try:
            await asyncio.wait_for(first_pos_event.wait(), timeout=timeout_s)
        except asyncio.TimeoutError:
            cleanup_info = _cleanup_resources()
            end_bracket = clock_bracket_sampler("trial_end")
            log_ev("DNS_TIMEOUT", timeout_s=timeout_s)
            return {
                "status": "DNS_TIMEOUT",
                "variant_id": variant.variant_id,
                "hostname": hostname,
                "winning_family": None,
                "winning_ip": None,
                "http_status": None,
                "error": f"Timed out waiting for positive A/AAAA after {timeout_s}s",
                "clock_mapping": _evaluate_clock_mapping(start_bracket, end_bracket),
                "cleanup": cleanup_info,
                "ground_truth": {"configured_timers": {"rd_ms": variant.rd_ms, "cad_ms": variant.cad_ms, "dispatch_delay_ms": variant.dispatch_delay_ms, "failure_responsive": variant.failure_responsive, "fr_dmin_ms": variant.fr_dmin_ms, "wait_all_dns": variant.wait_all_dns}, "intended_deadlines_ms": {}, "realized_telemetry_ms": realized},
                "events": events,
            }

        if variant.wait_all_dns:
            if not dns_settled_event.is_set():
                try:
                    await asyncio.wait_for(dns_settled_event.wait(), timeout=timeout_s)
                except asyncio.TimeoutError:
                    cleanup_info = _cleanup_resources()
                    end_bracket = clock_bracket_sampler("trial_end")
                    log_ev("DNS_WAITALL_TIMEOUT", timeout_s=timeout_s)
                    return {
                        "status": "DNS_TIMEOUT",
                        "variant_id": variant.variant_id,
                        "hostname": hostname,
                        "winning_family": None,
                        "winning_ip": None,
                        "http_status": None,
                        "error": f"wait_all_dns timed out after {timeout_s}s",
                        "clock_mapping": _evaluate_clock_mapping(start_bracket, end_bracket),
                        "cleanup": cleanup_info,
                        "ground_truth": {"configured_timers": {"rd_ms": variant.rd_ms, "cad_ms": variant.cad_ms, "dispatch_delay_ms": variant.dispatch_delay_ms, "failure_responsive": variant.failure_responsive, "fr_dmin_ms": variant.fr_dmin_ms, "wait_all_dns": variant.wait_all_dns}, "intended_deadlines_ms": {}, "realized_telemetry_ms": realized},
                        "events": events,
                    }
        else:
            if not dns_settled_event.is_set() and variant.rd_ms > 0.0:
                t_arm = log_ev("RD_TIMER_ARMED", rd_ms=variant.rd_ms)
                deadline_rd = t_arm + variant.rd_ms
                realized["rd_timer_armed_ms"] = round(t_arm, 4)
                realized["rd_intended_deadline_ms"] = round(deadline_rd, 4)
                try:
                    await asyncio.wait_for(dns_settled_event.wait(), timeout=variant.rd_ms / 1000.0)
                    t_early = log_ev("DNS_READINESS_EARLY_MET")
                    realized["rd_early_met_ms"] = round(t_early, 4)
                except asyncio.TimeoutError:
                    actual_ms = log_ev("RD_TIMER_EXPIRED", intended_ms=round(deadline_rd, 4))
                    realized["rd_wakeup_ms"] = round(actual_ms, 4)

        if variant.dispatch_delay_ms > 0.0:
            t_disp = log_ev("DISPATCH_DELAY_ARMED", delay_ms=variant.dispatch_delay_ms)
            intended = t_disp + variant.dispatch_delay_ms
            realized["dispatch_armed_ms"] = round(t_disp, 4)
            realized["dispatch_intended_deadline_ms"] = round(intended, 4)
            await asyncio.sleep(variant.dispatch_delay_ms / 1000.0)
            t_disp_w = log_ev("DISPATCH_DELAY_WAKEUP", intended_ms=round(intended, 4))
            realized["dispatch_wakeup_ms"] = round(t_disp_w, 4)

        # Race connections
        winner: Dict[str, Any] = {}
        winner_event = asyncio.Event()
        first_failed_event = asyncio.Event()
        first_fail_t_ms: List[float] = []

        async def try_connect(family_name: str, ip_addr: str) -> None:
            af = socket.AF_INET6 if family_name == "IPv6" else socket.AF_INET
            sock = socket.socket(af, socket.SOCK_STREAM)
            sock.setblocking(False)
            active_sockets.append(sock)
            t_launch = log_ev("SOCKET_CONNECT_START", family=family_name, ip=ip_addr, port=http_port)
            realized["socket_connect_start_ms"][family_name] = round(t_launch, 4)
            try:
                addr = (ip_addr, http_port, 0, 0) if af == socket.AF_INET6 else (ip_addr, http_port)
                t_invoke = log_ev("SOCKET_CONNECT_INVOKE", family=family_name, ip=ip_addr, port=http_port)
                realized["socket_connect_invoke_ms"][family_name] = round(t_invoke, 4)
                await loop.sock_connect(sock, addr)
                t_conn_ok = log_ev("SOCKET_CONNECT_SUCCESS", family=family_name, ip=ip_addr)
                realized["socket_connect_success_ms"][family_name] = round(t_conn_ok, 4)
                if not winner_event.is_set():
                    winner["family"] = family_name
                    winner["ip"] = ip_addr
                    winner["sock"] = sock
                    winner["launch_ms"] = t_launch
                    winner["done_ms"] = t_conn_ok
                    realized["winning_socket_start_ms"] = round(t_launch, 4)
                    realized["winning_socket_connect_done_ms"] = round(t_conn_ok, 4)
                    winner_event.set()
                else:
                    sock.close()
            except asyncio.CancelledError:
                sock.close()
                raise
            except OSError as exc:
                t_err = log_ev("SOCKET_CONNECT_FAILED", family=family_name, errno=exc.errno, error=str(exc))
                realized["socket_connect_failed_ms"][family_name] = round(t_err, 4)
                if not first_failed_event.is_set():
                    first_fail_t_ms.append(t_err)
                    first_failed_event.set()
                sock.close()

        first_fam = "IPv6" if dns_state["AAAA"] else "IPv4"
        second_fam = "IPv4" if first_fam == "IPv6" else "IPv6"
        first_ip = dns_state["AAAA"] if first_fam == "IPv6" else dns_state["A"]
        t_dispatch_ready = log_ev("DISPATCH_READY", first_family=first_fam, dispatch_delay_ms=variant.dispatch_delay_ms)
        realized["dispatch_ready_ms"] = round(t_dispatch_ready, 4)
        t_first_start = log_ev("RACE_START", first_family=first_fam)
        realized["race_start_ms"] = round(t_first_start, 4)
        realized["first_socket_family"] = first_fam
        t1 = asyncio.create_task(try_connect(first_fam, first_ip))
        active_tasks.append(t1)

        # Wait up to CAD (or accelerated FR deadline) before starting second family
        cad_deadline_ms = t_first_start + variant.cad_ms
        t_cad_arm = log_ev("CAD_TIMER_ARMED", cad_ms=variant.cad_ms, intended_ms=round(cad_deadline_ms, 4))
        realized["cad_timer_armed_ms"] = round(t_cad_arm, 4)
        realized["cad_intended_deadline_ms"] = round(cad_deadline_ms, 4)

        wait_tasks = [asyncio.create_task(winner_event.wait())]
        if variant.failure_responsive:
            wait_tasks.append(asyncio.create_task(first_failed_event.wait()))

        done, pending = await asyncio.wait(
            wait_tasks,
            timeout=variant.cad_ms / 1000.0,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for p in pending:
            p.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

        if not winner_event.is_set():
            if variant.failure_responsive and first_failed_event.is_set():
                elapsed_since_first = ((time.monotonic_ns() - t0_ns) / 1e6) - t_first_start
                rem_dmin = max(0.0, variant.fr_dmin_ms - elapsed_since_first)
                if rem_dmin > 0.0:
                    await asyncio.sleep(rem_dmin / 1000.0)
                t_fr = log_ev("FR_ACCELERATED_LAUNCH", family=second_fam)
                realized["fr_accelerated_launch_ms"] = round(t_fr, 4)
            else:
                t_cad_exp = log_ev("CAD_TIMER_EXPIRED", intended_ms=round(cad_deadline_ms, 4))
                realized["cad_wakeup_ms"] = round(t_cad_exp, 4)

            # Wait briefly if second_ip not yet resolved (late DNS)
            second_key = "AAAA" if second_fam == "IPv6" else "A"
            if dns_state[second_key] is None and not dns_state[f"{second_key}_done"]:
                deadline_s = max(0.05, timeout_s - ((time.monotonic_ns() - t0_ns) / 1e6) / 1000.0)
                t_end = loop.time() + deadline_s
                while dns_state[second_key] is None and not dns_state[f"{second_key}_done"] and not winner_event.is_set() and loop.time() < t_end:
                    await asyncio.sleep(0.002)

            if not winner_event.is_set() and dns_state[second_key] is not None:
                t2 = asyncio.create_task(try_connect(second_fam, dns_state[second_key]))
                active_tasks.append(t2)

            if not winner_event.is_set():
                rem_s = max(0.05, timeout_s - ((time.monotonic_ns() - t0_ns) / 1e6) / 1000.0)
                try:
                    await asyncio.wait_for(winner_event.wait(), timeout=rem_s)
                except asyncio.TimeoutError:
                    pass

        # Cancel losing or stalled tasks cleanly
        for task in active_tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*active_tasks, return_exceptions=True)

        if not winner_event.is_set():
            cleanup_info = _cleanup_resources()
            end_bracket = clock_bracket_sampler("trial_end")
            status_fail = "CONNECTION_FAILED" if len(realized["socket_connect_failed_ms"]) >= len(active_tasks) else "TIMEOUT"
            log_ev("RACE_FAILED", status=status_fail)
            return {
                "status": status_fail,
                "variant_id": variant.variant_id,
                "hostname": hostname,
                "winning_family": None,
                "winning_ip": None,
                "http_status": None,
                "error": f"No winning connection established ({status_fail})",
                "clock_mapping": _evaluate_clock_mapping(start_bracket, end_bracket),
                "cleanup": cleanup_info,
                "ground_truth": {"configured_timers": {"rd_ms": variant.rd_ms, "cad_ms": variant.cad_ms, "dispatch_delay_ms": variant.dispatch_delay_ms, "failure_responsive": variant.failure_responsive, "fr_dmin_ms": variant.fr_dmin_ms, "wait_all_dns": variant.wait_all_dns}, "intended_deadlines_ms": {"rd_intended_deadline_ms": realized["rd_intended_deadline_ms"], "dispatch_intended_deadline_ms": realized["dispatch_intended_deadline_ms"], "cad_intended_deadline_ms": realized["cad_intended_deadline_ms"]}, "realized_telemetry_ms": realized},
                "events": events,
            }

        # Perform HTTP GET on winning socket
        win_sock: socket.socket = winner["sock"]
        req_bytes = f"GET {http_path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode("ascii")
        http_status = None
        http_err: Optional[str] = None
        try:
            await loop.sock_sendall(win_sock, req_bytes)
            resp_chunks = []
            while True:
                chunk = await asyncio.wait_for(loop.sock_recv(win_sock, 4096), timeout=timeout_s)
                if not chunk:
                    break
                resp_chunks.append(chunk)
            raw_resp = b"".join(resp_chunks)
            first_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                http_status = int(parts[1])
        except Exception as exc:
            http_err = str(exc)
        t_http = log_ev("HTTP_RESPONSE_RECEIVED", status=http_status, family=winner["family"], error=http_err)
        realized["connection_completion_ms"] = realized["winning_socket_connect_done_ms"]
        realized["http_done_ms"] = round(t_http, 4)

        # Bounded post-completion DNS observation window (never alters connection_completion_ms or launch)
        if post_completion_dns_wait_ms > 0.0 and not all_dns_done_event.is_set():
            log_ev("POST_COMPLETION_DNS_WAIT_START", max_wait_ms=post_completion_dns_wait_ms)
            try:
                await asyncio.wait_for(all_dns_done_event.wait(), timeout=post_completion_dns_wait_ms / 1000.0)
            except asyncio.TimeoutError:
                pass
        t_dns_obs_end = log_ev("DNS_OBSERVATION_END", all_dns_done=all_dns_done_event.is_set())
        realized["dns_observation_end_ms"] = round(t_dns_obs_end, 4)

        cleanup_info = _cleanup_resources()
        t_cleanup_done = log_ev("FINAL_CLEANUP_DONE", cleanup_ok=cleanup_info["cleanup_ok"])
        realized["final_cleanup_ms"] = round(t_cleanup_done, 4)
        end_bracket = clock_bracket_sampler("trial_end")
        clock_map = _evaluate_clock_mapping(start_bracket, end_bracket)

        s0_m = realized["socket_connect_start_ms"].get(first_fam)
        sw_m = realized["winning_socket_start_ms"]
        a0_m = realized["dns_a0_ms"]
        settled_m = realized["dns_settled_ms"]
        rd_ov = (
            (realized["rd_wakeup_ms"] - realized["rd_intended_deadline_ms"])
            if realized["rd_wakeup_ms"] is not None and realized["rd_intended_deadline_ms"] is not None
            else None
        )
        disp_ov = (
            (realized["dispatch_wakeup_ms"] - realized["dispatch_intended_deadline_ms"])
            if realized["dispatch_wakeup_ms"] is not None and realized["dispatch_intended_deadline_ms"] is not None
            else None
        )
        invoke_m = realized["socket_connect_invoke_ms"].get(first_fam)
        disp_ready_m = realized["dispatch_ready_ms"]
        sock_dispatch_ov = (
            (invoke_m - disp_ready_m)
            if (invoke_m is not None and disp_ready_m is not None)
            else None
        )
        cad_ov = (
            (realized["cad_wakeup_ms"] - realized["cad_intended_deadline_ms"])
            if realized["cad_wakeup_ms"] is not None and realized["cad_intended_deadline_ms"] is not None
            else None
        )
        realized_cad = (sw_m - s0_m) if (sw_m is not None and s0_m is not None) else None
        realized_pre = (s0_m - a0_m) if (s0_m is not None and a0_m is not None) else None

        # Restrict baseline subtractions to explicitly justified condition/DNS readiness expectations
        if expected_ref_rd_wait_ms is not None:
            exp_rd_wait = float(expected_ref_rd_wait_ms)
            di_mode = "CONDITION_DECLARED"
        elif settled_m is not None and a0_m is not None:
            exp_rd_wait = min(max(0.0, settled_m - a0_m), 50.0)
            di_mode = "OBSERVED_DNS_WAIT_RELATIVE"
        else:
            exp_rd_wait = None
            di_mode = "UNJUSTIFIED_MISSING_DNS_SETTLEMENT"

        realized_injected_di = (
            round(realized_pre - exp_rd_wait, 4)
            if (realized_pre is not None and exp_rd_wait is not None)
            else None
        )

        if expected_ref_progression_ms is not None:
            exp_prog = float(expected_ref_progression_ms)
            df_mode = "CONDITION_DECLARED"
        elif winner["family"] == first_fam:
            exp_prog = 0.0
            df_mode = "SINGLE_ATTEMPT_ZERO_PROGRESSION"
        elif not variant.failure_responsive:
            exp_prog = 250.0
            df_mode = "FIXED_TIMER_FALLBACK_CAD250"
        else:
            exp_prog = None
            df_mode = "EXPLICIT_REJECTION_NO_FIXED_CAD_SUBTRACTION"

        realized_injected_df = (
            round(realized_cad - exp_prog, 4)
            if (realized_cad is not None and exp_prog is not None)
            else None
        )

        http_ok = http_err is None and http_status == expected_http_status
        if not http_ok:
            final_status = "INVALID_HTTP_OUTCOME"
        elif not cleanup_info["cleanup_ok"]:
            final_status = "CLEANUP_FAILED"
        else:
            final_status = "OK"

        return {
            "status": final_status,
            "variant_id": variant.variant_id,
            "hostname": hostname,
            "winning_family": winner["family"],
            "winning_ip": winner["ip"],
            "http_status": http_status,
            "http_ok": http_ok,
            "error": http_err if not http_ok else (None if cleanup_info["cleanup_ok"] else "Resource cleanup incomplete"),
            "clock_mapping": clock_map,
            "cleanup": cleanup_info,
            "ground_truth": {
                "configured_timers": {
                    "rd_ms": variant.rd_ms,
                    "cad_ms": variant.cad_ms,
                    "dispatch_delay_ms": variant.dispatch_delay_ms,
                    "failure_responsive": variant.failure_responsive,
                    "fr_dmin_ms": variant.fr_dmin_ms,
                    "wait_all_dns": variant.wait_all_dns,
                    "expected_delta_i_ms": variant.expected_delta_i_ms,
                    "expected_delta_f_ms": variant.expected_delta_f_ms,
                },
                "intended_deadlines_ms": {
                    "rd_intended_deadline_ms": realized["rd_intended_deadline_ms"],
                    "dispatch_intended_deadline_ms": realized["dispatch_intended_deadline_ms"],
                    "cad_intended_deadline_ms": realized["cad_intended_deadline_ms"],
                },
                "realized_telemetry_ms": {
                    **realized,
                    "rd_timer_wakeup_overhead_ms": round(rd_ov, 4) if rd_ov is not None else None,
                    "dispatch_timer_wakeup_overhead_ms": round(disp_ov, 4) if disp_ov is not None else None,
                    "socket_dispatch_overhead_ms": round(sock_dispatch_ov, 4) if sock_dispatch_ov is not None else None,
                    "cad_timer_wakeup_overhead_ms": round(cad_ov, 4) if cad_ov is not None else None,
                    "realized_rd_wait_ms": (
                        round(realized["rd_wakeup_ms"] - realized["rd_timer_armed_ms"], 4)
                        if (realized["rd_wakeup_ms"] is not None and realized["rd_timer_armed_ms"] is not None)
                        else (round(realized["rd_early_met_ms"] - realized["rd_timer_armed_ms"], 4) if (realized["rd_early_met_ms"] is not None and realized["rd_timer_armed_ms"] is not None) else 0.0)
                    ),
                    "realized_dispatch_wait_ms": (
                        round(realized["dispatch_wakeup_ms"] - realized["dispatch_armed_ms"], 4)
                        if (realized["dispatch_wakeup_ms"] is not None and realized["dispatch_armed_ms"] is not None)
                        else 0.0
                    ),
                    "realized_pre_attempt_interval_ms": round(realized_pre, 4) if realized_pre is not None else None,
                    "realized_progression_interval_ms": round(realized_cad, 4) if realized_cad is not None else None,
                    "expected_baseline_rd_wait_ms": round(exp_rd_wait, 4) if exp_rd_wait is not None else None,
                    "delta_i_formula_mode": di_mode,
                    "expected_baseline_progression_ms": round(exp_prog, 4) if exp_prog is not None else None,
                    "delta_f_formula_mode": df_mode,
                    "realized_injected_delta_i_ms": realized_injected_di,
                    "realized_injected_delta_f_ms": realized_injected_df,
                },
            },
            "events": events,
        }
    except Exception as exc:
        cleanup_info = _cleanup_resources()
        end_bracket = clock_bracket_sampler("trial_error")
        log_ev("RVC_TRIAL_ERROR", error=str(exc))
        return {
            "status": "ERROR",
            "variant_id": variant.variant_id,
            "hostname": hostname,
            "winning_family": None,
            "winning_ip": None,
            "http_status": None,
            "error": str(exc),
            "clock_mapping": _evaluate_clock_mapping(start_bracket, end_bracket),
            "cleanup": cleanup_info,
            "ground_truth": {"configured_timers": {"rd_ms": variant.rd_ms, "cad_ms": variant.cad_ms, "dispatch_delay_ms": variant.dispatch_delay_ms, "failure_responsive": variant.failure_responsive, "fr_dmin_ms": variant.fr_dmin_ms, "wait_all_dns": variant.wait_all_dns}, "intended_deadlines_ms": {}, "realized_telemetry_ms": realized},
            "events": events,
        }
    finally:
        _cleanup_resources()


def main() -> int:
    parser = argparse.ArgumentParser(description="RACOG Reference Validation Client (RVC)")
    parser.add_argument("--variant", required=True, choices=sorted(RVC_VARIANTS.keys()))
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--dns-server", default="10.0.1.1")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--http-path", default="/")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--seed", type=int, default=20261204)
    parser.add_argument("--expected-http-status", type=int, default=200)
    parser.add_argument("--expected-ref-rd-wait-ms", type=float, default=None)
    parser.add_argument("--expected-ref-progression-ms", type=float, default=None)
    parser.add_argument("--post-completion-dns-wait-ms", type=float, default=0.0)
    parser.add_argument("--query-svcb", action="store_true")
    parser.add_argument("--output-json", type=Path, default=None)
    args = parser.parse_args()

    res = asyncio.run(
        run_rvc_trial(
            variant=RVC_VARIANTS[args.variant],
            hostname=args.hostname,
            dns_server=args.dns_server,
            dns_port=args.dns_port,
            http_port=args.http_port,
            http_path=args.http_path,
            timeout_s=args.timeout,
            seed=args.seed,
            expected_http_status=args.expected_http_status,
            expected_ref_rd_wait_ms=args.expected_ref_rd_wait_ms,
            expected_ref_progression_ms=args.expected_ref_progression_ms,
            post_completion_dns_wait_ms=args.post_completion_dns_wait_ms,
            query_svcb=args.query_svcb,
        )
    )
    out_str = json.dumps(res, indent=2)
    if args.output_json:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(out_str + "\n", encoding="utf-8")
    else:
        print(out_str)
    return 0 if res["status"] == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
