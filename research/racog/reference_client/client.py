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


async def run_rvc_trial(
    variant: RvcVariantConfig,
    hostname: str,
    dns_server: str,
    dns_port: int = 53,
    http_port: int = 80,
    http_path: str = "/",
    timeout_s: float = 10.0,
    seed: int = 20261204,
) -> Dict[str, Any]:
    """Executes one genuine dual-stack TCP racing attempt with monotonic telemetry."""
    loop = asyncio.get_running_loop()
    t0_ns = time.monotonic_ns()
    rng = random.Random(seed)
    events: List[Dict[str, Any]] = []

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
        "A_done": False,
        "AAAA_done": False,
        "HTTPS_done": False,
    }
    dns_settled_event = asyncio.Event()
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
        log_ev("DNS_RESPONSE", qtype=label, rcode=parsed["rcode"], answers=addrs)
        if label == "A":
            dns_state["A_done"] = True
            if parsed["rcode"] == 0 and addrs:
                dns_state["A"] = addrs[0]
                first_pos_event.set()
        elif label == "AAAA":
            dns_state["AAAA_done"] = True
            if parsed["rcode"] == 0 and addrs:
                dns_state["AAAA"] = addrs[0]
                first_pos_event.set()
        elif label == "HTTPS":
            dns_state["HTTPS_done"] = True
            dns_state["HTTPS"] = parsed["rcode"]

        if variant.wait_all_dns:
            if dns_state["A_done"] and dns_state["AAAA_done"] and dns_state["HTTPS_done"]:
                dns_settled_event.set()
        else:
            has_pos = bool(dns_state["A"] or dns_state["AAAA"])
            if has_pos and dns_state["AAAA_done"] and dns_state["HTTPS_done"]:
                dns_settled_event.set()

    transport, _ = await loop.create_datagram_endpoint(
        lambda: _UdpDnsProtocol(on_dns_packet),
        remote_addr=(dns_server, dns_port),
    )

    try:
        # Issue HTTPS, AAAA, A queries concurrently
        used_ids = set()
        for qlabel, qcode in (("HTTPS", QTYPE_HTTPS), ("AAAA", QTYPE_AAAA), ("A", QTYPE_A)):
            tid = rng.randint(1024, 65000)
            while tid in used_ids:
                tid = rng.randint(1024, 65000)
            used_ids.add(tid)
            tx_map[tid] = qlabel
            pkt = build_dns_query(hostname, qcode, tid)
            log_ev("DNS_QUERY_SENT", qtype=qlabel, tx_id=tid)
            transport.sendto(pkt)

        # Wait for first positive address within timeout
        await asyncio.wait_for(first_pos_event.wait(), timeout=timeout_s)

        if variant.wait_all_dns:
            if not dns_settled_event.is_set():
                await asyncio.wait_for(dns_settled_event.wait(), timeout=timeout_s)
        else:
            if not dns_settled_event.is_set() and variant.rd_ms > 0.0:
                deadline_rd = log_ev("RD_TIMER_ARMED", rd_ms=variant.rd_ms) + variant.rd_ms
                try:
                    await asyncio.wait_for(dns_settled_event.wait(), timeout=variant.rd_ms / 1000.0)
                    log_ev("DNS_READINESS_EARLY_MET")
                except asyncio.TimeoutError:
                    actual_ms = log_ev("RD_TIMER_EXPIRED", intended_ms=round(deadline_rd, 4))
                    _ = actual_ms

        if variant.dispatch_delay_ms > 0.0:
            intended = log_ev("DISPATCH_DELAY_ARMED", delay_ms=variant.dispatch_delay_ms) + variant.dispatch_delay_ms
            await asyncio.sleep(variant.dispatch_delay_ms / 1000.0)
            log_ev("DISPATCH_DELAY_WAKEUP", intended_ms=round(intended, 4))

        # Race connections
        winner: Dict[str, Any] = {}
        winner_event = asyncio.Event()
        first_failed_event = asyncio.Event()
        first_fail_t_ms: List[float] = []
        active_sockets: List[socket.socket] = []
        active_tasks: List[asyncio.Task] = []

        async def try_connect(family_name: str, ip_addr: str) -> None:
            af = socket.AF_INET6 if family_name == "IPv6" else socket.AF_INET
            sock = socket.socket(af, socket.SOCK_STREAM)
            sock.setblocking(False)
            active_sockets.append(sock)
            t_launch = log_ev("SOCKET_CONNECT_START", family=family_name, ip=ip_addr, port=http_port)
            try:
                addr = (ip_addr, http_port, 0, 0) if af == socket.AF_INET6 else (ip_addr, http_port)
                await loop.sock_connect(sock, addr)
                log_ev("SOCKET_CONNECT_SUCCESS", family=family_name, ip=ip_addr)
                if not winner_event.is_set():
                    winner["family"] = family_name
                    winner["ip"] = ip_addr
                    winner["sock"] = sock
                    winner["launch_ms"] = t_launch
                    winner_event.set()
                else:
                    sock.close()
            except asyncio.CancelledError:
                sock.close()
                raise
            except OSError as exc:
                t_err = log_ev("SOCKET_CONNECT_FAILED", family=family_name, errno=exc.errno, error=str(exc))
                if not first_failed_event.is_set():
                    first_fail_t_ms.append(t_err)
                    first_failed_event.set()
                sock.close()

        first_fam = "IPv6" if dns_state["AAAA"] else "IPv4"
        second_fam = "IPv4" if first_fam == "IPv6" else "IPv6"
        first_ip = dns_state["AAAA"] if first_fam == "IPv6" else dns_state["A"]
        t_first_start = log_ev("RACE_START", first_family=first_fam)
        t1 = asyncio.create_task(try_connect(first_fam, first_ip))
        active_tasks.append(t1)

        # Wait up to CAD (or accelerated FR deadline) before starting second family
        cad_deadline_ms = t_first_start + variant.cad_ms
        log_ev("CAD_TIMER_ARMED", cad_ms=variant.cad_ms, intended_ms=round(cad_deadline_ms, 4))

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

        if not winner_event.is_set():
            if variant.failure_responsive and first_failed_event.is_set():
                elapsed_since_first = ((time.monotonic_ns() - t0_ns) / 1e6) - t_first_start
                rem_dmin = max(0.0, variant.fr_dmin_ms - elapsed_since_first)
                if rem_dmin > 0.0:
                    await asyncio.sleep(rem_dmin / 1000.0)
                log_ev("FR_ACCELERATED_LAUNCH", family=second_fam)
            else:
                log_ev("CAD_TIMER_EXPIRED", intended_ms=round(cad_deadline_ms, 4))

            # Wait briefly if second_ip not yet resolved (late DNS)
            second_key = "AAAA" if second_fam == "IPv6" else "A"
            if dns_state[second_key] is None:
                # Wait up to remaining timeout for either winner or second DNS arrival
                deadline_s = max(0.05, timeout_s - ((time.monotonic_ns() - t0_ns) / 1e6) / 1000.0)
                t_end = loop.time() + deadline_s
                while dns_state[second_key] is None and not winner_event.is_set() and loop.time() < t_end:
                    await asyncio.sleep(0.002)

            if not winner_event.is_set() and dns_state[second_key] is not None:
                t2 = asyncio.create_task(try_connect(second_fam, dns_state[second_key]))
                active_tasks.append(t2)

            if not winner_event.is_set():
                rem_s = max(0.05, timeout_s - ((time.monotonic_ns() - t0_ns) / 1e6) / 1000.0)
                await asyncio.wait_for(winner_event.wait(), timeout=rem_s)

        # Cancel losing attempts
        for task in active_tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*active_tasks, return_exceptions=True)

        # Perform HTTP GET on winning socket
        win_sock: socket.socket = winner["sock"]
        req_bytes = f"GET {http_path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode("ascii")
        await loop.sock_sendall(win_sock, req_bytes)
        resp_chunks = []
        while True:
            chunk = await asyncio.wait_for(loop.sock_recv(win_sock, 4096), timeout=timeout_s)
            if not chunk:
                break
            resp_chunks.append(chunk)
        win_sock.close()
        raw_resp = b"".join(resp_chunks)
        first_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        http_status = None
        parts = first_line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            http_status = int(parts[1])
        log_ev("HTTP_RESPONSE_RECEIVED", status=http_status, family=winner["family"])

        for s in active_sockets:
            if s.fileno() != -1:
                s.close()

        return {
            "status": "OK",
            "variant_id": variant.variant_id,
            "hostname": hostname,
            "winning_family": winner["family"],
            "winning_ip": winner["ip"],
            "http_status": http_status,
            "events": events,
        }
    except Exception as exc:
        log_ev("RVC_TRIAL_ERROR", error=str(exc))
        return {
            "status": "ERROR",
            "variant_id": variant.variant_id,
            "hostname": hostname,
            "winning_family": None,
            "winning_ip": None,
            "http_status": None,
            "error": str(exc),
            "events": events,
        }
    finally:
        transport.close()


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
