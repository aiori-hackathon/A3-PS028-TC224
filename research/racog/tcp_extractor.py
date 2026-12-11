"""Authentic packet-level TCP handshake & primary-flow extraction for RACOG v0.3."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.racog.schema import TcpEvidenceSummary, TcpStreamRecord

TSHARK_TCP_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.stream",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "tcp.seq_raw",
    "tcp.ack_raw",
    "tcp.len",
    "http.request.method",
    "http.request.uri",
    "http.response.code",
    "http.response_in",
    "http.request_in",
]


def _parse_int_safe(val: str) -> Optional[int]:
    if not val:
        return None
    first = val.split(",")[0].strip()
    if not first:
        return None
    try:
        return int(first, 0)
    except ValueError:
        return None


def _compute_rcv_nxt(sdata: Dict[str, Any]) -> Optional[int]:
    """Contiguous server RCV.NXT (RFC 5961 §3.2 / RFC 9293 §3.5.3)."""
    srv_isn = sdata.get("server_isn")
    if srv_isn is None:
        return None
    base = (srv_isn + 1) & 0xFFFFFFFF
    syn_data_acc = sdata.get("server_syn_data_len_accepted")
    if syn_data_acc is not None:
        base = (base + syn_data_acc) & 0xFFFFFFFF
    else:
        base = (base + sdata.get("server_syn_data_len", 0)) & 0xFFFFFFFF

    segments = sdata.get("server_segments", [])
    if not segments:
        return base

    intervals: List[Tuple[int, int]] = []
    for raw_seq, seg_len in segments:
        if seg_len <= 0:
            continue
        start = (raw_seq - base) & 0xFFFFFFFF
        if start >= 0x80000000:
            signed_start = start - 0x100000000
            end = signed_start + seg_len
            if end <= 0:
                continue
            intervals.append((0, end))
        else:
            intervals.append((start, start + seg_len))

    if not intervals:
        return base
    intervals.sort(key=lambda x: (x[0], x[1]))
    cur_end = 0
    for st, en in intervals:
        if st <= cur_end:
            if en > cur_end:
                cur_end = en
        else:
            break
    return (base + cur_end) & 0xFFFFFFFF


def run_tshark_tcp_fields(pcap_path: Path, tshark_bin: Optional[str] = None) -> List[Dict[str, str]]:
    if tshark_bin is not None:
        tp = Path(tshark_bin)
        if not tp.is_file() or tp.is_symlink() or not os.access(tp, os.X_OK):
            raise RuntimeError(f"Pinned tshark executable is invalid or not executable: {tshark_bin}")
        tshark = str(tp)
    else:
        tshark = shutil.which("tshark")
        if not tshark:
            raise RuntimeError("tshark executable not found in PATH")
    if not pcap_path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_path}")

    cmd = [
        tshark,
        "-2",
        "-r",
        str(pcap_path),
        "-o",
        "tcp.relative_sequence_numbers:FALSE",
        "-Y",
        "tcp",
        "-T",
        "fields",
    ]
    for field_name in TSHARK_TCP_FIELDS:
        cmd.extend(["-e", field_name])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"tshark TCP dissection failed for {pcap_path}: {proc.stderr.strip()}")

    rows: List[Dict[str, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < len(TSHARK_TCP_FIELDS):
            parts.extend([""] * (len(TSHARK_TCP_FIELDS) - len(parts)))
        rows.append(dict(zip(TSHARK_TCP_FIELDS, parts[: len(TSHARK_TCP_FIELDS)])))
    return rows


def extract_tcp_evidence_from_rows(
    rows: Sequence[Dict[str, str]],
    target_hostname: str,
    target_ipv4: str = "10.0.2.10",
    target_ipv6: str = "2001:db8:2::10",
    target_port: int = 80,
) -> TcpEvidenceSummary:
    """
    Extracts sequence-validated TCP handshakes, RST events, primary HTTP stream,
    and earliest completed handshake from parsed TShark TCP rows.
    """
    hostname_clean = target_hostname.lower().rstrip(".")
    streams: Dict[str, Dict[str, Any]] = {}

    for row in rows:
        try:
            t_epoch = float(row["frame.time_epoch"]) if row.get("frame.time_epoch") else None
        except ValueError:
            t_epoch = None
        frame_num = _parse_int_safe(row.get("frame.number", ""))
        ip_src = (row.get("ip.src") or "").split(",")[0].strip()
        ip_dst = (row.get("ip.dst") or "").split(",")[0].strip()
        ip6_src = (row.get("ipv6.src") or "").split(",")[0].strip()
        ip6_dst = (row.get("ipv6.dst") or "").split(",")[0].strip()
        sport = _parse_int_safe(row.get("tcp.srcport", ""))
        dport = _parse_int_safe(row.get("tcp.dstport", ""))
        raw_seq = _parse_int_safe(row.get("tcp.seq_raw", ""))
        raw_ack = _parse_int_safe(row.get("tcp.ack_raw", ""))
        tcp_len = _parse_int_safe(row.get("tcp.len", "")) or 0
        resp_in = _parse_int_safe(row.get("http.response_in", ""))
        req_in = _parse_int_safe(row.get("http.request_in", ""))
        stream_raw = (row.get("tcp.stream") or "").strip()

        pkt_family = None
        dir_to_server = False
        client_ip = ""
        server_ip = ""
        c_port: Optional[int] = None
        s_port: Optional[int] = None
        is_target_service = False

        if ip6_dst == target_ipv6 and dport == target_port:
            pkt_family = "IPv6"
            dir_to_server = True
            client_ip, server_ip = ip6_src, ip6_dst
            c_port, s_port = sport, dport
            is_target_service = True
        elif ip6_src == target_ipv6 and sport == target_port:
            pkt_family = "IPv6"
            dir_to_server = False
            client_ip, server_ip = ip6_dst, ip6_src
            c_port, s_port = dport, sport
            is_target_service = True
        elif ip_dst == target_ipv4 and dport == target_port:
            pkt_family = "IPv4"
            dir_to_server = True
            client_ip, server_ip = ip_src, ip_dst
            c_port, s_port = sport, dport
            is_target_service = True
        elif ip_src == target_ipv4 and sport == target_port:
            pkt_family = "IPv4"
            dir_to_server = False
            client_ip, server_ip = ip_dst, ip_src
            c_port, s_port = dport, sport
            is_target_service = True
        else:
            # Ancillary or non-target TCP traffic (e.g., DNS-over-TCP port 53 or browser telemetry)
            continue

        sid = stream_raw if stream_raw else f"{pkt_family}:{client_ip}:{c_port}->{server_ip}:{s_port}"
        if sid not in streams:
            streams[sid] = {
                "stream_id": sid,
                "family": pkt_family,
                "client_ip": client_ip,
                "client_port": c_port,
                "server_ip": server_ip,
                "server_port": s_port,
                "is_target_service": is_target_service,
                "client_endpoint": (client_ip, c_port),
                "server_endpoint": (server_ip, s_port),
                "client_isn": None,
                "syn_data_len": 0,
                "server_isn": None,
                "server_syn_data_len": 0,
                "server_ack_received": None,
                "syn_data_accepted": 0,
                "server_syn_data_len_accepted": None,
                "server_segments": [],
                "syn_frame": None,
                "syn_time_s": None,
                "syn_retransmissions": 0,
                "synack_frame": None,
                "synack_time_s": None,
                "final_ack_frame": None,
                "final_ack_time_s": None,
                "handshake_completed": False,
                "handshake_state": "INIT",
                "server_rst_received": False,
                "server_rst_validated": False,
                "server_rst_time_s": None,
                "server_rst_frame": None,
                "client_rst_sent": False,
                "client_rst_time_s": None,
                "first_payload_time_s": None,
                "http_requests": [],
                "requests_by_frame": {},
                "responses_by_frame": {},
                "main_get": False,
                "main_request_uri": None,
                "main_request_frame": None,
                "main_response_code": None,
                "main_response_frame": None,
                "main_response_time_s": None,
                "anomalies": [],
            }
        sdata = streams[sid]

        if not dir_to_server and tcp_len > 0 and sdata["first_payload_time_s"] is None:
            sdata["first_payload_time_s"] = t_epoch

        http_method = (row.get("http.request.method") or "").strip().upper()
        http_uri = (row.get("http.request.uri") or "").strip()
        if http_method:
            req_entry = {
                "method": http_method,
                "uri": http_uri,
                "frame": frame_num,
                "time": t_epoch,
                "response_in": resp_in,
            }
            sdata["http_requests"].append(req_entry)
            if frame_num is not None:
                sdata["requests_by_frame"][frame_num] = req_entry

        http_code_raw = (row.get("http.response.code") or "").strip()
        if http_code_raw:
            try:
                code_val = int(http_code_raw.split(",")[0].strip())
                if frame_num is not None:
                    sdata["responses_by_frame"][frame_num] = {
                        "code": code_val,
                        "frame": frame_num,
                        "time": t_epoch,
                        "request_in": req_in,
                    }
            except ValueError:
                pass

        flags_raw = (row.get("tcp.flags") or "").split(",")[0].strip()
        if not flags_raw:
            continue
        try:
            flags = int(flags_raw, 16)
        except ValueError:
            continue

        syn_flag = bool(flags & 0x02)
        ack_flag = bool(flags & 0x10)
        rst_flag = bool(flags & 0x04)
        fin_flag = bool(flags & 0x01)

        if not dir_to_server and not syn_flag and not rst_flag:
            seg_len = tcp_len + (1 if fin_flag else 0)
            if seg_len > 0 and raw_seq is not None:
                sdata["server_segments"].append((raw_seq, seg_len))

        if syn_flag and not ack_flag and not rst_flag and dir_to_server:
            if sdata["handshake_state"] == "INIT":
                sdata["client_endpoint"] = (client_ip, c_port)
                sdata["server_endpoint"] = (server_ip, s_port)
                sdata["client_isn"] = raw_seq
                sdata["syn_data_len"] = tcp_len
                sdata["syn_frame"] = frame_num
                sdata["syn_time_s"] = t_epoch
                sdata["handshake_state"] = "SYN_SENT"
            elif sdata["handshake_state"] in ("SYN_SENT", "SYNACK_RCVD", "ESTABLISHED", "CLOSED_BY_RESET", "CLOSED_BY_CLIENT_ABORT"):
                sdata["syn_retransmissions"] += 1
                isn_match = (raw_seq is not None and raw_seq == sdata["client_isn"])
                len_match = (tcp_len == sdata["syn_data_len"]) or (tcp_len == 0 and sdata["syn_data_len"] > 0)
                if not (isn_match and len_match):
                    sdata["anomalies"].append("CONFLICTING_SYN_RETRANSMISSION")
                    if not sdata["handshake_completed"]:
                        sdata["handshake_state"] = "INVALID"

        elif syn_flag and ack_flag and not rst_flag and not dir_to_server:
            ep_match = (
                sdata["client_endpoint"] == (client_ip, c_port)
                and sdata["server_endpoint"] == (server_ip, s_port)
            )
            min_ack = ((sdata["client_isn"] + 1) & 0xFFFFFFFF) if sdata["client_isn"] is not None else None
            syn_data_len = sdata["syn_data_len"]
            ack_match = False
            ack_offset = None
            if min_ack is not None and raw_ack is not None:
                ack_offset = (raw_ack - min_ack) & 0xFFFFFFFF
                if ack_offset < 0x80000000 and ack_offset <= syn_data_len:
                    ack_match = True

            if ep_match and ack_match:
                if sdata["handshake_state"] == "SYN_SENT":
                    sdata["server_isn"] = raw_seq
                    sdata["server_syn_data_len"] = tcp_len
                    sdata["server_ack_received"] = raw_ack
                    sdata["syn_data_accepted"] = ack_offset or 0
                    sdata["synack_frame"] = frame_num
                    sdata["synack_time_s"] = t_epoch
                    sdata["handshake_state"] = "SYNACK_RCVD"
                elif sdata["handshake_state"] in ("SYNACK_RCVD", "ESTABLISHED", "CLOSED_BY_RESET", "CLOSED_BY_CLIENT_ABORT"):
                    isn_match = (raw_seq is not None and raw_seq == sdata["server_isn"])
                    if not isn_match:
                        sdata["anomalies"].append("CONFLICTING_SYNACK_ISN")
                        if not sdata["handshake_completed"]:
                            sdata["handshake_state"] = "INVALID"
            else:
                sdata["anomalies"].append("INVALID_SYNACK_ACK_NUM")
                if sdata["handshake_state"] == "SYN_SENT":
                    sdata["handshake_state"] = "INVALID"

        elif ack_flag and not syn_flag and not rst_flag and dir_to_server:
            ep_match = (
                sdata["client_endpoint"] == (client_ip, c_port)
                and sdata["server_endpoint"] == (server_ip, s_port)
            )
            if sdata["handshake_state"] == "SYNACK_RCVD" and ep_match:
                expected_seq = sdata.get("server_ack_received")
                if expected_seq is None and sdata.get("client_isn") is not None:
                    expected_seq = (sdata["client_isn"] + 1 + sdata.get("syn_data_accepted", 0)) & 0xFFFFFFFF
                min_srv_ack = ((sdata["server_isn"] + 1) & 0xFFFFFFFF) if sdata["server_isn"] is not None else None
                srv_syn_len = sdata.get("server_syn_data_len", 0)

                seq_match = (expected_seq is not None and raw_seq is not None and raw_seq == expected_seq)
                ack_match = False
                srv_ack_off = None
                if min_srv_ack is not None and raw_ack is not None:
                    srv_ack_off = (raw_ack - min_srv_ack) & 0xFFFFFFFF
                    if srv_ack_off < 0x80000000 and srv_ack_off <= srv_syn_len:
                        ack_match = True

                if seq_match and ack_match:
                    sdata["handshake_completed"] = True
                    sdata["handshake_state"] = "ESTABLISHED"
                    sdata["final_ack_frame"] = frame_num
                    sdata["final_ack_time_s"] = t_epoch
                    sdata["server_syn_data_len_accepted"] = srv_ack_off
                else:
                    sdata["anomalies"].append("MISMATCHED_FINAL_ACK")
            elif sdata["handshake_state"] == "INIT":
                sdata["handshake_state"] = "MIDSTREAM"
                sdata["anomalies"].append("MIDSTREAM_TRAFFIC")

        if rst_flag:
            if not dir_to_server:
                rst_valid = False
                if sdata["handshake_state"] == "SYN_SENT":
                    min_ack = ((sdata["client_isn"] + 1) & 0xFFFFFFFF) if sdata["client_isn"] is not None else None
                    if ack_flag and raw_ack is not None and min_ack is not None:
                        ack_off = (raw_ack - min_ack) & 0xFFFFFFFF
                        if ack_off < 0x80000000 and ack_off <= sdata.get("syn_data_len", 0):
                            rst_valid = True
                elif sdata["handshake_state"] in ("SYNACK_RCVD", "ESTABLISHED", "CLOSED_BY_RESET"):
                    exp_seq = _compute_rcv_nxt(sdata)
                    if exp_seq is not None and raw_seq is not None and raw_seq == exp_seq:
                        rst_valid = True

                sdata["server_rst_received"] = True
                if sdata["server_rst_time_s"] is None:
                    sdata["server_rst_time_s"] = t_epoch
                    sdata["server_rst_frame"] = frame_num
                sdata["server_rst_validated"] = sdata["server_rst_validated"] or rst_valid
                if rst_valid:
                    sdata["handshake_state"] = "CLOSED_BY_RESET" if sdata["handshake_completed"] else "RESET"
                else:
                    sdata["anomalies"].append("UNVALIDATED_SERVER_RST")
            else:
                sdata["client_rst_sent"] = True
                if sdata["client_rst_time_s"] is None:
                    sdata["client_rst_time_s"] = t_epoch
                sdata["handshake_state"] = "CLOSED_BY_CLIENT_ABORT" if sdata["handshake_completed"] else "CLIENT_ABORT"

    # HTTP root GET correlation
    for sdata in streams.values():
        root_req = None
        for req in sdata["http_requests"]:
            u_str = req["uri"]
            u_clean = u_str.split("?")[0].rstrip("/")
            is_root = (
                u_str in ("/", "/index.html")
                or u_clean == ""
                or u_str in (
                    f"http://{hostname_clean}/",
                    f"http://{hostname_clean}/index.html",
                    f"http://{hostname_clean}:80/",
                    f"http://{hostname_clean}:80/index.html",
                )
            )
            if req["method"] == "GET" and is_root:
                root_req = req
                sdata["main_get"] = True
                sdata["main_request_uri"] = u_str
                sdata["main_request_frame"] = req["frame"]
                break

        if root_req is not None:
            rf = root_req["frame"]
            resp_in = root_req.get("response_in")
            matched_resp = None
            if resp_in is not None and resp_in in sdata["responses_by_frame"]:
                matched_resp = sdata["responses_by_frame"][resp_in]
            elif rf is not None:
                for resp_data in sdata["responses_by_frame"].values():
                    if resp_data.get("request_in") == rf:
                        matched_resp = resp_data
                        break
            if matched_resp is not None:
                sdata["main_response_code"] = matched_resp["code"]
                sdata["main_response_frame"] = matched_resp["frame"]
                sdata["main_response_time_s"] = matched_resp["time"]

    cand = list(streams.values())
    main_stream = None
    tiers = [
        [s for s in cand if s["main_get"] and s["handshake_completed"] and s["main_response_code"] is not None and 200 <= s["main_response_code"] < 400],
        [s for s in cand if s["main_get"] and s["handshake_completed"] and s["main_response_code"] is not None],
        [s for s in cand if s["main_get"] and s["handshake_completed"]],
        [s for s in cand if s["main_get"] and s["main_response_code"] is not None],
        [s for s in cand if s["main_get"]],
    ]
    for tier in tiers:
        if tier:
            tier.sort(key=lambda s: (
                s["main_response_time_s"] if s["main_response_time_s"] is not None else float("inf"),
                s["final_ack_time_s"] if s["final_ack_time_s"] is not None else float("inf"),
                s["syn_time_s"] if s["syn_time_s"] is not None else float("inf"),
            ))
            main_stream = tier[0]
            break

    completed_streams = [s for s in cand if s["handshake_completed"] and s["final_ack_time_s"] is not None]
    completed_streams.sort(key=lambda s: (s["final_ack_time_s"], s["syn_time_s"] or float("inf")))
    first_completed = completed_streams[0] if completed_streams else None

    syn_streams = [s for s in cand if s["syn_time_s"] is not None]
    syn_streams.sort(key=lambda s: (s["syn_time_s"], s["syn_frame"] or 0))
    earliest_syn_stream = syn_streams[0] if syn_streams else None

    # Classify stream roles & check race membership uncertainty
    primary_sid = main_stream["stream_id"] if main_stream else None
    primary_req_time = main_stream["http_requests"][0]["time"] if (main_stream and main_stream["http_requests"]) else None
    for sdata in streams.values():
        if sdata["stream_id"] == primary_sid:
            sdata["stream_role"] = "PRIMARY_HTTP"
        elif any(req["uri"].startswith("/favicon") for req in sdata["http_requests"]):
            # Distinguish genuinely pre-primary ancillary stream from post-GET reused speculative socket
            fav_times = [req["time"] for req in sdata["http_requests"] if req["uri"].startswith("/favicon") and req["time"] is not None]
            if primary_req_time is not None and fav_times and min(fav_times) < primary_req_time:
                sdata["stream_role"] = "ANCILLARY_PRE_PRIMARY"
            else:
                sdata["stream_role"] = "ANCILLARY"
        elif sdata["handshake_completed"]:
            sdata["stream_role"] = "COMPLETED_ALT"
        else:
            sdata["stream_role"] = "SPECULATIVE_OR_FAILED"

    non_ancillary_syns = [s for s in syn_streams if s["stream_role"] != "ANCILLARY_PRE_PRIMARY"]
    s0_stream = non_ancillary_syns[0] if non_ancillary_syns else earliest_syn_stream

    # Check if earliest SYN belongs to an ancillary/speculative stream or uncertain race membership
    race_uncertain = False
    race_reason = None
    if s0_stream is not None and main_stream is not None:
        if s0_stream["stream_role"] in ("ANCILLARY", "ANCILLARY_PRE_PRIMARY"):
            race_uncertain = True
            race_reason = "EARLIEST_SYN_LATER_SERVED_FAVICON" if s0_stream["stream_role"] == "ANCILLARY" else "EARLIEST_SYN_ANCILLARY_STREAM"
        elif (
            s0_stream["stream_id"] != main_stream["stream_id"]
            and s0_stream["family"] == main_stream["family"]
        ):
            race_uncertain = True
            race_reason = "SAME_FAMILY_PRECEDING_STREAM"

    v4_syns = [s["syn_time_s"] for s in syn_streams if s["family"] == "IPv4" and s["stream_role"] != "ANCILLARY_PRE_PRIMARY"]
    v6_syns = [s["syn_time_s"] for s in syn_streams if s["family"] == "IPv6" and s["stream_role"] != "ANCILLARY_PRE_PRIMARY"]
    v6_rsts = [s["server_rst_time_s"] for s in cand if s["family"] == "IPv6" and s["server_rst_validated"] and s["server_rst_time_s"] is not None]
    v4_rsts = [s["server_rst_time_s"] for s in cand if s["family"] == "IPv4" and s["server_rst_validated"] and s["server_rst_time_s"] is not None]

    stream_records: Dict[str, TcpStreamRecord] = {}
    for sid, sdata in streams.items():
        stream_records[sid] = TcpStreamRecord(
            stream_id=sid,
            family=sdata["family"],
            client_ip=sdata["client_ip"],
            client_port=sdata["client_port"],
            server_ip=sdata["server_ip"],
            server_port=sdata["server_port"],
            is_target_service=sdata["is_target_service"],
            syn_frame=sdata["syn_frame"],
            syn_time_s=sdata["syn_time_s"],
            syn_retransmissions=sdata["syn_retransmissions"],
            synack_frame=sdata["synack_frame"],
            synack_time_s=sdata["synack_time_s"],
            final_ack_frame=sdata["final_ack_frame"],
            final_ack_time_s=sdata["final_ack_time_s"],
            handshake_completed=sdata["handshake_completed"],
            handshake_state=sdata["handshake_state"],
            server_rst_received=sdata["server_rst_received"],
            server_rst_validated=sdata["server_rst_validated"],
            server_rst_time_s=sdata["server_rst_time_s"],
            server_rst_frame=sdata["server_rst_frame"],
            client_rst_sent=sdata["client_rst_sent"],
            client_rst_time_s=sdata["client_rst_time_s"],
            first_payload_time_s=sdata["first_payload_time_s"],
            main_get=sdata["main_get"],
            main_request_uri=sdata["main_request_uri"],
            main_response_code=sdata["main_response_code"],
            main_response_frame=sdata["main_response_frame"],
            main_response_time_s=sdata["main_response_time_s"],
            stream_role=sdata["stream_role"],
            anomalies=list(sdata["anomalies"]),
        )

    return TcpEvidenceSummary(
        target_ips=(target_ipv4, target_ipv6),
        s0_s=s0_stream["syn_time_s"] if s0_stream else None,
        s0_family=s0_stream["family"] if s0_stream else None,
        s0_stream_id=s0_stream["stream_id"] if s0_stream else None,
        s0_frame=s0_stream["syn_frame"] if s0_stream else None,
        sw_s=main_stream["syn_time_s"] if main_stream else None,
        cw_s=main_stream["final_ack_time_s"] if (main_stream and main_stream["handshake_completed"]) else None,
        w_family=main_stream["family"] if main_stream else None,
        primary_stream_id=primary_sid,
        primary_http_status=main_stream["main_response_code"] if main_stream else None,
        primary_handshake_completed=bool(main_stream and main_stream["handshake_completed"]),
        primary_flow_correlated=bool(main_stream and main_stream["main_get"]),
        sw_first_completed_s=first_completed["syn_time_s"] if first_completed else None,
        cw_first_completed_s=first_completed["final_ack_time_s"] if first_completed else None,
        w_first_completed_family=first_completed["family"] if first_completed else None,
        first_completed_stream_id=first_completed["stream_id"] if first_completed else None,
        first_syn_ipv4_s=min(v4_syns) if v4_syns else None,
        first_syn_ipv6_s=min(v6_syns) if v6_syns else None,
        first_server_rst_ipv6_s=min(v6_rsts) if v6_rsts else None,
        first_server_rst_ipv4_s=min(v4_rsts) if v4_rsts else None,
        race_membership_uncertain=race_uncertain,
        race_uncertainty_reason=race_reason,
        streams=stream_records,
    )


def extract_tcp_evidence(
    pcap_path: Path,
    target_hostname: str,
    target_ipv4: str = "10.0.2.10",
    target_ipv6: str = "2001:db8:2::10",
    target_port: int = 80,
    tshark_bin: Optional[str] = None,
) -> TcpEvidenceSummary:
    rows = run_tshark_tcp_fields(pcap_path, tshark_bin=tshark_bin)
    return extract_tcp_evidence_from_rows(
        rows=rows,
        target_hostname=target_hostname,
        target_ipv4=target_ipv4,
        target_ipv6=target_ipv6,
        target_port=target_port,
    )
