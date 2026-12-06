"""Authentic packet-level DNS transaction & readiness extraction for RACOG v0.3."""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    DnsTransaction,
)

DNS_RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

TSHARK_DNS_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "udp.srcport",
    "udp.dstport",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.stream",
    "dns.id",
    "dns.flags.response",
    "dns.flags.rcode",
    "dns.flags.truncated",
    "dns.qry.name",
    "dns.qry.type",
    "dns.resp.name",
    "dns.resp.type",
    "dns.a",
    "dns.aaaa",
    "dns.cname",
    "dns.count.answers",
    "dns.svcb.svcpriority",
    "dns.svcb.targetname",
    "dns.svcb.svcparam.key",
    "dns.svcb.svcparam.ipv4hint.ip",
    "dns.svcb.svcparam.ipv6hint.ip",
    "dns.svcb.svcparam.port",
    "dns.svcb.svcparam.alpn",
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


def _parse_bool_flag(val: str) -> bool:
    v = val.split(",")[0].strip().lower()
    return v in ("1", "true", "yes")


def _parse_dns_id(val: str) -> Optional[int]:
    return _parse_int_safe(val)


def canonicalize_qtype(raw: str) -> str:
    v = raw.split(",")[0].strip().upper()
    mapping = {
        "1": "A",
        "A": "A",
        "5": "CNAME",
        "CNAME": "CNAME",
        "28": "AAAA",
        "AAAA": "AAAA",
        "64": "SVCB",
        "SVCB": "SVCB",
        "65": "HTTPS",
        "HTTPS": "HTTPS",
    }
    return mapping.get(v, v or "UNKNOWN")


def _split_csv_field(val: str) -> Tuple[str, ...]:
    if not val:
        return ()
    return tuple(item.strip() for item in val.split(",") if item.strip())


def _inspect_svcb_records(row: Dict[str, str]) -> Tuple[Tuple[Dict[str, Any], ...], List[str]]:
    priorities = _split_csv_field(row.get("dns.svcb.svcpriority", ""))
    targets = _split_csv_field(row.get("dns.svcb.targetname", ""))
    param_keys = _split_csv_field(row.get("dns.svcb.svcparam.key", ""))
    v4_hints = _split_csv_field(row.get("dns.svcb.svcparam.ipv4hint.ip", ""))
    v6_hints = _split_csv_field(row.get("dns.svcb.svcparam.ipv6hint.ip", ""))
    ports = _split_csv_field(row.get("dns.svcb.svcparam.port", ""))
    alpns = _split_csv_field(row.get("dns.svcb.svcparam.alpn", ""))

    if not any((priorities, targets, param_keys, v4_hints, v6_hints, ports, alpns)):
        return (), []

    records: List[Dict[str, Any]] = []
    reasons: List[str] = []

    rec = {
        "priorities": list(priorities),
        "targets": list(targets),
        "param_keys": list(param_keys),
        "ipv4hint": list(v4_hints),
        "ipv6hint": list(v6_hints),
        "ports": list(ports),
        "alpn": list(alpns),
    }
    records.append(rec)

    if len(priorities) > 1:
        reasons.append("MULTIPLE_SVCB_PRIORITIES")
    for p in priorities:
        if p == "0":
            reasons.append("SVCB_ALIAS_MODE")
    for t in targets:
        if t and t != ".":
            reasons.append(f"SVCB_TARGET_NAME_CHANGE:{t}")
    if v4_hints or v6_hints:
        reasons.append("SVCB_IP_HINTS_PRESENT")
    for k in param_keys:
        if k in ("5", "ech"):
            reasons.append("SVCB_ECH_PRESENT")
    if ports and any(p != "80" for p in ports):
        reasons.append("SVCB_NON_DEFAULT_PORT")
    if alpns:
        reasons.append("SVCB_ALPN_PRESENT")

    return tuple(records), sorted(set(reasons))


def run_tshark_dns_fields(pcap_path: Path, tshark_bin: Optional[str] = None) -> List[Dict[str, str]]:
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
        "dns",
        "-T",
        "fields",
    ]
    for field_name in TSHARK_DNS_FIELDS:
        cmd.extend(["-e", field_name])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"tshark DNS dissection failed for {pcap_path}: {proc.stderr.strip()}")

    rows: List[Dict[str, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < len(TSHARK_DNS_FIELDS):
            parts.extend([""] * (len(TSHARK_DNS_FIELDS) - len(parts)))
        rows.append(dict(zip(TSHARK_DNS_FIELDS, parts[: len(TSHARK_DNS_FIELDS)])))
    return rows


def extract_dns_readiness_from_rows(
    rows: Sequence[Dict[str, str]],
    trial_id: str,
    pcap_sha256: str,
    target_hostname: str,
    expected_ipv4: Optional[str] = "10.0.2.10",
    expected_ipv6: Optional[str] = "2001:db8:2::10",
) -> DnsReadinessSummary:
    """
    Correlates DNS queries and responses from parsed TShark field rows.
    Strictly distinguishes DNS answer record type from IP transport protocol version.
    """
    target_norm = target_hostname.lower().rstrip(".")
    accepted_names = {target_norm}

    pending: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = {}
    matched_keys: Dict[Tuple[Any, ...], int] = {}
    transactions: List[DnsTransaction] = []
    ambiguity_reasons: List[str] = []

    for row in rows:
        qname_raw = (row.get("dns.qry.name") or row.get("dns.resp.name") or "").split(",")[0].strip()
        if not qname_raw:
            continue
        qname_norm = qname_raw.lower().rstrip(".")
        if qname_norm not in accepted_names:
            continue

        frame_num = _parse_int_safe(row.get("frame.number", ""))
        try:
            t_epoch = float(row.get("frame.time_epoch", "")) if row.get("frame.time_epoch") else None
        except ValueError:
            t_epoch = None

        is_resp = _parse_bool_flag(row.get("dns.flags.response", ""))
        truncated = _parse_bool_flag(row.get("dns.flags.truncated", ""))
        qtype = canonicalize_qtype(row.get("dns.qry.type", "") or row.get("dns.resp.type", ""))
        dns_id = _parse_dns_id(row.get("dns.id", ""))

        is_tcp = bool(row.get("tcp.srcport") or row.get("tcp.dstport"))
        transport = "TCP" if is_tcp else "UDP"
        sport = _parse_int_safe(row.get("tcp.srcport", "") if is_tcp else row.get("udp.srcport", ""))
        dport = _parse_int_safe(row.get("tcp.dstport", "") if is_tcp else row.get("udp.dstport", ""))
        ip_src = (row.get("ipv6.src") or row.get("ip.src") or "").split(",")[0].strip() or None
        ip_dst = (row.get("ipv6.dst") or row.get("ip.dst") or "").split(",")[0].strip() or None

        if not is_resp:
            cl_ep = (ip_src, sport)
            sv_ep = (ip_dst, dport)
            key = (dns_id, qname_norm, qtype, cl_ep, sv_ep, transport)
            q_entry = {
                "dns_id": dns_id,
                "qname": qname_norm,
                "qtype": qtype,
                "transport": transport,
                "cl_ep": cl_ep,
                "sv_ep": sv_ep,
                "frame": frame_num,
                "time_s": t_epoch,
            }
            pending.setdefault(key, []).append(q_entry)
            continue

        # DNS Response
        cl_ep = (ip_dst, dport)
        sv_ep = (ip_src, sport)
        key = (dns_id, qname_norm, qtype, cl_ep, sv_ep, transport)

        rcode_int = _parse_int_safe(row.get("dns.flags.rcode", ""))
        rcode_str = DNS_RCODE_MAP.get(rcode_int, str(rcode_int) if rcode_int is not None else "NOERROR")
        ancount = _parse_int_safe(row.get("dns.count.answers", "")) or 0

        # Answer extraction: strictly keyed on DNS record fields, NEVER transport IP version
        cnames = _split_csv_field(row.get("dns.cname", ""))
        for cn in cnames:
            accepted_names.add(cn.lower().rstrip("."))

        answers: Tuple[str, ...] = ()
        if qtype == "A":
            cand = []
            for addr in _split_csv_field(row.get("dns.a", "")):
                try:
                    ipaddress.IPv4Address(addr)
                    cand.append(addr)
                except ValueError:
                    pass
            answers = tuple(cand)
        elif qtype == "AAAA":
            cand = []
            for addr in _split_csv_field(row.get("dns.aaaa", "")):
                try:
                    ipaddress.IPv6Address(addr)
                    cand.append(addr)
                except ValueError:
                    pass
            answers = tuple(cand)

        svcb_records, svcb_reasons = _inspect_svcb_records(row)

        matched_q = None
        reused_tid_ambig = False
        duplicate_resp = False
        match_status = "ORPHAN_RESPONSE"

        if key in pending and pending[key]:
            if len(pending[key]) > 1:
                reused_tid_ambig = True
                ambiguity_reasons.append(f"REUSED_OR_CONCURRENT_TID:{qtype}:{dns_id}")
            matched_q = pending[key].pop(0)
            if not pending[key]:
                del pending[key]
            matched_keys[key] = matched_keys.get(key, 0) + 1
            match_status = "AMBIGUOUS" if reused_tid_ambig else "MATCHED"
        elif key in matched_keys:
            duplicate_resp = True
            match_status = "DUPLICATE_RESPONSE"
        else:
            # Fallback within same trial for (dns_id, qname_norm, qtype) if NAT/port mismatch occurred
            for pk in list(pending.keys()):
                if pk[0] == dns_id and pk[1] == qname_norm and pk[2] == qtype and pending[pk]:
                    matched_q = pending[pk].pop(0)
                    if not pending[pk]:
                        del pending[pk]
                    matched_keys[pk] = matched_keys.get(pk, 0) + 1
                    match_status = "MATCHED"
                    break

        tx = DnsTransaction(
            trial_id=trial_id,
            pcap_sha256=pcap_sha256,
            qname=qname_norm,
            qtype=qtype,
            dns_id=dns_id,
            transport=transport,
            client_endpoint=cl_ep,
            resolver_endpoint=sv_ep,
            query_frame=matched_q["frame"] if matched_q else None,
            query_time_s=matched_q["time_s"] if matched_q else None,
            response_frame=frame_num,
            response_time_s=t_epoch,
            rcode=rcode_str,
            answer_count=ancount if (ancount > 0 or not answers) else len(answers),
            answers=answers,
            cnames=tuple(c.lower().rstrip(".") for c in cnames),
            svcb_records=svcb_records,
            truncated=truncated,
            duplicate_response=duplicate_resp,
            reused_tid_ambiguity=reused_tid_ambig,
            match_status=match_status,
        )
        transactions.append(tx)
        if svcb_reasons and qtype in ("HTTPS", "SVCB"):
            ambiguity_reasons.extend(svcb_reasons)

    # Flush unanswered queries
    for qlist in pending.values():
        for q_item in qlist:
            transactions.append(
                DnsTransaction(
                    trial_id=trial_id,
                    pcap_sha256=pcap_sha256,
                    qname=q_item["qname"],
                    qtype=q_item["qtype"],
                    dns_id=q_item["dns_id"],
                    transport=q_item["transport"],
                    client_endpoint=q_item["cl_ep"],
                    resolver_endpoint=q_item["sv_ep"],
                    query_frame=q_item["frame"],
                    query_time_s=q_item["time_s"],
                    response_frame=None,
                    response_time_s=None,
                    rcode="UNANSWERED",
                    answer_count=0,
                    answers=(),
                    cnames=(),
                    svcb_records=(),
                    truncated=False,
                    duplicate_response=False,
                    reused_tid_ambiguity=False,
                    match_status="UNANSWERED_QUERY",
                )
            )

    return _summarize_dns_transactions(
        transactions=transactions,
        target_hostname=target_norm,
        expected_ipv4=expected_ipv4,
        expected_ipv6=expected_ipv6,
        ambiguity_reasons=ambiguity_reasons,
    )


def _qualifying_address_match(answers: Tuple[str, ...], expected: Optional[str]) -> bool:
    if not answers:
        return False
    if expected is None:
        return True
    exp_norm = str(ipaddress.ip_address(expected))
    return any(str(ipaddress.ip_address(a)) == exp_norm for a in answers)


def _summarize_dns_transactions(
    transactions: List[DnsTransaction],
    target_hostname: str,
    expected_ipv4: Optional[str],
    expected_ipv6: Optional[str],
    ambiguity_reasons: List[str],
) -> DnsReadinessSummary:
    q_times = [tx.query_time_s for tx in transactions if tx.query_time_s is not None]
    q4_times = [tx.query_time_s for tx in transactions if tx.qtype == "A" and tx.query_time_s is not None]
    q6_times = [tx.query_time_s for tx in transactions if tx.qtype == "AAAA" and tx.query_time_s is not None]
    qh_times = [tx.query_time_s for tx in transactions if tx.qtype in ("HTTPS", "SVCB") and tx.query_time_s is not None]

    # Exclude truncated UDP responses and duplicate responses from readiness timestamps
    def _valid_resp(tx: DnsTransaction) -> bool:
        return tx.response_time_s is not None and not tx.truncated and not tx.duplicate_response

    a_pos = [
        tx for tx in transactions
        if tx.qtype == "A" and _valid_resp(tx) and tx.rcode == "NOERROR"
        and _qualifying_address_match(tx.answers, expected_ipv4)
    ]
    a_any_a = [tx for tx in transactions if tx.qtype == "A" and _valid_resp(tx)]
    a6_pos = [
        tx for tx in transactions
        if tx.qtype == "AAAA" and _valid_resp(tx) and tx.rcode == "NOERROR"
        and _qualifying_address_match(tx.answers, expected_ipv6)
    ]
    a6_definitive = [
        tx for tx in transactions
        if tx.qtype == "AAAA" and _valid_resp(tx)
        and (
            (tx.rcode == "NOERROR" and (_qualifying_address_match(tx.answers, expected_ipv6) or tx.answer_count == 0))
            or tx.rcode in ("NXDOMAIN", "NOERROR")
        )
    ]
    # Note: for AAAA positive with wrong IP, do not treat as qualifying positive!
    a6_definitive_clean = [
        tx for tx in a6_definitive
        if (tx.rcode == "NOERROR" and _qualifying_address_match(tx.answers, expected_ipv6))
        or (tx.rcode == "NOERROR" and tx.answer_count == 0 and not tx.answers)
        or tx.rcode == "NXDOMAIN"
    ]

    h_resps = [tx for tx in transactions if tx.qtype in ("HTTPS", "SVCB") and _valid_resp(tx)]

    # Check unsupported service parameters and CNAME aliasing
    unsupported_reasons: List[str] = []
    for tx in transactions:
        if tx.cnames:
            unsupported_reasons.append(f"CNAME_REDIRECT:{','.join(tx.cnames)}")
        if tx.qtype in ("HTTPS", "SVCB") and _valid_resp(tx) and tx.answer_count > 0:
            if not tx.svcb_records:
                unsupported_reasons.append("SVCB_POSITIVE_UNPARSED")
            else:
                for rec in tx.svcb_records:
                    for p in rec.get("priorities", []):
                        if p == "0":
                            unsupported_reasons.append("SVCB_ALIAS_MODE")
                    for t in rec.get("targets", []):
                        if t and t != ".":
                            unsupported_reasons.append(f"SVCB_TARGET_NAME_CHANGE:{t}")
                    if rec.get("ipv4hint") or rec.get("ipv6hint"):
                        unsupported_reasons.append("SVCB_IP_HINTS_PRESENT")
                    if any(k in ("5", "ech") for k in rec.get("param_keys", [])):
                        unsupported_reasons.append("SVCB_ECH_PRESENT")
                    if len(rec.get("priorities", [])) > 1:
                        unsupported_reasons.append("MULTIPLE_SVCB_PRIORITIES")
                    if any(p != "80" for p in rec.get("ports", [])):
                        unsupported_reasons.append("SVCB_NON_DEFAULT_PORT")

    unsupported_reasons = sorted(set(unsupported_reasons))

    # Check conflicting answers / reused TID ambiguity
    a4_addrs = {a for tx in a_pos for a in tx.answers}
    a6_addrs = {a for tx in a6_pos for a in tx.answers}
    if len(a4_addrs) > 1:
        ambiguity_reasons.append("MULTIPLE_IPV4_ADDRESSES")
    if len(a6_addrs) > 1:
        ambiguity_reasons.append("MULTIPLE_IPV6_ADDRESSES")
    for tx in a_any_a:
        if tx.rcode == "NOERROR" and tx.answers and not _qualifying_address_match(tx.answers, expected_ipv4):
            ambiguity_reasons.append(f"UNEXPECTED_A_ADDRESS:{tx.answers}")
    for tx in transactions:
        if tx.qtype == "AAAA" and _valid_resp(tx) and tx.rcode == "NOERROR" and tx.answers and not _qualifying_address_match(tx.answers, expected_ipv6):
            ambiguity_reasons.append(f"UNEXPECTED_AAAA_ADDRESS:{tx.answers}")
    if any(tx.match_status == "ORPHAN_RESPONSE" for tx in transactions):
        ambiguity_reasons.append("ORPHAN_DNS_RESPONSE")
    ambiguity_reasons = sorted(set(ambiguity_reasons))

    a4_s = min(tx.response_time_s for tx in a_pos) if a_pos else None
    a6_s = min(tx.response_time_s for tx in a6_pos) if a6_pos else None
    b6_s = min(tx.response_time_s for tx in a6_definitive_clean) if a6_definitive_clean else None
    ah_s = min(tx.response_time_s for tx in h_resps) if h_resps else None

    if unsupported_reasons:
        bh_s = None
        service_state = DnsAnswerState.UNSUPPORTED_SERVICE_INFO
    elif h_resps:
        # Definitive NOERROR/NODATA or NXDOMAIN
        def_h = [tx for tx in h_resps if tx.rcode in ("NOERROR", "NXDOMAIN") and tx.answer_count == 0]
        if def_h:
            bh_s = min(tx.response_time_s for tx in def_h)
            service_state = DnsAnswerState.NEGATIVE
        else:
            bh_s = None
            service_state = DnsAnswerState.UNSUPPORTED_SERVICE_INFO
    elif qh_times:
        bh_s = None
        service_state = DnsAnswerState.UNOBSERVED_RESPONSE
    else:
        bh_s = None
        service_state = DnsAnswerState.QUERY_NOT_OBSERVED

    if a4_pos := a_pos:
        a4_state = DnsAnswerState.POSITIVE
    elif any(tx.rcode in ("NOERROR", "NXDOMAIN") for tx in a_any_a):
        a4_state = DnsAnswerState.NEGATIVE
    elif q4_times:
        a4_state = DnsAnswerState.UNOBSERVED_RESPONSE
    else:
        a4_state = DnsAnswerState.QUERY_NOT_OBSERVED

    if a6_pos:
        a6_state = DnsAnswerState.POSITIVE
    elif a6_definitive_clean:
        a6_state = DnsAnswerState.NEGATIVE
    elif q6_times:
        a6_state = DnsAnswerState.UNOBSERVED_RESPONSE
    else:
        a6_state = DnsAnswerState.QUERY_NOT_OBSERVED

    pos_times = [t for t in (a4_s, a6_s) if t is not None]
    a0_s = min(pos_times) if pos_times else None

    def _first_matched_rtt(qtype: str) -> Optional[float]:
        rtts = [
            tx.rtt_ms for tx in transactions
            if tx.qtype == qtype and tx.match_status in ("MATCHED", "AMBIGUOUS")
            and not tx.truncated and not tx.duplicate_response and tx.rtt_ms is not None
        ]
        return rtts[0] if rtts else None

    return DnsReadinessSummary(
        target_hostname=target_hostname,
        q_earliest_s=min(q_times) if q_times else None,
        q4_s=min(q4_times) if q4_times else None,
        q6_s=min(q6_times) if q6_times else None,
        qh_s=min(qh_times) if qh_times else None,
        a4_s=a4_s,
        a6_s=a6_s,
        ah_s=ah_s,
        b6_s=b6_s,
        bh_s=bh_s,
        a0_s=a0_s,
        a4_state=a4_state,
        a6_state=a6_state,
        service_state=service_state,
        has_unsupported_service_params=bool(unsupported_reasons),
        unsupported_service_reasons=unsupported_reasons,
        ambiguity_reasons=ambiguity_reasons,
        matched_a_rtt_ms=_first_matched_rtt("A"),
        matched_aaaa_rtt_ms=_first_matched_rtt("AAAA"),
        matched_https_rtt_ms=_first_matched_rtt("HTTPS") or _first_matched_rtt("SVCB"),
        transactions=transactions,
    )


def extract_dns_readiness(
    pcap_path: Path,
    trial_id: str,
    pcap_sha256: str,
    target_hostname: str,
    expected_ipv4: Optional[str] = "10.0.2.10",
    expected_ipv6: Optional[str] = "2001:db8:2::10",
    tshark_bin: Optional[str] = None,
) -> DnsReadinessSummary:
    rows = run_tshark_dns_fields(pcap_path, tshark_bin=tshark_bin)
    return extract_dns_readiness_from_rows(
        rows=rows,
        trial_id=trial_id,
        pcap_sha256=pcap_sha256,
        target_hostname=target_hostname,
        expected_ipv4=expected_ipv4,
        expected_ipv6=expected_ipv6,
    )
