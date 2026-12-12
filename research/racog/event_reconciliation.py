"""Read-only reconciliation between RACOG packet extractions and accepted PS-028 ledgers."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from research.racog.schema import TcpEvidenceSummary


@dataclass
class ReconciliationDelta:
    trial_id: str
    ledger_classification: str
    racog_primary_family: Optional[str]
    racog_http_status: Optional[int]
    ledger_http_status: Optional[int]
    racog_t_connect_ms: Optional[float]
    ledger_t_connect_ms: Optional[float]
    t_connect_diff_ms: Optional[float]
    racog_t_setup_total_ms: Optional[float]
    ledger_t_setup_total_ms: Optional[float]
    t_setup_diff_ms: Optional[float]
    racog_cad_ms: Optional[float]
    ledger_cad_ms: Optional[float]
    cad_diff_ms: Optional[float]
    pcap_sha256_match: bool
    status_match: bool
    family_match: bool
    discrepancy_notes: List[str]


def _parse_opt_float(val: str) -> Optional[float]:
    s = (val or "").strip()
    if not s:
        return None
    return float(s)


def _parse_opt_int(val: str) -> Optional[int]:
    s = (val or "").strip()
    if not s:
        return None
    return int(float(s))


def load_attempts_ledger(attempts_csv: Path) -> Dict[str, Dict[str, str]]:
    if not attempts_csv.is_file():
        raise FileNotFoundError(f"Accepted attempts ledger not found: {attempts_csv}")
    by_trial: Dict[str, Dict[str, str]] = {}
    with open(attempts_csv, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            tid = row["trial_id"]
            if tid in by_trial:
                raise ValueError(f"Duplicate trial_id {tid!r} in {attempts_csv}")
            by_trial[tid] = row
    return by_trial


def reconcile_trial_with_ledger(
    trial_id: str,
    pcap_sha256: str,
    tcp_summary: TcpEvidenceSummary,
    ledger_row: Dict[str, str],
    tolerance_ms: float = 0.05,
) -> ReconciliationDelta:
    notes: List[str] = []

    ledger_sha = (ledger_row.get("pcap_sha256") or "").strip()
    sha_match = (ledger_sha == pcap_sha256)
    if not sha_match:
        notes.append(f"SHA256_MISMATCH:racog={pcap_sha256},ledger={ledger_sha}")

    ledger_http = _parse_opt_int(ledger_row.get("http_status", ""))
    racog_http = tcp_summary.primary_http_status
    status_match = (ledger_http == racog_http)
    if not status_match:
        notes.append(f"HTTP_STATUS_DIFF:racog={racog_http},ledger={ledger_http}")

    ledger_class = (ledger_row.get("classification") or "").strip()
    expected_fam = None
    if ledger_class == "DIRECT_IPV6":
        expected_fam = "IPv6"
    elif ledger_class in ("DIRECT_IPV4", "IPV6_TO_IPV4_FALLBACK"):
        expected_fam = "IPv4"
    family_match = (expected_fam == tcp_summary.w_family) if expected_fam is not None else (tcp_summary.w_family is None)
    if not family_match:
        notes.append(f"PRIMARY_FAMILY_DIFF:racog={tcp_summary.w_family},ledger_class={ledger_class}")

    racog_t_conn = None
    if tcp_summary.sw_s is not None and tcp_summary.cw_s is not None:
        racog_t_conn = (tcp_summary.cw_s - tcp_summary.sw_s) * 1000.0
    ledger_t_conn = _parse_opt_float(ledger_row.get("t_connect_ms", ""))
    t_conn_diff = None
    if racog_t_conn is not None and ledger_t_conn is not None:
        t_conn_diff = racog_t_conn - ledger_t_conn
        if abs(t_conn_diff) > tolerance_ms:
            notes.append(f"T_CONNECT_DIFF:{t_conn_diff:.4f}ms")
    elif (racog_t_conn is None) != (ledger_t_conn is None):
        notes.append(f"T_CONNECT_NULL_MISMATCH:racog={racog_t_conn},ledger={ledger_t_conn}")

    racog_t_setup = None
    if tcp_summary.s0_s is not None and tcp_summary.cw_s is not None:
        racog_t_setup = (tcp_summary.cw_s - tcp_summary.s0_s) * 1000.0
    ledger_t_setup = _parse_opt_float(ledger_row.get("t_setup_total_ms", ""))
    t_setup_diff = None
    if racog_t_setup is not None and ledger_t_setup is not None:
        t_setup_diff = racog_t_setup - ledger_t_setup
        if abs(t_setup_diff) > tolerance_ms:
            notes.append(f"T_SETUP_DIFF:{t_setup_diff:.4f}ms")
    elif (racog_t_setup is None) != (ledger_t_setup is None):
        notes.append(f"T_SETUP_NULL_MISMATCH:racog={racog_t_setup},ledger={ledger_t_setup}")

    racog_cad = None
    if (
        tcp_summary.first_syn_ipv6_s is not None
        and tcp_summary.first_syn_ipv4_s is not None
        and tcp_summary.first_syn_ipv4_s >= tcp_summary.first_syn_ipv6_s
    ):
        racog_cad = (tcp_summary.first_syn_ipv4_s - tcp_summary.first_syn_ipv6_s) * 1000.0
    ledger_cad = _parse_opt_float(ledger_row.get("cad_ms", ""))
    cad_diff = None
    if racog_cad is not None and ledger_cad is not None:
        cad_diff = racog_cad - ledger_cad
        if abs(cad_diff) > tolerance_ms:
            notes.append(f"CAD_DIFF:{cad_diff:.4f}ms")
    elif (racog_cad is None) != (ledger_cad is None):
        notes.append(f"CAD_NULL_MISMATCH:racog={racog_cad},ledger={ledger_cad}")

    return ReconciliationDelta(
        trial_id=trial_id,
        ledger_classification=ledger_class,
        racog_primary_family=tcp_summary.w_family,
        racog_http_status=racog_http,
        ledger_http_status=ledger_http,
        racog_t_connect_ms=racog_t_conn,
        ledger_t_connect_ms=ledger_t_conn,
        t_connect_diff_ms=t_conn_diff,
        racog_t_setup_total_ms=racog_t_setup,
        ledger_t_setup_total_ms=ledger_t_setup,
        t_setup_diff_ms=t_setup_diff,
        racog_cad_ms=racog_cad,
        ledger_cad_ms=ledger_cad,
        cad_diff_ms=cad_diff,
        pcap_sha256_match=sha_match,
        status_match=status_match,
        family_match=family_match,
        discrepancy_notes=notes,
    )
