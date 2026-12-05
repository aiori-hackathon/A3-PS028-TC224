#!/usr/bin/env python3
"""
PS-028 Independent Replication and Comparative Scientific Analysis Pipeline (R1-R3).

Deterministic, pure-stdlib offline analysis comparing the authenticated October
historical baseline campaign against the independent JARVIS partner replication
campaign across all 7 scenarios (S0-S6) and both browsers (google-chrome, firefox).
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import ipaddress
import json
import math
import platform
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.stats_utils import (
    benjamini_hochberg,
    bootstrap_diff_ci,
    bootstrap_quantile_ci,
    cluster_bootstrap_proportion_diff_ci,
    ecdf_coordinates,
    fisher_exact_two_sided,
    format_p_value,
    hodges_lehmann_shift,
    mann_whitney_u_detailed,
    newcombe_diff_ci,
    order_statistic_quantile_ci,
    quantile_linear,
    stratified_bootstrap_diff_ci,
    stratified_cluster_bootstrap_proportion_diff_ci,
    summarize_continuous,
    weighted_stratum_diff_ci,
    wilson_ci,
)
from research.visualize_r4 import generate_all_figures
from research.generate_r5_report import write_r5_research_report

N11_SCHEMA = "ps028-n1.1-dns-v1"
N12C_SCHEMA = "ps028-tcp-stream-evidence-v1"
N11_METRICS = (
    "dns_a_transaction_latency_ms",
    "dns_aaaa_transaction_latency_ms",
    "dns_aaaa_minus_a_response_gap_ms",
    "dns_matched_observation_window_ms",
    "dns_answer_to_primary_syn_ms",
    "dns_answer_to_primary_request_ms",
    "dns_answer_to_primary_response_first_byte_ms",
    "dns_query_to_primary_response_first_byte_ms",
)
N11_STRUCTURAL_INAPPLICABLE_REASONS = {"STRUCTURALLY_INAPPLICABLE"}

SCENARIOS_ORDER = ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
BROWSERS_ORDER = ["google-chrome", "firefox"]
REQUIRED_CSVS = [
    "attempts.csv",
    "connection_attempts.csv",
    "s5_flow_dissection.csv",
    "trial_timeline.csv",
    "rfc8305_assessment.csv",
]

# Metric catalog: (metric_id, source, units, definition, comparability_status, comparability_note)
METRIC_CATALOG = [
    (
        "t_connect_ms",
        "attempts.csv",
        "ms",
        "Primary winning TCP connection handshake duration (SYN to final ACK).",
        "COMPARABLE",
        "Identical e9a2115 dissector/rederived definition across both campaigns.",
    ),
    (
        "t_setup_total_ms",
        "attempts.csv",
        "ms",
        "Total connection setup duration from first TCP SYN across any family to winning handshake completion.",
        "COMPARABLE",
        "Identical e9a2115 dissector/rederived definition across both campaigns.",
    ),
    (
        "syn_to_synack_ms",
        "attempts.csv",
        "ms",
        "Primary winning TCP flow SYN to SYN/ACK duration (network RTT proxy; distinct from full handshake).",
        "COMPARABLE",
        "Identical e9a2115 dissector/rederived definition; never substituted for completed handshake.",
    ),
    (
        "cad_ms",
        "attempts.csv",
        "ms",
        "Connection Attempt Delay: first fallback-family SYN minus first initial-family SYN (applicable only when both families attempted).",
        "COMPARABLE_CONDITIONAL",
        "Identical definition; missing/inapplicable CAD is preserved as null and never coerced to 0.",
    ),
    (
        "dns_a_latency_ms",
        "trial_timeline.csv",
        "ms",
        "Timeline-derived interval: earliest PCAP DNS_RESPONSE(A) minus earliest PCAP DNS_QUERY(A) (not transaction-ID correlated).",
        "COMPARABLE_TIMELINE_INTERVAL",
        "Extracted identically from trial_timeline.csv; represents earliest-to-earliest interval rather than dns_id-matched RTT.",
    ),
    (
        "dns_aaaa_latency_ms",
        "trial_timeline.csv",
        "ms",
        "Timeline-derived interval: earliest PCAP DNS_RESPONSE(AAAA) minus earliest PCAP DNS_QUERY(AAAA) (not transaction-ID correlated).",
        "COMPARABLE_TIMELINE_INTERVAL",
        "Extracted identically from trial_timeline.csv; captures S6 500ms AAAA delay as an earliest-to-earliest interval.",
    ),
    (
        "dns_resolution_window_ms",
        "trial_timeline.csv",
        "ms",
        "Timeline-derived interval: max(DNS_RESPONSE A/AAAA) minus min(DNS_QUERY A/AAAA).",
        "COMPARABLE_TIMELINE_INTERVAL",
        "Extracted identically from trial_timeline.csv across both campaigns.",
    ),
    (
        "dns_query_to_first_payload_ms",
        "trial_timeline.csv",
        "ms",
        "Common timeline extraction: earliest PCAP TCP_FIRST_PAYLOAD minus earliest PCAP DNS_QUERY(A/AAAA).",
        "COMPARABLE_COMMON_EXTRACTION",
        "Extracted identically from e9a2115 trial_timeline.csv across both campaigns.",
    ),
    (
        "dns_resp_to_first_payload_ms",
        "trial_timeline.csv",
        "ms",
        "Common timeline extraction: earliest PCAP TCP_FIRST_PAYLOAD minus latest PCAP DNS_RESPONSE(A/AAAA).",
        "COMPARABLE_COMMON_EXTRACTION",
        "Extracted identically from e9a2115 trial_timeline.csv across both campaigns.",
    ),
    (
        "primary_tcp_handshake_ms",
        "connection_attempts.csv",
        "ms",
        "Primary stream (is_primary=True) final_ack_time minus syn_time from connection_attempts.csv.",
        "COMPARABLE",
        "Cross-checks t_connect_ms directly from per-stream ledger; excludes incomplete handshakes.",
    ),
    (
        "browser_harness_duration_ms",
        "trial_timeline.csv",
        "ms",
        "HARNESS BROWSER_EXIT minus BROWSER_LAUNCH epoch timestamps.",
        "COMPARABLE_WITH_CAVEAT",
        "Identical harness markers, but reflects end-to-end process lifecycle overhead sensitive to host scheduling.",
    ),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_scenarios_yaml(yaml_path: Path) -> Dict[str, Dict[str, Any]]:
    """Lightweight deterministic parser for lab/scenarios.yaml S0-S6 metadata."""
    text = yaml_path.read_text(encoding="utf-8")
    scenarios: Dict[str, Dict[str, Any]] = {}
    cur_id: Optional[str] = None
    for raw_line in text.splitlines():
        m_id = re.match(r"^\s{2}(S[0-6]):\s*$", raw_line)
        if m_id:
            cur_id = m_id.group(1)
            scenarios[cur_id] = {"id": cur_id}
            continue
        if cur_id is None:
            continue
        m_kv = re.match(r"^\s{4}(name|description|type|target_family):\s*(.+?)\s*$", raw_line)
        if m_kv:
            k, v = m_kv.group(1), m_kv.group(2).strip().strip('"').strip("'")
            scenarios[cur_id][k] = v
        m_net = re.match(r"^\s{6}(ipv4_rtt_ms|ipv6_rtt_ms):\s*(.+?)\s*$", raw_line)
        if m_net:
            scenarios[cur_id][m_net.group(1)] = m_net.group(2).strip()
        m_dns = re.match(r"^\s{6}(A_delay_ms|AAAA_delay_ms):\s*(.+?)\s*$", raw_line)
        if m_dns:
            scenarios[cur_id][m_dns.group(1)] = m_dns.group(2).strip()
    return scenarios


def _verify_provenance_and_load_csvs(
    derived_dir: Path, expected_campaign_id: Optional[str] = None
) -> Tuple[Dict[str, List[Dict[str, str]]], Dict[str, Dict[str, Any]], Dict[str, str]]:
    """
    Verifies all 5 provenance sidecars (SHA-256, VERIFIED, git_dirty=False, consistent
    exporter git_commit across all 5 files, and consistent input_manifest campaign).
    """
    tables: Dict[str, List[Dict[str, str]]] = {}
    provs: Dict[str, Dict[str, Any]] = {}
    file_hashes: Dict[str, str] = {}
    exporter_commits = set()

    for name in REQUIRED_CSVS:
        csv_p = derived_dir / name
        prov_p = derived_dir / f"{name}.provenance.json"
        if not csv_p.is_file() or not prov_p.is_file():
            raise FileNotFoundError(f"Missing required derived artifact or sidecar: {csv_p}")
        prov = json.loads(prov_p.read_text(encoding="utf-8"))
        actual_sha = _sha256_file(csv_p)
        if prov.get("sha256") != actual_sha:
            raise ValueError(f"SHA-256 mismatch for {csv_p}: sidecar={prov.get('sha256')} actual={actual_sha}")
        if prov.get("provenance_status") != "VERIFIED" or prov.get("git_dirty") is not False:
            raise ValueError(f"Unverified provenance sidecar for {csv_p}: status={prov.get('provenance_status')} dirty={prov.get('git_dirty')}")
        with open(csv_p, "r", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        if prov.get("row_count") != len(rows):
            raise ValueError(f"Row count mismatch for {csv_p}: sidecar={prov.get('row_count')} actual={len(rows)}")
        if prov.get("git_commit"):
            exporter_commits.add(prov["git_commit"])
        inp_manifest = str(prov.get("input_manifest", ""))
        if expected_campaign_id and "ps028-" in inp_manifest and expected_campaign_id not in inp_manifest:
            raise ValueError(
                f"Sidecar {prov_p} input_manifest {inp_manifest!r} does not match expected campaign {expected_campaign_id!r}"
            )
        tables[name] = rows
        provs[name] = prov
        file_hashes[name] = actual_sha
        file_hashes[f"{name}.provenance.json"] = _sha256_file(prov_p)

    if len(exporter_commits) != 1:
        raise ValueError(f"Inconsistent exporter git_commit across sidecars in {derived_dir}: {sorted(exporter_commits)}")
    return tables, provs, file_hashes


def _extract_manifest_and_provenance(raw_dir: Path, label: str) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
    """Extracts sanitized campaign provenance, manifest accounting, and exact expected attempts."""
    manifest_path = raw_dir / "campaign_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest: {manifest_path}")
    manifest_sha = _sha256_file(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    planned_slots = len(manifest.get("matrix_slots", []))
    valid_trial_ids: List[str] = []
    incomplete_attempts: List[Dict[str, Any]] = []
    expected_attempts: Dict[str, Dict[str, Any]] = {}
    browser_versions: Counter = Counter()
    path_prefixes: Counter = Counter()

    for slot in manifest.get("matrix_slots", []):
        for att in slot.get("attempts", []):
            tid = att["trial_id"]
            if tid in expected_attempts:
                raise ValueError(f"{label}: duplicate trial_id {tid!r} in campaign_manifest.json")
            cap_meta = att.get("capture_metadata", {})
            expected_attempts[tid] = {
                "trial_id": tid,
                "scenario_id": slot.get("scenario_id"),
                "browser": slot.get("browser"),
                "repetition": str(slot.get("repetition", "")),
                "status": att.get("status"),
                "validity": att.get("validity"),
                "pcap_sha256": cap_meta.get("pcap_sha256", "") if isinstance(cap_meta, dict) else "",
            }
            if att.get("status") == "COMPLETED" and att.get("validity") == "VALID_LIVE":
                valid_trial_ids.append(tid)
                r_path = raw_dir / "trials" / tid / "result.json"
                if not r_path.is_file():
                    raise FileNotFoundError(f"Missing result.json for {tid}")
                rdata = json.loads(r_path.read_text(encoding="utf-8"))
                b = rdata.get("browser", {})
                browser_versions[f"{b.get('name', slot['browser'])} :: {b.get('version', 'UNKNOWN')}"] += 1
                ep = rdata.get("evidence_paths", {}).get("trial_dir", "")
                if ep:
                    parts = [p for p in ep.split("/") if p]
                    path_prefixes["/" + "/".join(parts[:2]) if len(parts) >= 2 else ep] += 1
            else:
                incomplete_attempts.append({
                    "trial_id": tid,
                    "slot_id": slot.get("slot_id"),
                    "scenario_id": slot.get("scenario_id"),
                    "browser": slot.get("browser"),
                    "status": att.get("status"),
                    "validity": att.get("validity"),
                })

    info = {
        "campaign_label": label,
        "campaign_id": manifest.get("campaign_id"),
        "schema_version": manifest.get("schema_version"),
        "manifest_sha256": manifest_sha,
        "created_at": manifest.get("created_at"),
        "completed_at": manifest.get("completed_at"),
        "planned_slots": planned_slots,
        "valid_trials": len(valid_trial_ids),
        "incomplete_attempts_count": len(incomplete_attempts),
        "incomplete_attempts": incomplete_attempts,
        "browser_versions": dict(browser_versions),
        "sanitized_raw_path_prefixes": dict(path_prefixes),
        "execution_mode": manifest.get("execution_mode"),
        "is_simulation": manifest.get("is_simulation"),
    }
    return info, expected_attempts


def _classify_dns_response_family(details: str) -> Optional[str]:
    """Classifies DNS_RESPONSE record family strictly from parsed IP addresses in answers."""
    if "answers:" not in details:
        return None
    idx = details.find("answers:")
    bracket_start = details.find("[", idx)
    bracket_end = details.rfind("]")
    if bracket_start == -1 or bracket_end <= bracket_start:
        return None
    try:
        answers = ast.literal_eval(details[bracket_start : bracket_end + 1])
    except Exception:
        return None
    if not isinstance(answers, list):
        return None
    for ans in answers:
        try:
            ip_obj = ipaddress.ip_address(str(ans).strip())
            return "AAAA" if ip_obj.version == 6 else "A"
        except ValueError:
            continue
    return None


def _extract_timeline_metrics(timeline_rows: Sequence[Dict[str, str]], valid_trial_ids: set) -> Dict[str, Dict[str, float]]:
    """
    Extracts timeline-derived DNS intervals and harness lifecycle timings per valid trial
    from trial_timeline.csv. Earliest-response minus earliest-query intervals are not
    transaction-ID correlated when DNS retransmissions occur.
    """
    by_trial: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for row in timeline_rows:
        tid = row["trial_id"]
        if tid in valid_trial_ids:
            by_trial[tid].append(row)

    out: Dict[str, Dict[str, float]] = {}
    for tid, evs in by_trial.items():
        q_a: List[float] = []
        q_aaaa: List[float] = []
        r_a: List[float] = []
        r_aaaa: List[float] = []
        first_payload: List[float] = []
        b_launch: List[float] = []
        b_exit: List[float] = []

        for ev in evs:
            et = ev["event_type"]
            ts = float(ev["event_timestamp_epoch"])
            det = ev.get("details", "")
            if et == "DNS_QUERY":
                if "DNS query AAAA " in det:
                    q_aaaa.append(ts)
                elif "DNS query A " in det:
                    q_a.append(ts)
            elif et == "DNS_RESPONSE":
                fam = _classify_dns_response_family(det)
                if fam == "AAAA":
                    r_aaaa.append(ts)
                elif fam == "A":
                    r_a.append(ts)
            elif et == "TCP_FIRST_PAYLOAD":
                first_payload.append(ts)
            elif et == "BROWSER_LAUNCH":
                b_launch.append(ts)
            elif et == "BROWSER_EXIT":
                b_exit.append(ts)

        m: Dict[str, float] = {}
        if q_a and r_a:
            m["dns_a_latency_ms"] = (min(r_a) - min(q_a)) * 1000.0
        if q_aaaa and r_aaaa:
            m["dns_aaaa_latency_ms"] = (min(r_aaaa) - min(q_aaaa)) * 1000.0
        all_q = q_a + q_aaaa
        all_r = r_a + r_aaaa
        if all_q and all_r:
            m["dns_resolution_window_ms"] = (max(all_r) - min(all_q)) * 1000.0
        if all_q and first_payload:
            m["dns_query_to_first_payload_ms"] = (min(first_payload) - min(all_q)) * 1000.0
        if all_r and first_payload:
            m["dns_resp_to_first_payload_ms"] = (min(first_payload) - max(all_r)) * 1000.0
        if b_launch and b_exit:
            m["browser_harness_duration_ms"] = (max(b_exit) - min(b_launch)) * 1000.0
        out[tid] = m
    return out


def _prepare_campaign_records(
    derived_dir: Path,
    raw_dir: Path,
    label: str,
) -> Dict[str, Any]:
    manifest_info, expected_attempts = _extract_manifest_and_provenance(raw_dir, label)
    tables, provs, file_hashes = _verify_provenance_and_load_csvs(
        derived_dir, expected_campaign_id=manifest_info["campaign_id"]
    )

    attempts = tables["attempts.csv"]
    conn_rows = tables["connection_attempts.csv"]
    s5_rows = tables["s5_flow_dissection.csv"]
    timeline_rows = tables["trial_timeline.csv"]

    # Exact manifest-to-ledger reconciliation (F2)
    seen_attempt_tids = set()
    for r in attempts:
        tid = r["trial_id"]
        if tid in seen_attempt_tids:
            raise ValueError(f"{label}: duplicate trial_id {tid!r} in attempts.csv")
        seen_attempt_tids.add(tid)
        if tid not in expected_attempts:
            raise ValueError(f"{label}: unexpected trial_id {tid!r} in attempts.csv not in manifest")
        exp = expected_attempts[tid]
        if r["scenario_id"] != exp["scenario_id"] or r["browser"] != exp["browser"]:
            raise ValueError(f"{label}: scenario/browser mismatch for {tid} in attempts.csv")
        if exp["repetition"] != "" and r.get("repetition", "") != "" and r["repetition"] != exp["repetition"]:
            raise ValueError(f"{label}: repetition mismatch for {tid} in attempts.csv")
        if r["status"] != exp["status"] or r["validity_category"] != exp["validity"]:
            raise ValueError(f"{label}: status/validity mismatch for {tid} in attempts.csv")
        if exp["pcap_sha256"] and r["pcap_sha256"] and r["pcap_sha256"].lower() != exp["pcap_sha256"].lower():
            raise ValueError(f"{label}: pcap_sha256 mismatch for {tid} in attempts.csv")

    missing_from_ledger = set(expected_attempts.keys()) - seen_attempt_tids
    if missing_from_ledger:
        raise ValueError(f"{label}: trials missing from attempts.csv: {sorted(missing_from_ledger)[:5]}")

    valid_attempts = [
        r for r in attempts
        if r["status"] == "COMPLETED" and r["validity_category"] == "VALID_LIVE"
    ]
    valid_by_id = {r["trial_id"]: r for r in valid_attempts}
    valid_ids = set(valid_by_id.keys())
    s5_valid_ids = {r["trial_id"] for r in valid_attempts if r["scenario_id"] == "S5"}

    conn_by_trial: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for r in conn_rows:
        tid = r["trial_id"]
        if tid not in valid_by_id:
            raise ValueError(f"{label}: connection_attempts.csv references non-eligible trial {tid!r}")
        exp_sha = valid_by_id[tid]["pcap_sha256"]
        if exp_sha and r["pcap_sha256"].lower() != exp_sha.lower():
            raise ValueError(f"{label}: connection_attempts.csv pcap_sha256 mismatch for {tid}")
        conn_by_trial[tid].append(r)

    if set(conn_by_trial.keys()) != valid_ids:
        raise ValueError(f"{label}: connection_attempts.csv trial set mismatch vs eligible trials")

    s5_by_trial: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for r in s5_rows:
        tid = r["trial_id"]
        if tid not in s5_valid_ids:
            raise ValueError(f"{label}: s5_flow_dissection.csv references non-S5/non-eligible trial {tid!r}")
        exp_row = valid_by_id[tid]
        if r["browser"] != exp_row["browser"] or (exp_row["repetition"] and r["repetition"] != exp_row["repetition"]):
            raise ValueError(f"{label}: s5_flow_dissection.csv browser/repetition mismatch for {tid}")
        if exp_row["pcap_sha256"] and r["pcap_sha256"].lower() != exp_row["pcap_sha256"].lower():
            raise ValueError(f"{label}: s5_flow_dissection.csv pcap_sha256 mismatch for {tid}")
        s5_by_trial[tid].append(r)

    if set(s5_by_trial.keys()) != s5_valid_ids:
        raise ValueError(f"{label}: s5_flow_dissection.csv trial set mismatch vs eligible S5 trials")

    timeline_metrics = _extract_timeline_metrics(timeline_rows, valid_ids)

    # Enrich valid trials, determine CAD eligibility (F5), and cross-check connection ledger (F3)
    trial_metrics: Dict[str, Dict[str, Optional[float]]] = {}
    cad_eligibility: Dict[str, str] = {}
    max_ledger_diff = 0.0

    for r in valid_attempts:
        tid = r["trial_id"]
        streams = conn_by_trial[tid]
        prim = [c for c in streams if c["is_primary"] == "True"]
        prim_hs = None
        if prim and prim[0]["syn_time"] and prim[0]["final_ack_time"]:
            prim_hs = (float(prim[0]["final_ack_time"]) - float(prim[0]["syn_time"])) * 1000.0
            if r["t_connect_ms"] != "":
                max_ledger_diff = max(max_ledger_diff, abs(prim_hs - float(r["t_connect_ms"])))
        if prim and prim[0]["syn_time"] and prim[0]["synack_time"] and r["syn_to_synack_ms"] != "":
            sa_c = (float(prim[0]["synack_time"]) - float(prim[0]["syn_time"])) * 1000.0
            max_ledger_diff = max(max_ledger_diff, abs(sa_c - float(r["syn_to_synack_ms"])))
        min_syn = min((float(s["syn_time"]) for s in streams if s["syn_time"]), default=None)
        if prim and prim[0]["final_ack_time"] and min_syn is not None and r["t_setup_total_ms"] != "":
            ts_c = (float(prim[0]["final_ack_time"]) - min_syn) * 1000.0
            max_ledger_diff = max(max_ledger_diff, abs(ts_c - float(r["t_setup_total_ms"])))

        v6_syns = [float(s["syn_time"]) for s in streams if s["family"] == "IPv6" and s["syn_time"]]
        v4_syns = [float(s["syn_time"]) for s in streams if s["family"] == "IPv4" and s["syn_time"]]
        if v6_syns and v4_syns:
            cad_c = (min(v4_syns) - min(v6_syns)) * 1000.0
            if cad_c >= 0.0:
                if r["cad_ms"] != "":
                    max_ledger_diff = max(max_ledger_diff, abs(cad_c - float(r["cad_ms"])))
                    cad_eligibility[tid] = "ELIGIBLE_AVAILABLE"
                else:
                    cad_eligibility[tid] = "ELIGIBLE_UNAVAILABLE"
            else:
                cad_eligibility[tid] = "STRUCTURALLY_INAPPLICABLE"
        else:
            cad_eligibility[tid] = "STRUCTURALLY_INAPPLICABLE"

        tm = timeline_metrics.get(tid, {})
        trial_metrics[tid] = {
            "t_connect_ms": float(r["t_connect_ms"]) if r["t_connect_ms"] != "" else None,
            "t_setup_total_ms": float(r["t_setup_total_ms"]) if r["t_setup_total_ms"] != "" else None,
            "syn_to_synack_ms": float(r["syn_to_synack_ms"]) if r["syn_to_synack_ms"] != "" else None,
            "cad_ms": float(r["cad_ms"]) if r["cad_ms"] != "" else None,
            "primary_tcp_handshake_ms": prim_hs,
            "dns_a_latency_ms": tm.get("dns_a_latency_ms"),
            "dns_aaaa_latency_ms": tm.get("dns_aaaa_latency_ms"),
            "dns_resolution_window_ms": tm.get("dns_resolution_window_ms"),
            "dns_query_to_first_payload_ms": tm.get("dns_query_to_first_payload_ms"),
            "dns_resp_to_first_payload_ms": tm.get("dns_resp_to_first_payload_ms"),
            "browser_harness_duration_ms": tm.get("browser_harness_duration_ms"),
        }

    return {
        "label": label,
        "manifest_info": manifest_info,
        "provenance": provs,
        "file_hashes": file_hashes,
        "attempts_all": attempts,
        "valid_attempts": valid_attempts,
        "conn_rows": conn_rows,
        "conn_by_trial": conn_by_trial,
        "s5_rows": s5_rows,
        "s5_by_trial": s5_by_trial,
        "trial_metrics": trial_metrics,
        "cad_eligibility": cad_eligibility,
        "max_ledger_diff_ms": round(max_ledger_diff, 4),
    }


def _group_cells() -> List[Tuple[str, str, str]]:
    """Returns (group_type, scenario_id, browser) for 14 cells + 7 scenarios + 2 browsers + ALL."""
    groups: List[Tuple[str, str, str]] = []
    for s in SCENARIOS_ORDER:
        for b in BROWSERS_ORDER:
            groups.append(("CELL", s, b))
    for s in SCENARIOS_ORDER:
        groups.append(("SCENARIO", s, "ALL"))
    for b in BROWSERS_ORDER:
        groups.append(("BROWSER", "ALL", b))
    groups.append(("OVERALL", "ALL", "ALL"))
    return groups


def _filter_rows(rows: Sequence[Dict[str, str]], scenario_id: str, browser: str) -> List[Dict[str, str]]:
    return [
        r for r in rows
        if (scenario_id == "ALL" or r["scenario_id"] == scenario_id)
        and (browser == "ALL" or r["browser"] == browser)
    ]


def _compute_r1_outcomes(hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    for gtype, sc, br in _group_cells():
        h_all = _filter_rows(hist["attempts_all"], sc, br)
        p_all = _filter_rows(part["attempts_all"], sc, br)
        h_val = _filter_rows(hist["valid_attempts"], sc, br)
        p_val = _filter_rows(part["valid_attempts"], sc, br)

        def _stats(valid_list, all_list, conn_by_trial):
            n_val = len(valid_list)
            n_all = len(all_list)
            n_fail = n_all - n_val
            direct_v6 = sum(1 for r in valid_list if r["classification"] == "DIRECT_IPV6")
            fb_v4 = sum(1 for r in valid_list if r["classification"] == "IPV6_TO_IPV4_FALLBACK")
            other_cls = n_val - direct_v6 - fb_v4
            http_200 = sum(1 for r in valid_list if r["http_status"] == "200")
            streams = [c for r in valid_list for c in conn_by_trial[r["trial_id"]]]
            v6_att = sum(1 for c in streams if c["family"] == "IPv6")
            v4_att = sum(1 for c in streams if c["family"] == "IPv4")
            est_prim = sum(1 for c in streams if c["outcome"] == "ESTABLISHED_PRIMARY")
            est_anc = sum(1 for c in streams if c["outcome"] == "ESTABLISHED_ANCILLARY")
            rst_cnt = sum(1 for c in streams if c["outcome"] == "RESET")
            no_sa = sum(1 for c in streams if c["outcome"] == "NO_SYNACK_TIMEOUT")
            ab_cnt = sum(1 for c in streams if c["outcome"] == "ABANDONED")
            return {
                "n_attempts_total": n_all,
                "n_incomplete": n_fail,
                "n_valid": n_val,
                "direct_v6": direct_v6,
                "fallback_v4": fb_v4,
                "other_cls": other_cls,
                "direct_v6_pct": round(100.0 * direct_v6 / n_val, 2) if n_val else 0.0,
                "fallback_v4_pct": round(100.0 * fb_v4 / n_val, 2) if n_val else 0.0,
                "http_200": http_200,
                "http_200_pct": round(100.0 * http_200 / n_val, 2) if n_val else 0.0,
                "total_streams": len(streams),
                "v6_streams": v6_att,
                "v4_streams": v4_att,
                "v6_streams_per_trial": round(v6_att / n_val, 3) if n_val else 0.0,
                "v4_streams_per_trial": round(v4_att / n_val, 3) if n_val else 0.0,
                "est_primary": est_prim,
                "est_ancillary": est_anc,
                "reset": rst_cnt,
                "no_synack_timeout": no_sa,
                "abandoned": ab_cnt,
            }

        hs = _stats(h_val, h_all, hist["conn_by_trial"])
        ps = _stats(p_val, p_all, part["conn_by_trial"])
        rows_out.append({
            "group_type": gtype,
            "scenario_id": sc,
            "browser": br,
            "hist_total_attempts": hs["n_attempts_total"],
            "hist_incomplete_attempts": hs["n_incomplete"],
            "hist_valid_trials": hs["n_valid"],
            "hist_direct_ipv6_count": hs["direct_v6"],
            "hist_direct_ipv6_pct": hs["direct_v6_pct"],
            "hist_fallback_ipv4_count": hs["fallback_v4"],
            "hist_fallback_ipv4_pct": hs["fallback_v4_pct"],
            "hist_other_class_count": hs["other_cls"],
            "hist_http_200_pct": hs["http_200_pct"],
            "hist_total_streams": hs["total_streams"],
            "hist_ipv6_streams": hs["v6_streams"],
            "hist_ipv4_streams": hs["v4_streams"],
            "hist_ipv6_streams_per_trial": hs["v6_streams_per_trial"],
            "hist_ipv4_streams_per_trial": hs["v4_streams_per_trial"],
            "hist_outcome_established_primary": hs["est_primary"],
            "hist_outcome_established_ancillary": hs["est_ancillary"],
            "hist_outcome_reset": hs["reset"],
            "hist_outcome_no_synack_timeout": hs["no_synack_timeout"],
            "hist_outcome_abandoned": hs["abandoned"],
            "part_total_attempts": ps["n_attempts_total"],
            "part_incomplete_attempts": ps["n_incomplete"],
            "part_valid_trials": ps["n_valid"],
            "part_direct_ipv6_count": ps["direct_v6"],
            "part_direct_ipv6_pct": ps["direct_v6_pct"],
            "part_fallback_ipv4_count": ps["fallback_v4"],
            "part_fallback_ipv4_pct": ps["fallback_v4_pct"],
            "part_other_class_count": ps["other_cls"],
            "part_http_200_pct": ps["http_200_pct"],
            "part_total_streams": ps["total_streams"],
            "part_ipv6_streams": ps["v6_streams"],
            "part_ipv4_streams": ps["v4_streams"],
            "part_ipv6_streams_per_trial": ps["v6_streams_per_trial"],
            "part_ipv4_streams_per_trial": ps["v4_streams_per_trial"],
            "part_outcome_established_primary": ps["est_primary"],
            "part_outcome_established_ancillary": ps["est_ancillary"],
            "part_outcome_reset": ps["reset"],
            "part_outcome_no_synack_timeout": ps["no_synack_timeout"],
            "part_outcome_abandoned": ps["abandoned"],
            "diff_direct_ipv6_pp": round(ps["direct_v6_pct"] - hs["direct_v6_pct"], 2),
            "diff_fallback_ipv4_pp": round(ps["fallback_v4_pct"] - hs["fallback_v4_pct"], 2),
        })
    return rows_out


def _compute_r2_timing_summary(hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    for metric_id, source, units, _, comp_status, _ in METRIC_CATALOG:
        for gtype, sc, br in _group_cells():
            for camp_label, camp in [("historical", hist), ("partner", part)]:
                valid_group = _filter_rows(camp["valid_attempts"], sc, br)
                n_valid = len(valid_group)
                if metric_id == "cad_ms":
                    n_inapp = sum(
                        1 for r in valid_group
                        if camp["cad_eligibility"][r["trial_id"]] == "STRUCTURALLY_INAPPLICABLE"
                    )
                    n_elig = n_valid - n_inapp
                else:
                    n_inapp = 0
                    n_elig = n_valid
                vals = [
                    camp["trial_metrics"][r["trial_id"]][metric_id]
                    for r in valid_group
                    if camp["trial_metrics"][r["trial_id"]][metric_id] is not None
                ]
                summ = summarize_continuous(vals, n_elig)
                rows_out.append({
                    "metric_id": metric_id,
                    "source": source,
                    "units": units,
                    "comparability_status": comp_status,
                    "campaign": camp_label,
                    "group_type": gtype,
                    "scenario_id": sc,
                    "browser": br,
                    "n_valid_trials": n_valid,
                    "n_structurally_inapplicable": n_inapp,
                    **summ,
                })
    return rows_out


def _compute_r3_binary(hist: Dict[str, Any], part: Dict[str, Any], evidence_aware: bool = False) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    for gtype, sc, br in _group_cells():
        h_val = _filter_rows(hist["valid_attempts"], sc, br)
        p_val = _filter_rows(part["valid_attempts"], sc, br)
        n1, n2 = len(h_val), len(p_val)
        k1 = sum(1 for r in h_val if r["classification"] == "IPV6_TO_IPV4_FALLBACK")
        k2 = sum(1 for r in p_val if r["classification"] == "IPV6_TO_IPV4_FALLBACK")
        p1, l1, u1 = wilson_ci(k1, n1)
        p2, l2, u2 = wilson_ci(k2, n2)
        diff, dl, du = newcombe_diff_ci(k1, n1, k2, n2)
        p_fisher = fisher_exact_two_sided(k1, n1 - k1, k2, n2 - k2)
        is_boundary = (k1 == 0 and k2 == 0) or (k1 == n1 and k2 == n2)
        if sc in ("S0", "S1", "S2", "S3", "S6"):
            b_status = "OBSERVED_BOUNDARY_ELIGIBLE" if is_boundary else "ELIGIBLE"
        else:
            b_status = "OBSERVED_BOUNDARY_ELIGIBLE" if is_boundary else "ELIGIBLE"

        row: Dict[str, Any] = {
            "outcome": "IPV6_TO_IPV4_FALLBACK",
            "group_type": gtype,
            "scenario_id": sc,
            "browser": br,
            "hist_k": k1,
            "hist_n": n1,
            "hist_pct": round(p1 * 100.0, 2),
            "hist_wilson_95_low_pct": round(l1 * 100.0, 2),
            "hist_wilson_95_high_pct": round(u1 * 100.0, 2),
            "part_k": k2,
            "part_n": n2,
            "part_pct": round(p2 * 100.0, 2),
            "part_wilson_95_low_pct": round(l2 * 100.0, 2),
            "part_wilson_95_high_pct": round(u2 * 100.0, 2),
            "diff_part_minus_hist_pp": round(diff * 100.0, 2),
            "newcombe_95_low_pp": round(dl * 100.0, 2),
            "newcombe_95_high_pp": round(du * 100.0, 2),
            "fisher_exact_p": round(p_fisher, 6),
            "bh_fdr_q_within_cells": None if evidence_aware else "",
        }
        if evidence_aware:
            row.update({
                "planned_family_id": "R3_BINARY_FALLBACK_14_CELLS",
                "planned_family_size": 14,
                "structurally_inapplicable_hypotheses": 0,
                "eligible_hypotheses": 14,
                "performed_tests_count": 14,
                "adjustment_hypotheses_count": 14,
                "adjustment_method": "benjamini_hochberg" if gtype == "CELL" else "NOT_ADJUSTED_POOLED",
                "eligibility_status": "ELIGIBLE_CELL" if gtype == "CELL" else "POOLED_DESCRIPTIVE_ONLY",
                "boundary_status": b_status,
            })
        rows_out.append(row)

    # Apply Benjamini-Hochberg FDR across all 14 CELL rows (never excluding 0/20 or 20/20)
    cell_indices = [i for i, r in enumerate(rows_out) if r["group_type"] == "CELL"]
    q_vals = benjamini_hochberg([rows_out[i]["fisher_exact_p"] for i in cell_indices], total_hypotheses=14)
    for idx, q in zip(cell_indices, q_vals):
        rows_out[idx]["bh_fdr_q_within_cells"] = round(q, 6)
    return rows_out


def _compute_continuous_comparison_rows(
    metric_ids: Sequence[str],
    get_trial_val,
    get_inapp_count,
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n_boot: int,
    seed: int,
    evidence_aware: bool,
    family_prefix: str,
) -> List[Dict[str, Any]]:
    """Shared continuous comparison engine for legacy R3 and N1.1 DNS metrics."""
    rows_out: List[Dict[str, Any]] = []
    for metric_idx, metric_id in enumerate(metric_ids):
        metric_rows: List[Dict[str, Any]] = []
        cell_struct_inapp = 0
        cell_eligible = 0
        cell_performed = 0

        # Precompute planned 14-cell family eligibility counts
        for s_i in SCENARIOS_ORDER:
            for b_i in BROWSERS_ORDER:
                hc = _filter_rows(hist["valid_attempts"], s_i, b_i)
                pc = _filter_rows(part["valid_attempts"], s_i, b_i)
                h_in = get_inapp_count("historical", hist, hc, metric_id)
                p_in = get_inapp_count("partner", part, pc, metric_id)
                if len(hc) - h_in <= 0 or len(pc) - p_in <= 0:
                    cell_struct_inapp += 1
                else:
                    cell_eligible += 1
                    hx_c = [float(v) for r in hc for v in [get_trial_val("historical", hist, r["trial_id"], metric_id)] if v is not None]
                    hy_c = [float(v) for r in pc for v in [get_trial_val("partner", part, r["trial_id"], metric_id)] if v is not None]
                    if len(hx_c) >= 2 and len(hy_c) >= 2:
                        cell_performed += 1

        for grp_idx, (gtype, sc, br) in enumerate(_group_cells()):
            h_elig = _filter_rows(hist["valid_attempts"], sc, br)
            p_elig = _filter_rows(part["valid_attempts"], sc, br)
            x = [
                float(v)
                for r in h_elig
                for v in [get_trial_val("historical", hist, r["trial_id"], metric_id)]
                if v is not None
            ]
            y = [
                float(v)
                for r in p_elig
                for v in [get_trial_val("partner", part, r["trial_id"], metric_id)]
                if v is not None
            ]
            if len(x) < 2 or len(y) < 2:
                continue

            h_inapp = get_inapp_count("historical", hist, h_elig, metric_id)
            p_inapp = get_inapp_count("partner", part, p_elig, metric_id)
            h_elig_cnt = len(h_elig) - h_inapp
            p_elig_cnt = len(p_elig) - p_inapp

            if gtype == "CELL":
                _, p_mw, log10_p_mw, delta = mann_whitney_u_detailed(x, y)
                hl_shift = hodges_lehmann_shift(x, y)
                med_diff, med_lo, med_hi = bootstrap_diff_ci(
                    x, y, statistics.median, n_boot=n_boot, seed=seed + metric_idx * 100 + grp_idx
                )
                mean_diff, mean_lo, mean_hi = bootstrap_diff_ci(
                    x, y, statistics.fmean, n_boot=n_boot, seed=seed + 5000 + metric_idx * 100 + grp_idx
                )
                intended_cnt = 1
                elig_strata_cnt = 1
                avail_strata_cnt = 1
                missing_strata_ids: List[str] = []
                miss_reasons: List[str] = []
                cov = "COMPLETE"
                exp_weights = "1.0"
                act_weights = "1.0"
                eq_w_diff, eq_w_lo, eq_w_hi = med_diff, med_lo, med_hi
                avail_w_diff, avail_w_lo, avail_w_hi = None, None, None
            else:
                intended_pairs = [
                    (s_i, b_i)
                    for s_i in (SCENARIOS_ORDER if sc == "ALL" else [sc])
                    for b_i in (BROWSERS_ORDER if br == "ALL" else [br])
                ]
                intended_cnt = len(intended_pairs)
                elig_strata_x: List[List[float]] = []
                elig_strata_y: List[List[float]] = []
                avail_strata_x: List[List[float]] = []
                avail_strata_y: List[List[float]] = []
                elig_strata_ids: List[str] = []
                missing_strata_ids = []
                miss_reasons = []

                for s_i, b_i in intended_pairs:
                    hc_s = _filter_rows(hist["valid_attempts"], s_i, b_i)
                    pc_s = _filter_rows(part["valid_attempts"], s_i, b_i)
                    h_in_s = get_inapp_count("historical", hist, hc_s, metric_id)
                    p_in_s = get_inapp_count("partner", part, pc_s, metric_id)
                    if len(hc_s) - h_in_s <= 0 or len(pc_s) - p_in_s <= 0:
                        continue
                    sid = f"{s_i}:{b_i}"
                    elig_strata_ids.append(sid)
                    hx_s = [float(v) for r in hc_s for v in [get_trial_val("historical", hist, r["trial_id"], metric_id)] if v is not None]
                    hy_s = [float(v) for r in pc_s for v in [get_trial_val("partner", part, r["trial_id"], metric_id)] if v is not None]
                    elig_strata_x.append(hx_s)
                    elig_strata_y.append(hy_s)
                    if hx_s and hy_s:
                        avail_strata_x.append(hx_s)
                        avail_strata_y.append(hy_s)
                    else:
                        missing_strata_ids.append(sid)
                        if not hx_s and not hy_s:
                            miss_reasons.append(f"{sid}:MISSING_BOTH_CAMPAIGNS")
                        elif not hx_s:
                            miss_reasons.append(f"{sid}:MISSING_HISTORICAL")
                        else:
                            miss_reasons.append(f"{sid}:MISSING_PARTNER")

                elig_strata_cnt = len(elig_strata_ids)
                avail_strata_cnt = len(avail_strata_x)
                if elig_strata_cnt == 0 or avail_strata_cnt == 0:
                    cov = "UNAVAILABLE"
                elif avail_strata_cnt == elig_strata_cnt:
                    cov = "COMPLETE"
                else:
                    cov = "PARTIAL"

                exp_weights = f"1/{elig_strata_cnt}" if elig_strata_cnt > 0 else None
                if cov == "COMPLETE":
                    act_weights = f"1/{elig_strata_cnt}"
                    med_diff, med_lo, med_hi = stratified_bootstrap_diff_ci(
                        elig_strata_x, elig_strata_y, statistics.median, n_boot=n_boot, seed=seed + metric_idx * 100 + grp_idx
                    )
                    mean_diff, mean_lo, mean_hi = stratified_bootstrap_diff_ci(
                        elig_strata_x, elig_strata_y, statistics.fmean, n_boot=n_boot, seed=seed + 5000 + metric_idx * 100 + grp_idx
                    )
                    eq_w_diff, eq_w_lo, eq_w_hi, _ = weighted_stratum_diff_ci(
                        elig_strata_x, elig_strata_y, statistics.median, n_boot=n_boot, seed=seed + 7000 + metric_idx * 100 + grp_idx, allow_partial=False
                    )
                    avail_w_diff, avail_w_lo, avail_w_hi = None, None, None
                elif cov == "PARTIAL":
                    act_weights = None
                    if evidence_aware:
                        # Fixed-stratum aggregate estimands are null when eligible strata are missing
                        med_diff, med_lo, med_hi = None, None, None
                        mean_diff, mean_lo, mean_hi = None, None, None
                        eq_w_diff, eq_w_lo, eq_w_hi = None, None, None
                    else:
                        med_diff, med_lo, med_hi = stratified_bootstrap_diff_ci(
                            avail_strata_x, avail_strata_y, statistics.median, n_boot=n_boot, seed=seed + metric_idx * 100 + grp_idx
                        )
                        mean_diff, mean_lo, mean_hi = stratified_bootstrap_diff_ci(
                            avail_strata_x, avail_strata_y, statistics.fmean, n_boot=n_boot, seed=seed + 5000 + metric_idx * 100 + grp_idx
                        )
                        eq_w_diff, eq_w_lo, eq_w_hi = None, None, None
                    avail_w_diff, avail_w_lo, avail_w_hi, _ = weighted_stratum_diff_ci(
                        avail_strata_x, avail_strata_y, statistics.median, n_boot=n_boot, seed=seed + 7000 + metric_idx * 100 + grp_idx, allow_partial=True
                    )
                else:
                    act_weights = None
                    med_diff, med_lo, med_hi = None, None, None
                    mean_diff, mean_lo, mean_hi = None, None, None
                    eq_w_diff, eq_w_lo, eq_w_hi = None, None, None
                    avail_w_diff, avail_w_lo, avail_w_hi = None, None, None

                if evidence_aware:
                    p_mw, log10_p_mw, delta, hl_shift = None, None, None, None
                else:
                    _, p_mw, log10_p_mw, delta = mann_whitney_u_detailed(x, y)
                    hl_shift = hodges_lehmann_shift(x, y)

            row: Dict[str, Any] = {
                "metric_id": metric_id,
                "group_type": gtype,
                "scenario_id": sc,
                "browser": br,
                "hist_valid_trials": len(h_elig),
                "hist_structurally_inapplicable": h_inapp,
                "hist_eligible": h_elig_cnt,
                "hist_n": len(x),
                "hist_eligible_unavailable": h_elig_cnt - len(x),
                "part_valid_trials": len(p_elig),
                "part_structurally_inapplicable": p_inapp,
                "part_eligible": p_elig_cnt,
                "part_n": len(y),
                "part_eligible_unavailable": p_elig_cnt - len(y),
                "hist_median": round(quantile_linear(sorted(x), 0.5), 4),
                "part_median": round(quantile_linear(sorted(y), 0.5), 4),
                "median_diff_part_minus_hist": round(med_diff, 4) if med_diff is not None else None,
                "median_diff_boot95_low": round(med_lo, 4) if med_lo is not None else None,
                "median_diff_boot95_high": round(med_hi, 4) if med_hi is not None else None,
                "mean_diff_part_minus_hist": round(mean_diff, 4) if mean_diff is not None else None,
                "mean_diff_boot95_low": round(mean_lo, 4) if mean_lo is not None else None,
                "mean_diff_boot95_high": round(mean_hi, 4) if mean_hi is not None else None,
                "hodges_lehmann_shift": round(hl_shift, 4) if hl_shift is not None else None,
                "cliffs_delta": round(delta, 4) if delta is not None else None,
                "mann_whitney_p": (
                    (p_mw if evidence_aware else format_p_value(p_mw, log10_p_mw))
                    if p_mw is not None else None
                ),
                "mann_whitney_p_raw": p_mw,
                "mann_whitney_log10_p": round(log10_p_mw, 3) if log10_p_mw is not None else None,
                "bh_fdr_q_within_cells": None if evidence_aware else "",
            }
            if evidence_aware:
                row.update({
                    "within_stratum_eq_weight_median_diff": round(eq_w_diff, 4) if eq_w_diff is not None else None,
                    "within_stratum_eq_weight_boot95_low": round(eq_w_lo, 4) if eq_w_lo is not None else None,
                    "within_stratum_eq_weight_boot95_high": round(eq_w_hi, 4) if eq_w_hi is not None else None,
                    "available_strata_eq_weight_median_diff": round(avail_w_diff, 4) if avail_w_diff is not None else None,
                    "available_strata_eq_weight_boot95_low": round(avail_w_lo, 4) if avail_w_lo is not None else None,
                    "available_strata_eq_weight_boot95_high": round(avail_w_hi, 4) if avail_w_hi is not None else None,
                    "intended_strata_count": intended_cnt,
                    "structurally_eligible_strata_count": elig_strata_cnt,
                    "available_strata_count": avail_strata_cnt,
                    "missing_strata": ";".join(missing_strata_ids),
                    "expected_stratum_weights": exp_weights,
                    "actual_stratum_weights": act_weights,
                    "estimand_coverage": cov,
                    "missingness_reasons": ";".join(miss_reasons),
                    "planned_family_id": f"{family_prefix}_{metric_id}_14_CELLS",
                    "planned_family_size": 14,
                    "structurally_inapplicable_hypotheses": cell_struct_inapp,
                    "eligible_hypotheses": cell_eligible,
                    "performed_tests_count": cell_performed,
                    "adjustment_hypotheses_count": cell_eligible,
                    "adjustment_method": "benjamini_hochberg" if gtype == "CELL" else "NOT_APPLICABLE_POOLED",
                    "eligibility_status": "ELIGIBLE_CELL" if gtype == "CELL" else "SUPPRESSED_HETEROGENEOUS_POOLING",
                    "eligibility_reason": (
                        "Eligible single scenario-browser cell."
                        if gtype == "CELL"
                        else "Unstratified pooled Mann-Whitney U suppressed across heterogeneous scenario/browser strata."
                    ),
                    "estimand_note": (
                        "CELL: Mann-Whitney U is a rank-based distributional comparison (not a direct test of median equality or general proof of stochastic dominance)."
                        if gtype == "CELL"
                        else "POOLED: Stratified bootstrap reports pooled-mixture diff separately from equal-weight within-stratum diff; unstratified MWU suppressed."
                    ),
                })
            metric_rows.append(row)

        cell_indices = [i for i, r in enumerate(metric_rows) if r["group_type"] == "CELL"]
        if cell_indices:
            q_vals = benjamini_hochberg(
                [metric_rows[i]["mann_whitney_p_raw"] for i in cell_indices],
                total_hypotheses=cell_eligible if evidence_aware else None,
            )
            for idx, q in zip(cell_indices, q_vals):
                metric_rows[idx]["bh_fdr_q_within_cells"] = q if evidence_aware else format_p_value(q)
        for r in metric_rows:
            r.pop("mann_whitney_p_raw", None)
        rows_out.extend(metric_rows)
    return rows_out


def _compute_r3_continuous(
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n_boot: int,
    seed: int,
    evidence_aware: bool = False,
) -> List[Dict[str, Any]]:
    key_metrics = [
        "t_connect_ms",
        "t_setup_total_ms",
        "syn_to_synack_ms",
        "cad_ms",
        "dns_a_latency_ms",
        "dns_aaaa_latency_ms",
        "dns_query_to_first_payload_ms",
        "browser_harness_duration_ms",
    ]
    return _compute_continuous_comparison_rows(
        key_metrics,
        lambda _label, camp, tid, mid: camp["trial_metrics"][tid][mid],
        lambda _label, camp, elig, mid: (
            sum(1 for r in elig if camp["cad_eligibility"][r["trial_id"]] == "STRUCTURALLY_INAPPLICABLE")
            if mid == "cad_ms" else 0
        ),
        hist,
        part,
        n_boot,
        seed,
        evidence_aware=evidence_aware,
        family_prefix="R3_LEGACY",
    )


def _load_n11_evidence(n11_dir: Path, hist: Dict[str, Any], part: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and load accepted N1.1 transaction-correlated DNS evidence."""
    n11_dir = Path(n11_dir).resolve()
    prov_path = n11_dir / "provenance.json"
    csv_path = n11_dir / "trial_dns_metrics.csv"
    if not prov_path.is_file() or not csv_path.is_file():
        raise ValueError(f"Missing required N1.1 artifacts in {n11_dir}")

    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    if prov.get("schema") != N11_SCHEMA:
        raise ValueError(f"Unsupported N1.1 schema: {prov.get('schema')!r}")
    if prov.get("evidence_class") != "RECORDED_LIVE_OFFLINE_DERIVATION":
        raise ValueError(f"Invalid N1.1 evidence_class: {prov.get('evidence_class')!r}")

    inputs = prov.get("inputs") or {}
    for label, camp in (("historical", hist), ("partner", part)):
        exp_m = (inputs.get(label) or {}).get("campaign_manifest_sha256")
        act_m = camp["manifest_info"].get("manifest_sha256")
        if exp_m and act_m and exp_m != act_m:
            raise ValueError(f"N1.1 {label} manifest mismatch: {exp_m} != {act_m}")

    valid_ids = {
        "historical": {r["trial_id"]: r for r in hist["valid_attempts"]},
        "partner": {r["trial_id"]: r for r in part["valid_attempts"]},
    }
    by_trial: Dict[str, Dict[str, Dict[str, Any]]] = {"historical": defaultdict(dict), "partner": defaultdict(dict)}
    seen_keys = set()

    with csv_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            camp_label = row.get("campaign")
            tid = row.get("trial_id")
            metric = row.get("metric")
            if camp_label not in ("historical", "partner"):
                raise ValueError(f"Invalid N1.1 campaign: {camp_label!r}")
            if tid not in valid_ids[camp_label]:
                other = "partner" if camp_label == "historical" else "historical"
                if tid in valid_ids[other]:
                    raise ValueError(f"N1.1 cross-campaign trial conflict: {tid} in {camp_label}")
                raise ValueError(f"N1.1 unknown trial_id {tid!r} in {camp_label}")
            if metric not in N11_METRICS:
                raise ValueError(f"Unexpected N1.1 metric {metric!r}")
            key = (camp_label, tid, metric)
            if key in seen_keys:
                raise ValueError(f"Duplicate N1.1 metric record: {key}")
            seen_keys.add(key)

            raw_val = row.get("value_ms", "")
            val = float(raw_val) if raw_val != "" else None
            by_trial[camp_label][tid][metric] = {
                "value_ms": val,
                "null_reason": row.get("null_reason") or None,
            }

    for camp_label in ("historical", "partner"):
        for tid in valid_ids[camp_label]:
            if len(by_trial[camp_label][tid]) != len(N11_METRICS):
                raise ValueError(f"Incomplete N1.1 metrics for {camp_label}:{tid}")

    return {"provenance": prov, "by_trial": by_trial}


def _load_n12c_evidence(n12c_dir: Path, hist: Dict[str, Any], part: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and load accepted N1.2-C TCP stream and observation-window evidence."""
    n12c_dir = Path(n12c_dir).resolve()
    prov_path = n12c_dir / "provenance.json"
    win_path = n12c_dir / "trial_capture_windows.jsonl"
    str_path = n12c_dir / "stream_evidence.jsonl"
    inc_path = n12c_dir / "incomplete_attempts.jsonl"
    if not all(p.is_file() for p in (prov_path, win_path, str_path, inc_path)):
        raise ValueError(f"Missing required N1.2-C artifacts in {n12c_dir}")

    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    if prov.get("schema_version") != N12C_SCHEMA:
        raise ValueError(f"Unsupported N1.2-C schema_version: {prov.get('schema_version')!r}")
    if prov.get("evidence_class") != "RECORDED_LIVE_OFFLINE_DERIVATION":
        raise ValueError(f"Invalid N1.2-C evidence_class: {prov.get('evidence_class')!r}")

    inputs = prov.get("inputs") or {}
    for label, camp in (("historical", hist), ("partner", part)):
        exp_m = (inputs.get(label) or {}).get("raw_manifest_sha256")
        act_m = camp["manifest_info"].get("manifest_sha256")
        if exp_m and act_m and exp_m != act_m:
            raise ValueError(f"N1.2-C {label} manifest mismatch: {exp_m} != {act_m}")

    # Map (campaign, scenario, browser, repetition) -> trial_id
    cell_rep_to_tid: Dict[Tuple[str, str, str, int], str] = {}
    for label, camp in (("historical", hist), ("partner", part)):
        for r in camp["valid_attempts"]:
            k = (label, r["scenario_id"], r["browser"], int(r["repetition"]))
            if k in cell_rep_to_tid:
                raise ValueError(f"Duplicate campaign cell/repetition key {k}")
            cell_rep_to_tid[k] = r["trial_id"]

    windows_by_tid: Dict[str, Dict[str, Dict[str, Any]]] = {"historical": {}, "partner": {}}
    for line in win_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("schema_version") != N12C_SCHEMA:
            raise ValueError(f"Unsupported N1.2-C window schema_version: {rec.get('schema_version')!r}")
        k = (rec.get("campaign"), rec.get("scenario"), rec.get("browser"), int(rec.get("repetition", -1)))
        tid = cell_rep_to_tid.get(k)
        if tid is None:
            raise ValueError(f"N1.2-C window references unknown trial {k}")
        if tid in windows_by_tid[k[0]]:
            raise ValueError(f"Duplicate N1.2-C window for {k[0]}:{tid}")
        windows_by_tid[k[0]][tid] = rec

    for label, camp in (("historical", hist), ("partner", part)):
        if len(windows_by_tid[label]) != len(camp["valid_attempts"]):
            raise ValueError(f"Missing N1.2-C trial capture windows for {label}")

    streams_by_tid: Dict[str, Dict[str, List[Dict[str, Any]]]] = {"historical": defaultdict(list), "partner": defaultdict(list)}
    seen_streams = set()
    for line in str_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("schema_version") != N12C_SCHEMA:
            raise ValueError(f"Unsupported N1.2-C stream schema_version: {rec.get('schema_version')!r}")
        k = (rec.get("campaign"), rec.get("scenario"), rec.get("browser"), int(rec.get("repetition", -1)))
        tid = cell_rep_to_tid.get(k)
        if tid is None:
            raise ValueError(f"N1.2-C stream references unknown trial {k}")
        s_key = (k[0], tid, rec.get("stream_id"))
        if s_key in seen_streams:
            raise ValueError(f"Duplicate N1.2-C stream {s_key}")
        seen_streams.add(s_key)
        streams_by_tid[k[0]][tid].append(rec)

    incomplete = [json.loads(l) for l in inc_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    return {
        "provenance": prov,
        "windows_by_tid": windows_by_tid,
        "streams_by_tid": streams_by_tid,
        "incomplete_attempts": incomplete,
    }


def _compute_n11_dns_summary(n11_data: Dict[str, Any], hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    by_trial = n11_data["by_trial"]
    for metric_id in N11_METRICS:
        for gtype, sc, br in _group_cells():
            for label, camp in (("historical", hist), ("partner", part)):
                elig_rows = _filter_rows(camp["valid_attempts"], sc, br)
                n_inapp = sum(
                    1 for r in elig_rows
                    if by_trial[label][r["trial_id"]][metric_id]["null_reason"] in N11_STRUCTURAL_INAPPLICABLE_REASONS
                )
                vals = [
                    by_trial[label][r["trial_id"]][metric_id]["value_ms"]
                    for r in elig_rows
                    if by_trial[label][r["trial_id"]][metric_id]["value_ms"] is not None
                ]
                summ = summarize_continuous(vals, len(elig_rows) - n_inapp)
                rows_out.append({
                    "metric_id": metric_id,
                    "schema_version": N11_SCHEMA,
                    "campaign": label,
                    "group_type": gtype,
                    "scenario_id": sc,
                    "browser": br,
                    "n_valid_trials": len(elig_rows),
                    "n_structurally_inapplicable": n_inapp,
                    **summ,
                })
    return rows_out


def _compute_n11_dns_comparison(
    n11_data: Dict[str, Any],
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n_boot: int,
    seed: int,
) -> List[Dict[str, Any]]:
    by_trial = n11_data["by_trial"]
    return _compute_continuous_comparison_rows(
        N11_METRICS,
        lambda label, _camp, tid, mid: by_trial[label][tid][mid]["value_ms"],
        lambda label, _camp, elig, mid: sum(
            1 for r in elig
            if by_trial[label][r["trial_id"]][mid]["null_reason"] in N11_STRUCTURAL_INAPPLICABLE_REASONS
        ),
        hist,
        part,
        n_boot,
        seed + 20000,
        evidence_aware=True,
        family_prefix="N11_DNS",
    )


def _compute_n12c_summaries(
    n12c_data: Dict[str, Any],
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n_boot: int,
    seed: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    stream_rows: List[Dict[str, Any]] = []
    window_rows: List[Dict[str, Any]] = []
    s5_comp_rows: List[Dict[str, Any]] = []

    for gtype, sc, br in _group_cells():
        for label, camp in (("historical", hist), ("partner", part)):
            elig_rows = _filter_rows(camp["valid_attempts"], sc, br)
            streams = [s for r in elig_rows for s in n12c_data["streams_by_tid"][label][r["trial_id"]]]
            windows = [n12c_data["windows_by_tid"][label][r["trial_id"]]["capture_window"] for r in elig_rows]

            stream_rows.append({
                "schema_version": N12C_SCHEMA,
                "campaign": label,
                "group_type": gtype,
                "scenario_id": sc,
                "browser": br,
                "valid_trials": len(elig_rows),
                "total_streams": len(streams),
                "handshake_verified": sum(1 for s in streams if s["handshake"] == "VERIFIED"),
                "handshake_not_observed": sum(1 for s in streams if s["handshake"] == "NOT_OBSERVED"),
                "handshake_indeterminate": sum(1 for s in streams if s["handshake"] == "INDETERMINATE"),
                "followup_handshake_observed": sum(1 for s in streams if s["pre_establishment_followup"] == "HANDSHAKE_OBSERVED"),
                "followup_directional_rst_or_fin": sum(1 for s in streams if s["pre_establishment_followup"] == "DIRECTIONAL_RST_OR_FIN_OBSERVED"),
                "followup_unresolved_at_boundary": sum(1 for s in streams if s["pre_establishment_followup"] == "UNRESOLVED_AT_OBSERVATION_BOUNDARY"),
                "availability_packet_window_observed": sum(1 for s in streams if s["availability"] == "PACKET_WINDOW_OBSERVED"),
                "availability_partial_or_ambiguous": sum(1 for s in streams if s["availability"] == "PARTIAL_OR_AMBIGUOUS"),
                "syn_retransmission_streams": sum(1 for s in streams if (s.get("observed_syn_retransmission_count") or 0) > 0),
                "streams_with_rst_or_fin": sum(1 for s in streams if s.get("termination_packets")),
            })

            spans = [w["pcap_span_ms"] for w in windows if w.get("pcap_span_ms") is not None]
            tails = [w["last_packet_to_harness_stop_ms"] for w in windows if w.get("last_packet_to_harness_stop_ms") is not None]
            span_summ = summarize_continuous(spans, len(windows))
            tail_summ = summarize_continuous(tails, len(windows))
            window_rows.append({
                "schema_version": N12C_SCHEMA,
                "campaign": label,
                "group_type": gtype,
                "scenario_id": sc,
                "browser": br,
                "valid_trials": len(elig_rows),
                "markers_bracket_packets_count": sum(1 for w in windows if w.get("harness_markers_bracket_packets") is True),
                "pcap_span_median_ms": span_summ["median"],
                "pcap_span_iqr_ms": span_summ["iqr"],
                "pcap_span_p95_ms": span_summ["p95"],
                "last_pkt_to_stop_median_ms": tail_summ["median"],
                "last_pkt_to_stop_iqr_ms": tail_summ["iqr"],
            })

    # S5 cluster-bootstrap comparison across N1.2-C evidence dimensions (observational unit = trial)
    s5_dims = (
        ("handshake_verified", lambda s: s["handshake"] == "VERIFIED"),
        ("followup_unresolved_at_boundary", lambda s: s["pre_establishment_followup"] == "UNRESOLVED_AT_OBSERVATION_BOUNDARY"),
        ("followup_directional_rst_or_fin", lambda s: s["pre_establishment_followup"] == "DIRECTIONAL_RST_OR_FIN_OBSERVED"),
        ("syn_retransmission_streams", lambda s: (s.get("observed_syn_retransmission_count") or 0) > 0),
    )
    for br in BROWSERS_ORDER + ["ALL"]:
        h_trials = _filter_rows(hist["valid_attempts"], "S5", br)
        p_trials = _filter_rows(part["valid_attempts"], "S5", br)
        for dim_name, pred in s5_dims:
            if br == "ALL":
                h_strata = [
                    [
                        (
                            sum(1 for s in n12c_data["streams_by_tid"]["historical"][r["trial_id"]] if pred(s)),
                            len(n12c_data["streams_by_tid"]["historical"][r["trial_id"]]),
                        )
                        for r in _filter_rows(hist["valid_attempts"], "S5", b_sub)
                    ]
                    for b_sub in BROWSERS_ORDER
                ]
                p_strata = [
                    [
                        (
                            sum(1 for s in n12c_data["streams_by_tid"]["partner"][r["trial_id"]] if pred(s)),
                            len(n12c_data["streams_by_tid"]["partner"][r["trial_id"]]),
                        )
                        for r in _filter_rows(part["valid_attempts"], "S5", b_sub)
                    ]
                    for b_sub in BROWSERS_ORDER
                ]
                h_hits = sum(h for st in h_strata for h, _ in st)
                h_tot = sum(t for st in h_strata for _, t in st)
                p_hits = sum(h for st in p_strata for h, _ in st)
                p_tot = sum(t for st in p_strata for _, t in st)
                if h_tot == 0 or p_tot == 0:
                    continue
                obs_d, c_lo, c_hi = stratified_cluster_bootstrap_proportion_diff_ci(
                    h_strata, p_strata, n_boot=n_boot, seed=seed + 11000
                )
            else:
                h_cl = [
                    (
                        sum(1 for s in n12c_data["streams_by_tid"]["historical"][r["trial_id"]] if pred(s)),
                        len(n12c_data["streams_by_tid"]["historical"][r["trial_id"]]),
                    )
                    for r in h_trials
                ]
                p_cl = [
                    (
                        sum(1 for s in n12c_data["streams_by_tid"]["partner"][r["trial_id"]] if pred(s)),
                        len(n12c_data["streams_by_tid"]["partner"][r["trial_id"]]),
                    )
                    for r in p_trials
                ]
                h_hits, h_tot = sum(h for h, _ in h_cl), sum(t for _, t in h_cl)
                p_hits, p_tot = sum(h for h, _ in p_cl), sum(t for _, t in p_cl)
                if h_tot == 0 or p_tot == 0:
                    continue
                obs_d, c_lo, c_hi = cluster_bootstrap_proportion_diff_ci(
                    h_cl, p_cl, n_boot=n_boot, seed=seed + 11000
                )

            s5_comp_rows.append({
                "browser": br,
                "evidence_dimension": dim_name,
                "resampling_unit": "whole_trial_cluster",
                "hist_hits": h_hits,
                "hist_total_s5_streams": h_tot,
                "hist_pct": round(100.0 * h_hits / h_tot, 2) if h_tot else 0.0,
                "part_hits": p_hits,
                "part_total_s5_streams": p_tot,
                "part_pct": round(100.0 * p_hits / p_tot, 2) if p_tot else 0.0,
                "diff_pp": round(obs_d * 100.0, 2),
                "cluster_boot95_low_pp": round(c_lo * 100.0, 2),
                "cluster_boot95_high_pp": round(c_hi * 100.0, 2),
            })

    return stream_rows, window_rows, s5_comp_rows


def _compute_s5_causal_mechanisms(hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Quantifies trial-level S5 connection/retransmission/racing evidence patterns (R-C3)."""
    out: List[Dict[str, Any]] = []
    for camp_label, camp in [("historical", hist), ("partner", part)]:
        s5_trials = _filter_rows(camp["valid_attempts"], "S5", "ALL")
        counts: Counter = Counter()
        for a in s5_trials:
            tid = a["trial_id"]
            flows = camp["s5_by_trial"][tid]
            v6_unmatched = any(fl["family"] == "IPv6" and fl["flow_category"] == "UNMATCHED" for fl in flows)
            v6_retrans = any(fl["family"] == "IPv6" and int(fl["retransmitted_syn_count"]) > 0 for fl in flows)
            v6_hs = any(fl["family"] == "IPv6" and fl["flow_category"] in ("PRIMARY", "ANCILLARY", "SPECULATIVE") for fl in flows)
            v4_att = any(fl["family"] == "IPv4" for fl in flows)
            counts[(a["browser"], a["classification"], v6_unmatched, v6_retrans, v6_hs, v4_att)] += 1
        for (br, cls, v6_u, v6_r, v6_h, v4_a), cnt in sorted(counts.items()):
            out.append({
                "campaign": camp_label,
                "browser": br,
                "classification": cls,
                "has_ipv6_unmatched_stream": v6_u,
                "has_ipv6_syn_retransmission": v6_r,
                "has_ipv6_completed_handshake": v6_h,
                "has_ipv4_attempt": v4_a,
                "trial_count": cnt,
            })
    return out


def _compute_s5_dedicated(
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n_boot: int,
    seed: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Computes S5 trial-level and stream-level (with within-trial cluster bootstrap) comparisons."""
    trial_rows: List[Dict[str, Any]] = []
    stream_rows: List[Dict[str, Any]] = []

    for br in BROWSERS_ORDER + ["ALL"]:
        h_trials = _filter_rows(hist["valid_attempts"], "S5", br)
        p_trials = _filter_rows(part["valid_attempts"], "S5", br)

        def _trial_s5(tlist, s5_by_trial):
            n = len(tlist)
            fb = sum(1 for r in tlist if r["classification"] == "IPV6_TO_IPV4_FALLBACK")
            v6 = sum(1 for r in tlist if r["classification"] == "DIRECT_IPV6")
            retrans_trials = sum(
                1 for r in tlist
                if any(int(s["retransmitted_syn_count"]) > 0 for s in s5_by_trial[r["trial_id"]])
            )
            multi_stream_trials = sum(1 for r in tlist if len(s5_by_trial[r["trial_id"]]) > 1)
            return n, v6, fb, retrans_trials, multi_stream_trials

        hn, hv6, hfb, hret, hms = _trial_s5(h_trials, hist["s5_by_trial"])
        pn, pv6, pfb, pret, pms = _trial_s5(p_trials, part["s5_by_trial"])
        diff_fb, dl, du = newcombe_diff_ci(hfb, hn, pfb, pn)
        p_fb = fisher_exact_two_sided(hfb, hn - hfb, pfb, pn - pfb)
        trial_rows.append({
            "browser": br,
            "hist_trials": hn,
            "hist_direct_ipv6": hv6,
            "hist_fallback_ipv4": hfb,
            "hist_fallback_pct": round(100.0 * hfb / hn, 2),
            "hist_trials_with_syn_retrans": hret,
            "hist_multi_stream_trials": hms,
            "part_trials": pn,
            "part_direct_ipv6": pv6,
            "part_fallback_ipv4": pfb,
            "part_fallback_pct": round(100.0 * pfb / pn, 2),
            "part_trials_with_syn_retrans": pret,
            "part_multi_stream_trials": pms,
            "diff_fallback_pp": round(diff_fb * 100.0, 2),
            "newcombe_95_low_pp": round(dl * 100.0, 2),
            "newcombe_95_high_pp": round(du * 100.0, 2),
            "fisher_exact_p": round(p_fb, 6),
        })

        for cat in ["PRIMARY", "ANCILLARY", "SPECULATIVE", "UNMATCHED"]:
            h_clusters = [
                (
                    sum(1 for s in hist["s5_by_trial"][r["trial_id"]] if s["flow_category"] == cat),
                    len(hist["s5_by_trial"][r["trial_id"]]),
                )
                for r in h_trials
            ]
            p_clusters = [
                (
                    sum(1 for s in part["s5_by_trial"][r["trial_id"]] if s["flow_category"] == cat),
                    len(part["s5_by_trial"][r["trial_id"]]),
                )
                for r in p_trials
            ]
            h_hits = sum(h for h, _ in h_clusters)
            h_tot = sum(t for _, t in h_clusters)
            p_hits = sum(h for h, _ in p_clusters)
            p_tot = sum(t for _, t in p_clusters)
            if br == "ALL":
                # Preserve browser strata AND whole-trial clustering (F5)
                h_strata = [
                    [
                        (
                            sum(1 for s in hist["s5_by_trial"][r["trial_id"]] if s["flow_category"] == cat),
                            len(hist["s5_by_trial"][r["trial_id"]]),
                        )
                        for r in _filter_rows(hist["valid_attempts"], "S5", b_sub)
                    ]
                    for b_sub in BROWSERS_ORDER
                ]
                p_strata = [
                    [
                        (
                            sum(1 for s in part["s5_by_trial"][r["trial_id"]] if s["flow_category"] == cat),
                            len(part["s5_by_trial"][r["trial_id"]]),
                        )
                        for r in _filter_rows(part["valid_attempts"], "S5", b_sub)
                    ]
                    for b_sub in BROWSERS_ORDER
                ]
                obs_d, c_lo, c_hi = stratified_cluster_bootstrap_proportion_diff_ci(
                    h_strata, p_strata, n_boot=n_boot, seed=seed + 9000
                )
            else:
                obs_d, c_lo, c_hi = cluster_bootstrap_proportion_diff_ci(
                    h_clusters, p_clusters, n_boot=n_boot, seed=seed + 9000
                )
            stream_rows.append({
                "browser": br,
                "flow_category": cat,
                "hist_streams": h_hits,
                "hist_total_s5_streams": h_tot,
                "hist_stream_pct": round(100.0 * h_hits / h_tot, 2) if h_tot else 0.0,
                "part_streams": p_hits,
                "part_total_s5_streams": p_tot,
                "part_stream_pct": round(100.0 * p_hits / p_tot, 2) if p_tot else 0.0,
                "diff_stream_pp": round(obs_d * 100.0, 2),
                "cluster_boot95_low_pp": round(c_lo * 100.0, 2),
                "cluster_boot95_high_pp": round(c_hi * 100.0, 2),
            })

    return trial_rows, stream_rows


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    if not rows:
        raise ValueError(f"Refusing to write empty CSV: {path}")
    fieldnames = list(rows[0].keys())
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _collect_research_provenance(
    scenarios_yaml: Path,
    hist: Dict[str, Any],
    part: Dict[str, Any],
    seed: int,
    n_boot: int,
) -> Dict[str, Any]:
    """Dynamically collects Git, source, input, and runtime provenance (F1)."""
    def _git(args: List[str]) -> str:
        try:
            r = subprocess.run(["git"] + args, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=5)
            return r.stdout.strip() if r.returncode == 0 else "UNKNOWN"
        except Exception:
            return "UNKNOWN"

    commit = _git(["rev-parse", "HEAD"])
    branch = _git(["rev-parse", "--abbrev-ref", "HEAD"])
    porcelain = _git(["status", "--porcelain"])
    dirty = (porcelain != "" and porcelain != "UNKNOWN")
    status_label = "CLEAN_COMMIT" if (not dirty and commit != "UNKNOWN") else "UNCOMMITTED_DIRTY"

    research_dir = REPO_ROOT / "research"
    research_hashes = {
        p.name: _sha256_file(p)
        for p in sorted(research_dir.glob("*.py"))
    }

    chrome_ver = "UNAVAILABLE"
    try:
        cr = subprocess.run(["google-chrome", "--version"], capture_output=True, text=True, timeout=5)
        if cr.returncode == 0:
            chrome_ver = cr.stdout.strip()
    except Exception:
        pass

    return {
        "research_code_provenance": status_label,
        "research_git_commit": commit,
        "research_git_branch": branch,
        "research_git_dirty": dirty,
        "research_source_sha256": research_hashes,
        "partner_measurement_release": "fa673daf2dec2f028d31117159b38782cd3f1467",
        "historical_measurement_release": "UNRESOLVED_FROM_RAW_RECORDS",
        "exporter_git_commit": hist["provenance"]["attempts.csv"]["git_commit"],
        "scenarios_yaml_sha256": _sha256_file(scenarios_yaml),
        "historical": hist["manifest_info"],
        "partner": part["manifest_info"],
        "historical_input_sha256": hist["file_hashes"],
        "partner_input_sha256": part["file_hashes"],
        "runtime_dependencies": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "chrome_rasterizer": chrome_ver,
        },
        "host_provenance_audit": {
            "partner_host_confirmed": "JARVIS (confirmed by operational host-network-baseline-JARVIS-post-reboot-20261201.txt)",
            "historical_host_evidence": "Raw result.json records schema 1.0.0 and lacks a hostname field; historical physical host identity and acquisition release remain unresolved from available raw records.",
            "browser_provenance_note": "Recorded browser version strings match identically across campaigns; executable binary hashes were not recorded in historical 1.0.0 metadata.",
        },
        "statistical_design": {
            "statistical_unit": "VALID_LIVE experimental trial (280 per campaign; 2 historical CLEANUP_FAILURE attempts excluded from valid-trial statistics and preserved separately)",
            "resampling_unit": "Trial within scenario x browser stratum (trial metrics) and whole trial cluster within browser stratum (S5 stream composition)",
            "stratification": "14 scenario x browser cells; pooled continuous bootstrap preserves all 14 strata; pooled S5 stream bootstrap preserves browser strata and trial clusters",
            "confidence_interval_method": "Wilson score (single proportion), Newcombe-Wilson (proportion diff), fixed-seed stratified percentile bootstrap (median/mean diff), stratified trial-cluster bootstrap (S5 streams)",
            "estimands": "Median difference (distinct from Hodges-Lehmann location shift), mean difference, Cliff's delta, proportion difference (pp)",
            "multiple_testing_family": "Per-metric Benjamini-Hochberg FDR across testable scenario x browser cells: 14 cells for binary fallback and non-CAD continuous metrics; 8 testable cells (S1, S2, S4, S5 x Chrome/Firefox) for continuous CAD (unadjusted p and adjusted q reported separately)",
            "inferential_scope": "Exploratory comparative analysis across fixed 280-slot matrix; failure to reject null hypotheses is not proof of equivalence",
            "bootstrap_seed": seed,
            "bootstrap_iterations": n_boot,
            "mann_whitney_method": "Two-sided continuity-corrected normal approximation with tie correction and log-space Mill's ratio tail for |z| > 25",
        },
    }


def _build_trial_level_table(hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Builds offline 560-row trial-level comparative metric table with eligibility and provenance (Section 9)."""
    rows: List[Dict[str, Any]] = []
    for camp_label, camp in [("historical", hist), ("partner", part)]:
        cid = camp["manifest_info"]["campaign_id"]
        exp_sha = camp["provenance"]["attempts.csv"]["git_commit"]
        for r in camp["valid_attempts"]:
            tid = r["trial_id"]
            tm = camp["trial_metrics"][tid]
            rows.append({
                "campaign": camp_label,
                "campaign_id": cid,
                "exporter_git_commit": exp_sha,
                "trial_id": tid,
                "scenario_id": r["scenario_id"],
                "browser": r["browser"],
                "repetition": r["repetition"],
                "classification": r["classification"],
                "http_status": r["http_status"],
                "pcap_sha256": r["pcap_sha256"],
                "cad_eligibility": camp["cad_eligibility"][tid],
                **{k: (round(v, 4) if v is not None else "") for k, v in tm.items()},
            })
    return rows


B3_METHODOLOGY_SCHEMA = "ps028-b3-methodology-v1"
B3_ECDF_SCHEMA = "ps028-b3-ecdf-v1"
B3_DIST_SCHEMA = "ps028-b3-dist-v1"
B3_OBS_WINDOW_SCHEMA = "ps028-b3-obs-window-v1"
B3_MISSINGNESS_SCHEMA = "ps028-b3-missingness-v1"
B3_RESULTS_SCHEMA = "ps028-b3-distributional-results-v1"
B3_HORIZON_GRID_MS = (50, 100, 200, 300, 400, 600, 750, 1000)

B3_LEGACY_METRICS_SPEC: Tuple[Tuple[str, str, str, bool, str], ...] = (
    ("t_connect_ms", "ms", "NETWORK_HANDSHAKE", False, "Primary winning TCP connection handshake duration (SYN to final ACK)."),
    ("t_setup_total_ms", "ms", "NETWORK_HANDSHAKE", False, "Total connection setup duration from first TCP SYN across any family to winning handshake completion."),
    ("syn_to_synack_ms", "ms", "NETWORK_RTT_PROXY", False, "Primary winning TCP flow SYN to SYN/ACK duration (network RTT proxy; distinct from full handshake)."),
    ("cad_ms", "ms", "HAPPY_EYEBALLS_CAD", False, "Connection Attempt Delay between initial-family SYN and fallback-family SYN; structurally applicable only to dual-family trials."),
    ("dns_a_latency_ms", "ms", "LEGACY_DNS_TIMELINE", False, "Legacy timeline DNS A query-to-response latency (explicitly labelled legacy)."),
    ("dns_aaaa_latency_ms", "ms", "LEGACY_DNS_TIMELINE", False, "Legacy timeline DNS AAAA query-to-response latency (explicitly labelled legacy)."),
    ("dns_resolution_window_ms", "ms", "LEGACY_DNS_TIMELINE", False, "Legacy timeline earliest DNS query to latest DNS response (explicitly labelled legacy)."),
    ("dns_query_to_first_payload_ms", "ms", "LEGACY_DNS_TIMELINE", False, "Legacy timeline earliest DNS query to earliest TCP first payload (explicitly labelled legacy)."),
    ("dns_resp_to_first_payload_ms", "ms", "LEGACY_DNS_TIMELINE", True, "Legacy timeline latest DNS response to earliest TCP first payload (negative values permitted if TCP payload precedes latest DNS response)."),
    ("browser_harness_duration_ms", "ms", "OPERATIONAL_HARNESS_LIFECYCLE", False, "Operational browser harness launch-to-exit wall-clock duration; not network connection latency."),
)

B3_N11_METRICS_SPEC: Tuple[Tuple[str, str, str, bool, str], ...] = (
    ("dns_a_transaction_latency_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 transaction-correlated A query-to-response latency."),
    ("dns_aaaa_transaction_latency_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 transaction-correlated AAAA query-to-response latency."),
    ("dns_aaaa_minus_a_response_gap_ms", "ms", "N11_CORRELATED_DNS", True, "N1.1 AAAA minus A matched response timestamp gap (negative values permitted when AAAA responds before A)."),
    ("dns_matched_observation_window_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 matched DNS query-to-response observation window."),
    ("dns_answer_to_primary_syn_ms", "ms", "N11_CORRELATED_DNS", True, "N1.1 DNS-to-primary-SYN timing (negative values permitted if primary SYN precedes matched DNS answer)."),
    ("dns_answer_to_primary_request_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 matched DNS answer to primary HTTP request."),
    ("dns_answer_to_primary_response_first_byte_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 DNS-to-first-byte timing from matched DNS answer."),
    ("dns_query_to_primary_response_first_byte_ms", "ms", "N11_CORRELATED_DNS", False, "N1.1 DNS-to-first-byte timing from matched DNS query."),
)

B3_STABILITY_KEY_METRICS = {
    "t_connect_ms",
    "cad_ms",
    "dns_a_transaction_latency_ms",
    "dns_aaaa_transaction_latency_ms",
    "dns_answer_to_primary_syn_ms",
    "dns_query_to_primary_response_first_byte_ms",
    "browser_harness_duration_ms",
}


def _build_b3_methodology(n_boot: int, seed: int) -> Dict[str, Any]:
    return {
        "schema_version": B3_METHODOLOGY_SCHEMA,
        "analysis_type": "RETROSPECTIVE_OFFLINE_ANALYSIS",
        "preregistered_before_acquisition": False,
        "retrospective_note": "This is a retrospective offline analysis of the October and December campaigns; methods, thresholds, and resampling settings were not preregistered prior to acquisition.",
        "selected_metrics": [
            {
                "metric_id": m_id,
                "units": units,
                "metric_category": cat,
                "negative_values_permitted": neg_ok,
                "definition": desc,
            }
            for (m_id, units, cat, neg_ok, desc) in (B3_LEGACY_METRICS_SPEC + B3_N11_METRICS_SPEC)
        ],
        "observational_units": {
            "distributional_and_tail": "VALID_LIVE trial (280 per campaign; 560 overall; 2 incomplete historical attempts preserved separately).",
            "observation_window_sensitivity": "TCP stream (1,534 total streams across 560 valid trials), with trial-level capture window provenance and selection-effect diagnostics.",
            "n13_socket_probe_separation": {
                "pooled_with_browser_campaigns": False,
                "probes_total": 200,
                "verified_router_drops": 85,
                "verified_forwarded_syns": 115,
                "retransmissions": 0,
                "observed_initial_syn_loss_pct": 42.5,
                "clopper_pearson_99_ci_pct": [33.5192, 51.8467],
                "v5_status": "INCONCLUSIVE",
                "v6_status": "PASS_COMPATIBLE",
            },
        },
        "ecdf_methodology": {
            "definition": "Right-continuous empirical step function F_n(x) = count(X <= x) / n evaluated at each distinct sorted usable observation.",
            "ties_and_zeros": "Ties preserved with exact cumulative counts; genuine observed zeros preserved; missing values never coerced to zero.",
            "smoothing_or_model_fitting": "NONE (strictly empirical step coordinates).",
        },
        "quantile_and_tail_methodology": {
            "quantiles": ["p50", "p75", "p90", "p95", "observed_min", "observed_max"],
            "interpolation": "Type-7 linear quantile interpolation via quantile_linear(sorted_vals, q).",
            "observed_max_semantics": "Observed sample maximum only; never labelled as a population upper bound.",
            "p99_policy": "INSUFFICIENT_SUPPORT_N_LE_20 for 20-observation cohorts; not used for substantive inference.",
            "small_sample_tail_support_formula": "Under independent continuous sampling, P(max(X_1..X_n) > Q_q) = 1 - q^n. For n=20 and q=0.95, 1 - 0.95^20 = 0.6415 (64.15%).",
        },
        "tail_uncertainty_methodology": {
            "order_statistic_ci": "Exact distribution-free binomial order-statistic 95% confidence interval computed only for homogeneous CELL cohorts under i.i.d. assumptions; suppressed (SUPPRESSED_HETEROGENEOUS_STRATA) for pooled SCENARIO/BROWSER/OVERALL mixtures. Equal-tailed intervals are distinguished from one-sided/asymmetric constructions, and unavailable upper limits remain null (UNBOUNDED_UPPER).",
            "bootstrap_resampling": {
                "unit": "trial",
                "stratum_preservation": "14 scenario x browser cells; fixed-stratum within-stratum estimand computed only when all contractually eligible strata are non-empty.",
                "seed": seed,
                "primary_iterations": n_boot,
                "stability_check_iterations": 10000,
                "small_sample_interpretation": "Tail bootstrap intervals for n <= 20 cohorts are exploratory numerical diagnostics only, not reliable nominal population coverage. Stable bootstrap width measures Monte Carlo stability, not population-tail coverage.",
            },
        },
        "observation_window_methodology": {
            "horizons_ms": list(B3_HORIZON_GRID_MS),
            "reference_origin": "stream_relative_initial_syn_capture_offset_ms",
            "followup_bound_definition": "pcap_span_ms - initial_syn.capture_offset_ms (observed packet-span follow-up proxy from last observed capture packet, not exact recorder observation duration; exact recorder cutoff unavailable).",
            "no_future_leakage_rule": "Event attribution restricted strictly to event_offset_ms - initial_syn.capture_offset_ms <= H.",
            "classification_distinction": "no_verified_hs_within_horizon includes streams with directional RST/FIN termination evidence and is kept distinct from unresolved_within_horizon.",
            "selection_effect_policy": "Retrospective selection conditioned on full-capture packet-span information; selected subsets are not unbiased estimates of population handshake-completion probabilities.",
        },
        "missingness_sensitivity_methodology": {
            "distinction": "STRUCTURALLY_INAPPLICABLE distinguished strictly from NO_PRIMARY_HTTP_STREAM / unexpected unavailability, and complete stream evidence records distinguished from unresolved transport follow-up.",
            "no_imputation_rule": "No fabricated latency values; MCAR has not been established. S5 stream sensitivity separates observed verified handshake proportions from partial-identification bounds for underlying connection outcomes.",
        },
    }


def _get_b3_metric_value(
    metric_id: str,
    cat: str,
    campaign_label: str,
    camp: Dict[str, Any],
    trial_row: Dict[str, Any],
    n11_data: Optional[Dict[str, Any]],
) -> Tuple[Optional[float], Optional[str]]:
    tid = trial_row["trial_id"]
    if cat == "N11_CORRELATED_DNS":
        if n11_data is None:
            return None, "N11_EVIDENCE_NOT_PROVIDED"
        rec = n11_data["by_trial"][campaign_label].get(tid, {}).get(metric_id)
        if rec is None:
            return None, "MISSING_N11_RECORD"
        return rec["value_ms"], rec["null_reason"]
    raw_v = (camp.get("trial_metrics") or {}).get(tid, {}).get(metric_id)
    if raw_v is None:
        raw_v = trial_row.get(metric_id)
    if raw_v is None or raw_v == "":
        if metric_id == "cad_ms" and (camp.get("cad_eligibility") or {}).get(tid) == "STRUCTURALLY_INAPPLICABLE":
            return None, "STRUCTURALLY_INAPPLICABLE"
        return None, "UNAVAILABLE_OBSERVATION"
    return float(raw_v), None


def _compute_b3_ecdf_and_distributions(
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n11_data: Optional[Dict[str, Any]],
    n_boot: int,
    seed: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    ecdf_rows: List[Dict[str, Any]] = []
    dist_rows: List[Dict[str, Any]] = []
    tail_rows: List[Dict[str, Any]] = []

    metrics_spec = list(B3_LEGACY_METRICS_SPEC) + (list(B3_N11_METRICS_SPEC) if n11_data is not None else [])
    camp_map = {"historical": hist, "partner": part}

    for m_idx, (metric_id, units, cat, neg_ok, desc) in enumerate(metrics_spec):
        # Single-campaign ECDF, summary, and quantile order-stat/bootstrap uncertainty
        for c_label in ("historical", "partner"):
            camp = camp_map[c_label]
            for gtype, sc, br in _group_cells():
                t_rows = _filter_rows(camp["valid_attempts"], sc, br)
                planned_n = len(t_rows)
                vals: List[float] = []
                inapp_cnt = 0
                unexp_reasons: Counter = Counter()
                for tr in t_rows:
                    v, nreason = _get_b3_metric_value(metric_id, cat, c_label, camp, tr, n11_data)
                    if v is not None:
                        if not neg_ok and v < 0.0:
                            raise ValueError(f"Negative value {v} disallowed for {metric_id}")
                        vals.append(v)
                    elif nreason in N11_STRUCTURAL_INAPPLICABLE_REASONS:
                        inapp_cnt += 1
                    else:
                        unexp_reasons[nreason or "UNAVAILABLE_OBSERVATION"] += 1

                elig_n = planned_n - inapp_cnt
                usable_n = len(vals)
                unexp_n = elig_n - usable_n

                coords = ecdf_coordinates(vals)
                for pt in coords:
                    ecdf_rows.append({
                        "schema_version": B3_ECDF_SCHEMA,
                        "campaign": c_label,
                        "metric_id": metric_id,
                        "metric_category": cat,
                        "units": units,
                        "group_type": gtype,
                        "scenario_id": sc,
                        "browser": br,
                        "planned_trials": planned_n,
                        "structurally_inapplicable_count": inapp_cnt,
                        "eligible_count": elig_n,
                        "usable_n": usable_n,
                        "unexpected_missing_count": unexp_n,
                        "x_ms": round(pt["x"], 6),
                        "count_at_x": pt["count_at_x"],
                        "cum_count": pt["cum_count"],
                        "ecdf_y": round(pt["ecdf_y"], 6),
                        "empirical_only": True,
                    })

                s_vals = sorted(vals)
                p50 = round(quantile_linear(s_vals, 0.50), 4) if usable_n else None
                p75 = round(quantile_linear(s_vals, 0.75), 4) if usable_n else None
                p90 = round(quantile_linear(s_vals, 0.90), 4) if usable_n else None
                p95 = round(quantile_linear(s_vals, 0.95), 4) if usable_n else None
                obs_min = round(s_vals[0], 4) if usable_n else None
                obs_max = round(s_vals[-1], 4) if usable_n else None
                prob_gt_p95 = round(1.0 - (0.95 ** usable_n), 6) if usable_n > 0 else None
                p99_status = "INSUFFICIENT_SUPPORT_N_LE_20" if usable_n <= 20 else "DESCRIPTIVE_ONLY"
                tail_support = (
                    "UNAVAILABLE_EMPTY" if usable_n == 0 else
                    ("SMALL_SAMPLE_DESCRIPTIVE_ONLY" if usable_n <= 20 else "DESCRIPTIVE_POOLED_MIXTURE")
                )
                mean_v = round(statistics.fmean(vals), 4) if usable_n > 0 else None
                sd_v = round(statistics.stdev(vals), 4) if usable_n > 1 else None

                dist_rows.append({
                    "schema_version": B3_DIST_SCHEMA,
                    "campaign": c_label,
                    "metric_id": metric_id,
                    "metric_category": cat,
                    "units": units,
                    "group_type": gtype,
                    "scenario_id": sc,
                    "browser": br,
                    "planned_trials": planned_n,
                    "structurally_inapplicable_count": inapp_cnt,
                    "eligible_count": elig_n,
                    "usable_n": usable_n,
                    "unexpected_missing_count": unexp_n,
                    "missingness_reasons": ";".join(f"{k}:{v}" for k, v in sorted(unexp_reasons.items())),
                    "observed_min": obs_min,
                    "p50": p50,
                    "p75": p75,
                    "p90": p90,
                    "p95": p95,
                    "p99_support_status": p99_status,
                    "observed_max": obs_max,
                    "observed_max_note": "Observed sample maximum only; not a population upper bound.",
                    "prob_sample_max_exceeds_p95": prob_gt_p95,
                    "tail_support_status": tail_support,
                    "mean": mean_v,
                    "sd": sd_v,
                })

                # Tail uncertainty rows for p50, p75, p90, p95
                if gtype == "CELL" or metric_id in B3_STABILITY_KEY_METRICS:
                    for q_name, q_val in (("p50", 0.50), ("p75", 0.75), ("p90", 0.90), ("p95", 0.95)):
                        pt_est = round(quantile_linear(s_vals, q_val), 4) if usable_n else None
                        if gtype == "CELL":
                            os_lo, os_hi, os_cov, os_status = order_statistic_quantile_ci(s_vals, q_val, 0.95)
                            os_itype = (
                                "EQUAL_TAILED" if os_status == "BOUNDED" else
                                ("ONE_SIDED_LOWER_ONLY" if os_status == "UNBOUNDED_UPPER" else
                                 ("ONE_SIDED_UPPER_ONLY" if os_status == "UNBOUNDED_LOWER" else "UNAVAILABLE"))
                            )
                        else:
                            os_lo, os_hi, os_cov, os_status = None, None, None, "SUPPRESSED_HETEROGENEOUS_STRATA"
                            os_itype = "SUPPRESSED_HETEROGENEOUS_STRATA"
                        if usable_n > 0:
                            _, b2k_lo, b2k_hi = bootstrap_quantile_ci(s_vals, q_val, n_boot=n_boot, seed=seed + m_idx * 31)
                            b2k_lo_r, b2k_hi_r = round(b2k_lo, 4), round(b2k_hi, 4)
                        else:
                            b2k_lo_r, b2k_hi_r = None, None

                        run_10k = (metric_id in B3_STABILITY_KEY_METRICS and gtype in ("CELL", "OVERALL") and usable_n > 0 and q_name in ("p50", "p95"))
                        if run_10k:
                            _, b10k_lo, b10k_hi = bootstrap_quantile_ci(s_vals, q_val, n_boot=10000, seed=seed + m_idx * 31)
                            b10k_lo_r, b10k_hi_r = round(b10k_lo, 4), round(b10k_hi, 4)
                            mc_diff = round(abs((b10k_hi - b10k_lo) - (b2k_hi - b2k_lo)), 4)
                        else:
                            b10k_lo_r, b10k_hi_r, mc_diff = None, None, None

                        is_small_tail = (usable_n <= 20)
                        tail_rows.append({
                            "schema_version": B3_DIST_SCHEMA,
                            "comparison_type": "SINGLE_CAMPAIGN",
                            "campaign": c_label,
                            "metric_id": metric_id,
                            "units": units,
                            "group_type": gtype,
                            "scenario_id": sc,
                            "browser": br,
                            "quantile_name": q_name,
                            "quantile_q": q_val,
                            "usable_n": usable_n,
                            "point_estimate": pt_est,
                            "order_stat_ci_low": round(os_lo, 4) if os_lo is not None else None,
                            "order_stat_ci_high": round(os_hi, 4) if os_hi is not None else None,
                            "order_stat_achieved_coverage": round(os_cov, 6) if os_cov is not None else None,
                            "order_stat_ci_status": os_status,
                            "order_stat_interval_type": os_itype,
                            "boot_primary_iters": n_boot,
                            "boot_primary_ci_low": b2k_lo_r,
                            "boot_primary_ci_high": b2k_hi_r,
                            "boot_10k_ci_low": b10k_lo_r,
                            "boot_10k_ci_high": b10k_hi_r,
                            "mc_width_diff_abs": mc_diff,
                            "within_stratum_eq_weight_diff": None,
                            "within_stratum_eq_weight_ci_low": None,
                            "within_stratum_eq_weight_ci_high": None,
                            "estimand_coverage": "NOT_APPLICABLE_SINGLE_CAMPAIGN",
                            "bootstrap_diagnostic_status": (
                                "UNAVAILABLE_EMPTY" if usable_n == 0 else
                                ("EXPLORATORY_NUMERICAL_DIAGNOSTIC" if is_small_tail else "NUMERICAL_BOOTSTRAP_DIAGNOSTIC")
                            ),
                            "inferential_eligibility": "DESCRIPTIVE_ONLY" if is_small_tail or gtype != "CELL" else "CELL_EXPLORATORY",
                            "tail_limitation_note": (
                                (
                                    f"n={usable_n}: pooled mixture across fixed strata; exact binomial order-statistic CI suppressed."
                                    if gtype != "CELL"
                                    else f"n={usable_n}: P(max > Q_{q_val}) = {prob_gt_p95}; order-stat CI status={os_status} ({os_itype})."
                                )
                                if usable_n > 0 else "No usable observations."
                            ),
                        })

        # Comparative tail differences (partner - historical) for key metrics
        if metric_id in B3_STABILITY_KEY_METRICS:
            for gtype, sc, br in _group_cells():
                if gtype == "CELL":
                    scs, brs = [sc], [br]
                elif gtype == "SCENARIO":
                    scs, brs = [sc], BROWSERS_ORDER
                elif gtype == "BROWSER":
                    scs, brs = SCENARIOS_ORDER, [br]
                else:
                    scs, brs = SCENARIOS_ORDER, BROWSERS_ORDER

                sx, sy = [], []
                elig_strata = 0
                avail_strata = 0
                x_all, y_all = [], []
                for s_i in scs:
                    for b_i in brs:
                        hc = _filter_rows(hist["valid_attempts"], s_i, b_i)
                        pc = _filter_rows(part["valid_attempts"], s_i, b_i)
                        hx, hy = [], []
                        h_in, p_in = 0, 0
                        for tr in hc:
                            v, nr = _get_b3_metric_value(metric_id, cat, "historical", hist, tr, n11_data)
                            if v is not None:
                                hx.append(v)
                            elif nr in N11_STRUCTURAL_INAPPLICABLE_REASONS:
                                h_in += 1
                        for tr in pc:
                            v, nr = _get_b3_metric_value(metric_id, cat, "partner", part, tr, n11_data)
                            if v is not None:
                                hy.append(v)
                            elif nr in N11_STRUCTURAL_INAPPLICABLE_REASONS:
                                p_in += 1
                        if len(hc) - h_in > 0 and len(pc) - p_in > 0:
                            elig_strata += 1
                            sx.append(hx)
                            sy.append(hy)
                            if hx and hy:
                                avail_strata += 1
                        x_all.extend(hx)
                        y_all.extend(hy)

                cov = (
                    "UNAVAILABLE" if avail_strata == 0 else
                    ("COMPLETE" if avail_strata == elig_strata else "PARTIAL")
                )
                for q_name, q_val in (("p50", 0.50), ("p90", 0.90), ("p95", 0.95)):
                    q_fn = lambda arr, q=q_val: quantile_linear(sorted(arr), q)
                    if x_all and y_all and gtype == "CELL":
                        d_obs, d_lo, d_hi = bootstrap_diff_ci(x_all, y_all, q_fn, n_boot=n_boot, seed=seed + m_idx * 41)
                        d_10k_lo = d_10k_hi = mc_d = None
                        if metric_id in ("t_connect_ms", "cad_ms") and q_name in ("p50", "p95"):
                            _, d10_lo, d10_hi = bootstrap_diff_ci(x_all, y_all, q_fn, n_boot=10000, seed=seed + m_idx * 41)
                            d_10k_lo, d_10k_hi = round(d10_lo, 4), round(d10_hi, 4)
                            mc_d = round(abs((d10_hi - d10_lo) - (d_hi - d_lo)), 4)
                    elif sx and sy and avail_strata > 0 and gtype != "CELL":
                        d_obs, d_lo, d_hi = stratified_bootstrap_diff_ci(sx, sy, q_fn, n_boot=n_boot, seed=seed + m_idx * 41)
                        d_10k_lo = d_10k_hi = mc_d = None
                    else:
                        d_obs = d_lo = d_hi = d_10k_lo = d_10k_hi = mc_d = None

                    eq_obs = eq_lo = eq_hi = None
                    if gtype != "CELL" and sx and sy and cov == "COMPLETE":
                        eq_obs, eq_lo, eq_hi, _ = weighted_stratum_diff_ci(sx, sy, q_fn, n_boot=n_boot, seed=seed + m_idx * 41, allow_partial=False)

                    tail_rows.append({
                        "schema_version": B3_DIST_SCHEMA,
                        "comparison_type": "PARTNER_MINUS_HISTORICAL",
                        "campaign": "partner_vs_historical",
                        "metric_id": metric_id,
                        "units": units,
                        "group_type": gtype,
                        "scenario_id": sc,
                        "browser": br,
                        "quantile_name": q_name,
                        "quantile_q": q_val,
                        "usable_n": min(len(x_all), len(y_all)),
                        "point_estimate": round(d_obs, 4) if d_obs is not None else None,
                        "order_stat_ci_low": None,
                        "order_stat_ci_high": None,
                        "order_stat_achieved_coverage": None,
                        "order_stat_ci_status": "NOT_APPLICABLE_TWO_SAMPLE_DIFF",
                        "order_stat_interval_type": "NOT_APPLICABLE_TWO_SAMPLE_DIFF",
                        "boot_primary_iters": n_boot,
                        "boot_primary_ci_low": round(d_lo, 4) if d_lo is not None else None,
                        "boot_primary_ci_high": round(d_hi, 4) if d_hi is not None else None,
                        "boot_10k_ci_low": d_10k_lo,
                        "boot_10k_ci_high": d_10k_hi,
                        "mc_width_diff_abs": mc_d,
                        "within_stratum_eq_weight_diff": round(eq_obs, 4) if eq_obs is not None else None,
                        "within_stratum_eq_weight_ci_low": round(eq_lo, 4) if eq_lo is not None else None,
                        "within_stratum_eq_weight_ci_high": round(eq_hi, 4) if eq_hi is not None else None,
                        "estimand_coverage": cov,
                        "bootstrap_diagnostic_status": "EXPLORATORY_NUMERICAL_DIAGNOSTIC" if gtype == "CELL" or q_val >= 0.90 else "STRATIFIED_BOOTSTRAP_DIAGNOSTIC",
                        "inferential_eligibility": "DESCRIPTIVE_ONLY" if gtype == "CELL" or q_val >= 0.90 else "COMPARATIVE_STRATIFIED",
                        "tail_limitation_note": f"Stratum coverage={cov} ({avail_strata}/{elig_strata} eligible strata); overlapping CIs are not an equivalence test.",
                    })

    return ecdf_rows, dist_rows, tail_rows


def _compute_b3_observation_window_sensitivity(
    n12c_data: Dict[str, Any],
    hist: Dict[str, Any],
    part: Dict[str, Any],
) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    camp_map = {"historical": hist, "partner": part}

    for sc in ("S1", "S4", "S5"):
        for br in ("google-chrome", "firefox", "ALL"):
            for c_label in ("historical", "partner"):
                camp = camp_map[c_label]
                tids = [
                    tr["trial_id"]
                    for tr in camp["valid_attempts"]
                    if tr["scenario_id"] == sc and (br == "ALL" or tr["browser"] == br)
                ]
                streams: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
                for tid in tids:
                    w = n12c_data["windows_by_tid"][c_label][tid]["capture_window"]
                    for s in n12c_data["streams_by_tid"][c_label].get(tid, []):
                        streams.append((s, w))

                planned_streams = len(streams)
                applicable = [
                    (s, w)
                    for (s, w) in streams
                    if s.get("initial_syn_observed") and s.get("initial_syn") and s["initial_syn"].get("capture_offset_ms") is not None
                ]
                missing_syn_cnt = planned_streams - len(applicable)

                for horizon_ms in B3_HORIZON_GRID_MS:
                    eligible: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
                    excluded: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
                    for s, w in applicable:
                        syn_off = float(s["initial_syn"]["capture_offset_ms"])
                        pcap_span = float(w["pcap_span_ms"])
                        followup_bound = pcap_span - syn_off
                        if followup_bound >= float(horizon_ms):
                            eligible.append((s, w))
                        else:
                            excluded.append((s, w))

                    elig_n = len(eligible)
                    excl_n = len(excluded)
                    synack_cnt = 0
                    ver_hs_cnt = 0
                    rst_no_hs_cnt = 0
                    fin_no_hs_cnt = 0
                    unres_cnt = 0
                    elig_full_hs = 0
                    excl_full_hs = 0

                    for s, _ in eligible:
                        if s.get("handshake") == "VERIFIED":
                            elig_full_hs += 1
                        syn_off = float(s["initial_syn"]["capture_offset_ms"])
                        synack = s.get("matching_synack")
                        if synack and synack.get("capture_offset_ms") is not None:
                            if float(synack["capture_offset_ms"]) - syn_off <= horizon_ms:
                                synack_cnt += 1
                        fack = s.get("matching_final_ack")
                        hs_in_h = (
                            s.get("handshake") == "VERIFIED"
                            and fack is not None
                            and fack.get("capture_offset_ms") is not None
                            and (float(fack["capture_offset_ms"]) - syn_off) <= horizon_ms
                        )
                        if hs_in_h:
                            ver_hs_cnt += 1
                        else:
                            t_pkts = s.get("termination_packets") or []
                            has_rst = any(
                                p.get("kind") == "RST"
                                and p.get("capture_offset_ms") is not None
                                and (float(p["capture_offset_ms"]) - syn_off) <= horizon_ms
                                for p in t_pkts
                            )
                            has_fin = any(
                                p.get("kind") == "FIN"
                                and p.get("capture_offset_ms") is not None
                                and (float(p["capture_offset_ms"]) - syn_off) <= horizon_ms
                                for p in t_pkts
                            )
                            if has_rst:
                                rst_no_hs_cnt += 1
                            elif has_fin:
                                fin_no_hs_cnt += 1
                            else:
                                unres_cnt += 1

                    for s, _ in excluded:
                        if s.get("handshake") == "VERIFIED":
                            excl_full_hs += 1

                    rows_out.append({
                        "schema_version": B3_OBS_WINDOW_SCHEMA,
                        "campaign": c_label,
                        "scenario_id": sc,
                        "browser": br,
                        "horizon_ms": horizon_ms,
                        "planned_streams": planned_streams,
                        "applicable_streams": len(applicable),
                        "streams_missing_initial_syn": missing_syn_cnt,
                        "eligible_horizon_streams": elig_n,
                        "excluded_short_window_streams": excl_n,
                        "synack_observed_within_horizon": synack_cnt,
                        "verified_handshake_within_horizon": ver_hs_cnt,
                        "verified_handshake_within_horizon_pct": round(100.0 * ver_hs_cnt / elig_n, 2) if elig_n else None,
                        "no_verified_hs_within_horizon": elig_n - ver_hs_cnt,
                        "directional_rst_without_hs_within_horizon": rst_no_hs_cnt,
                        "directional_fin_without_hs_within_horizon": fin_no_hs_cnt,
                        "unresolved_within_horizon": unres_cnt,
                        "unresolved_within_horizon_pct": round(100.0 * unres_cnt / elig_n, 2) if elig_n else None,
                        "eligible_full_capture_verified_hs_pct": round(100.0 * elig_full_hs / elig_n, 2) if elig_n else None,
                        "excluded_full_capture_verified_hs_pct": round(100.0 * excl_full_hs / excl_n, 2) if excl_n else None,
                        "followup_metric_semantics": "OBSERVED_PACKET_SPAN_FOLLOWUP_PROXY",
                        "selection_effect_scope": "RETROSPECTIVE_CONDITIONED_ON_FULL_CAPTURE_PACKET_SPAN",
                        "recorder_cutoff_known": False,
                        "provenance_limitation": "EXACT_RECORDER_CUTOFF_UNAVAILABLE; followup_bound uses pcap_span_ms - initial_syn_ms (observed packet-span follow-up proxy, not exact recorder observation duration). Selected subsets are not unbiased population handshake probabilities.",
                    })
    return rows_out


def _compute_b3_missingness_sensitivity(
    hist: Dict[str, Any],
    part: Dict[str, Any],
    n11_data: Optional[Dict[str, Any]],
    n12c_data: Optional[Dict[str, Any]],
    dist_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    rows_out: List[Dict[str, Any]] = []
    dist_idx = {
        (r["campaign"], r["metric_id"], r["group_type"], r["scenario_id"], r["browser"]): r
        for r in dist_rows
    }

    priority_targets = [
        ("cad_ms", "CELL", "S4", "firefox"),
        ("cad_ms", "CELL", "S4", "google-chrome"),
        ("cad_ms", "SCENARIO", "S4", "ALL"),
        ("t_connect_ms", "SCENARIO", "S5", "ALL"),
        ("t_connect_ms", "OVERALL", "ALL", "ALL"),
    ]
    if n11_data is not None:
        for nm, _, _, _, _ in B3_N11_METRICS_SPEC:
            priority_targets.append((nm, "SCENARIO", "S6", "ALL"))
            priority_targets.append((nm, "OVERALL", "ALL", "ALL"))

    for metric_id, gtype, sc, br in priority_targets:
        for c_label in ("historical", "partner"):
            r = dist_idx.get((c_label, metric_id, gtype, sc, br))
            if r is None:
                continue
            rows_out.append({
                "schema_version": B3_MISSINGNESS_SCHEMA,
                "campaign": c_label,
                "analysis_target": f"{metric_id}_{gtype}_{sc}_{br}",
                "metric_id": metric_id,
                "group_type": gtype,
                "scenario_id": sc,
                "browser": br,
                "planned_denominator": r["planned_trials"],
                "structurally_inapplicable_count": r["structurally_inapplicable_count"],
                "applicable_denominator": r["eligible_count"],
                "complete_case_n": r["usable_n"],
                "excluded_unexpected_missing": r["unexpected_missing_count"],
                "missingness_reason_codes": r["missingness_reasons"] or "NONE",
                "complete_case_p50": r["p50"],
                "complete_case_p95": r["p95"],
                "worst_case_low": None,
                "worst_case_high": None,
                "sensitivity_status": "COMPLETE_CASE_ONLY_NO_LATENCY_IMPUTATION",
                "limitation_note": "Continuous latency missingness is not imputed; MCAR has not been established.",
            })

    # S5 stream follow-up missingness sensitivity: separate observed verified-handshake
    # proportions from partial-identification bounds on underlying connection outcomes.
    if n12c_data is not None:
        camp_map = {"historical": hist, "partner": part}
        for c_label in ("historical", "partner"):
            s5_tids = [tr["trial_id"] for tr in camp_map[c_label]["valid_attempts"] if tr["scenario_id"] == "S5"]
            s5_streams = [s for tid in s5_tids for s in n12c_data["streams_by_tid"][c_label].get(tid, [])]
            tot = len(s5_streams)
            complete_records = sum(1 for s in s5_streams if s.get("availability", "PACKET_WINDOW_OBSERVED") == "PACKET_WINDOW_OBSERVED")
            indet_records = tot - complete_records
            ver_hs = sum(1 for s in s5_streams if s.get("handshake") == "VERIFIED")
            dir_term = sum(
                1 for s in s5_streams
                if s.get("handshake") != "VERIFIED"
                and (
                    s.get("pre_establishment_followup") == "DIRECTIONAL_RST_OR_FIN_OBSERVED"
                    or bool(s.get("termination_packets"))
                )
            )
            unres = sum(
                1 for s in s5_streams
                if s.get("handshake") != "VERIFIED"
                and s.get("pre_establishment_followup") in ("UNRESOLVED_AT_OBSERVATION_BOUNDARY", "UNRESOLVED_NO_DIRECTIONAL_EVIDENCE")
                and not s.get("termination_packets")
            )
            unknown_underlying = dir_term + unres + indet_records

            rows_out.append({
                "schema_version": B3_MISSINGNESS_SCHEMA,
                "campaign": c_label,
                "analysis_target": "s5_stream_observed_verified_handshake_pct",
                "metric_id": "s5_stream_observed_verified_handshake_pct",
                "group_type": "SCENARIO",
                "scenario_id": "S5",
                "browser": "ALL",
                "planned_denominator": tot,
                "structurally_inapplicable_count": 0,
                "applicable_denominator": complete_records,
                "complete_case_n": complete_records,
                "excluded_unexpected_missing": indet_records,
                "missingness_reason_codes": f"UNRESOLVED_AT_OBSERVATION_BOUNDARY:{unres};DIRECTIONAL_TERM_NO_HS:{dir_term}",
                "complete_case_p50": round(100.0 * ver_hs / complete_records, 2) if complete_records > 0 else None,
                "complete_case_p95": None,
                "worst_case_low": None,
                "worst_case_high": None,
                "sensitivity_status": "OBSERVED_EVENT_PROPORTION_COMPLETE_RECORDS",
                "limitation_note": f"Observed verified handshakes={ver_hs}/{complete_records} complete stream records; {unres} streams remain unresolved at the observation boundary.",
            })
            rows_out.append({
                "schema_version": B3_MISSINGNESS_SCHEMA,
                "campaign": c_label,
                "analysis_target": "s5_stream_underlying_handshake_outcome_bounds_pct",
                "metric_id": "s5_stream_underlying_handshake_outcome_bounds_pct",
                "group_type": "SCENARIO",
                "scenario_id": "S5",
                "browser": "ALL",
                "planned_denominator": tot,
                "structurally_inapplicable_count": 0,
                "applicable_denominator": tot,
                "complete_case_n": ver_hs,
                "excluded_unexpected_missing": unknown_underlying,
                "missingness_reason_codes": f"UNRESOLVED_AT_OBSERVATION_BOUNDARY:{unres};DIRECTIONAL_TERM_NO_HS:{dir_term};INDETERMINATE_RECORD:{indet_records}",
                "complete_case_p50": round(100.0 * ver_hs / tot, 2) if tot > 0 else None,
                "complete_case_p95": None,
                "worst_case_low": round(100.0 * ver_hs / tot, 2) if tot > 0 else None,
                "worst_case_high": round(100.0 * (ver_hs + unknown_underlying) / tot, 2) if tot > 0 else None,
                "sensitivity_status": "PARTIAL_IDENTIFICATION_UNDERLYING_OUTCOME" if tot > 0 else "UNAVAILABLE",
                "limitation_note": f"Partial-identification bounds for underlying handshake completion: resolved_positive={ver_hs}, confirmed_negative=0 (directional RST/FIN={dir_term} not assumed negative), unknown={unknown_underlying} of {tot} streams.",
            })
    return rows_out


def _compute_b3_cad_applicability(hist: Dict[str, Any], part: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build complete trial-level vs stratum-level CAD applicability table."""
    rows_out: List[Dict[str, Any]] = []
    camp_map = {"historical": hist, "partner": part}
    for c_label in ("historical", "partner"):
        camp = camp_map[c_label]
        for gtype, sc, br in _group_cells():
            t_rows = _filter_rows(camp["valid_attempts"], sc, br)
            planned_n = len(t_rows)
            usable = 0
            inapp = 0
            unexp = 0
            for tr in t_rows:
                v, nr = _get_b3_metric_value("cad_ms", "HAPPY_EYEBALLS_CAD", c_label, camp, tr, None)
                if v is not None:
                    usable += 1
                elif nr in N11_STRUCTURAL_INAPPLICABLE_REASONS:
                    inapp += 1
                else:
                    unexp += 1
            if gtype == "CELL":
                all_strata = 1
                elig_strata = 0 if inapp == planned_n else 1
                obs_strata = 1 if usable > 0 else 0
            else:
                scs = [sc] if gtype == "SCENARIO" else SCENARIOS_ORDER
                brs = [br] if gtype == "BROWSER" else BROWSERS_ORDER
                all_strata = len(scs) * len(brs)
                elig_strata = 0
                obs_strata = 0
                for s_i in scs:
                    for b_i in brs:
                        sub = _filter_rows(camp["valid_attempts"], s_i, b_i)
                        sub_in = sum(1 for tr in sub if _get_b3_metric_value("cad_ms", "HAPPY_EYEBALLS_CAD", c_label, camp, tr, None)[1] in N11_STRUCTURAL_INAPPLICABLE_REASONS)
                        sub_us = sum(1 for tr in sub if _get_b3_metric_value("cad_ms", "HAPPY_EYEBALLS_CAD", c_label, camp, tr, None)[0] is not None)
                        if sub_in < len(sub):
                            elig_strata += 1
                        if sub_us > 0:
                            obs_strata += 1
            rows_out.append({
                "schema_version": B3_DIST_SCHEMA,
                "campaign": c_label,
                "group_type": gtype,
                "scenario_id": sc,
                "browser": br,
                "planned_valid_trials": planned_n,
                "structurally_applicable_trials": planned_n - inapp,
                "structurally_inapplicable_trials": inapp,
                "unexpectedly_missing_trials": unexp,
                "usable_cad_measurements": usable,
                "all_planned_strata": all_strata,
                "contractually_eligible_strata": elig_strata,
                "observed_applicable_strata": obs_strata,
                "missing_required_strata": max(0, elig_strata - obs_strata),
                "stratum_eligibility_status": "STRATUM_STRUCTURALLY_INAPPLICABLE" if elig_strata == 0 else ("COMPLETE_ELIGIBLE_STRATA" if obs_strata == elig_strata else "PARTIAL_ELIGIBLE_STRATA"),
            })
    return rows_out


def _generate_b3_figures(
    output_dir: Path,
    ecdf_rows: List[Dict[str, Any]],
    dist_rows: List[Dict[str, Any]],
    tail_rows: List[Dict[str, Any]],
    obs_win_rows: List[Dict[str, Any]],
) -> Dict[str, Any]:
    fig_dir = output_dir / "figures_b3"
    fig_dir.mkdir(parents=True, exist_ok=True)
    figs_meta: List[Dict[str, Any]] = []

    def _svg_step_ecdf(series_list: List[Tuple[str, str, List[Tuple[float, float]]]], title: str, x_label: str, out_svg: Path) -> None:
        W, H = 820, 440
        pad_l, pad_r, pad_t, pad_b = 75, 30, 55, 65
        pw, ph = W - pad_l - pad_r, H - pad_t - pad_b
        all_x = [x for _, _, pts in series_list for x, _ in pts]
        xmin = min(all_x) if all_x else 0.0
        xmax = max(all_x) if all_x else 1.0
        if xmax <= xmin:
            xmax = xmin + 1.0

        def sx(v: float) -> float:
            return pad_l + (v - xmin) / (xmax - xmin) * pw

        def sy(v: float) -> float:
            return pad_t + (1.0 - v) * ph

        parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" style="background:#ffffff;font-family:Arial,sans-serif">',
            f'<text x="{W/2}" y="28" text-anchor="middle" font-size="15" font-weight="bold" fill="#111">{title}</text>',
            f'<rect x="{pad_l}" y="{pad_t}" width="{pw}" height="{ph}" fill="none" stroke="#333" stroke-width="1"/>',
        ]
        for ytick in (0.0, 0.25, 0.5, 0.75, 1.0):
            yy = sy(ytick)
            parts.append(f'<line x1="{pad_l}" y1="{yy:.2f}" x2="{pad_l+pw}" y2="{yy:.2f}" stroke="#e5e7eb" stroke-width="1"/>')
            parts.append(f'<text x="{pad_l-8}" y="{yy+4:.2f}" text-anchor="end" font-size="11" fill="#333">{ytick:.2f}</text>')
        for i in range(6):
            xv = xmin + (xmax - xmin) * i / 5.0
            xx = sx(xv)
            parts.append(f'<line x1="{xx:.2f}" y1="{pad_t}" x2="{xx:.2f}" y2="{pad_t+ph}" stroke="#e5e7eb" stroke-width="1"/>')
            parts.append(f'<text x="{xx:.2f}" y="{pad_t+ph+18}" text-anchor="middle" font-size="11" fill="#333">{xv:.1f}</text>')
        parts.append(f'<text x="{pad_l+pw/2}" y="{H-16}" text-anchor="middle" font-size="12" fill="#111">{x_label}</text>')
        parts.append(f'<text x="20" y="{pad_t+ph/2}" text-anchor="middle" font-size="12" fill="#111" transform="rotate(-90 20 {pad_t+ph/2})">Empirical Cumulative Probability</text>')

        for idx, (label, color, pts) in enumerate(series_list):
            if not pts:
                continue
            d_cmds = [f"M {sx(pts[0][0]):.2f} {sy(0.0):.2f}", f"L {sx(pts[0][0]):.2f} {sy(pts[0][1]):.2f}"]
            for k in range(1, len(pts)):
                d_cmds.append(f"L {sx(pts[k][0]):.2f} {sy(pts[k-1][1]):.2f}")
                d_cmds.append(f"L {sx(pts[k][0]):.2f} {sy(pts[k][1]):.2f}")
            parts.append(f'<path d="{" ".join(d_cmds)}" fill="none" stroke="{color}" stroke-width="2.2"/>')
            ly = pad_t + 16 + idx * 18
            parts.append(f'<line x1="{pad_l+pw-240}" y1="{ly}" x2="{pad_l+pw-220}" y2="{ly}" stroke="{color}" stroke-width="2.5"/>')
            parts.append(f'<text x="{pad_l+pw-214}" y="{ly+4}" font-size="11" fill="#111">{label}</text>')

        parts.append("</svg>")
        out_svg.write_text("\n".join(parts) + "\n", encoding="utf-8")

    def _get_pts(camp: str, m_id: str, gtype: str, sc: str, br: str) -> Tuple[List[Tuple[float, float]], int]:
        rows = [
            r for r in ecdf_rows
            if r["campaign"] == camp and r["metric_id"] == m_id and r["group_type"] == gtype and r["scenario_id"] == sc and r["browser"] == br
        ]
        n = rows[0]["usable_n"] if rows else 0
        return [(float(r["x_ms"]), float(r["ecdf_y"])) for r in rows], n

    # Fig 1: S4 Chrome & Firefox CAD ECDF
    f1_series = []
    for camp, col_c, col_f in (("historical", "#1f77b4", "#2ca02c"), ("partner", "#d62728", "#ff7f0e")):
        pts_c, nc = _get_pts(camp, "cad_ms", "CELL", "S4", "google-chrome")
        pts_f, nf = _get_pts(camp, "cad_ms", "CELL", "S4", "firefox")
        f1_series.append((f"{camp} Chrome (n={nc})", col_c, pts_c))
        f1_series.append((f"{camp} Firefox (n={nf})", col_f, pts_f))
    p1 = fig_dir / "fig_b3_1_s4_cad_ecdf.svg"
    _svg_step_ecdf(f1_series, "S4 CAD Empirical CDFs by Browser and Campaign (No Smoothing)", "CAD (ms)", p1)

    # Fig 2: S5 t_connect_ms ECDF (browser-specific + pooled mixture)
    f2_series = []
    for camp, col_c, col_f, col_p in (("historical", "#1f77b4", "#2ca02c", "#111827"), ("partner", "#d62728", "#ff7f0e", "#6b7280")):
        pts_c, nc = _get_pts(camp, "t_connect_ms", "CELL", "S5", "google-chrome")
        pts_f, nf = _get_pts(camp, "t_connect_ms", "CELL", "S5", "firefox")
        pts_p, np_ = _get_pts(camp, "t_connect_ms", "SCENARIO", "S5", "ALL")
        f2_series.append((f"{camp} Chrome (n={nc})", col_c, pts_c))
        f2_series.append((f"{camp} Firefox (n={nf})", col_f, pts_f))
        f2_series.append((f"{camp} Pooled Mixture (n={np_})", col_p, pts_p))
    p2 = fig_dir / "fig_b3_2_s5_tconnect_ecdf.svg"
    _svg_step_ecdf(f2_series, "S5 T_connect Empirical CDFs (Browser Cells vs Pooled Mixture)", "t_connect_ms (ms)", p2)

    # Fig 3: S6 N1.1 DNS ECDF (AAAA & query-to-first-byte)
    f3_series = []
    for camp, c1, c2 in (("historical", "#1f77b4", "#2ca02c"), ("partner", "#d62728", "#ff7f0e")):
        pts1, n1 = _get_pts(camp, "dns_aaaa_transaction_latency_ms", "SCENARIO", "S6", "ALL")
        pts2, n2 = _get_pts(camp, "dns_query_to_primary_response_first_byte_ms", "SCENARIO", "S6", "ALL")
        f3_series.append((f"{camp} N1.1 AAAA (n={n1})", c1, pts1))
        f3_series.append((f"{camp} N1.1 Query->1stByte (n={n2})", c2, pts2))
    p3 = fig_dir / "fig_b3_3_s6_n11_dns_ecdf.svg"
    _svg_step_ecdf(f3_series, "S6 N1.1 Transaction-Correlated DNS Empirical CDFs (Pooled Mixture)", "Duration (ms)", p3)

    # Fig 4: Representative Tail Estimate Comparison with explicit UNBOUNDED status
    p4 = fig_dir / "fig_b3_4_tail_uncertainty.svg"
    sel_tail = [
        r for r in tail_rows
        if r["comparison_type"] == "SINGLE_CAMPAIGN"
        and r["metric_id"] == "cad_ms"
        and r["scenario_id"] == "S4"
        and r["group_type"] == "CELL"
        and r["quantile_name"] in ("p50", "p95")
    ]
    W, H = 820, 400
    pad_l, pad_r, pad_t, pad_b = 180, 40, 55, 50
    pw, ph = W - pad_l - pad_r, H - pad_t - pad_b
    max_v = max([r["point_estimate"] or 0.0 for r in sel_tail] + [r["order_stat_ci_high"] or 0.0 for r in sel_tail] + [1.0])
    svg4 = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" style="background:#ffffff;font-family:Arial,sans-serif">',
        f'<text x="{W/2}" y="28" text-anchor="middle" font-size="14" font-weight="bold" fill="#111">S4 CAD Tail Estimates (p50, p95) &amp; Order-Statistic CI Status</text>',
        f'<rect x="{pad_l}" y="{pad_t}" width="{pw}" height="{ph}" fill="none" stroke="#333" stroke-width="1"/>',
    ]
    for idx, r in enumerate(sel_tail):
        yy = pad_t + (idx + 0.5) * (ph / max(1, len(sel_tail)))
        lbl = f"{r['campaign']} {r['browser']} {r['quantile_name']} (n={r['usable_n']})"
        svg4.append(f'<text x="{pad_l-8}" y="{yy+4:.1f}" text-anchor="end" font-size="11" fill="#111">{lbl}</text>')
        pt = r["point_estimate"]
        if pt is not None:
            px = pad_l + (pt / max_v) * (pw * 0.75)
            svg4.append(f'<circle cx="{px:.1f}" cy="{yy:.1f}" r="4.5" fill="#1f77b4"/>')
            lo, hi = r["order_stat_ci_low"], r["order_stat_ci_high"]
            if lo is not None and hi is not None:
                lx = pad_l + (lo / max_v) * (pw * 0.75)
                hx = pad_l + (hi / max_v) * (pw * 0.75)
                svg4.append(f'<line x1="{lx:.1f}" y1="{yy:.1f}" x2="{hx:.1f}" y2="{yy:.1f}" stroke="#1f77b4" stroke-width="2"/>')
                svg4.append(f'<text x="{hx+8:.1f}" y="{yy+4:.1f}" font-size="10" fill="#333">{pt:.1f} [{lo:.1f}, {hi:.1f}]</text>')
            else:
                svg4.append(f'<text x="{px+10:.1f}" y="{yy+4:.1f}" font-size="10" fill="#b91c1c">{pt:.1f} ms ({r["order_stat_ci_status"]})</text>')
    svg4.append("</svg>")
    p4.write_text("\n".join(svg4) + "\n", encoding="utf-8")

    # Fig 5: S4 & S5 Observation-Window Sensitivity
    p5 = fig_dir / "fig_b3_5_obs_window_sensitivity.svg"
    s45_obs = [r for r in obs_win_rows if r["scenario_id"] in ("S4", "S5") and r["browser"] == "ALL"]
    obs_series = []
    for sc, camp, col in (("S4", "historical", "#1f77b4"), ("S4", "partner", "#d62728"), ("S5", "historical", "#2ca02c"), ("S5", "partner", "#ff7f0e")):
        pts = [
            (float(r["horizon_ms"]), float(r["verified_handshake_within_horizon_pct"] or 0.0) / 100.0)
            for r in s45_obs if r["scenario_id"] == sc and r["campaign"] == camp
        ]
        obs_series.append((f"{sc} {camp} Verified HS", col, pts))
    _svg_step_ecdf(obs_series, "S4 &amp; S5 Observation-Window Sensitivity (Verified Handshake Rate vs Horizon)", "Stream-Relative Horizon H (ms)", p5)

    for svg_p in (p1, p2, p3, p4, p5):
        png_p = svg_p.with_suffix(".png")
        try:
            subprocess.run(
                ["google-chrome", "--headless", "--disable-gpu", "--no-sandbox", f"--screenshot={png_p}", "--window-size=900,520", str(svg_p)],
                check=False,
                capture_output=True,
                timeout=15,
            )
        except Exception:
            pass
        figs_meta.append({
            "svg_file": f"figures_b3/{svg_p.name}",
            "png_file": f"figures_b3/{png_p.name}" if png_p.exists() else None,
            "svg_sha256": _sha256_file(svg_p),
        })

    prov_p = output_dir / "b3_figure_provenance.json"
    prov_p.write_text(json.dumps({"schema_version": B3_DIST_SCHEMA, "figures": figs_meta}, indent=2) + "\n", encoding="utf-8")
    return {"provenance_path": prov_p, "figures": figs_meta}


def run_analysis(
    historical_raw_dir: Path,
    historical_derived_dir: Path,
    partner_raw_dir: Path,
    partner_derived_dir: Path,
    scenarios_yaml: Path,
    output_dir: Path,
    n_boot: int = 2000,
    seed: int = 20261203,
    generate_figures: bool = True,
    n11_dir: Optional[Path] = None,
    n12c_dir: Optional[Path] = None,
    distributional_analysis: bool = False,
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    scenarios_meta = _parse_scenarios_yaml(scenarios_yaml)
    hist = _prepare_campaign_records(historical_derived_dir, historical_raw_dir, "historical")
    part = _prepare_campaign_records(partner_derived_dir, partner_raw_dir, "partner")

    n11_data = _load_n11_evidence(n11_dir, hist, part) if n11_dir is not None else None
    n12c_data = _load_n12c_evidence(n12c_dir, hist, part) if n12c_dir is not None else None
    evidence_aware = (n11_data is not None) or (n12c_data is not None)
    if n11_data is not None and n12c_data is not None:
        analysis_mode = "EVIDENCE_AWARE"
    elif evidence_aware:
        analysis_mode = "PARTIAL_EVIDENCE_AWARE"
    else:
        analysis_mode = "LEGACY_ONLY"

    r1_rows = _compute_r1_outcomes(hist, part)
    r2_rows = _compute_r2_timing_summary(hist, part)
    r3_bin_rows = _compute_r3_binary(hist, part, evidence_aware=evidence_aware)
    r3_cont_rows = _compute_r3_continuous(hist, part, n_boot=n_boot, seed=seed, evidence_aware=evidence_aware)
    s5_trial_rows, s5_stream_rows = _compute_s5_dedicated(hist, part, n_boot=n_boot, seed=seed)
    s5_causal_rows = _compute_s5_causal_mechanisms(hist, part)
    trial_level_rows = _build_trial_level_table(hist, part)

    ledger_reconciliation = {
        "historical_max_diff_ms": hist["max_ledger_diff_ms"],
        "partner_max_diff_ms": part["max_ledger_diff_ms"],
        "max_diff_across_all_560_trials_ms": max(hist["max_ledger_diff_ms"], part["max_ledger_diff_ms"]),
    }

    provenance_bundle = _collect_research_provenance(scenarios_yaml, hist, part, seed, n_boot)
    provenance_bundle["analysis_mode"] = analysis_mode
    provenance_bundle["evidence_contracts"] = {
        "n11_dns_schema": N11_SCHEMA if n11_data is not None else None,
        "n12c_stream_schema": N12C_SCHEMA if n12c_data is not None else None,
    }

    upstream_details = {
        "t_connect_ms": ("Primary winning flow TCP SYN", "Primary winning flow final ACK", "Requires hs_completed=True and t_final_ack", "PCAP libpcap epoch", "tshark tcp.stream correlation", "Null if incomplete/reset; never coerced to 0", "Identical e9a2115 rederived/1.1.0 dissect_pcap formula"),
        "t_setup_total_ms": ("Earliest TCP SYN across any family", "Primary winning flow final ACK", "Requires hs_completed=True and t_final_ack", "PCAP libpcap epoch", "Trial-wide SYN + primary stream ACK", "Null if incomplete/reset; never coerced to 0", "Identical e9a2115 rederived/1.1.0 dissect_pcap formula"),
        "syn_to_synack_ms": ("Primary winning flow TCP SYN", "Primary winning flow TCP SYN/ACK", "RTT proxy; does NOT require final ACK", "PCAP libpcap epoch", "tshark tcp.stream correlation", "Null if no SYN/SYNACK", "Identical e9a2115 rederived/1.1.0 dissect_pcap formula"),
        "cad_ms": ("First SYN of initial address family", "First SYN of fallback address family", "Requires both IPv6 and IPv4 SYNs", "PCAP libpcap epoch", "Family-level first SYN timestamps", "Structurally inapplicable (null) for single-family trials; never coerced to 0", "Identical e9a2115 rederived/1.1.0 definition"),
        "dns_a_latency_ms": ("Earliest PCAP DNS_QUERY(A)", "Earliest PCAP DNS_RESPONSE(A)", "All VALID_LIVE trials with A query/response", "PCAP libpcap epoch", "trial_timeline.csv Q/R matching", "Null if missing", "Common offline extraction from e9a2115 trial_timeline.csv (hist 1.0.0 lacked dns_metrics)"),
        "dns_aaaa_latency_ms": ("Earliest PCAP DNS_QUERY(AAAA)", "Earliest PCAP DNS_RESPONSE(AAAA)", "All VALID_LIVE trials with AAAA query/response", "PCAP libpcap epoch", "trial_timeline.csv Q/R matching", "Null if missing", "Common offline extraction from e9a2115 trial_timeline.csv"),
        "dns_resolution_window_ms": ("Earliest PCAP DNS_QUERY(A/AAAA)", "Latest PCAP DNS_RESPONSE(A/AAAA)", "All VALID_LIVE trials", "PCAP libpcap epoch", "trial_timeline.csv Q/R span", "Null if missing", "Common offline extraction from e9a2115 trial_timeline.csv"),
        "dns_query_to_first_payload_ms": ("Earliest PCAP DNS_QUERY(A/AAAA)", "Earliest PCAP TCP_FIRST_PAYLOAD", "All VALID_LIVE trials (distinct from HTTP response payload and browser TTFB)", "PCAP libpcap epoch", "trial_timeline.csv PCAP events", "Null if missing", "Common offline extraction from e9a2115 trial_timeline.csv"),
        "dns_resp_to_first_payload_ms": ("Latest PCAP DNS_RESPONSE(A/AAAA)", "Earliest PCAP TCP_FIRST_PAYLOAD", "All VALID_LIVE trials (distinct from HTTP response payload and browser TTFB)", "PCAP libpcap epoch", "trial_timeline.csv PCAP events", "Null if missing", "Common offline extraction from e9a2115 trial_timeline.csv"),
        "primary_tcp_handshake_ms": ("Primary row syn_time", "Primary row final_ack_time", "is_primary=True in connection_attempts.csv", "PCAP libpcap epoch", "Per-stream ledger", "Null if no final ACK", "Identical e9a2115 connection_attempts.csv extraction"),
        "browser_harness_duration_ms": ("HARNESS BROWSER_LAUNCH", "HARNESS BROWSER_EXIT", "All VALID_LIVE trials", "Host wall-clock UTC epoch", "Harness lifecycle timestamps", "Null if missing", "Identical harness markers; sensitive to host/process scheduling"),
    }

    metric_report = []
    for m in METRIC_CATALOG:
        se, ee, pfe, sc_clk, pc, mvs, hvp = upstream_details[m[0]]
        metric_report.append({
            "metric_id": m[0],
            "source": m[1],
            "units": m[2],
            "definition": m[3],
            "comparability_status": m[4],
            "comparability_note": m[5],
            "start_event": se,
            "end_event": ee,
            "primary_flow_eligibility": pfe,
            "source_clock": sc_clk,
            "packet_correlation": pc,
            "missing_value_semantics": mvs,
            "historical_vs_partner_extraction": hvp,
        })

    artifacts: Dict[str, Path] = {}
    for fname, rows in [
        ("r1_outcome_comparison.csv", r1_rows),
        ("r2_timing_summary.csv", r2_rows),
        ("r3_binary_statistical_comparison.csv", r3_bin_rows),
        ("r3_timing_statistical_comparison.csv", r3_cont_rows),
        ("s5_trial_level_comparison.csv", s5_trial_rows),
        ("s5_stream_level_comparison.csv", s5_stream_rows),
        ("s5_causal_mechanisms.csv", s5_causal_rows),
        ("trial_level_comparative_metrics.csv", trial_level_rows),
    ]:
        p = output_dir / fname
        _write_csv(p, rows)
        artifacts[fname] = p

    p_inv = output_dir / "dataset_inventory_provenance.json"
    p_inv.write_text(json.dumps(provenance_bundle, indent=2) + "\n", encoding="utf-8")
    artifacts["dataset_inventory_provenance.json"] = p_inv

    p_mcomp = output_dir / "metric_comparability_report.json"
    p_mcomp.write_text(json.dumps(metric_report, indent=2) + "\n", encoding="utf-8")
    artifacts["metric_comparability_report.json"] = p_mcomp

    full_json = {
        "provenance": provenance_bundle,
        "scenarios": scenarios_meta,
        "metric_comparability": metric_report,
        "r1_outcomes": r1_rows,
        "r3_binary": r3_bin_rows,
        "r3_continuous": r3_cont_rows,
        "s5_trial_level": s5_trial_rows,
        "s5_stream_level": s5_stream_rows,
        "s5_causal_mechanisms": s5_causal_rows,
    }
    p_all = output_dir / "comparative_analysis_results.json"
    p_all.write_text(json.dumps(full_json, indent=2) + "\n", encoding="utf-8")
    artifacts["comparative_analysis_results.json"] = p_all

    if evidence_aware:
        n11_sum_rows = _compute_n11_dns_summary(n11_data, hist, part) if n11_data is not None else []
        n11_comp_rows = _compute_n11_dns_comparison(n11_data, hist, part, n_boot=n_boot, seed=seed) if n11_data is not None else []
        n12c_str_rows, n12c_win_rows, n12c_s5_rows = (
            _compute_n12c_summaries(n12c_data, hist, part, n_boot=n_boot, seed=seed)
            if n12c_data is not None else ([], [], [])
        )
        for fname, rows in [
            ("n11_dns_summary.csv", n11_sum_rows),
            ("n11_dns_statistical_comparison.csv", n11_comp_rows),
            ("n12c_stream_evidence_summary.csv", n12c_str_rows),
            ("n12c_observation_window_summary.csv", n12c_win_rows),
            ("n12c_s5_stream_comparison.csv", n12c_s5_rows),
        ]:
            if rows:
                p_ea = output_dir / fname
                _write_csv(p_ea, rows)
                artifacts[fname] = p_ea

        ea_json = {
            "schema_version": "ps028-comparative-evidence-aware-v2",
            "analysis_mode": analysis_mode,
            "evidence_contracts": provenance_bundle["evidence_contracts"],
            "statistical_methodology": {
                "observational_unit_trial": "trial",
                "observational_unit_stream": "whole_trial_cluster_bootstrap",
                "pairing_status": "unpaired_campaigns",
                "pooled_inference_policy": "unstratified_pooled_mwu_suppressed_stratified_bootstrap_retained",
                "multiple_comparison_policy": "bh_fdr_per_metric_14_cells_no_studywide_fdr",
                "bh_fdr_dependence_note": "BH-FDR controls expected false discovery proportion within each 14-cell family under independence or PRDS; does not establish study-wide FDR across all metrics.",
                "mann_whitney_interpretation": "Rank-based distributional comparison; not a direct test of median equality or general proof of stochastic dominance.",
                "tcp_termination_interpretation": "DIRECTIONAL_RST_OR_FIN_OBSERVED denotes streams without verified handshake completion that have directional RST or FIN packet evidence; it does not establish confirmed TCP failure, browser abandonment, or definitive timeout cause.",
                "bootstrap_iterations": n_boot,
                "bootstrap_seed": seed,
            },
            "n13_socket_reference_boundary": {
                "pooled_with_browser_campaigns": False,
                "note": "N1.3-B S5 socket-probe experiment is preserved separately and never pooled into browser campaign statistics.",
            },
            "r1_outcomes": r1_rows,
            "r3_binary": r3_bin_rows,
            "r3_continuous": r3_cont_rows,
            "n11_dns_summary": n11_sum_rows,
            "n11_dns_comparison": n11_comp_rows,
            "n12c_stream_summary": n12c_str_rows,
            "n12c_observation_windows": n12c_win_rows,
            "n12c_s5_stream_comparison": n12c_s5_rows,
            "s5_trial_level": s5_trial_rows,
            "s5_stream_level": s5_stream_rows,
        }
        p_ea_json = output_dir / "evidence_aware_comparative_results.json"
        p_ea_json.write_text(json.dumps(ea_json, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        artifacts["evidence_aware_comparative_results.json"] = p_ea_json

    # S4 CAD summary for R-C1 & F4 S5 dynamic wording
    s4_cad = next((r for r in r3_cont_rows if r["metric_id"] == "cad_ms" and r["scenario_id"] == "S4" and r["group_type"] == "SCENARIO"), None)
    s4_ff_cad = next((r for r in r3_cont_rows if r["metric_id"] == "cad_ms" and r["scenario_id"] == "S4" and r["browser"] == "firefox"), None)
    overall_r1 = next(r for r in r1_rows if r["group_type"] == "OVERALL")
    s5_all_t = next(r for r in s5_trial_rows if r["browser"] == "ALL")
    harness_all = next((r for r in r3_cont_rows if r["metric_id"] == "browser_harness_duration_ms" and r["group_type"] == "OVERALL"), None)
    ident_cells = sum(1 for r in r1_rows if r["group_type"] == "CELL" and float(r["diff_fallback_ipv4_pp"]) == 0.0)
    h_ret_s5 = sum(int(r["trial_count"]) for r in s5_causal_rows if r["campaign"] == "historical" and r["has_ipv6_syn_retransmission"])
    p_ret_s5 = sum(int(r["trial_count"]) for r in s5_causal_rows if r["campaign"] == "partner" and r["has_ipv6_syn_retransmission"])

    md_lines = [
        "# PS-028 Independent Replication Scientific Findings and Limitations",
        "",
        f"> **Research code provenance**: {provenance_bundle['research_code_provenance']} (`commit={provenance_bundle['research_git_commit']}`, `branch={provenance_bundle['research_git_branch']}`, `dirty={provenance_bundle['research_git_dirty']}`)",
        "",
        "## 1. Dataset & Provenance Summary",
        f"- Historical (`{hist['manifest_info']['campaign_id']}`, schema `{hist['manifest_info']['schema_version']}`): {hist['manifest_info']['valid_trials']} VALID_LIVE trials, {hist['manifest_info']['incomplete_attempts_count']} incomplete attempts preserved separately.",
        f"- Partner (`{part['manifest_info']['campaign_id']}`, schema `{part['manifest_info']['schema_version']}`): {part['manifest_info']['valid_trials']} VALID_LIVE trials, {part['manifest_info']['incomplete_attempts_count']} incomplete attempts.",
        f"- Recorded browser versions: {', '.join(sorted(hist['manifest_info']['browser_versions'].keys()))} (executable binary hashes not recorded in schema `1.0.0`).",
        f"- Host provenance: {provenance_bundle['host_provenance_audit']['historical_host_evidence']}",
        "",
        "## 2. R1 Outcome & R2/R3 Timing Findings",
        f"- Overall fallback: Historical {overall_r1['hist_fallback_ipv4_count']}/{overall_r1['hist_valid_trials']} ({overall_r1['hist_fallback_ipv4_pct']}%) vs Partner {overall_r1['part_fallback_ipv4_count']}/{overall_r1['part_valid_trials']} ({overall_r1['part_fallback_ipv4_pct']}%) (diff={overall_r1['diff_fallback_ipv4_pp']} pp; {ident_cells}/14 cells identical).",
        f"- **S4 CAD**: {s4_cad['hist_median']} ms (historical, n={s4_cad['hist_n']}) vs {s4_cad['part_median']} ms (partner, n={s4_cad['part_n']}), median diff = {s4_cad['median_diff_part_minus_hist']} ms (stratified boot 95% CI [{s4_cad['median_diff_boot95_low']}, {s4_cad['median_diff_boot95_high']}] ms)." if s4_cad else "- See `r3_timing_statistical_comparison.csv`.",
        f"- **S4 Firefox CAD**: {s4_ff_cad['hist_median']} ms (n={s4_ff_cad['hist_n']}) vs {s4_ff_cad['part_median']} ms (n={s4_ff_cad['part_n']}), diff={s4_ff_cad['median_diff_part_minus_hist']} ms, unadjusted p={s4_ff_cad['mann_whitney_p']}, BH q={s4_ff_cad['bh_fdr_q_within_cells']}." if s4_ff_cad else "",
        f"- `browser_harness_duration_ms`: {harness_all['hist_median']} vs {harness_all['part_median']} ms (Mann-Whitney p={harness_all['mann_whitney_p']}, log10(p)={harness_all['mann_whitney_log10_p']}), reflecting process lifecycle overhead outside network handshakes." if harness_all else "",
        "",
        "## 3. Dedicated S5 Findings (F4)",
        f"- Pooled S5 fallback: {s5_all_t['hist_fallback_ipv4']}/{s5_all_t['hist_trials']} ({s5_all_t['hist_fallback_pct']}%) vs {s5_all_t['part_fallback_ipv4']}/{s5_all_t['part_trials']} ({s5_all_t['part_fallback_pct']}%) (diff={s5_all_t['diff_fallback_pp']} pp, 95% Newcombe CI [{s5_all_t['newcombe_95_low_pp']}, {s5_all_t['newcombe_95_high_pp']}], Fisher p={s5_all_t['fisher_exact_p']}).",
        f"- Recorded SYN retransmission evidence ({h_ret_s5}/{s5_all_t['hist_trials']} historical, {p_ret_s5}/{s5_all_t['part_trials']} partner) does not support retransmission recovery as the dominant observed explanation for low S5 fallback rates. Multiple distinct IPv6 connection opportunities are consistent with the observed direct IPv6 outcomes, but individual dropped-packet attribution and causal contribution remain unresolved.",
        "",
        "## 4. Statistical Design & Limitations",
        "- Exploratory comparative analysis across 14 cells; non-significance is NOT proof of equivalence.",
        "- Missing/inapplicable CAD is never coerced to zero.",
    ]
    p_md = output_dir / "scientific_findings_and_limitations.md"
    p_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    artifacts["scientific_findings_and_limitations.md"] = p_md

    p_r5 = output_dir / "HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md"
    write_r5_research_report(
        out_path=p_r5,
        provenance=provenance_bundle,
        scenarios_meta=scenarios_meta,
        r1_rows=r1_rows,
        r2_rows=r2_rows,
        r3_bin_rows=r3_bin_rows,
        r3_cont_rows=r3_cont_rows,
        s5_trial_rows=s5_trial_rows,
        s5_stream_rows=s5_stream_rows,
        s5_causal_rows=s5_causal_rows,
        ledger_reconciliation=ledger_reconciliation,
        metric_report=metric_report,
    )
    artifacts["HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md"] = p_r5

    p_valref = output_dir / "statistical_reference_validation.md"
    p_valref.write_text(
        "# Statistical Implementation & Numerical Stability Validation\n\n"
        "- Pure Python 3.12 stdlib implementation (`research/stats_utils.py`); `scipy`/`numpy` are not installed in this offline environment.\n"
        "- **Mann-Whitney U**: Two-sided continuity-corrected normal approximation with tie correction; uses `math.erfc` for `|z| <= 25` and log-space Mill's ratio for `|z| > 25` to prevent cancellation/underflow.\n"
        "- **Estimand separation**: Sample median difference (`median(Y) - median(X)`) is reported separately from Hodges-Lehmann location shift (`median(y_j - x_i)`).\n"
        "- **Binomial & proportion diffs**: Wilson score 95% CI, Newcombe-Wilson 95% diff CI, exact two-sided Fisher test via `math.lgamma`, and BH-FDR across the 14 scenario x browser cells.\n"
        "- **Resampling**: Fixed-seed (`seed=20261203`, `B=2000`) stratified bootstrap preserving the 14 scenario x browser strata for pooled metrics, and whole-trial cluster bootstrap for S5 stream composition.\n",
        encoding="utf-8",
    )
    artifacts["statistical_reference_validation.md"] = p_valref

    p_exec = output_dir / "RESEARCH_EXECUTION.md"
    p_exec.write_text(
        "# PS-028 R1-R4 Deterministic Execution Instructions\n\n"
        "- **Runtime dependencies**: Python 3.12 (stdlib only) + `google-chrome` (headless SVG->PNG rasterization only).\n"
        "- **Unit tests**: `python3 -m unittest research.test_replication_analysis -v`\n"
        "- **Pipeline**: `python3 -B research/analyze_replication.py --historical-raw-dir <hist_raw> --historical-derived-dir <hist_derived> --partner-raw-dir <part_raw> --partner-derived-dir <part_derived> --output-dir <out_dir> --bootstrap-iters 2000 --seed 20261203`\n",
        encoding="utf-8",
    )
    artifacts["RESEARCH_EXECUTION.md"] = p_exec

    if generate_figures:
        fig_res = generate_all_figures(
            r1_rows=r1_rows,
            r2_rows=r2_rows,
            r3_bin=r3_bin_rows,
            s5_trial=s5_trial_rows,
            s5_stream=s5_stream_rows,
            hist_trials=hist["valid_attempts"],
            part_trials=part["valid_attempts"],
            output_dir=output_dir,
            input_hashes={
                "historical_manifest_sha256": hist["manifest_info"]["manifest_sha256"],
                "partner_manifest_sha256": part["manifest_info"]["manifest_sha256"],
                "historical_attempts_sha256": hist["file_hashes"]["attempts.csv"],
                "partner_attempts_sha256": part["file_hashes"]["attempts.csv"],
            },
        )
        artifacts["figure_captions.md"] = fig_res["captions_path"]
        artifacts["figure_provenance.json"] = fig_res["provenance_path"]
        for fmeta in fig_res["figures"]:
            artifacts[fmeta["svg_file"]] = output_dir / fmeta["svg_file"]
            artifacts[fmeta["png_file"]] = output_dir / fmeta["png_file"]

    if distributional_analysis:
        b3_methodology = _build_b3_methodology(n_boot=n_boot, seed=seed)
        p_b3_meth = output_dir / "methodology.json"
        p_b3_meth.write_text(json.dumps(b3_methodology, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        artifacts["methodology.json"] = p_b3_meth

        ecdf_rows, dist_rows, tail_rows = _compute_b3_ecdf_and_distributions(
            hist=hist,
            part=part,
            n11_data=n11_data,
            n_boot=n_boot,
            seed=seed,
        )
        obs_win_rows = (
            _compute_b3_observation_window_sensitivity(n12c_data=n12c_data, hist=hist, part=part)
            if n12c_data is not None else []
        )
        miss_rows = _compute_b3_missingness_sensitivity(
            hist=hist,
            part=part,
            n11_data=n11_data,
            n12c_data=n12c_data,
            dist_rows=dist_rows,
        )

        cad_app_rows = _compute_b3_cad_applicability(hist=hist, part=part)

        for fname, rows in [
            ("ecdf_points.csv", ecdf_rows),
            ("distribution_summary.csv", dist_rows),
            ("tail_uncertainty.csv", tail_rows),
            ("observation_window_sensitivity.csv", obs_win_rows),
            ("missingness_sensitivity.csv", miss_rows),
            ("cad_applicability.csv", cad_app_rows),
        ]:
            if rows:
                p_b3 = output_dir / fname
                _write_csv(p_b3, rows)
                artifacts[fname] = p_b3

        b3_json = {
            "schema_version": B3_RESULTS_SCHEMA,
            "analysis_mode": analysis_mode,
            "methodology_schema": B3_METHODOLOGY_SCHEMA,
            "provenance": {
                "research_git_commit": provenance_bundle["research_git_commit"],
                "research_git_branch": provenance_bundle["research_git_branch"],
                "historical_manifest_sha256": hist["manifest_info"]["manifest_sha256"],
                "partner_manifest_sha256": part["manifest_info"]["manifest_sha256"],
                "bootstrap_iterations": n_boot,
                "bootstrap_seed": seed,
            },
            "n13_socket_reference_boundary": b3_methodology["observational_units"]["n13_socket_probe_separation"],
            "cad_applicability": cad_app_rows,
            "distribution_summary": dist_rows,
            "tail_uncertainty": tail_rows,
            "observation_window_sensitivity": obs_win_rows,
            "missingness_sensitivity": miss_rows,
        }
        p_b3_json = output_dir / "distributional_research_results.json"
        p_b3_json.write_text(json.dumps(b3_json, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        artifacts["distributional_research_results.json"] = p_b3_json

        if generate_figures:
            b3_fig_res = _generate_b3_figures(
                output_dir=output_dir,
                ecdf_rows=ecdf_rows,
                dist_rows=dist_rows,
                tail_rows=tail_rows,
                obs_win_rows=obs_win_rows,
            )
            artifacts["b3_figure_provenance.json"] = b3_fig_res["provenance_path"]
            for fm in b3_fig_res["figures"]:
                artifacts[fm["svg_file"]] = output_dir / fm["svg_file"]
                if fm["png_file"]:
                    artifacts[fm["png_file"]] = output_dir / fm["png_file"]

    sum_lines = [f"{_sha256_file(p)}  {name}" for name, p in sorted(artifacts.items())]
    p_sums = output_dir / "SHA256SUMS"
    p_sums.write_text("\n".join(sum_lines) + "\n", encoding="utf-8")
    artifacts["SHA256SUMS"] = p_sums
    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser(description="PS-028 R1-R4 Comparative Scientific Analysis Pipeline")
    parser.add_argument("--historical-raw-dir", type=Path, required=True)
    parser.add_argument("--historical-derived-dir", type=Path, required=True)
    parser.add_argument("--partner-raw-dir", type=Path, required=True)
    parser.add_argument("--partner-derived-dir", type=Path, required=True)
    parser.add_argument("--scenarios-yaml", type=Path, default=REPO_ROOT / "lab" / "scenarios.yaml")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bootstrap-iters", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--skip-figures", action="store_true")
    parser.add_argument("--n11-dir", type=Path, default=None)
    parser.add_argument("--n12c-dir", type=Path, default=None)
    parser.add_argument("--distributional", action="store_true")
    args = parser.parse_args()

    artifacts = run_analysis(
        historical_raw_dir=args.historical_raw_dir,
        historical_derived_dir=args.historical_derived_dir,
        partner_raw_dir=args.partner_raw_dir,
        partner_derived_dir=args.partner_derived_dir,
        scenarios_yaml=args.scenarios_yaml,
        output_dir=args.output_dir,
        n_boot=args.bootstrap_iters,
        seed=args.seed,
        generate_figures=not args.skip_figures,
        n11_dir=args.n11_dir,
        n12c_dir=args.n12c_dir,
        distributional_analysis=args.distributional,
    )
    print(f"[OK] Generated {len(artifacts)} research artifacts in {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
