"""Offline retrospective RACOG v0.3 reconstruction across all 560+2 original attempts."""

from __future__ import annotations

import concurrent.futures
import csv
import hashlib
import json
import os
import shutil
import subprocess
import statistics
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from research.racog.compute_racog import compute_companion_metrics, compute_trial_origin_s, evaluate_trial_racog
from research.racog.dns_extractor import TSHARK_DNS_FIELDS, extract_dns_readiness_from_rows
from research.racog.event_reconciliation import load_attempts_ledger, reconcile_trial_with_ledger
from research.racog.reference_policy import (
    CANONICAL_SCENARIOS,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
    build_nominal_handshake_reference,
)
from research.racog.schema import (
    DnsReadinessSummary,
    EligibilityStatus,
    ReferencePolicyConfig,
    TcpEvidenceSummary,
)
from research.racog.sensitivity_analysis import run_sensitivity_on_trials
from research.racog.statistics import (
    POPULATION_RULES,
    apply_per_metric_bh_fdr,
    compare_two_groups_jointly,
    summarize_stratum_racog,
)
from research.racog.tcp_extractor import TSHARK_TCP_FIELDS, extract_tcp_evidence_from_rows
from research.stats_utils import quantile_linear

COMBINED_TSHARK_FIELDS = list(dict.fromkeys(TSHARK_DNS_FIELDS + TSHARK_TCP_FIELDS))


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def dissect_pcap_combined(pcap_path: Path) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Single-pass TShark dissection returning DNS rows and TCP rows."""
    tshark = shutil.which("tshark")
    if not tshark:
        raise RuntimeError("tshark not found in PATH")
    if not pcap_path.is_file() or pcap_path.stat().st_size == 0:
        return [], []

    cmd = [
        tshark,
        "-2",
        "-r",
        str(pcap_path),
        "-o",
        "tcp.relative_sequence_numbers:FALSE",
        "-Y",
        "dns || tcp",
        "-T",
        "fields",
    ]
    for field_name in COMBINED_TSHARK_FIELDS:
        cmd.extend(["-e", field_name])

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"tshark failed on {pcap_path}: {proc.stderr.strip()}")

    dns_rows: List[Dict[str, str]] = []
    tcp_rows: List[Dict[str, str]] = []
    n_fields = len(COMBINED_TSHARK_FIELDS)
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < n_fields:
            parts.extend([""] * (n_fields - len(parts)))
        row = dict(zip(COMBINED_TSHARK_FIELDS, parts[:n_fields]))
        if row.get("dns.qry.name") or row.get("dns.resp.name") or row.get("dns.id"):
            dns_rows.append(row)
        if row.get("tcp.flags") or row.get("tcp.stream"):
            tcp_rows.append(row)
    return dns_rows, tcp_rows


def _process_single_attempt(task: Dict[str, Any]) -> Dict[str, Any]:
    row = task["ledger_row"]
    raw_dir: Path = task["raw_dir"]
    trial_id = row["trial_id"]
    trial_dir = raw_dir / "trials" / trial_id
    pcap_path = trial_dir / "capture.pcap"
    result_json_path = trial_dir / "result.json"

    capture_incomplete = False
    pcap_sha = ""
    target_hostname = f"{trial_id}.he.test"
    capture_loss_detected = False

    if result_json_path.is_file():
        with open(result_json_path, "r", encoding="utf-8") as f:
            rj = json.load(f)
        target_hostname = (rj.get("target_hostname") or rj.get("hostname") or target_hostname).rstrip(".")
        cap_meta = rj.get("capture") or {}
        if cap_meta.get("packets_dropped_by_kernel", 0) not in (0, None) or cap_meta.get("capture_loss"):
            capture_loss_detected = True

    if not pcap_path.is_file() or pcap_path.stat().st_size == 0 or capture_loss_detected:
        capture_incomplete = True
        dns_rows, tcp_rows = [], []
        if pcap_path.is_file():
            pcap_sha = compute_sha256(pcap_path)
    else:
        pcap_sha = compute_sha256(pcap_path)
        dns_rows, tcp_rows = dissect_pcap_combined(pcap_path)
        if not dns_rows and not tcp_rows:
            capture_incomplete = True

    dns_summary = extract_dns_readiness_from_rows(
        rows=dns_rows,
        trial_id=trial_id,
        pcap_sha256=pcap_sha,
        target_hostname=target_hostname,
        expected_ipv4="10.0.2.10",
        expected_ipv6="2001:db8:2::10",
    )
    tcp_summary = extract_tcp_evidence_from_rows(
        rows=tcp_rows,
        target_hostname=target_hostname,
        target_ipv4="10.0.2.10",
        target_ipv6="2001:db8:2::10",
        target_port=80,
    )

    reconcile = reconcile_trial_with_ledger(
        trial_id=trial_id,
        pcap_sha256=pcap_sha,
        tcp_summary=tcp_summary,
        ledger_row=row,
    )

    sc = row["scenario_id"]
    href_nom = build_nominal_handshake_reference(sc)
    spec = CANONICAL_SCENARIOS[sc]

    policies: List[ReferencePolicyConfig] = [
        POLICY_FT_SERVICE_AWARE,
        POLICY_FR_D10_SERVICE_AWARE,
        POLICY_FR_D100_SERVICE_AWARE,
        POLICY_FT_A_AAAA_ONLY,
    ]
    policy_results: Dict[str, Any] = {}
    for pol in policies:
        policy_results[pol.policy_id] = evaluate_trial_racog(
            dns_summary=dns_summary,
            tcp_summary=tcp_summary,
            policy=pol,
            handshake_ref=href_nom,
            capture_incomplete=capture_incomplete,
            expects_explicit_failure_ipv6=spec.expects_explicit_failure_ipv6,
        )

    ft_res = policy_results[POLICY_FT_SERVICE_AWARE.policy_id]
    companion = compute_companion_metrics(
        dns_summary=dns_summary,
        tcp_summary=tcp_summary,
        sim_p_family=ft_res.p_family,
        sim_eligible=(ft_res.racog_p_eligibility == EligibilityStatus.ELIGIBLE),
    )

    return {
        "attempt_id": row["attempt_id"],
        "slot_id": row["slot_id"],
        "slot_index": int(row["slot_index"]),
        "campaign_id": row["campaign_id"],
        "scenario_id": sc,
        "browser": row["browser"],
        "repetition": int(row["repetition"]),
        "attempt_number": int(row["attempt_number"]),
        "trial_id": trial_id,
        "validity_category": row["validity_category"],
        "ledger_classification": row["classification"],
        "pcap_sha256": pcap_sha,
        "target_hostname": target_hostname,
        "capture_incomplete": capture_incomplete,
        "dns_summary": dns_summary,
        "tcp_summary": tcp_summary,
        "reconcile": reconcile,
        "policy_results": policy_results,
        "companion": companion,
    }


def run_retrospective_pipeline(
    historical_raw_dir: Path,
    historical_attempts_csv: Path,
    partner_raw_dir: Path,
    partner_attempts_csv: Path,
    output_dir: Path,
    max_workers: Optional[int] = None,
    bootstrap_iters: int = 2000,
    seed: int = 20261204,
) -> Dict[str, Any]:
    """Runs complete offline RACOG reconstruction across both campaigns."""
    output_dir.mkdir(parents=True, exist_ok=True)
    hist_ledger = load_attempts_ledger(historical_attempts_csv)
    part_ledger = load_attempts_ledger(partner_attempts_csv)

    tasks: List[Dict[str, Any]] = []
    for row in hist_ledger.values():
        tasks.append({"raw_dir": historical_raw_dir, "ledger_row": row})
    for row in part_ledger.values():
        tasks.append({"raw_dir": partner_raw_dir, "ledger_row": row})

    workers = max_workers or min(8, (os.cpu_count() or 4))
    records: List[Dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_process_single_attempt, t) for t in tasks]
        for fut in concurrent.futures.as_completed(futs):
            records.append(fut.result())

    records.sort(key=lambda r: (r["campaign_id"], r["slot_index"], r["attempt_number"], r["trial_id"]))

    # Separate VALID_LIVE trials from excluded incomplete attempts
    valid_records = [r for r in records if r["validity_category"] == "VALID_LIVE"]
    excluded_records = [r for r in records if r["validity_category"] != "VALID_LIVE"]

    # Write racog_trial_metrics.csv (all policy variants as rows per trial-policy or wide + normalized)
    trial_metric_rows: List[Dict[str, Any]] = []
    for r in records:
        comp = r["companion"]
        dns_s: DnsReadinessSummary = r["dns_summary"]
        tcp_s: TcpEvidenceSummary = r["tcp_summary"]
        for pid, res in r["policy_results"].items():
            row_dict = {
                "campaign_id": r["campaign_id"],
                "trial_id": r["trial_id"],
                "attempt_id": r["attempt_id"],
                "slot_id": r["slot_id"],
                "slot_index": r["slot_index"],
                "scenario_id": r["scenario_id"],
                "browser": r["browser"],
                "repetition": r["repetition"],
                "validity_category": r["validity_category"],
                "ledger_classification": r["ledger_classification"],
                "policy_id": pid,
                "estimation_profile": res.profile.value,
                "dns_mode": res.dns_mode.value,
                "racog_p_eligibility": res.racog_p_eligibility.value,
                "racog_p_reason": res.racog_p_reason,
                "racog_o_eligibility": res.racog_o_eligibility.value,
                "racog_o_reason": res.racog_o_reason,
                "delta_i_eligibility": res.delta_i_eligibility.value,
                "delta_f_eligibility": res.delta_f_eligibility.value,
                "delta_s_eligibility": res.delta_s_eligibility.value,
                "delta_t_eligibility": res.delta_t_eligibility.value,
                "decomposition_arithmetic_eligible": res.decomposition_arithmetic_eligible,
                "supported_component_interpretation_eligible": res.supported_component_interpretation_eligible,
                "supported_component_interpretation_note": res.supported_component_interpretation_note,
                "fallback_interpretation_eligible": res.fallback_interpretation_eligible,
                "fallback_interpretation_note": res.fallback_interpretation_note,
                "oracle_service_gating_mode": res.oracle_service_gating_mode,
                "gp_ms": _fmt(res.gp_ms),
                "go_ms": _fmt(res.go_ms),
                "k_pi_ms": _fmt(res.k_pi_ms),
                "delta_i_ms": _fmt(res.delta_i_ms),
                "delta_f_ms": _fmt(res.delta_f_ms),
                "delta_s_ms": _fmt(res.delta_s_ms),
                "delta_t_ms": _fmt(res.delta_t_ms),
                "decomposition_residual_ms": _fmt(res.decomposition_residual_ms, 9),
                "dual_ref_residual_ms": _fmt(res.dual_ref_residual_ms, 9),
                "c_pi_ms": _fmt(res.c_pi_ms),
                "c_o_ms": _fmt(res.c_o_ms),
                "l0_ms": _fmt(res.l0_ms),
                "lp_ms": _fmt(res.lp_ms),
                "actual_first_family": tcp_s.s0_family or "",
                "actual_primary_family": comp["actual_primary_family"] or "",
                "reference_first_family": "IPv6" if res.l0_ms is not None and (dns_s.a6_s is not None and (dns_s.a0_s is not None and (dns_s.a6_s - dns_s.a0_s) * 1000.0 <= 50.0)) else ("IPv4" if res.l0_ms is not None else ""),
                "reference_primary_family": res.p_family or "",
                "oracle_family": res.o_family or "",
                "dns_a4_state": dns_s.a4_state.value,
                "dns_a6_state": dns_s.a6_state.value,
                "dns_service_state": dns_s.service_state.value,
                "dns_to_first_address_ms": _fmt(comp["dns_to_first_address_ms"]),
                "dns_to_both_positive_addresses_ms": _fmt(comp["dns_to_both_positive_addresses_ms"]),
                "dns_to_primary_handshake_ms": _fmt(comp["dns_to_primary_handshake_ms"]),
                "matched_a_rtt_ms": _fmt(comp["matched_a_rtt_ms"]),
                "matched_aaaa_rtt_ms": _fmt(comp["matched_aaaa_rtt_ms"]),
                "matched_https_rtt_ms": _fmt(comp["matched_https_rtt_ms"]),
                "https_query_initiation_delay_ms": _fmt(comp["https_query_initiation_delay_ms"]),
                "https_answer_availability_interval_ms": _fmt(comp["https_answer_availability_interval_ms"]),
                "https_query_after_a0_ms": _fmt(comp["https_query_after_a0_ms"]),
                "address_arrival_diff_a6_minus_a4_ms": _fmt(comp["address_arrival_diff_a6_minus_a4_ms"]),
                "t_connect_ms": _fmt(comp["t_connect_ms"]),
                "t_setup_total_ms": _fmt(comp["t_setup_total_ms"]),
                "cad_ms": _fmt(comp["cad_ms"]),
                "actual_pre_attempt_interval_ms": _fmt(comp["actual_pre_attempt_interval_ms"]),
                "actual_progression_interval_ms": _fmt(comp["actual_progression_interval_ms"]),
                "actual_connection_success": comp["actual_connection_success"],
                "reference_completion_state": comp["reference_completion_state"],
                "earliest_completed_handshake_family": comp["earliest_completed_handshake_family"] or "",
                "earliest_completed_t_connect_ms": _fmt(comp["earliest_completed_t_connect_ms"]),
                "primary_differs_from_earliest_completed": comp["primary_differs_from_earliest_completed"],
                "race_membership_uncertain": tcp_s.race_membership_uncertain,
                "race_uncertainty_reason": tcp_s.race_uncertainty_reason or "",
                "pcap_sha256": r["pcap_sha256"],
            }
            trial_metric_rows.append(row_dict)

    _write_csv(output_dir / "racog_trial_metrics.csv", trial_metric_rows)

    # DNS transactions CSV
    dns_tx_rows: List[Dict[str, Any]] = []
    for r in records:
        for tx in r["dns_summary"].transactions:
            dns_tx_rows.append(
                {
                    "campaign_id": r["campaign_id"],
                    "trial_id": tx.trial_id,
                    "pcap_sha256": tx.pcap_sha256,
                    "qname": tx.qname,
                    "qtype": tx.qtype,
                    "dns_id": tx.dns_id if tx.dns_id is not None else "",
                    "transport": tx.transport,
                    "client_ip": tx.client_endpoint[0] or "",
                    "client_port": tx.client_endpoint[1] if tx.client_endpoint[1] is not None else "",
                    "resolver_ip": tx.resolver_endpoint[0] or "",
                    "resolver_port": tx.resolver_endpoint[1] if tx.resolver_endpoint[1] is not None else "",
                    "query_frame": tx.query_frame if tx.query_frame is not None else "",
                    "query_time_s": f"{tx.query_time_s:.6f}" if tx.query_time_s is not None else "",
                    "response_frame": tx.response_frame if tx.response_frame is not None else "",
                    "response_time_s": f"{tx.response_time_s:.6f}" if tx.response_time_s is not None else "",
                    "rtt_ms": _fmt(tx.rtt_ms),
                    "rcode": tx.rcode,
                    "answer_count": tx.answer_count,
                    "answers": ";".join(tx.answers),
                    "cnames": ";".join(tx.cnames),
                    "truncated": tx.truncated,
                    "duplicate_response": tx.duplicate_response,
                    "reused_tid_ambiguity": tx.reused_tid_ambiguity,
                    "match_status": tx.match_status,
                }
            )
    _write_csv(output_dir / "racog_dns_transactions.csv", dns_tx_rows)

    # TCP event inventory CSV
    tcp_rows_out: List[Dict[str, Any]] = []
    for r in records:
        for sid, st in sorted(r["tcp_summary"].streams.items(), key=lambda x: str(x[0])):
            tcp_rows_out.append(
                {
                    "campaign_id": r["campaign_id"],
                    "trial_id": r["trial_id"],
                    "pcap_sha256": r["pcap_sha256"],
                    "stream_id": sid,
                    "family": st.family,
                    "client_ip": st.client_ip,
                    "client_port": st.client_port if st.client_port is not None else "",
                    "server_ip": st.server_ip,
                    "server_port": st.server_port if st.server_port is not None else "",
                    "stream_role": st.stream_role,
                    "syn_frame": st.syn_frame if st.syn_frame is not None else "",
                    "syn_time_s": f"{st.syn_time_s:.6f}" if st.syn_time_s is not None else "",
                    "syn_retransmissions": st.syn_retransmissions,
                    "synack_frame": st.synack_frame if st.synack_frame is not None else "",
                    "synack_time_s": f"{st.synack_time_s:.6f}" if st.synack_time_s is not None else "",
                    "final_ack_frame": st.final_ack_frame if st.final_ack_frame is not None else "",
                    "final_ack_time_s": f"{st.final_ack_time_s:.6f}" if st.final_ack_time_s is not None else "",
                    "handshake_completed": st.handshake_completed,
                    "handshake_state": st.handshake_state,
                    "server_rst_received": st.server_rst_received,
                    "server_rst_validated": st.server_rst_validated,
                    "server_rst_time_s": f"{st.server_rst_time_s:.6f}" if st.server_rst_time_s is not None else "",
                    "client_rst_sent": st.client_rst_sent,
                    "main_get": st.main_get,
                    "main_response_code": st.main_response_code if st.main_response_code is not None else "",
                    "anomalies": ";".join(st.anomalies),
                }
            )
    _write_csv(output_dir / "racog_tcp_event_inventory.csv", tcp_rows_out)

    # Reference event traces JSONL (for headline FT policy)
    with open(output_dir / "racog_reference_event_traces.jsonl", "w", encoding="utf-8") as f:
        for r in records:
            res = r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id]
            # Re-simulate briefly to capture full event trace using unified origin
            from research.racog.reference_simulator import simulate_reference_policy

            origin_s = compute_trial_origin_s(r["dns_summary"], r["tcp_summary"])
            sim = simulate_reference_policy(
                dns_summary=r["dns_summary"],
                policy=POLICY_FT_SERVICE_AWARE,
                handshake_ref=build_nominal_handshake_reference(r["scenario_id"]),
                origin_s=origin_s,
            )
            f.write(
                json.dumps(
                    {
                        "campaign_id": r["campaign_id"],
                        "trial_id": r["trial_id"],
                        "scenario_id": r["scenario_id"],
                        "browser": r["browser"],
                        "policy_id": POLICY_FT_SERVICE_AWARE.policy_id,
                        "eligibility": res.racog_p_eligibility.value,
                        "events": [
                            {"t_ms": round(ev.timestamp_ms, 4), "event_type": ev.event_type, "family": ev.family, "details": ev.details}
                            for ev in sim.events
                        ],
                    }
                )
                + "\n"
            )

    # Trial-level complete eligibility inventory (all 562 attempts)
    elig_inv_rows: List[Dict[str, Any]] = []
    for r in records:
        ft = r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id]
        fr10 = r["policy_results"][POLICY_FR_D10_SERVICE_AWARE.policy_id]
        a4a6 = r["policy_results"][POLICY_FT_A_AAAA_ONLY.policy_id]
        comp = r["companion"]
        dns_s = r["dns_summary"]
        tcp_s = r["tcp_summary"]
        elig_inv_rows.append(
            {
                "campaign_id": r["campaign_id"],
                "trial_id": r["trial_id"],
                "attempt_id": r["attempt_id"],
                "scenario_id": r["scenario_id"],
                "browser": r["browser"],
                "validity_category": r["validity_category"],
                "ft_racog_p_eligibility": ft.racog_p_eligibility.value,
                "ft_racog_o_eligibility": ft.racog_o_eligibility.value,
                "ft_decomposition_arithmetic_eligible": ft.decomposition_arithmetic_eligible,
                "ft_supported_component_interpretation_eligible": ft.supported_component_interpretation_eligible,
                "ft_fallback_interpretation_eligible": ft.fallback_interpretation_eligible,
                "ft_delta_i_eligibility": ft.delta_i_eligibility.value,
                "ft_delta_f_eligibility": ft.delta_f_eligibility.value,
                "ft_delta_s_eligibility": ft.delta_s_eligibility.value,
                "ft_delta_t_eligibility": ft.delta_t_eligibility.value,
                "fr_d10_racog_p_eligibility": fr10.racog_p_eligibility.value,
                "ft_a4a6_racog_p_eligibility": a4a6.racog_p_eligibility.value,
                "oracle_service_gating_mode": ft.oracle_service_gating_mode,
                "race_membership_uncertain": tcp_s.race_membership_uncertain,
                "race_uncertainty_reason": tcp_s.race_uncertainty_reason or "",
                "supported_component_interpretation_note": ft.supported_component_interpretation_note,
                "fallback_interpretation_note": ft.fallback_interpretation_note,
                "dns_service_state": dns_s.service_state.value,
                "https_query_initiation_delay_ms": _fmt(comp["https_query_initiation_delay_ms"]),
                "matched_https_rtt_ms": _fmt(comp["matched_https_rtt_ms"]),
                "https_answer_availability_interval_ms": _fmt(comp["https_answer_availability_interval_ms"]),
                "https_query_after_a0_ms": _fmt(comp["https_query_after_a0_ms"]),
                "gp_ms": _fmt(ft.gp_ms),
                "delta_i_ms": _fmt(ft.delta_i_ms),
                "delta_f_ms": _fmt(ft.delta_f_ms),
                "delta_s_ms": _fmt(ft.delta_s_ms),
                "delta_t_ms": _fmt(ft.delta_t_ms),
                "decomposition_residual_ms": _fmt(ft.decomposition_residual_ms, 9),
                "go_ms": _fmt(ft.go_ms),
                "k_pi_ms": _fmt(ft.k_pi_ms),
                "dual_ref_residual_ms": _fmt(ft.dual_ref_residual_ms, 9),
            }
        )
    _write_csv(output_dir / "racog_trial_eligibility_inventory.csv", elig_inv_rows)

    # Reconciliation summary + Campaign/Browser statistics (VALID_LIVE only, campaigns analyzed independently!)
    headline_valid = [
        {
            "campaign_id": r["campaign_id"],
            "scenario_id": r["scenario_id"],
            "browser": r["browser"],
            "trial_id": r["trial_id"],
            "racog_p_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].racog_p_eligibility.value,
            "racog_o_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].racog_o_eligibility.value,
            "delta_i_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_i_eligibility.value,
            "delta_f_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_f_eligibility.value,
            "delta_s_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_s_eligibility.value,
            "delta_t_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_t_eligibility.value,
            "decomposition_arithmetic_eligible": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].decomposition_arithmetic_eligible,
            "supported_component_interpretation_eligible": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].supported_component_interpretation_eligible,
            "fallback_interpretation_eligible": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].fallback_interpretation_eligible,
            "gp_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].gp_ms,
            "go_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].go_ms,
            "k_pi_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].k_pi_ms,
            "delta_i_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_i_ms,
            "delta_f_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_f_ms,
            "delta_s_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_s_ms,
            "delta_t_ms": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].delta_t_ms,
            "t_connect_ms": r["companion"]["t_connect_ms"],
            "t_setup_total_ms": r["companion"]["t_setup_total_ms"],
            "cad_ms": r["companion"]["cad_ms"],
            "dns_service_state": r["dns_summary"].service_state.value,
            "race_membership_uncertain": r["tcp_summary"].race_membership_uncertain,
            "race_uncertainty_reason": r["tcp_summary"].race_uncertainty_reason or "",
            "https_query_initiation_delay_ms": r["companion"]["https_query_initiation_delay_ms"],
            "matched_https_rtt_ms": r["companion"]["matched_https_rtt_ms"],
            "https_answer_availability_interval_ms": r["companion"]["https_answer_availability_interval_ms"],
            "https_query_after_a0_ms": r["companion"]["https_query_after_a0_ms"],
        }
        for r in valid_records
    ]

    campaign_ids = sorted({r["campaign_id"] for r in valid_records})
    scenarios_order = ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
    browsers_order = ["google-chrome", "firefox"]

    camp_stats_rows: List[Dict[str, Any]] = []
    for cid in campaign_ids:
        c_rows = [r for r in headline_valid if r["campaign_id"] == cid]
        for sc in scenarios_order:
            for br in browsers_order:
                cell = [r for r in c_rows if r["scenario_id"] == sc and r["browser"] == br]
                st = summarize_stratum_racog(cell, n_iters=bootstrap_iters, seed=seed)
                st.update({"group_type": "CELL", "campaign_id": cid, "scenario_id": sc, "browser": br})
                camp_stats_rows.append(st)
            sc_rows = [r for r in c_rows if r["scenario_id"] == sc]
            st_sc = summarize_stratum_racog(sc_rows, n_iters=bootstrap_iters, seed=seed)
            st_sc.update({"group_type": "SCENARIO", "campaign_id": cid, "scenario_id": sc, "browser": "ALL"})
            camp_stats_rows.append(st_sc)
        st_all = summarize_stratum_racog(c_rows, n_iters=bootstrap_iters, seed=seed)
        st_all.update({"group_type": "CAMPAIGN_ELIGIBLE_OVERALL", "campaign_id": cid, "scenario_id": "ALL", "browser": "ALL"})
        camp_stats_rows.append(st_all)

    # Campaign repeatability contrast (Partner - Historical) per cell & scenario
    hist_cid = "ps028-a10-live-20261030-01"
    part_cid = "ps028-jarvis-fa673da-20261203T075250Z"
    contrast_rows: List[Dict[str, Any]] = []
    for sc in scenarios_order:
        for br in browsers_order:
            ha = [r for r in headline_valid if r["campaign_id"] == hist_cid and r["scenario_id"] == sc and r["browser"] == br]
            pb = [r for r in headline_valid if r["campaign_id"] == part_cid and r["scenario_id"] == sc and r["browser"] == br]
            comp = compare_two_groups_jointly(ha, pb, n_iters=bootstrap_iters, seed=seed)
            for mk, mv in comp.items():
                contrast_rows.append(
                    {
                        "group_type": "CAMPAIGN_CONTRAST",
                        "campaign_id": f"{part_cid} - {hist_cid}",
                        "scenario_id": sc,
                        "browser": br,
                        "metric": mk,
                        **mv,
                    }
                )
    apply_per_metric_bh_fdr(contrast_rows, family_key="metric")
    camp_stats_rows.extend(contrast_rows)

    _write_csv(output_dir / "racog_campaign_statistics.csv", camp_stats_rows)

    # Separate outputs for all 4 declared analytical populations (BH FDR computed independently per population!)
    pop_stats_rows: List[Dict[str, Any]] = []
    for pop_scope in (
        "ALL_ELIGIBLE_TOTAL",
        "COMPLETE_DECOMPOSITION",
        "STRICT_SUPPORTED_CHRONOLOGY",
        "FALLBACK_INTERPRETATION_ELIGIBLE",
    ):
        for cid in campaign_ids:
            c_rows = [r for r in headline_valid if r["campaign_id"] == cid]
            for sc in scenarios_order:
                for br in browsers_order:
                    cell = [r for r in c_rows if r["scenario_id"] == sc and r["browser"] == br]
                    st = summarize_stratum_racog(cell, n_iters=bootstrap_iters, seed=seed, population_scope=pop_scope)
                    st.update({"group_type": "CELL", "campaign_id": cid, "scenario_id": sc, "browser": br})
                    pop_stats_rows.append(st)
                sc_rows = [r for r in c_rows if r["scenario_id"] == sc]
                st_sc = summarize_stratum_racog(sc_rows, n_iters=bootstrap_iters, seed=seed, population_scope=pop_scope)
                st_sc.update({"group_type": "SCENARIO", "campaign_id": cid, "scenario_id": sc, "browser": "ALL"})
                pop_stats_rows.append(st_sc)
            st_all = summarize_stratum_racog(c_rows, n_iters=bootstrap_iters, seed=seed, population_scope=pop_scope)
            st_all.update({"group_type": "CAMPAIGN_ELIGIBLE_OVERALL", "campaign_id": cid, "scenario_id": "ALL", "browser": "ALL"})
            pop_stats_rows.append(st_all)

        pop_contrasts: List[Dict[str, Any]] = []
        for sc in scenarios_order:
            for br in browsers_order:
                ha = [r for r in headline_valid if r["campaign_id"] == hist_cid and r["scenario_id"] == sc and r["browser"] == br]
                pb = [r for r in headline_valid if r["campaign_id"] == part_cid and r["scenario_id"] == sc and r["browser"] == br]
                comp = compare_two_groups_jointly(ha, pb, n_iters=bootstrap_iters, seed=seed, population_scope=pop_scope)
                for mk, mv in comp.items():
                    pop_contrasts.append(
                        {
                            "population_scope": pop_scope,
                            "eligibility_rule": POPULATION_RULES[pop_scope],
                            "group_type": "CAMPAIGN_CONTRAST",
                            "campaign_id": f"{part_cid} - {hist_cid}",
                            "scenario_id": sc,
                            "browser": br,
                            "metric": mk,
                            **mv,
                        }
                    )
        apply_per_metric_bh_fdr(pop_contrasts, family_key="metric", population_key="population_scope", family_prefix="CAMPAIGN_REPEATABILITY:")
        pop_stats_rows.extend(pop_contrasts)
    _write_csv(output_dir / "racog_population_statistics.csv", pop_stats_rows)

    # Browser comparison within each campaign independently (Firefox - Chrome)
    browser_comp_rows: List[Dict[str, Any]] = []
    for cid in campaign_ids:
        c_rows = [r for r in headline_valid if r["campaign_id"] == cid]
        per_camp_rows: List[Dict[str, Any]] = []
        for sc in scenarios_order:
            ch = [r for r in c_rows if r["scenario_id"] == sc and r["browser"] == "google-chrome"]
            ff = [r for r in c_rows if r["scenario_id"] == sc and r["browser"] == "firefox"]
            comp = compare_two_groups_jointly(ch, ff, n_iters=bootstrap_iters, seed=seed)
            for mk, mv in comp.items():
                per_camp_rows.append(
                    {
                        "population_scope": "ALL_ELIGIBLE_TOTAL",
                        "campaign_id": cid,
                        "scenario_id": sc,
                        "contrast": "firefox - google-chrome",
                        "metric": mk,
                        **mv,
                    }
                )
        apply_per_metric_bh_fdr(per_camp_rows, family_key="metric", population_key="population_scope", family_prefix=f"BROWSER_CONTRAST_{cid}:")
        browser_comp_rows.extend(per_camp_rows)
    _write_csv(output_dir / "racog_browser_comparison.csv", browser_comp_rows)

    # HTTPS initiation delay vs transaction RTT summary CSV
    https_timing_rows: List[Dict[str, Any]] = []
    for cid in ["ALL"] + campaign_ids:
        sub_c = headline_valid if cid == "ALL" else [r for r in headline_valid if r["campaign_id"] == cid]
        for br in browsers_order:
            sub_b = [r for r in sub_c if r["browser"] == br]
            row_h: Dict[str, Any] = {"campaign_id": cid, "browser": br, "n_trials": len(sub_b)}
            for mk in (
                "https_query_initiation_delay_ms",
                "matched_https_rtt_ms",
                "https_answer_availability_interval_ms",
                "https_query_after_a0_ms",
            ):
                vals = sorted(float(r[mk]) for r in sub_b if r.get(mk) is not None)
                if vals:
                    row_h[f"{mk}_n"] = len(vals)
                    row_h[f"{mk}_median"] = round(quantile_linear(vals, 0.50), 4)
                    row_h[f"{mk}_iqr"] = round(quantile_linear(vals, 0.75) - quantile_linear(vals, 0.25), 4)
                    row_h[f"{mk}_min"] = round(vals[0], 4)
                    row_h[f"{mk}_max"] = round(vals[-1], 4)
                else:
                    row_h[f"{mk}_n"] = 0
                    row_h[f"{mk}_median"] = ""
                    row_h[f"{mk}_iqr"] = ""
                    row_h[f"{mk}_min"] = ""
                    row_h[f"{mk}_max"] = ""
            https_timing_rows.append(row_h)
    _write_csv(output_dir / "racog_https_timing_summary.csv", https_timing_rows)

    # Sensitivity analysis across prespecified grid
    sens_rows = run_sensitivity_on_trials(valid_records)
    _write_csv(output_dir / "racog_reference_sensitivity.csv", sens_rows)

    # Eligibility report JSON
    elig_summary: Dict[str, Any] = {
        "total_attempt_records": len(records),
        "valid_original_trials": len(valid_records),
        "excluded_historical_attempts": [
            {
                "campaign_id": r["campaign_id"],
                "trial_id": r["trial_id"],
                "attempt_id": r["attempt_id"],
                "scenario_id": r["scenario_id"],
                "browser": r["browser"],
                "validity_category": r["validity_category"],
                "racog_p_eligibility": r["policy_results"][POLICY_FT_SERVICE_AWARE.policy_id].racog_p_eligibility.value,
            }
            for r in excluded_records
        ],
        "by_campaign_and_policy": {},
        "https_svcb_coverage": {},
        "reconciliation_discrepancies": [],
    }
    for cid in campaign_ids:
        c_recs = [r for r in valid_records if r["campaign_id"] == cid]
        elig_summary["by_campaign_and_policy"][cid] = {}
        for pid in (
            POLICY_FT_SERVICE_AWARE.policy_id,
            POLICY_FR_D10_SERVICE_AWARE.policy_id,
            POLICY_FR_D100_SERVICE_AWARE.policy_id,
            POLICY_FT_A_AAAA_ONLY.policy_id,
        ):
            counts: Dict[str, int] = {}
            for r in c_recs:
                st = r["policy_results"][pid].racog_p_eligibility.value
                counts[st] = counts.get(st, 0) + 1
            elig_summary["by_campaign_and_policy"][cid][pid] = counts
        svc_counts: Dict[str, int] = {}
        for r in c_recs:
            sv = r["dns_summary"].service_state.value
            svc_counts[sv] = svc_counts.get(sv, 0) + 1
        elig_summary["https_svcb_coverage"][cid] = svc_counts

    elig_summary["ft_independent_eligibility_indicators"] = {
        "valid_original_trials": len(headline_valid),
        "total_racog_p_eligible": sum(1 for r in headline_valid if r["racog_p_eligibility"] == "ELIGIBLE"),
        "total_racog_o_eligible": sum(1 for r in headline_valid if r["racog_o_eligibility"] == "ELIGIBLE"),
        "decomposition_arithmetic_eligible": sum(1 for r in headline_valid if r["decomposition_arithmetic_eligible"]),
        "supported_component_interpretation_eligible": sum(
            1 for r in headline_valid if r["supported_component_interpretation_eligible"]
        ),
        "ft_eligible_race_membership_uncertain": sum(
            1 for r in headline_valid if r["racog_p_eligibility"] == "ELIGIBLE" and r["race_membership_uncertain"]
        ),
        "fallback_interpretation_eligible": sum(
            1 for r in headline_valid if r["fallback_interpretation_eligible"]
        ),
        "s4_firefox_total": sum(1 for r in headline_valid if r["scenario_id"] == "S4" and r["browser"] == "firefox"),
        "s4_firefox_race_uncertain": sum(
            1
            for r in headline_valid
            if r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["race_membership_uncertain"]
        ),
        "s4_firefox_fallback_ineligible": sum(
            1
            for r in headline_valid
            if r["scenario_id"] == "S4" and r["browser"] == "firefox" and not r["fallback_interpretation_eligible"]
        ),
        "oracle_service_gating_mode": "OMITTED_UNCONSTRAINED_ORACLE",
    }

    for r in records:
        rec = r["reconcile"]
        if rec.discrepancy_notes:
            elig_summary["reconciliation_discrepancies"].append(
                {
                    "campaign_id": r["campaign_id"],
                    "trial_id": r["trial_id"],
                    "validity_category": r["validity_category"],
                    "notes": rec.discrepancy_notes,
                }
            )

    (output_dir / "racog_eligibility_report.json").write_text(
        json.dumps(elig_summary, indent=2) + "\n", encoding="utf-8"
    )

    return {
        "records": records,
        "valid_records": valid_records,
        "excluded_records": excluded_records,
        "headline_valid": headline_valid,
        "elig_summary": elig_summary,
        "camp_stats_rows": camp_stats_rows,
        "pop_stats_rows": pop_stats_rows,
        "browser_comp_rows": browser_comp_rows,
        "https_timing_rows": https_timing_rows,
        "sens_rows": sens_rows,
    }


def _fmt(val: Optional[float], decimals: int = 4) -> str:
    if val is None:
        return ""
    return f"{val:.{decimals}f}"


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames: List[str] = []
    seen = set()
    for row in rows:
        for k in row.keys():
            if k not in seen:
                seen.add(k)
                fieldnames.append(k)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run RACOG v0.3 offline retrospective analysis across both campaigns.")
    parser.add_argument("--historical-raw-dir", type=Path, required=True)
    parser.add_argument("--historical-attempts-csv", type=Path, required=True)
    parser.add_argument("--partner-raw-dir", type=Path, required=True)
    parser.add_argument("--partner-attempts-csv", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bootstrap-iters", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261204)
    parser.add_argument("--max-workers", type=int, default=8)
    args = parser.parse_args()

    res = run_retrospective_pipeline(
        historical_raw_dir=args.historical_raw_dir,
        historical_attempts_csv=args.historical_attempts_csv,
        partner_raw_dir=args.partner_raw_dir,
        partner_attempts_csv=args.partner_attempts_csv,
        output_dir=args.output_dir,
        max_workers=args.max_workers,
        bootstrap_iters=args.bootstrap_iters,
        seed=args.seed,
    )
    print(f"Processed attempts={len(res['records'])}, valid={len(res['valid_records'])}, excluded={len(res['excluded_records'])}")
    print(json.dumps(res["elig_summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
