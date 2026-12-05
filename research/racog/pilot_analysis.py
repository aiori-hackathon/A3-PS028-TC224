"""Dedicated Gate D Pilot-Only Analyzer & Immutable Frozen Acceptance Contract Generator.

Requires ONLY pilot evidence (no calibration or confirmatory datasets required).
Computes within-condition handshake IQR (never pooling distinct RTT strata),
baseline non-delayed resolver processing IQR (excluding S6 +500 ms AAAA delay),
independent RVC timer-wakeup and socket-dispatch SD, validated clock-bracket
alignment uncertainty, and S2 explicit failure IQR, then freezes an immutable
acceptance contract if u_c <= 4.0 ms (M_eq <= 10.0 ms).
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import platform
import statistics
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.calibration import (
    MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS,
    MAX_PERMISSIBLE_UC_MS,
    compute_uncertainty_budget,
)
from research.racog.dns_extractor import extract_dns_readiness
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    atomic_write_json,
    atomic_write_text,
    authenticate_pool_manifest,
    collect_racog_source_hashes,
    compute_sha256,
    expand_planned_inventory,
    extract_forced_family_probe,
    git_cmd_out,
    inspect_pcap_capture_metadata,
    validate_safe_output_dir,
)
from research.racog.reference_policy import (
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.tcp_extractor import extract_tcp_evidence
from research.stats_utils import quantile_linear


def _iqr_finite(seq: Sequence[float]) -> Optional[float]:
    vals = sorted(float(v) for v in seq if v is not None and math.isfinite(float(v)))
    if len(vals) < 2:
        return None
    return quantile_linear(vals, 0.75) - quantile_linear(vals, 0.25)


def run_pilot_analysis(
    *,
    pilot_dir: Path,
    output_dir: Path,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    synthetic_fixture_mode: bool = False,
    min_cell_trials_override: Optional[int] = None,
    dns_extractor_fn: Callable[..., Any] = extract_dns_readiness,
    tcp_extractor_fn: Callable[..., Any] = extract_tcp_evidence,
) -> Dict[str, Any]:
    """
    Executes fail-closed Gate D pilot-only uncertainty estimation and writes
    `pilot_uncertainty_report.{json,md}`, `racog_frozen_acceptance_contract.json`,
    and `SHA256SUMS` into fresh/empty `output_dir`.
    """
    if not synthetic_fixture_mode:
        if min_cell_trials_override is not None or dns_extractor_fn is not extract_dns_readiness or tcp_extractor_fn is not extract_tcp_evidence:
            raise ValueError("Overrides and injected extractors are strictly prohibited outside synthetic_fixture_mode=True")

    pilot_dir = Path(pilot_dir).resolve()
    inventory_path = Path(inventory_path).resolve()
    out_dir = validate_safe_output_dir(output_dir, [pilot_dir, inventory_path])
    out_dir.mkdir(parents=True, exist_ok=True)

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    inventory_sha256 = compute_sha256(inventory_path)
    expanded = expand_planned_inventory(inventory)

    seen_ids: Dict[str, str] = {}
    seen_shas: Dict[str, str] = {}
    exp_commit = None if synthetic_fixture_mode else (git_cmd_out(["rev-parse", "HEAD"]) or None)
    pilot_m, pilot_errs = authenticate_pool_manifest(
        pilot_dir,
        "pilot",
        seen_global_ids=seen_ids,
        seen_global_shas=seen_shas,
        synthetic_fixture_mode=synthetic_fixture_mode,
        expected_git_commit=exp_commit,
    )

    evidence_class = "SOFTWARE_VERIFICATION_SYNTHETIC" if synthetic_fixture_mode else "EMPIRICAL_LIVE_LABORATORY"
    if pilot_m is None or pilot_errs:
        payload = {
            "status": "PILOT_AUTHENTICATION_FAILED",
            "environment_sufficient": False,
            "frozen": False,
            "evidence_class": evidence_class,
            "errors": pilot_errs,
        }
        atomic_write_json(out_dir / "pilot_uncertainty_report.json", payload)
        atomic_write_json(out_dir / "racog_frozen_acceptance_contract.json", {
            "frozen": False,
            "status": "PILOT_AUTHENTICATION_FAILED",
            "errors": pilot_errs,
        })
        return payload

    entries = pilot_m["entries"]
    # Verify exact planned pilot cell counts
    cell_issues: List[str] = []
    for pcell in expanded["pilot_cells"]:
        req_n = min_cell_trials_override if min_cell_trials_override is not None else pcell["planned_count"]
        if pcell["pilot_kind"] == "probe":
            matched = [
                e for e in entries
                if e.get("pilot_kind") == "probe"
                and e.get("scenario_id") == pcell["scenario_id"]
                and e.get("family") == pcell["family"]
            ]
        else:
            matched = [
                e for e in entries
                if e.get("pilot_kind") == "rvc"
                and e.get("variant_id") == pcell["variant_id"]
                and e.get("scenario_id") == pcell["scenario_id"]
            ]
        if len(matched) != req_n:
            cell_issues.append(f"{pcell['cell_key']}:executed={len(matched)}!=planned={req_n}")

    # Group forced-family handshakes WITHIN condition (never pool multi-RTT distributions!)
    by_stratum_h: Dict[Tuple[str, str], List[float]] = {}
    explicit_failures_ms: List[float] = []
    timer_wakeup_errs: List[float] = []
    socket_disp_errs: List[float] = []
    baseline_dns_rtts: List[float] = []
    clock_unc_vals: List[float] = []
    clock_discontinuities: List[str] = []
    measured_ts_resolutions: List[float] = []
    observed_capture_formats: set[str] = set()
    evidence_hashes: Dict[str, str] = {}
    staged_records: List[Dict[str, Any]] = []

    for ent in entries:
        eid = str(ent.get("probe_id") or ent.get("trial_id"))
        evidence_hashes[eid] = str(ent["pcap_sha256"])
        pcap_abs = (pilot_dir / ent["pcap_path"]).resolve()
        wire_syn_s: Optional[float] = None
        if ent.get("capture_status") == "COMPLETE" and ent.get("packets_dropped_by_kernel") == 0:
            tsum_syn = tcp_extractor_fn(pcap_abs, str(ent.get("hostname", "trial.he.test")))
            wire_syn_s = tsum_syn.s0_s
        if ent.get("capture_format"):
            observed_capture_formats.add(str(ent["capture_format"]))
        entry_res = ent.get("timestamp_resolution_ms")
        if entry_res is not None and math.isfinite(float(entry_res)) and float(entry_res) > 0.0:
            measured_ts_resolutions.append(float(entry_res))
        elif pcap_abs.is_file():
            cap_meta = inspect_pcap_capture_metadata(pcap_abs)
            if cap_meta.get("capture_format"):
                observed_capture_formats.add(str(cap_meta["capture_format"]))
            if cap_meta.get("timestamp_resolution_ms") is not None:
                measured_ts_resolutions.append(float(cap_meta["timestamp_resolution_ms"]))

        staged_records.append({
            "id": eid,
            "pilot_kind": ent.get("pilot_kind"),
            "scenario_id": ent.get("scenario_id"),
            "variant_id": ent.get("variant_id"),
            "family": ent.get("family"),
            "pcap_sha256": ent["pcap_sha256"],
            "observed_wire_syn_s": wire_syn_s,
            "timestamp_utc": ent.get("started_utc"),
        })
        kind = str(ent.get("pilot_kind"))
        if kind == "probe":
            pr = extract_forced_family_probe(ent, pilot_dir, tcp_extractor_fn)
            if pr["status"] == "VALID_HANDSHAKE" and pr["handshake_ms"] is not None:
                by_stratum_h.setdefault((pr["condition_id"], pr["family"]), []).append(float(pr["handshake_ms"]))
            elif pr["status"] == "EXPLICIT_FAILURE_RST" and pr["failure_duration_ms"] is not None:
                explicit_failures_ms.append(float(pr["failure_duration_ms"]))
        elif kind == "rvc":
            rvc_abs = (pilot_dir / ent["rvc_json_path"]).resolve()
            rdata = json.loads(rvc_abs.read_text(encoding="utf-8"))
            rt = rdata.get("ground_truth", {}).get("realized_telemetry_ms", {})
            # Timer wakeup overhead strictly measures wakeup latency relative to armed timer deadlines
            for wk in ("rd_timer_wakeup_overhead_ms", "cad_timer_wakeup_overhead_ms", "dispatch_timer_wakeup_overhead_ms"):
                v = rt.get(wk)
                if v is not None and math.isfinite(float(v)):
                    timer_wakeup_errs.append(float(v))
            # Socket dispatch overhead strictly measures within-clock dispatch-ready -> socket-connect invocation
            sdv = rt.get("socket_dispatch_overhead_ms")
            if sdv is None:
                first_fam = rt.get("first_socket_family")
                disp_ready_m = rt.get("dispatch_ready_ms")
                inv_m = (rt.get("socket_connect_invoke_ms") or {}).get(first_fam) if first_fam else None
                if inv_m is None and first_fam:
                    inv_m = (rt.get("socket_connect_start_ms") or {}).get(first_fam)
                if inv_m is not None and disp_ready_m is not None:
                    sdv = float(inv_m) - float(disp_ready_m)
            if sdv is not None and math.isfinite(float(sdv)) and float(sdv) >= 0.0:
                socket_disp_errs.append(float(sdv))
            cm = rdata.get("clock_mapping", {})
            if cm.get("clock_discontinuity_detected"):
                clock_discontinuities.append(eid)
            elif cm.get("clock_drift_bound_ms") is not None and math.isfinite(float(cm["clock_drift_bound_ms"])):
                clock_unc_vals.append(float(cm["clock_drift_bound_ms"]))

            # Extract baseline non-impaired DNS processing RTT (exclude S6 +500 ms AAAA delay!)
            if ent.get("capture_status") == "COMPLETE" and ent.get("packets_dropped_by_kernel") == 0:
                dsum = dns_extractor_fn(pcap_abs, eid, str(ent["pcap_sha256"]), str(ent.get("hostname", "trial.he.test")))
                rtts_to_add = [dsum.matched_a_rtt_ms, dsum.matched_https_rtt_ms]
                if ent.get("scenario_id") != "S6":
                    rtts_to_add.append(dsum.matched_aaaa_rtt_ms)
                for rtt in rtts_to_add:
                    if rtt is not None and math.isfinite(float(rtt)):
                        baseline_dns_rtts.append(float(rtt))

    within_cond_iqrs: Dict[str, Optional[float]] = {}
    valid_iqrs: List[float] = []
    for (cond, fam), vals in sorted(by_stratum_h.items()):
        iq = _iqr_finite(vals)
        within_cond_iqrs[f"{cond}:{fam}"] = round(iq, 6) if iq is not None else None
        if iq is not None:
            valid_iqrs.append(iq)

    conservative_h_iqr = max(valid_iqrs) if valid_iqrs else None
    resolver_iqr = _iqr_finite(baseline_dns_rtts)
    failure_iqr = _iqr_finite(explicit_failures_ms)
    clk_ms = max(clock_unc_vals) if (clock_unc_vals and not clock_discontinuities) else None
    ts_prec_manifest = pilot_m.get("packet_ts_precision_ms")
    measured_max_res = max(measured_ts_resolutions) if measured_ts_resolutions else None
    if measured_max_res is not None:
        if ts_prec_manifest is None or not math.isfinite(float(ts_prec_manifest)) or float(ts_prec_manifest) < measured_max_res:
            ts_prec = measured_max_res
        else:
            ts_prec = float(ts_prec_manifest)
    elif ts_prec_manifest is not None and math.isfinite(float(ts_prec_manifest)) and float(ts_prec_manifest) > 0.0:
        ts_prec = float(ts_prec_manifest)
    else:
        ts_prec = None

    max_uc = float(inventory["uncertainty_contract"]["max_permissible_uc_ms"])
    max_meq = float(inventory["uncertainty_contract"]["max_permissible_meq_ms"])
    budget = compute_uncertainty_budget(
        timer_wakeup_errors_ms=timer_wakeup_errs,
        socket_dispatch_errors_ms=socket_disp_errs,
        handshake_iqr_ms=conservative_h_iqr,
        resolver_iqr_ms=resolver_iqr,
        failure_iqr_ms=failure_iqr,
        packet_ts_precision_ms=ts_prec,
        clock_alignment_ms=clk_ms,
        require_failure_iqr=True,
        max_permissible_uc_ms=max_uc,
    )

    if clock_discontinuities:
        cell_issues.append(f"clock_discontinuity_detected_in_pilot={clock_discontinuities}")

    contract_frozen = bool(
        not cell_issues
        and budget.environment_sufficient
        and budget.recommended_equivalence_margin_ms is not None
        and budget.recommended_equivalence_margin_ms <= max_meq
    )

    freeze_ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    pilot_report = {
        "schema_version": "0.3.2",
        "evidence_class": evidence_class,
        "status": budget.status if not cell_issues else "PILOT_INCOMPLETE_OR_INVALID",
        "environment_sufficient": budget.environment_sufficient and not cell_issues,
        "frozen": contract_frozen,
        "freeze_timestamp_utc": freeze_ts,
        "cell_issues": cell_issues,
        "within_condition_handshake_iqr_ms": within_cond_iqrs,
        "conservative_max_handshake_iqr_ms": round(conservative_h_iqr, 6) if conservative_h_iqr is not None else None,
        "timer_wakeup_sd_ms": budget.timer_wakeup_sd_ms,
        "socket_dispatch_sd_ms": budget.socket_dispatch_sd_ms,
        "resolver_processing_iqr_ms": budget.resolver_processing_iqr_ms,
        "failure_duration_iqr_ms": budget.failure_duration_iqr_ms,
        "clock_alignment_uncertainty_ms": budget.clock_alignment_uncertainty_ms,
        "packet_timestamp_precision_ms": budget.packet_timestamp_precision_ms,
        "combined_standard_uncertainty_ms": budget.combined_standard_uncertainty_ms,
        "recommended_equivalence_margin_ms": budget.recommended_equivalence_margin_ms,
        "max_permissible_uc_ms": max_uc,
        "max_permissible_meq_ms": max_meq,
        "telemetry_sample_counts": {
            "timer_wakeup": len(timer_wakeup_errs),
            "socket_dispatch": len(socket_disp_errs),
            "within_condition_handshake_strata": len(valid_iqrs),
            "baseline_dns_rtts": len(baseline_dns_rtts),
            "explicit_failure_rst": len(explicit_failures_ms),
            "clock_brackets": len(clock_unc_vals),
        },
        "missing_dimensions": budget.missing_dimensions,
        "assumptions": budget.assumptions,
        "notes": budget.notes,
        "capture_metadata": {
            "manifest_capture_metadata": pilot_m.get("capture_metadata"),
            "observed_formats": sorted(observed_capture_formats),
            "measured_timestamp_resolutions_ms": sorted(set(measured_ts_resolutions)),
            "resolution_is_not_accuracy": True,
        },
    }

    source_hashes = collect_racog_source_hashes(REPO_ROOT)
    pilot_manifest_sha = compute_sha256(pilot_dir / "manifest.json")

    contract = {
        "schema_version": "0.3.2",
        "frozen": contract_frozen,
        "status": "FROZEN_READY_FOR_ACQUISITION" if contract_frozen else pilot_report["status"],
        "evidence_class": evidence_class,
        "freeze_timestamp_utc": freeze_ts,
        "execution_identity": {
            "execution_id": out_dir.name,
            "hostname": platform.node(),
            "pilot_execution_id": pilot_m.get("execution_id"),
            "pilot_pool_id": pilot_m.get("pool_id"),
        },
        "candidate_source_commit": git_cmd_out(["rev-parse", "HEAD"]),
        "candidate_branch": git_cmd_out(["rev-parse", "--abbrev-ref", "HEAD"]),
        "git_dirty": bool(git_cmd_out(["status", "--porcelain"])),
        "source_hashes": source_hashes,
        "frozen_inventory_hash": inventory_sha256,
        "pilot_manifest_sha256": pilot_manifest_sha,
        "pilot_evidence_sha256s": evidence_hashes,
        "reference_policy_identities": [
            POLICY_FT_SERVICE_AWARE.policy_id,
            POLICY_FR_D10_SERVICE_AWARE.policy_id,
            POLICY_FR_D100_SERVICE_AWARE.policy_id,
            POLICY_FT_A_AAAA_ONLY.policy_id,
        ],
        "statistical_methods": {
            "point_estimator": "arithmetic_mean_and_median",
            "bootstrap": "joint_per_trial_component_vector_stratified_2000_iters",
            "recovery": "OLS_dual_configured_and_realized_with_6_mandatory_criteria",
            "leakage": "baseline_control_subtracted_mean_slope_residual_mae",
            "nonparametric_comparison": "mann_whitney_u_with_independent_per_family_bh_fdr",
        },
        "acceptance_margins": {
            "u_c_ms": budget.combined_standard_uncertainty_ms,
            "m_eq_ms": budget.recommended_equivalence_margin_ms if contract_frozen else None,
            "max_permissible_uc_ms": max_uc,
            "max_permissible_meq_ms": max_meq,
            "leakage_margin_ms": float(inventory["uncertainty_contract"]["leakage_margin_ms"]),
            "leakage_slope_margin": float(inventory["uncertainty_contract"]["leakage_slope_margin"]),
        },
        "required_experimental_cells": expanded["confirmatory_cells"],
        "planned_repetition_counts": expanded["planned_totals"],
        "missingness_and_expected_failure_rules": inventory.get("calibration_acceptance_rules", {}),
        "staged_execution_log": staged_records,
    }

    md_lines = [
        "# RACOG v0.3 Gate D Pilot Uncertainty & Frozen Contract Report",
        "",
        f"- **Status**: `{pilot_report['status']}` (`frozen={contract_frozen}`, `evidence_class={evidence_class}`)",
        f"- **Combined Uncertainty ($u_c$)**: `{budget.combined_standard_uncertainty_ms}` ms (ceiling `{max_uc}` ms)",
        f"- **Frozen Margin ($M_{{eq}}$)**: `{contract['acceptance_margins']['m_eq_ms']}` ms (ceiling `{max_meq}` ms)",
        f"- **Conservative Handshake IQR**: `{pilot_report['conservative_max_handshake_iqr_ms']}` ms across `{len(valid_iqrs)}` within-condition strata (multi-RTT distributions never pooled).",
        f"- **Non-Delayed Resolver IQR**: `{budget.resolver_processing_iqr_ms}` ms (S6 `+500 ms` AAAA delay excluded).",
        f"- **Timer Wakeup SD**: `{budget.timer_wakeup_sd_ms}` ms (`n={len(timer_wakeup_errs)}`); **Socket Dispatch SD**: `{budget.socket_dispatch_sd_ms}` ms (`n={len(socket_disp_errs)}`).",
        f"- **Explicit Failure RST IQR**: `{budget.failure_duration_iqr_ms}` ms (`n={len(explicit_failures_ms)}`); **Clock Alignment**: `{budget.clock_alignment_uncertainty_ms}` ms.",
    ]
    if cell_issues:
        md_lines.extend(["", "## Cell & Integrity Issues", *[f"- {x}" for x in cell_issues]])

    atomic_write_json(out_dir / "pilot_uncertainty_report.json", pilot_report)
    atomic_write_text(out_dir / "pilot_uncertainty_report.md", "\n".join(md_lines) + "\n")
    atomic_write_json(out_dir / "racog_frozen_acceptance_contract.json", contract)

    manifest_lines = [
        f"{compute_sha256(p)}  {p.relative_to(out_dir).as_posix()}"
        for p in sorted(out_dir.rglob("*"))
        if p.is_file() and p.name != "SHA256SUMS"
    ]
    atomic_write_text(out_dir / "SHA256SUMS", "\n".join(manifest_lines) + "\n")
    return contract


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute standalone Gate D pilot uncertainty analysis & freeze contract.")
    parser.add_argument("--pilot-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    args = parser.parse_args()

    res = run_pilot_analysis(
        pilot_dir=args.pilot_dir,
        output_dir=args.output_dir,
        inventory_path=args.inventory,
    )
    print(json.dumps({"status": res["status"], "frozen": res["frozen"], "acceptance_margins": res.get("acceptance_margins")}, indent=2))
    return 0 if res.get("frozen") else 1


if __name__ == "__main__":
    raise SystemExit(main())
