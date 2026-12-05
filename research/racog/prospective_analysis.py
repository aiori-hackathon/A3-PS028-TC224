"""Executable prospective validation pipeline (Gate D calibration & Gate E1-E8 acceptance).

Strict fail-closed design:
- Verifies input manifest hashes and enforces strict disjointness across pilot,
  calibration, and confirmatory directories.
- Extracts forced-family handshakes and explicit rejection failure durations
  directly from authenticated packet captures (never substituting client timers).
- Evaluates 7-component pilot uncertainty and refuses to expand M_eq past the
  permissible measurement ceiling (4.0 ms u_c / 10.0 ms M_eq).
- Evaluates RACOG-P-C, RACOG-O-C, 4-component decomposition, dual configured vs
  realized recovery, fail-closed cross-component leakage, calibration propagation,
  and all E1-E8 prespecified experimental checks.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.calibration import (
    MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS,
    MAX_PERMISSIBLE_UC_MS,
    CalibrationStratumSummary,
    build_calibrated_handshake_reference,
    compute_uncertainty_budget,
    propagate_calibration_uncertainty,
    summarize_calibration_stratum,
)
from research.racog.compute_racog import evaluate_trial_racog
from research.racog.dns_extractor import extract_dns_readiness
from research.racog.reference_policy import (
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.schema import DnsAnswerState, EligibilityStatus, HandshakeReference, RacogMetricsResult
from research.racog.statistics import summarize_stratum_racog
from research.racog.tcp_extractor import extract_tcp_evidence
from research.racog.validation_analysis import (
    evaluate_component_leakage,
    evaluate_dual_ground_truth_recovery,
)

DEFAULT_INVENTORY_PATH = Path(__file__).resolve().parent / "RACOG_LIVE_EXPERIMENT_INVENTORY.json"

ALL_VERDICTS = (
    "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE",
    "RACOG_V0_3_CONDITIONALLY_VALIDATED",
    "RACOG_V0_3_VALIDATION_FAILED",
    "RACOG_V0_3_IMPLEMENTATION_COMPLETE_VALIDATION_PENDING",
    "RACOG_V0_3_BLOCKED_BY_MISSING_PREREQUISITES",
)


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]], default_headers: Sequence[str] = ()) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        hdr = ",".join(default_headers) + ("\n" if default_headers else "")
        path.write_text(hdr, encoding="utf-8")
        return
    fieldnames: List[str] = []
    seen = set()
    for r in rows:
        for k in r.keys():
            if k not in seen:
                seen.add(k)
                fieldnames.append(k)
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fieldnames})


def _load_and_verify_manifest(pool_dir: Path, pool_name: str) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Loads `manifest.json` from `pool_dir` and verifies every entry's SHA-256 digest."""
    errors: List[str] = []
    if not pool_dir.is_dir():
        return None, [f"{pool_name}: directory missing ({pool_dir})"]
    mpath = pool_dir / "manifest.json"
    if not mpath.is_file():
        return None, [f"{pool_name}: manifest.json missing in {pool_dir}"]
    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, [f"{pool_name}: invalid JSON manifest ({exc})"]

    items = data.get("entries")
    if not isinstance(items, list):
        return data, [f"{pool_name}: manifest missing 'entries' list"]

    for idx, entry in enumerate(items):
        eid = entry.get("trial_id") or entry.get("probe_id") or f"idx-{idx}"
        pcap_rel = entry.get("pcap_path")
        exp_sha = entry.get("pcap_sha256")
        if not pcap_rel or not exp_sha:
            errors.append(f"{pool_name}:{eid}: missing pcap_path or pcap_sha256")
            continue
        pcap_abs = (pool_dir / pcap_rel).resolve()
        if not pcap_abs.is_file():
            errors.append(f"{pool_name}:{eid}: missing PCAP {pcap_rel}")
            continue
        actual_sha = compute_sha256(pcap_abs)
        if actual_sha != exp_sha:
            errors.append(f"{pool_name}:{eid}: PCAP SHA-256 mismatch ({actual_sha} != {exp_sha})")
        if entry.get("packets_dropped_by_kernel", 0) not in (0, None):
            errors.append(f"{pool_name}:{eid}: non-zero kernel packet drops ({entry.get('packets_dropped_by_kernel')})")

        rvc_rel = entry.get("rvc_json_path")
        if rvc_rel:
            rvc_abs = (pool_dir / rvc_rel).resolve()
            if not rvc_abs.is_file():
                errors.append(f"{pool_name}:{eid}: missing rvc.json {rvc_rel}")
            elif entry.get("rvc_sha256") and compute_sha256(rvc_abs) != entry["rvc_sha256"]:
                errors.append(f"{pool_name}:{eid}: rvc.json SHA-256 mismatch")

    return data, errors


def _extract_probe_handshake_ms(
    entry: Dict[str, Any],
    pool_dir: Path,
    tcp_extractor_fn: Callable[..., Any],
) -> Dict[str, Any]:
    """Extracts H_{f,j} = C - S0 or explicit failure tau_{fail} from forced-family PCAP."""
    pid = str(entry.get("probe_id") or entry.get("trial_id"))
    cond = str(entry["scenario_id"])
    fam = str(entry["family"])
    hostname = str(entry.get("hostname", "probe.he.test"))
    pcap_path = (pool_dir / entry["pcap_path"]).resolve()

    if entry.get("capture_incomplete") or entry.get("packets_dropped_by_kernel", 0):
        return {
            "probe_id": pid,
            "condition_id": cond,
            "family": fam,
            "status": "CAPTURE_INCOMPLETE",
            "handshake_ms": None,
            "failure_duration_ms": None,
            "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
            "reason": "Capture flagged incomplete or non-zero packet drops",
        }

    tcp_sum = tcp_extractor_fn(pcap_path, hostname)
    v4_ok = fam == "IPv4" and tcp_sum.first_syn_ipv4_s is not None
    v6_ok = fam == "IPv6" and tcp_sum.first_syn_ipv6_s is not None

    # Check matching family stream completion directly from extracted stream records
    matching_completed = [
        st for st in tcp_sum.streams.values()
        if st.family == fam and st.is_target_service and st.handshake_completed and st.syn_time_s is not None and st.final_ack_time_s is not None
    ]
    if matching_completed:
        st = min(matching_completed, key=lambda x: x.syn_time_s)
        h_ms = (st.final_ack_time_s - st.syn_time_s) * 1000.0
        if h_ms >= 0.0 and math.isfinite(h_ms):
            return {
                "probe_id": pid,
                "condition_id": cond,
                "family": fam,
                "status": "VALID_HANDSHAKE",
                "handshake_ms": round(h_ms, 4),
                "failure_duration_ms": None,
                "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
                "reason": "Wire SYN->final_ACK extracted",
            }

    # Explicit validated RST failure duration
    syn_t = tcp_sum.first_syn_ipv6_s if fam == "IPv6" else tcp_sum.first_syn_ipv4_s
    rst_t = tcp_sum.first_server_rst_ipv6_s if fam == "IPv6" else tcp_sum.first_server_rst_ipv4_s
    if syn_t is not None and rst_t is not None and rst_t >= syn_t:
        f_ms = (rst_t - syn_t) * 1000.0
        return {
            "probe_id": pid,
            "condition_id": cond,
            "family": fam,
            "status": "EXPLICIT_FAILURE_RST",
            "handshake_ms": None,
            "failure_duration_ms": round(f_ms, 4),
            "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
            "reason": "Validated SYN->server_RST failure duration extracted",
        }

    return {
        "probe_id": pid,
        "condition_id": cond,
        "family": fam,
        "status": "TIMEOUT_OR_NO_HANDSHAKE" if (v4_ok or v6_ok) else "NO_SYN_OBSERVED",
        "handshake_ms": None,
        "failure_duration_ms": None,
        "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
        "reason": "No completed 3-way handshake observed on target family",
    }


def _compute_expected_recovery_deviation(entry: Dict[str, Any], metrics: RacogMetricsResult) -> Tuple[Optional[float], Optional[float], Optional[float], str]:
    """Returns `(configured_x, realized_x, recovered_x_hat, target_component_name)` for sweep cells."""
    exp_id = str(entry.get("experiment_id", ""))
    comp_map = {
        "delta_i": metrics.delta_i_ms,
        "delta_f": metrics.delta_f_ms,
        "delta_s": metrics.delta_s_ms,
        "delta_t": metrics.delta_t_ms,
        "gp": metrics.gp_ms,
    }
    gt = entry.get("_rvc_data", {}).get("ground_truth", {})
    cfg_t = gt.get("configured_timers", {})
    real_t = gt.get("realized_telemetry_ms", {})

    if exp_id == "E2":
        cfg_x = cfg_t.get("expected_delta_f_ms")
        real_x = real_t.get("realized_injected_delta_f_ms")
        return (
            float(cfg_x) if cfg_x is not None else None,
            float(real_x) if real_x is not None else None,
            comp_map["delta_f"],
            "delta_f",
        )
    if exp_id in ("E3", "E4"):
        cfg_x = cfg_t.get("expected_delta_i_ms")
        real_x = real_t.get("realized_injected_delta_i_ms")
        return (
            float(cfg_x) if cfg_x is not None else None,
            float(real_x) if real_x is not None else None,
            comp_map["delta_i"],
            "delta_i",
        )
    return None, None, None, ""


def run_prospective_validation_pipeline(
    *,
    pilot_dir: Optional[Path],
    calibration_dir: Optional[Path],
    confirmatory_dir: Optional[Path],
    output_dir: Path,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    bootstrap_iters: int = 2000,
    seed: int = 20261205,
    synthetic_fixture_mode: bool = False,
    min_cell_trials_override: Optional[int] = None,
    required_experiments: Optional[Sequence[str]] = None,
    dns_extractor_fn: Callable[..., Any] = extract_dns_readiness,
    tcp_extractor_fn: Callable[..., Any] = extract_tcp_evidence,
) -> Dict[str, Any]:
    """
    Executes the full fail-closed Gate D + Gate E1-E8 prospective validation analysis.

    Returns the complete acceptance dictionary and writes all prospective CSV/JSON
    deliverables to `output_dir`.
    """
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    evidence_class = "SOFTWARE_VERIFICATION_SYNTHETIC" if synthetic_fixture_mode else "EMPIRICAL_LIVE_LABORATORY"

    # 0. Check prerequisite presence & pool disjointness
    missing_prereqs: List[str] = []
    for pname, pdir in (("pilot_dir", pilot_dir), ("calibration_dir", calibration_dir), ("confirmatory_dir", confirmatory_dir)):
        if pdir is None or not Path(pdir).is_dir():
            missing_prereqs.append(f"Missing {pname}: {pdir}")

    pool_paths = [Path(p).resolve() for p in (pilot_dir, calibration_dir, confirmatory_dir) if p is not None]
    pool_collision = len(pool_paths) != len(set(pool_paths))
    if pool_collision:
        missing_prereqs.append("CRITICAL: pilot_dir, calibration_dir, and confirmatory_dir MUST be strictly separate directories.")

    if missing_prereqs:
        verdict = "RACOG_V0_3_BLOCKED_BY_MISSING_PREREQUISITES"
        acc = {
            "verdict": verdict,
            "evidence_class": evidence_class,
            "calibration_executed": False,
            "confirmatory_validation_executed": False,
            "missing_prerequisites": missing_prereqs,
            "mandatory_acceptance_matrix": [],
        }
        _write_csv(output_dir / "racog_calibration_trials.csv", [], ("probe_id", "condition_id", "family", "status", "handshake_ms", "failure_duration_ms"))
        _write_csv(output_dir / "racog_calibration_summary.csv", [], ("condition_id", "family", "n_planned", "n_executed", "n_valid", "n_failed", "median_ms", "iqr_ms"))
        _write_csv(output_dir / "racog_validation_trials.csv", [], ("trial_id", "experiment_id", "variant_id", "condition_id", "status", "racog_p_eligibility"))
        _write_csv(output_dir / "racog_deviation_recovery.csv", [], ("experiment_id", "truth_layer", "component", "n", "bias_ms", "mae_ms", "rmse_ms", "beta", "overall_recovery_pass"))
        _write_csv(output_dir / "racog_component_leakage.csv", [], ("experiment_id", "injected_component", "observed_component", "n", "mean_leakage_ms", "leakage_slope", "within_margin", "status"))
        _write_csv(output_dir / "racog_mandatory_acceptance_matrix.csv", [], ("criterion_id", "passed", "status", "details"))
        (output_dir / "racog_validation_acceptance.json").write_text(json.dumps(acc, indent=2) + "\n", encoding="utf-8")
        return acc

    assert pilot_dir is not None and calibration_dir is not None and confirmatory_dir is not None
    pilot_dir = Path(pilot_dir).resolve()
    calibration_dir = Path(calibration_dir).resolve()
    confirmatory_dir = Path(confirmatory_dir).resolve()

    pilot_m, pilot_errs = _load_and_verify_manifest(pilot_dir, "pilot")
    cal_m, cal_errs = _load_and_verify_manifest(calibration_dir, "calibration")
    conf_m, conf_errs = _load_and_verify_manifest(confirmatory_dir, "confirmatory")

    # Enforce cross-pool ID & SHA-256 disjointness
    auth_errors = list(pilot_errs) + list(cal_errs) + list(conf_errs)
    seen_ids: Dict[str, str] = {}
    seen_shas: Dict[str, str] = {}
    for pname, man in (("pilot", pilot_m), ("calibration", cal_m), ("confirmatory", conf_m)):
        if not man or not isinstance(man.get("entries"), list):
            continue
        for ent in man["entries"]:
            eid = str(ent.get("trial_id") or ent.get("probe_id") or "")
            psha = str(ent.get("pcap_sha256") or "")
            if eid and eid in seen_ids and seen_ids[eid] != pname:
                auth_errors.append(f"Cross-pool trial_id/probe_id contamination: {eid} in {seen_ids[eid]} and {pname}")
            if eid:
                seen_ids[eid] = pname
            if psha and psha in seen_shas and seen_shas[psha] != pname:
                auth_errors.append(f"Cross-pool pcap_sha256 contamination: {psha[:12]} in {seen_shas[psha]} and {pname}")
            if psha:
                seen_shas[psha] = pname

    acceptance_matrix: List[Dict[str, Any]] = []
    acceptance_matrix.append({
        "criterion_id": "GATE_MANIFEST_AUTH_AND_POOL_DISJOINTNESS",
        "passed": len(auth_errors) == 0,
        "status": "PASS" if not auth_errors else "FAIL",
        "details": "All manifests authenticated and pools disjoint" if not auth_errors else "; ".join(auth_errors[:5]),
    })

    # 1. Pilot Uncertainty Characterization & Frozen Margin Check
    timer_wakeup_errs: List[float] = []
    socket_disp_errs: List[float] = []
    dns_proc_iqr_vals: List[float] = []
    pilot_handshakes: List[float] = []
    pilot_fail_durs: List[float] = []
    clock_unc_vals: List[float] = []
    pilot_ts_prec: Optional[float] = (pilot_m or {}).get("packet_ts_precision_ms")

    if pilot_m and isinstance(pilot_m.get("entries"), list):
        for ent in pilot_m["entries"]:
            kind = str(ent.get("pilot_kind", "probe"))
            pcap_abs = (pilot_dir / ent["pcap_path"]).resolve()
            if kind == "probe" and pcap_abs.is_file():
                pr = _extract_probe_handshake_ms(ent, pilot_dir, tcp_extractor_fn)
                if pr["handshake_ms"] is not None:
                    pilot_handshakes.append(pr["handshake_ms"])
                if pr["failure_duration_ms"] is not None:
                    pilot_fail_durs.append(pr["failure_duration_ms"])
            elif kind == "rvc" and ent.get("rvc_json_path"):
                rvc_path = (pilot_dir / ent["rvc_json_path"]).resolve()
                if rvc_path.is_file():
                    rdata = json.loads(rvc_path.read_text(encoding="utf-8"))
                    rt = rdata.get("ground_truth", {}).get("realized_telemetry_ms", {})
                    for wk in ("rd_timer_wakeup_overhead_ms", "cad_timer_wakeup_overhead_ms"):
                        if rt.get(wk) is not None:
                            timer_wakeup_errs.append(float(rt[wk]))
                    if rt.get("dispatch_timer_wakeup_overhead_ms") is not None:
                        socket_disp_errs.append(float(rt["dispatch_timer_wakeup_overhead_ms"]))
                    cm = rdata.get("clock_mapping", {})
                    if cm.get("clock_drift_bound_ms") is not None:
                        clock_unc_vals.append(float(cm["clock_drift_bound_ms"]))
                    if pcap_abs.is_file():
                        dsum = dns_extractor_fn(pcap_abs, str(ent.get("trial_id", "pilot")), str(ent.get("pcap_sha256", "")), str(ent.get("hostname", "probe.he.test")))
                        for rtt in (dsum.matched_a_rtt_ms, dsum.matched_aaaa_rtt_ms, dsum.matched_https_rtt_ms):
                            if rtt is not None:
                                dns_proc_iqr_vals.append(float(rtt))

    # Also allow explicit telemetry summaries recorded in pilot manifest when validated
    if pilot_m:
        if not timer_wakeup_errs and isinstance(pilot_m.get("timer_wakeup_errors_ms"), list):
            timer_wakeup_errs = [float(v) for v in pilot_m["timer_wakeup_errors_ms"]]
        if not socket_disp_errs and isinstance(pilot_m.get("socket_dispatch_errors_ms"), list):
            socket_disp_errs = [float(v) for v in pilot_m["socket_dispatch_errors_ms"]]
        if not dns_proc_iqr_vals and isinstance(pilot_m.get("dns_rtt_samples_ms"), list):
            dns_proc_iqr_vals = [float(v) for v in pilot_m["dns_rtt_samples_ms"]]

    from research.stats_utils import quantile_linear

    def _iqr(seq: Sequence[float]) -> Optional[float]:
        vals = sorted(float(x) for x in seq if x is not None and math.isfinite(float(x)))
        if len(vals) < 2:
            return None
        return quantile_linear(vals, 0.75) - quantile_linear(vals, 0.25)

    h_iqr = _iqr(pilot_handshakes)
    r_iqr = _iqr(dns_proc_iqr_vals)
    f_iqr = _iqr(pilot_fail_durs)
    clk_ms = max(clock_unc_vals) if clock_unc_vals else None

    budget = compute_uncertainty_budget(
        timer_wakeup_errors_ms=timer_wakeup_errs,
        socket_dispatch_errors_ms=socket_disp_errs,
        handshake_iqr_ms=h_iqr,
        resolver_iqr_ms=r_iqr,
        failure_iqr_ms=f_iqr,
        packet_ts_precision_ms=pilot_ts_prec,
        clock_alignment_ms=clk_ms,
        require_failure_iqr=True,
        max_permissible_uc_ms=float(inventory.get("uncertainty_contract", {}).get("max_permissible_uc_ms", MAX_PERMISSIBLE_UC_MS)),
    )
    pilot_report = {
        "evidence_class": evidence_class,
        "status": budget.status,
        "environment_sufficient": budget.environment_sufficient,
        "missing_dimensions": budget.missing_dimensions,
        "combined_standard_uncertainty_ms": budget.combined_standard_uncertainty_ms,
        "max_permissible_uc_ms": budget.max_permissible_uc_ms,
        "recommended_equivalence_margin_ms": budget.recommended_equivalence_margin_ms,
        "unbounded_2_5_uc_ms": budget.unbounded_2_5_uc_ms,
        "telemetry_sample_counts": {
            "timer_wakeup": len(timer_wakeup_errs),
            "socket_dispatch": len(socket_disp_errs),
            "handshake": len(pilot_handshakes),
            "dns_rtt": len(dns_proc_iqr_vals),
            "explicit_failure": len(pilot_fail_durs),
            "clock_brackets": len(clock_unc_vals),
        },
        "assumptions": budget.assumptions,
        "notes": budget.notes,
    }
    (output_dir / "racog_pilot_uncertainty.json").write_text(json.dumps(pilot_report, indent=2) + "\n", encoding="utf-8")

    frozen_margin_ok = bool(budget.environment_sufficient and budget.recommended_equivalence_margin_ms is not None and budget.recommended_equivalence_margin_ms <= MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS)
    frozen_margins_payload = {
        "evidence_class": evidence_class,
        "frozen": frozen_margin_ok,
        "status": budget.status,
        "m_eq_ms": budget.recommended_equivalence_margin_ms,
        "leakage_margin_ms": float(inventory.get("uncertainty_contract", {}).get("leakage_margin_ms", 3.0)),
        "leakage_slope_margin": float(inventory.get("uncertainty_contract", {}).get("leakage_slope_margin", 0.05)),
        "u_c_ms": budget.combined_standard_uncertainty_ms,
    }
    (output_dir / "racog_frozen_margins.json").write_text(json.dumps(frozen_margins_payload, indent=2) + "\n", encoding="utf-8")
    acceptance_matrix.append({
        "criterion_id": "GATE_PILOT_UNCERTAINTY_AND_FROZEN_MARGINS",
        "passed": frozen_margin_ok,
        "status": budget.status,
        "details": budget.notes,
    })

    # 2. Gate D Calibration Extraction & Summaries
    cal_trial_rows: List[Dict[str, Any]] = []
    cal_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    if cal_m and isinstance(cal_m.get("entries"), list):
        for ent in cal_m["entries"]:
            pcap_abs = (calibration_dir / ent["pcap_path"]).resolve()
            if pcap_abs.is_file():
                row = _extract_probe_handshake_ms(ent, calibration_dir, tcp_extractor_fn)
            else:
                row = {
                    "probe_id": str(ent.get("probe_id") or ent.get("trial_id")),
                    "condition_id": str(ent["scenario_id"]),
                    "family": str(ent["family"]),
                    "status": "CAPTURE_INCOMPLETE",
                    "handshake_ms": None,
                    "failure_duration_ms": None,
                    "curl_time_connect_ms": ent.get("curl_time_connect_ms"),
                    "reason": "Missing PCAP",
                }
            cal_trial_rows.append(row)
            cal_groups.setdefault((row["condition_id"], row["family"]), []).append(row)

    _write_csv(output_dir / "racog_calibration_trials.csv", cal_trial_rows)

    expected_cal_strata = {
        ("S0", "IPv4"): True, ("S0", "IPv6"): True,
        ("S1", "IPv4"): True, ("S1", "IPv6"): False,
        ("S2", "IPv4"): True, ("S2", "IPv6"): False,
        ("S3", "IPv4"): True, ("S3", "IPv6"): True,
        ("S4", "IPv4"): True, ("S4", "IPv6"): True,
        ("S6", "IPv4"): True, ("S6", "IPv6"): True,
    }
    min_cal_n = min_cell_trials_override if min_cell_trials_override is not None else 20
    cal_summaries: Dict[Tuple[str, str], CalibrationStratumSummary] = {}
    cal_summary_rows: List[Dict[str, Any]] = []
    cal_missing_or_failed: List[str] = []

    for (cond, fam), expects_viable in expected_cal_strata.items():
        grp = cal_groups.get((cond, fam), [])
        h_samples = [float(r["handshake_ms"]) for r in grp if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        f_samples = [float(r["failure_duration_ms"]) for r in grp if r["status"] == "EXPLICIT_FAILURE_RST" and r["failure_duration_ms"] is not None]
        n_failed = sum(1 for r in grp if r["status"] != "VALID_HANDSHAKE")
        summ = summarize_calibration_stratum(
            condition_id=cond,
            family=fam,
            handshake_samples_ms=h_samples,
            n_planned=len(grp) if grp else min_cal_n,
            n_failed=n_failed,
            failure_durations_ms=f_samples,
            calibration_id=(cal_m or {}).get("calibration_id", "gate-d-cal"),
            seed=seed,
            bootstrap_iters=min(500, bootstrap_iters),
        )
        cal_summaries[(cond, fam)] = summ

        if len(grp) < min_cal_n:
            cal_missing_or_failed.append(f"{cond}:{fam}:executed={len(grp)}<min={min_cal_n}")
        elif expects_viable and summ.n_valid == 0:
            cal_missing_or_failed.append(f"{cond}:{fam}:0_valid_handshakes_on_viable_stratum")
        elif cond == "S1" and fam == "IPv6" and summ.n_valid > 0:
            cal_missing_or_failed.append(f"S1:IPv6:unexpected_valid_handshakes={summ.n_valid}")
        elif cond == "S2" and fam == "IPv6" and (summ.failure_duration_median_ms is None or summ.n_valid > 0):
            cal_missing_or_failed.append("S2:IPv6:missing_calibrated_failure_duration_or_unexpected_success")

        cal_summary_rows.append({
            "condition_id": cond,
            "family": fam,
            "n_planned": summ.n_planned,
            "n_executed": summ.n_executed,
            "n_valid": summ.n_valid,
            "n_failed": summ.n_failed,
            "median_ms": round(summ.median_ms, 4) if summ.median_ms is not None else "",
            "iqr_ms": round(summ.iqr_ms, 4) if summ.iqr_ms is not None else "",
            "failure_duration_median_ms": round(summ.failure_duration_median_ms, 4) if summ.failure_duration_median_ms is not None else "",
            "failure_duration_iqr_ms": round(summ.failure_duration_iqr_ms, 4) if summ.failure_duration_iqr_ms is not None else "",
            "status": "PRESENT" if len(grp) >= min_cal_n else "INCOMPLETE_STRATUM",
        })

    _write_csv(output_dir / "racog_calibration_summary.csv", cal_summary_rows)
    cal_complete = len(cal_missing_or_failed) == 0
    acceptance_matrix.append({
        "criterion_id": "GATE_D_CALIBRATION_COMPLETENESS",
        "passed": cal_complete,
        "status": "PASS" if cal_complete else "FAIL",
        "details": "All required viable and failure strata calibrated" if cal_complete else "; ".join(cal_missing_or_failed),
    })

    # Build calibrated HandshakeReferences ONLY for scenarios whose calibration strata exist (never infer non-viability from missing)
    cal_hrefs: Dict[str, Optional[HandshakeReference]] = {}
    for cond in ("S0", "S1", "S2", "S3", "S4", "S6"):
        s_v4 = cal_summaries.get((cond, "IPv4"))
        s_v6 = cal_summaries.get((cond, "IPv6"))
        if s_v4 is None or s_v6 is None or s_v4.n_executed == 0 or s_v6.n_executed == 0:
            cal_hrefs[cond] = None
        else:
            cal_hrefs[cond] = build_calibrated_handshake_reference(s_v4, s_v6, is_stochastic=False, calibration_id=s_v4.calibration_id)

    # 3. Confirmatory E1-E8 Extraction & Per-Trial RACOG-P-C / RACOG-O-C
    val_rows: List[Dict[str, Any]] = []
    entries = list((conf_m or {}).get("entries", []))
    by_exp: Dict[str, List[Dict[str, Any]]] = {}

    for ent in entries:
        tid = str(ent["trial_id"])
        exp_id = str(ent["experiment_id"])
        var_id = str(ent["variant_id"])
        cond_id = str(ent["scenario_id"])
        hostname = str(ent.get("hostname", "trial.he.test"))
        pcap_abs = (confirmatory_dir / ent["pcap_path"]).resolve()
        psha = str(ent.get("pcap_sha256", ""))

        rvc_data: Dict[str, Any] = {}
        rvc_status = "MISSING_RVC"
        if ent.get("rvc_json_path"):
            rp = (confirmatory_dir / ent["rvc_json_path"]).resolve()
            if rp.is_file():
                rvc_data = json.loads(rp.read_text(encoding="utf-8"))
                rvc_status = str(rvc_data.get("status", "UNKNOWN"))
        ent["_rvc_data"] = rvc_data

        # Controlled responder verification for E5 drop vs missing evidence
        responder_drop_verified = False
        if ent.get("dns_rule") == "https_drop_controlled" and ent.get("responder_log_path"):
            rlog_p = (confirmatory_dir / ent["responder_log_path"]).resolve()
            if rlog_p.is_file():
                for line in rlog_p.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if ev.get("qtype") == "HTTPS" and ev.get("disposition") == "CONTROLLED_DROP":
                        responder_drop_verified = True
                        break

        href = cal_hrefs.get(cond_id)
        if not pcap_abs.is_file() or ent.get("capture_incomplete") or ent.get("packets_dropped_by_kernel", 0):
            row = {
                "trial_id": tid, "experiment_id": exp_id, "variant_id": var_id, "condition_id": cond_id,
                "status": "CAPTURE_INCOMPLETE", "rvc_status": rvc_status,
                "racog_p_eligibility": "CAPTURE_INCOMPLETE", "racog_o_eligibility": "CAPTURE_INCOMPLETE",
                "gp_ms": None, "go_ms": None, "k_pi_ms": None,
                "delta_i_ms": None, "delta_f_ms": None, "delta_s_ms": None, "delta_t_ms": None,
                "cw_minus_q_ms": None, "first_syn_family": None, "c_pi_ci_low_ms": None, "c_pi_ci_high_ms": None,
                "configured_x": None, "realized_x": None, "recovered_x_hat": None, "target_component": "",
                "responder_drop_verified": responder_drop_verified,
            }
            val_rows.append(row)
            by_exp.setdefault(exp_id, []).append({**ent, "_row": row})
            continue

        if href is None:
            row = {
                "trial_id": tid, "experiment_id": exp_id, "variant_id": var_id, "condition_id": cond_id,
                "status": "CALIBRATION_UNAVAILABLE", "rvc_status": rvc_status,
                "racog_p_eligibility": "REFERENCE_UNAVAILABLE", "racog_o_eligibility": "REFERENCE_UNAVAILABLE",
                "gp_ms": None, "go_ms": None, "k_pi_ms": None,
                "delta_i_ms": None, "delta_f_ms": None, "delta_s_ms": None, "delta_t_ms": None,
                "cw_minus_q_ms": None, "first_syn_family": None, "c_pi_ci_low_ms": None, "c_pi_ci_high_ms": None,
                "configured_x": None, "realized_x": None, "recovered_x_hat": None, "target_component": "",
                "responder_drop_verified": responder_drop_verified,
            }
            val_rows.append(row)
            by_exp.setdefault(exp_id, []).append({**ent, "_row": row})
            continue

        dsum = dns_extractor_fn(pcap_abs, tid, psha, hostname)
        tsum = tcp_extractor_fn(pcap_abs, hostname)

        if exp_id == "E6":
            if var_id == "RVC-FR-D10":
                pol = POLICY_FR_D10_SERVICE_AWARE
            elif var_id == "RVC-FR-D100":
                pol = POLICY_FR_D100_SERVICE_AWARE
            else:
                pol = POLICY_FT_SERVICE_AWARE
        elif ent.get("policy_id") == POLICY_FT_A_AAAA_ONLY.policy_id:
            pol = POLICY_FT_A_AAAA_ONLY
        else:
            pol = POLICY_FT_SERVICE_AWARE

        mres = evaluate_trial_racog(
            dns_summary=dsum,
            tcp_summary=tsum,
            policy=pol,
            handshake_ref=href,
            capture_incomplete=False,
            expects_explicit_failure_ipv6=(cond_id == "S2"),
        )

        # Propagate calibration uncertainty for calibrated strata
        c_v4 = [float(r["handshake_ms"]) for r in cal_groups.get((cond_id, "IPv4"), []) if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        c_v6 = [float(r["handshake_ms"]) for r in cal_groups.get((cond_id, "IPv6"), []) if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        f_v6 = [float(r["failure_duration_ms"]) for r in cal_groups.get((cond_id, "IPv6"), []) if r["status"] == "EXPLICIT_FAILURE_RST" and r["failure_duration_ms"] is not None]
        origin_candidates = [t for t in (dsum.q_earliest_s, dsum.a0_s, tsum.s0_s, tsum.sw_s) if t is not None]
        origin_s = min(origin_candidates) if origin_candidates else 0.0
        prop = propagate_calibration_uncertainty(
            dns_summary=dsum,
            policy=pol,
            origin_s=origin_s,
            samples_ipv4_ms=c_v4,
            samples_ipv6_ms=c_v6,
            viable_ipv4=href.viable_ipv4,
            viable_ipv6=href.viable_ipv6,
            failure_samples_ipv6_ms=f_v6,
            expects_explicit_failure_ipv6=(cond_id == "S2"),
            n_draws=min(200, bootstrap_iters),
            seed=seed,
        )

        cfg_x, real_x, rec_x, tgt_comp = _compute_expected_recovery_deviation(ent, mres)
        cw_q = (tsum.cw_s - dsum.q_earliest_s) * 1000.0 if (tsum.cw_s is not None and dsum.q_earliest_s is not None) else None
        trial_ok = (rvc_status == "OK" and mres.racog_p_eligibility == EligibilityStatus.ELIGIBLE and mres.decomposition_arithmetic_eligible)
        status_str = "OK" if trial_ok else f"FAIL({rvc_status}/{mres.racog_p_eligibility.value})"

        row = {
            "trial_id": tid,
            "experiment_id": exp_id,
            "variant_id": var_id,
            "condition_id": cond_id,
            "status": status_str,
            "rvc_status": rvc_status,
            "racog_p_eligibility": mres.racog_p_eligibility.value,
            "racog_o_eligibility": mres.racog_o_eligibility.value,
            "decomposition_arithmetic_eligible": mres.decomposition_arithmetic_eligible,
            "supported_component_interpretation_eligible": mres.supported_component_interpretation_eligible,
            "gp_ms": mres.gp_ms,
            "go_ms": mres.go_ms,
            "k_pi_ms": mres.k_pi_ms,
            "delta_i_ms": mres.delta_i_ms,
            "delta_f_ms": mres.delta_f_ms,
            "delta_s_ms": mres.delta_s_ms,
            "delta_t_ms": mres.delta_t_ms,
            "cw_minus_q_ms": round(cw_q, 4) if cw_q is not None else None,
            "first_syn_family": tsum.s0_family,
            "c_pi_ci_low_ms": round(prop["c_pi_ci_low_ms"], 4) if prop["c_pi_ci_low_ms"] is not None else None,
            "c_pi_ci_high_ms": round(prop["c_pi_ci_high_ms"], 4) if prop["c_pi_ci_high_ms"] is not None else None,
            "configured_x": cfg_x,
            "realized_x": real_x,
            "recovered_x_hat": rec_x,
            "target_component": tgt_comp,
            "responder_drop_verified": responder_drop_verified,
            "dns_service_state": dsum.service_state.value,
        }
        val_rows.append(row)
        by_exp.setdefault(exp_id, []).append({**ent, "_row": row})

    _write_csv(output_dir / "racog_validation_trials.csv", val_rows)

    # 4. Evaluate Every Prespecified Mandatory Experiment E1-E8 (Never Omit Incomplete Cells)
    m_eq = float(budget.recommended_equivalence_margin_ms) if budget.recommended_equivalence_margin_ms is not None else MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS
    leak_margin = float(inventory.get("uncertainty_contract", {}).get("leakage_margin_ms", 3.0))
    slope_margin = float(inventory.get("uncertainty_contract", {}).get("leakage_slope_margin", 0.05))
    min_exp_n = min_cell_trials_override if min_cell_trials_override is not None else 20

    rec_rows: List[Dict[str, Any]] = []
    leak_rows: List[Dict[str, Any]] = []

    req_exps = list(required_experiments) if required_experiments is not None else ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"]

    def _valid_eligible(items: Sequence[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], bool]:
        rows = [x["_row"] for x in items]
        all_ok = len(rows) > 0 and all(r["status"] == "OK" and r["gp_ms"] is not None for r in rows)
        return rows, all_ok

    # E1: Reference matching across S0, S1, S3, S4, S6
    if "E1" in req_exps:
        e1_items = by_exp.get("E1", [])
        e1_scens = ("S0", "S1", "S3", "S4", "S6")
        e1_fails: List[str] = []
        for sc in e1_scens:
            sc_items = [x for x in e1_items if x["_row"]["condition_id"] == sc]
            sc_rows, all_ok = _valid_eligible(sc_items)
            if len(sc_rows) < min_exp_n or not all_ok:
                e1_fails.append(f"{sc}:incomplete_or_failed(n={len(sc_rows)})")
                continue
            st = summarize_stratum_racog(sc_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e1_fails.append(f"{sc}:ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
        e1_pass = bool(frozen_margin_ok and not e1_fails)
        acceptance_matrix.append({
            "criterion_id": "E1_REFERENCE_MATCHING",
            "passed": e1_pass,
            "status": "PASS" if e1_pass else "FAIL",
            "details": "All E1 scenarios within frozen equivalence margin" if e1_pass else "; ".join(e1_fails),
        })

    # E2, E3, E4: Dual Recovery + Fail-Closed Cross-Component Leakage
    for exp_id, comp_key, req_vars, req_scen in (
        ("E2", "delta_f", ("RVC-CAD150", "RVC-CAD200", "RVC-BASE", "RVC-CAD300", "RVC-CAD350"), "S1"),
        ("E3", "delta_i", ("RVC-RD0", "RVC-BASE", "RVC-RD100", "RVC-RD150"), "S6"),
        ("E4", "delta_i", ("RVC-BASE", "RVC-DISPATCH50", "RVC-DISPATCH100"), "S0"),
    ):
        if exp_id not in req_exps:
            continue
        items = [x for x in by_exp.get(exp_id, []) if x["_row"]["condition_id"] == req_scen]
        rows, all_ok = _valid_eligible(items)
        var_counts = {v: sum(1 for r in rows if r["variant_id"] == v) for v in req_vars}
        missing_vars = [v for v, c in var_counts.items() if c < min_exp_n]

        other_keys = [k for k in ("delta_i", "delta_f", "delta_s", "delta_t") if k != comp_key]
        col_map = {"delta_i": "delta_i_ms", "delta_f": "delta_f_ms", "delta_s": "delta_s_ms", "delta_t": "delta_t_ms"}

        # Control group = RVC-BASE rows within this experiment
        ctrl_rows = [r for r in rows if r["variant_id"] == "RVC-BASE"]
        ctrl_dict = {k: [r[col_map[k]] for r in ctrl_rows] for k in other_keys}

        cfg_xs = [r["configured_x"] for r in rows]
        real_xs = [r["realized_x"] for r in rows]
        rec_ys = [r["recovered_x_hat"] for r in rows]
        all_finite = (
            bool(rows) and all_ok and not missing_vars
            and all(x is not None and math.isfinite(float(x)) for x in cfg_xs)
            and all(x is not None and math.isfinite(float(x)) for x in real_xs)
            and all(y is not None and math.isfinite(float(y)) for y in rec_ys)
        )

        rec_pass = False
        rec_detail = ""
        if all_finite:
            dual = evaluate_dual_ground_truth_recovery(
                configured_x=[float(x) for x in cfg_xs],
                realized_x=[float(x) for x in real_xs],
                recovered_x_hat=[float(y) for y in rec_ys],
                equivalence_margin_ms=m_eq,
                bootstrap_iters=min(500, bootstrap_iters),
                seed=seed,
            )
            for layer_name, metrics_d in (("configured", dual["relative_to_configured"]), ("realized", dual["relative_to_realized"])):
                rec_rows.append({"experiment_id": exp_id, "truth_layer": layer_name, "component": comp_key, **metrics_d})
            rec_pass = bool(dual["relative_to_configured"]["overall_recovery_pass"] and dual["relative_to_realized"]["overall_recovery_pass"] and frozen_margin_ok)
            rec_detail = (
                f"cfg(bias={dual['relative_to_configured']['bias_ms']},beta={dual['relative_to_configured']['beta']},"
                f"pass={dual['relative_to_configured']['overall_recovery_pass']}), "
                f"real(bias={dual['relative_to_realized']['bias_ms']},beta={dual['relative_to_realized']['beta']},"
                f"pass={dual['relative_to_realized']['overall_recovery_pass']})"
            )
        else:
            rec_rows.append({
                "experiment_id": exp_id, "truth_layer": "configured_and_realized", "component": comp_key,
                "n": len(rows), "overall_recovery_pass": False,
                "status": f"MISSING_OR_FAILED_DATA:missing_vars={missing_vars},all_ok={all_ok}",
            })
            rec_detail = f"Incomplete/failed sweep cells: missing_vars={missing_vars}, all_ok={all_ok}"

        # Fail-closed leakage check even if recovery failed (uses recovered target values where available)
        leak_inputs = {k: [r[col_map[k]] for r in rows] for k in other_keys}
        l_out = evaluate_component_leakage(
            injected_component=comp_key,
            target_values=cfg_xs,
            other_components=leak_inputs,
            leakage_margin_ms=leak_margin,
            slope_margin=slope_margin,
            control_components=ctrl_dict if ctrl_rows else None,
        )
        for lr in l_out:
            leak_rows.append({"experiment_id": exp_id, **lr})
        leak_pass = bool(l_out and all(lr["within_margin"] for lr in l_out) and all_ok and not missing_vars)

        acceptance_matrix.append({
            "criterion_id": f"{exp_id}_RECOVERY_AND_LEAKAGE",
            "passed": bool(rec_pass and leak_pass),
            "status": "PASS" if (rec_pass and leak_pass) else "FAIL",
            "details": f"{rec_detail}; leakage_pass={leak_pass}",
        })

    _write_csv(output_dir / "racog_deviation_recovery.csv", rec_rows)
    _write_csv(output_dir / "racog_component_leakage.csv", leak_rows)

    # E5: Service-record readiness (0/25/50/100 ms delays, controlled DROP authenticated, SVCB control)
    if "E5" in req_exps:
        e5_items = by_exp.get("E5", [])
        e5_fails: List[str] = []
        base_rows = {
            int(x.get("https_delay_ms", -1)): [it["_row"] for it in e5_items if it["_row"]["variant_id"] == "RVC-BASE" and it.get("https_delay_ms") == x.get("https_delay_ms") and it.get("dns_rule") != "https_drop_controlled" and not it.get("is_svcb_control")]
            for x in e5_items if x.get("https_delay_ms") is not None
        }
        wait_rows = {
            int(x.get("https_delay_ms", -1)): [it["_row"] for it in e5_items if it["_row"]["variant_id"] == "RVC-WAITALL" and it.get("https_delay_ms") == x.get("https_delay_ms") and it.get("dns_rule") != "https_drop_controlled" and not it.get("is_svcb_control")]
            for x in e5_items if x.get("https_delay_ms") is not None
        }
        for dms in (0, 25, 50, 100):
            br = base_rows.get(dms, [])
            wr = wait_rows.get(dms, [])
            if len(br) < min_exp_n or any(r["status"] != "OK" for r in br):
                e5_fails.append(f"RVC-BASE@{dms}ms:n={len(br)}")
            if len(wr) < min_exp_n or any(r["status"] != "OK" for r in wr):
                e5_fails.append(f"RVC-WAITALL@{dms}ms:n={len(wr)}")
        if not e5_fails and 100 in wait_rows and 100 in base_rows:
            # At 100ms HTTPS delay, RVC-WAITALL waits >= 100 ms -> higher GP than RVC-BASE capped at RD=50ms
            m_wait_100 = statistics.fmean(float(r["gp_ms"]) for r in wait_rows[100])
            m_base_100 = statistics.fmean(float(r["gp_ms"]) for r in base_rows[100])
            if m_wait_100 <= m_base_100 + 20.0:
                e5_fails.append(f"Expected WAITALL(100ms) GP ({m_wait_100:.2f}) > BASE(100ms) GP ({m_base_100:.2f}) + 20ms")
        drop_items = [it for it in e5_items if it.get("dns_rule") == "https_drop_controlled"]
        if len(drop_items) < min_exp_n or any(not it["_row"]["responder_drop_verified"] or it["_row"]["status"] == "CAPTURE_INCOMPLETE" for it in drop_items):
            e5_fails.append(f"controlled_drop:unverified_or_short(n={len(drop_items)})")
        svcb_items = [it for it in e5_items if it.get("is_svcb_control")]
        if len(svcb_items) < min_exp_n or any(it["_row"]["dns_service_state"] != "NEGATIVE" for it in svcb_items):
            e5_fails.append(f"svcb_control:missing_or_failed(n={len(svcb_items)})")
        e5_pass = bool(frozen_margin_ok and not e5_fails)
        acceptance_matrix.append({
            "criterion_id": "E5_SERVICE_RECORD_AND_SVCB_CONTROL",
            "passed": e5_pass,
            "status": "PASS" if e5_pass else "FAIL",
            "details": "E5 delays, controlled DROP auth, and SVCB control verified" if e5_pass else "; ".join(e5_fails),
        })

    # E6: Explicit Rejection FT vs calibrated FR-D10 vs FR-D100
    if "E6" in req_exps:
        e6_items = by_exp.get("E6", [])
        e6_fails: List[str] = []
        for var in ("RVC-BASE", "RVC-FR-D10", "RVC-FR-D100"):
            v_items = [x for x in e6_items if x["_row"]["variant_id"] == var]
            v_rows, ok = _valid_eligible(v_items)
            if len(v_rows) < min_exp_n or not ok:
                e6_fails.append(f"{var}:n={len(v_rows)},ok={ok}")
                continue
            st = summarize_stratum_racog(v_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e6_fails.append(f"{var}:ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
        e6_pass = bool(frozen_margin_ok and not e6_fails)
        acceptance_matrix.append({
            "criterion_id": "E6_EXPLICIT_REJECTION_FT_FR",
            "passed": e6_pass,
            "status": "PASS" if e6_pass else "FAIL",
            "details": "FT, FR-D10, and FR-D100 calibrated references match within M_eq" if e6_pass else "; ".join(e6_fails),
        })

    # E7: Common-mode DNS invariance (0, 100, 250, 500 ms across A, AAAA, and HTTPS)
    if "E7" in req_exps:
        e7_items = by_exp.get("E7", [])
        e7_fails: List[str] = []
        means_cwq: Dict[int, float] = {}
        for dms in (0, 100, 250, 500):
            lvl_items = [x for x in e7_items if x.get("common_mode_delay_ms") == dms]
            lvl_rows, ok = _valid_eligible(lvl_items)
            if len(lvl_rows) < min_exp_n or not ok:
                e7_fails.append(f"delay={dms}ms:n={len(lvl_rows)},ok={ok}")
                continue
            # Check HTTPS parity if SA
            for it in lvl_items:
                if it.get("shifted_qtypes") and "HTTPS" not in it["shifted_qtypes"]:
                    e7_fails.append(f"delay={dms}ms:missing_HTTPS_shift_parity")
                    break
            st = summarize_stratum_racog(lvl_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e7_fails.append(f"delay={dms}ms:gp_ci=[{ci_lo},{ci_hi}]")
            cwq_vals = [float(r["cw_minus_q_ms"]) for r in lvl_rows if r["cw_minus_q_ms"] is not None]
            if len(cwq_vals) != len(lvl_rows):
                e7_fails.append(f"delay={dms}ms:missing_cw_minus_q")
            else:
                means_cwq[dms] = statistics.fmean(cwq_vals)
        if 0 in means_cwq and 500 in means_cwq:
            shift_obs = means_cwq[500] - means_cwq[0]
            if shift_obs < 450.0:
                e7_fails.append(f"Cw-Q shift at +500ms ({shift_obs:.2f} ms) < 450 ms")
        e7_pass = bool(frozen_margin_ok and not e7_fails)
        acceptance_matrix.append({
            "criterion_id": "E7_COMMON_MODE_DNS_INVARIANCE",
            "passed": e7_pass,
            "status": "PASS" if e7_pass else "FAIL",
            "details": "RACOG-P-C invariant while Cw-Q scales with common-mode delay" if e7_pass else "; ".join(e7_fails),
        })

    # E8: Boundary transitions near RD=50 ms (48, 50, 52 ms)
    if "E8" in req_exps:
        e8_items = by_exp.get("E8", [])
        e8_fails: List[str] = []
        v6_rates: Dict[int, float] = {}
        for dms in (48, 50, 52):
            b_items = [x for x in e8_items if x.get("aaaa_delay_ms") == dms]
            b_rows, ok = _valid_eligible(b_items)
            if len(b_rows) < min_exp_n or not ok:
                e8_fails.append(f"aaaa={dms}ms:n={len(b_rows)},ok={ok}")
                continue
            v6_rates[dms] = sum(1 for r in b_rows if r["first_syn_family"] == "IPv6") / len(b_rows)
        if 48 in v6_rates and 52 in v6_rates:
            if v6_rates[48] < 0.8 or v6_rates[52] > 0.2:
                e8_fails.append(f"Expected boundary flip 48ms(v6={v6_rates[48]:.2f}) vs 52ms(v6={v6_rates[52]:.2f})")
        e8_pass = bool(not e8_fails)
        acceptance_matrix.append({
            "criterion_id": "E8_BOUNDARY_NEAR_RD50",
            "passed": e8_pass,
            "status": "PASS" if e8_pass else "FAIL",
            "details": f"Boundary transition rates={v6_rates}" if e8_pass else "; ".join(e8_fails),
        })

    _write_csv(output_dir / "racog_mandatory_acceptance_matrix.csv", acceptance_matrix)

    all_passed = all(c["passed"] for c in acceptance_matrix) and len(acceptance_matrix) >= 3
    if not auth_errors and not cal_complete and len(entries) == 0:
        verdict = "RACOG_V0_3_BLOCKED_BY_MISSING_PREREQUISITES"
    elif all_passed:
        verdict = "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE"
    else:
        verdict = "RACOG_V0_3_VALIDATION_FAILED"

    acceptance_payload = {
        "verdict": verdict,
        "evidence_class": evidence_class,
        "is_synthetic_software_verification": synthetic_fixture_mode,
        "calibration_executed": cal_complete,
        "confirmatory_validation_executed": len(val_rows) > 0,
        "all_mandatory_criteria_passed": all_passed,
        "frozen_m_eq_ms": m_eq if frozen_margin_ok else None,
        "u_c_ms": budget.combined_standard_uncertainty_ms,
        "pilot_status": budget.status,
        "auth_errors": auth_errors,
        "calibration_issues": cal_missing_or_failed,
        "mandatory_acceptance_matrix": acceptance_matrix,
    }
    (output_dir / "racog_validation_acceptance.json").write_text(json.dumps(acceptance_payload, indent=2) + "\n", encoding="utf-8")
    return acceptance_payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Run RACOG v0.3 Gate D & Gate E prospective validation analysis.")
    parser.add_argument("--pilot-dir", type=Path, required=True)
    parser.add_argument("--calibration-dir", type=Path, required=True)
    parser.add_argument("--confirmatory-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--bootstrap-iters", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261205)
    args = parser.parse_args()

    res = run_prospective_validation_pipeline(
        pilot_dir=args.pilot_dir,
        calibration_dir=args.calibration_dir,
        confirmatory_dir=args.confirmatory_dir,
        output_dir=args.output_dir,
        inventory_path=args.inventory,
        bootstrap_iters=args.bootstrap_iters,
        seed=args.seed,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["verdict"] == "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
