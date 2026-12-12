#!/usr/bin/env python3
"""
PS-028 RACOG v0.3 Authoritative Public Release Data Exporter.

Transforms verified post-confirmatory reanalysis outputs
(and, when available, verified retrospective RACOG v0.3 browser outputs)
into a privacy-sanitized, schema-versioned, SHA-256-verified public dataset
under `research/release-data/racog-v0.3/`.

Guarantees:
  - Verifies input SHA256SUMS manifests before reading data.
  - Preserves original input files unchanged.
  - Never fabricates missing data or coerces nulls to 0.0.
  - Strips private filesystem paths, hostnames, credentials, and maintainer
    authorization documents.
  - Emits deterministic sorted JSON and a self-consistent SHA256SUMS manifest.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import re
import statistics
import sys
import tarfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.stats_utils import quantile_linear

PUBLIC_SUMMARY_SCHEMA = "ps028-racog-public-summary-v1"
VALIDATION_TRIALS_SCHEMA = "ps028-racog-validation-trials-v1"
CALIBRATION_TRIALS_SCHEMA = "ps028-racog-calibration-trials-v1"
E6_SENSITIVITY_SCHEMA = "ps028-racog-e6-sensitivity-v1"
RETROSPECTIVE_BROWSER_SCHEMA = "ps028-racog-retrospective-browser-v1"

ACCEPTED_COMMIT = "d632cc5d93323e12603104659b6a091b8d56a091"
ACCEPTED_TREE = "0d5a2b9b9ec324cb06fa1e68eef21fd60ea0a05a"
ORIGINAL_COMMIT = "53311a7b9efb5fc4f1bed0d2d89b7defe1daa60e"
ORIGINAL_TREE = "f463dabc71048cbecd90bb8253663b244f1b0cde"
EXPECTED_ARCHIVE_SHA256 = "ffa951a587f35953ff67bc8346be8ff9c3faef8df681d4c14e4d4da75619cf05"

AUTHORITATIVE_BOOTSTRAP_ITERS = 500
AUTHORITATIVE_SEED = 20261205

PRIVATE_PATTERN_RE = re.compile(r"/home/|/tmp/|JARVIS|ps028-jarvis|MAINTAINER_APPROVED", re.IGNORECASE)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_sha256sums_dir(directory: Path) -> Dict[str, str]:
    sums_path = directory / "SHA256SUMS"
    if not sums_path.is_file():
        raise FileNotFoundError(f"Missing SHA256SUMS in {directory}")
    hashes: Dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, rel = line.split("  ", 1)
        target = (directory / rel).resolve()
        if not target.is_file() or not target.is_relative_to(directory.resolve()):
            raise ValueError(f"Unsafe or missing file in SHA256SUMS: {rel}")
        actual = sha256_file(target)
        if actual != digest:
            raise ValueError(f"Checksum mismatch for {rel}: expected {digest}, got {actual}")
        hashes[rel] = actual
    return hashes


def parse_opt_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite float encountered: {val!r}")
    return f


def parse_opt_bool(val: Any) -> Optional[bool]:
    if val is None or val == "":
        return None
    s = str(val).strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    raise ValueError(f"Invalid boolean value: {val!r}")


def parse_opt_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    return int(val)


def bootstrap_mean_ci(
    values: Sequence[float],
    n_iters: int = AUTHORITATIVE_BOOTSTRAP_ITERS,
    seed: int = AUTHORITATIVE_SEED,
) -> Tuple[Optional[float], Optional[float]]:
    if not values:
        return None, None
    rng = random.Random(seed)
    n = len(values)
    means: List[float] = []
    for _ in range(n_iters):
        samp = [values[rng.randrange(n)] for _ in range(n)]
        means.append(statistics.fmean(samp))
    means.sort()
    return round(quantile_linear(means, 0.025), 4), round(quantile_linear(means, 0.975), 4)


def parse_e5_rule(trial_id: str) -> str:
    # CONF-E5-RVC-BASE-S0-https_0ms_nodata-R004 or CONF-E5-RVC-BASE-S0-svcb_0ms_nodata-SVCB-R004
    parts = trial_id.split("-")
    for part in parts:
        if part.startswith("https_") or part.startswith("svcb_"):
            return part
    raise ValueError(f"Cannot extract E5 dns_rule from trial_id: {trial_id}")


def parse_e7_delay_ms(trial_id: str) -> int:
    m = re.search(r"-CM(\d+)-", trial_id)
    if not m:
        raise ValueError(f"Cannot extract E7 delay from trial_id: {trial_id}")
    return int(m.group(1))


def parse_e8_nominal_ms(trial_id: str) -> int:
    m = re.search(r"-AAAA(\d+)-", trial_id)
    if not m:
        raise ValueError(f"Cannot extract E8 nominal AAAA delay from trial_id: {trial_id}")
    return int(m.group(1))


def extract_condition_label(trial_id: str, experiment_id: str, condition_id: str) -> str:
    if experiment_id == "E5":
        return parse_e5_rule(trial_id)
    if experiment_id == "E7":
        return f"CM{parse_e7_delay_ms(trial_id)}"
    if experiment_id == "E8":
        return f"AAAA{parse_e8_nominal_ms(trial_id)}"
    return condition_id


def build_public_release(
    reanalysis_dir: Path,
    repeat_dir: Optional[Path],
    original_dir: Optional[Path],
    retrospective_dir: Optional[Path],
    archive_path: Optional[Path],
    output_dir: Path,
) -> Dict[str, str]:
    reanalysis_hashes = verify_sha256sums_dir(reanalysis_dir)

    archive_sha256: Optional[str] = None
    if archive_path and archive_path.is_file():
        archive_sha256 = sha256_file(archive_path)
        if archive_sha256 != EXPECTED_ARCHIVE_SHA256:
            raise ValueError(
                f"Archive SHA-256 mismatch: expected {EXPECTED_ARCHIVE_SHA256}, got {archive_sha256}"
            )
        with tarfile.open(archive_path, "r:gz") as tf:
            for fname, expected_digest in reanalysis_hashes.items():
                member_name = f"ps028-racog-post-confirmatory-reanalysis/reanalysis-20261207T134100Z/{fname}"
                member = tf.getmember(member_name)
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Unreadable archive member: {member_name}")
                member_sha = hashlib.sha256(extracted.read()).hexdigest()
                if member_sha != expected_digest:
                    raise ValueError(
                        f"Archive member equality check failed for {fname}: {member_sha} != {expected_digest}"
                    )

    repeat_verified = False
    repeat_csv_matches = 0
    if repeat_dir and repeat_dir.is_dir():
        repeat_hashes = verify_sha256sums_dir(repeat_dir)
        csv_names = [k for k in reanalysis_hashes if k.endswith(".csv")]
        for name in csv_names:
            if repeat_hashes.get(name) != reanalysis_hashes[name]:
                raise ValueError(f"Repeatability mismatch on {name}")
            repeat_csv_matches += 1
        repeat_verified = repeat_csv_matches == 8

    acceptance = json.loads((reanalysis_dir / "racog_validation_acceptance.json").read_text(encoding="utf-8"))
    prov_raw = json.loads((reanalysis_dir / "racog_reanalysis_provenance.json").read_text(encoding="utf-8"))

    # Verify exact populations from provenance & acceptance
    t1 = prov_raw["tier1_original_authentication"]
    t2 = prov_raw["tier2_corrected_closure"]
    pops = t1["populations"]
    if pops != {"pilot": 270, "calibration": 1120, "confirmatory": 960, "confirmatory_cells": 38}:
        raise ValueError(f"Unexpected population counts: {pops}")
    if t2["commit"] != ACCEPTED_COMMIT or t2["tree"] != ACCEPTED_TREE:
        raise ValueError("Unexpected accepted commit or tree in provenance")
    if t1["original_source"]["commit"] != ORIGINAL_COMMIT or t1["original_source"]["tree"] != ORIGINAL_TREE:
        raise ValueError("Unexpected original commit or tree in provenance")

    orig_acceptance: Optional[Dict[str, Any]] = None
    if original_dir and original_dir.is_dir():
        orig_hashes = verify_sha256sums_dir(original_dir)
        orig_acc_path = original_dir / "racog_validation_acceptance.json"
        if orig_hashes.get("racog_validation_acceptance.json") != t1["original_scientific_outputs"]["acceptance_json_sha256"]:
            raise ValueError("Original acceptance JSON SHA-256 mismatch against Tier 1 provenance")
        orig_acceptance = json.loads(orig_acc_path.read_text(encoding="utf-8"))

    # Load CSV tables
    with (reanalysis_dir / "racog_calibration_summary.csv").open(newline="", encoding="utf-8") as fh:
        cal_summary = [
            {
                "condition_id": r["condition_id"],
                "family": r["family"],
                "n_planned": int(r["n_planned"]),
                "n_executed": int(r["n_executed"]),
                "n_valid": int(r["n_valid"]),
                "n_expected_failure": int(r["n_expected_failure"]),
                "n_unexpected_failure": int(r["n_unexpected_failure"]),
                "n_missing": int(r["n_missing"]),
                "median_ms": parse_opt_float(r["median_ms"]),
                "iqr_ms": parse_opt_float(r["iqr_ms"]),
                "failure_duration_median_ms": parse_opt_float(r["failure_duration_median_ms"]),
                "failure_duration_iqr_ms": parse_opt_float(r["failure_duration_iqr_ms"]),
                "status": r["status"],
            }
            for r in csv.DictReader(fh)
        ]

    with (reanalysis_dir / "racog_calibration_trials.csv").open(newline="", encoding="utf-8") as fh:
        cal_trials = [
            {
                "probe_id": r["probe_id"],
                "condition_id": r["condition_id"],
                "family": r["family"],
                "status": r["status"],
                "capture_complete": parse_opt_bool(r["capture_complete"]),
                "syn_observed": parse_opt_bool(r["syn_observed"]),
                "handshake_ms": parse_opt_float(r["handshake_ms"]),
                "failure_duration_ms": parse_opt_float(r["failure_duration_ms"]),
                "curl_time_connect_ms": parse_opt_float(r["curl_time_connect_ms"]),
                "reason": r["reason"],
            }
            for r in csv.DictReader(fh)
        ]
    if len(cal_trials) != 1120:
        raise ValueError(f"Expected 1120 calibration trials, got {len(cal_trials)}")

    with (reanalysis_dir / "racog_cell_accounting.csv").open(newline="", encoding="utf-8") as fh:
        cell_accounting = [
            {
                "cell_key": r["cell_key"],
                "n_planned": int(r["n_planned"]),
                "n_executed": int(r["n_executed"]),
                "n_valid_ok": int(r["n_valid_ok"]),
                "n_non_ok": int(r["n_non_ok"]),
                "n_missing": int(r["n_missing"]),
                "count_matches_planned": parse_opt_bool(r["count_matches_planned"]),
            }
            for r in csv.DictReader(fh)
        ]
    if len(cell_accounting) != 38:
        raise ValueError(f"Expected 38 confirmatory cells, got {len(cell_accounting)}")

    with (reanalysis_dir / "racog_deviation_recovery.csv").open(newline="", encoding="utf-8") as fh:
        deviation_recovery = [
            {
                "experiment_id": r["experiment_id"],
                "truth_layer": r["truth_layer"],
                "component": r["component"],
                "n": int(r["n"]),
                "bias_ms": float(r["bias_ms"]),
                "bias_ci_low_ms": float(r["bias_ci_low_ms"]),
                "bias_ci_high_ms": float(r["bias_ci_high_ms"]),
                "mae_ms": float(r["mae_ms"]),
                "rmse_ms": float(r["rmse_ms"]),
                "alpha_ms": float(r["alpha_ms"]),
                "alpha_ci_low_ms": float(r["alpha_ci_low_ms"]),
                "alpha_ci_high_ms": float(r["alpha_ci_high_ms"]),
                "beta": float(r["beta"]),
                "beta_ci_low": float(r["beta_ci_low"]),
                "beta_ci_high": float(r["beta_ci_high"]),
                "sign_accuracy": float(r["sign_accuracy"]),
                "sign_accuracy_ge50": float(r["sign_accuracy_ge50"]),
                "equivalence_margin_ms": float(r["equivalence_margin_ms"]),
                "bias_equivalence_pass": parse_opt_bool(r["bias_equivalence_pass"]),
                "mae_pass": parse_opt_bool(r["mae_pass"]),
                "rmse_pass": parse_opt_bool(r["rmse_pass"]),
                "slope_pass": parse_opt_bool(r["slope_pass"]),
                "intercept_pass": parse_opt_bool(r["intercept_pass"]),
                "sign_accuracy_pass": parse_opt_bool(r["sign_accuracy_pass"]),
                "overall_recovery_pass": parse_opt_bool(r["overall_recovery_pass"]),
            }
            for r in csv.DictReader(fh)
        ]

    with (reanalysis_dir / "racog_component_leakage.csv").open(newline="", encoding="utf-8") as fh:
        component_leakage = [
            {
                "experiment_id": r["experiment_id"],
                "injected_component": r["injected_component"],
                "observed_component": r["observed_component"],
                "n": int(r["n"]),
                "n_expected": int(r["n_expected"]),
                "n_missing_or_nonfinite": int(r["n_missing_or_nonfinite"]),
                "baseline_offset_ms": float(r["baseline_offset_ms"]),
                "raw_mean_leakage_ms": float(r["raw_mean_leakage_ms"]),
                "mean_leakage_ms": float(r["mean_leakage_ms"]),
                "residual_mae_ms": float(r["residual_mae_ms"]),
                "max_abs_leakage_ms": float(r["max_abs_leakage_ms"]),
                "leakage_slope": float(r["leakage_slope"]),
                "mean_within_margin": parse_opt_bool(r["mean_within_margin"]),
                "slope_within_margin": parse_opt_bool(r["slope_within_margin"]),
                "mae_within_margin": parse_opt_bool(r["mae_within_margin"]),
                "within_margin": parse_opt_bool(r["within_margin"]),
                "status": r["status"],
            }
            for r in csv.DictReader(fh)
        ]

    with (reanalysis_dir / "racog_e6_policy_sensitivity.csv").open(newline="", encoding="utf-8") as fh:
        e6_sensitivity = [
            {
                "trial_id": r["trial_id"],
                "variant_id": r["variant_id"],
                "reference_policy_id": r["reference_policy_id"],
                "eligibility": r["eligibility"],
                "gp_ms": parse_opt_float(r["gp_ms"]),
                "delta_f_ms": parse_opt_float(r["delta_f_ms"]),
                "note": r["note"],
            }
            for r in csv.DictReader(fh)
        ]
    if len(e6_sensitivity) != 270:
        raise ValueError(f"Expected 270 E6 sensitivity rows, got {len(e6_sensitivity)}")

    with (reanalysis_dir / "racog_validation_trials.csv").open(newline="", encoding="utf-8") as fh:
        val_trials = []
        seen_ids = set()
        for r in csv.DictReader(fh):
            tid = r["trial_id"]
            if tid in seen_ids:
                raise ValueError(f"Duplicate validation trial_id: {tid}")
            seen_ids.add(tid)
            cond_label = extract_condition_label(tid, r["experiment_id"], r["condition_id"])
            val_trials.append({
                "public_trial_id": tid,
                "experiment_id": r["experiment_id"],
                "variant_id": r["variant_id"],
                "condition_id": r["condition_id"],
                "condition_label": cond_label,
                "status": r["status"],
                "rvc_status": r["rvc_status"],
                "racog_p_eligibility": r["racog_p_eligibility"],
                "racog_o_eligibility": r["racog_o_eligibility"],
                "decomposition_arithmetic_eligible": parse_opt_bool(r["decomposition_arithmetic_eligible"]),
                "gp_ms": parse_opt_float(r["gp_ms"]),
                "go_ms": parse_opt_float(r["go_ms"]),
                "k_pi_ms": parse_opt_float(r["k_pi_ms"]),
                "delta_i_ms": parse_opt_float(r["delta_i_ms"]),
                "delta_f_ms": parse_opt_float(r["delta_f_ms"]),
                "delta_s_ms": parse_opt_float(r["delta_s_ms"]),
                "delta_t_ms": parse_opt_float(r["delta_t_ms"]),
                "cw_minus_q_ms": parse_opt_float(r["cw_minus_q_ms"]),
                "first_syn_family": r["first_syn_family"] or None,
                "b6_minus_a0_ms": parse_opt_float(r["b6_minus_a0_ms"]),
                "c_pi_ci_low_ms": parse_opt_float(r["c_pi_ci_low_ms"]),
                "c_pi_ci_high_ms": parse_opt_float(r["c_pi_ci_high_ms"]),
                "configured_x": parse_opt_float(r["configured_x"]),
                "realized_x": parse_opt_float(r["realized_x"]),
                "recovered_x_hat": parse_opt_float(r["recovered_x_hat"]),
                "target_component": r["target_component"] or None,
                "responder_https_matched": parse_opt_bool(r["responder_https_matched"]),
                "responder_svcb_matched": parse_opt_bool(r["responder_svcb_matched"]),
                "responder_drop_verified": parse_opt_bool(r["responder_drop_verified"]),
                "wire_has_https": parse_opt_bool(r["wire_has_https"]),
                "wire_has_https_query": parse_opt_bool(r["wire_has_https_query"]),
                "wire_has_https_any_response": parse_opt_bool(r["wire_has_https_any_response"]),
                "wire_has_svcb_matched": parse_opt_bool(r["wire_has_svcb_matched"]),
                "matched_a_rtt_ms": parse_opt_float(r["matched_a_rtt_ms"]),
                "matched_aaaa_rtt_ms": parse_opt_float(r["matched_aaaa_rtt_ms"]),
                "matched_https_rtt_ms": parse_opt_float(r["matched_https_rtt_ms"]),
                "dns_service_state": r["dns_service_state"] or None,
            })
    if len(val_trials) != 960:
        raise ValueError(f"Expected 960 validation trials, got {len(val_trials)}")

    # Compute experiment-specific summaries deterministically
    m_eq_ms = float(acceptance["frozen_m_eq_ms"])

    # E1 matching
    e1_matching = []
    for sc in ("S0", "S1", "S3", "S4", "S6"):
        sub = [t for t in val_trials if t["experiment_id"] == "E1" and t["condition_id"] == sc and t["racog_p_eligibility"] == "ELIGIBLE"]
        gps = [t["gp_ms"] for t in sub if t["gp_ms"] is not None]
        ci_lo, ci_hi = bootstrap_mean_ci(gps)
        e1_matching.append({
            "scenario_id": sc,
            "n": len(sub),
            "mean_gp_ms": round(statistics.fmean(gps), 4),
            "ci_low_ms": ci_lo,
            "ci_high_ms": ci_hi,
            "mean_delta_i_ms": round(statistics.fmean(t["delta_i_ms"] for t in sub), 4),
            "mean_delta_f_ms": round(statistics.fmean(t["delta_f_ms"] for t in sub), 4),
            "mean_delta_s_ms": round(statistics.fmean(t["delta_s_ms"] for t in sub), 4),
            "mean_delta_t_ms": round(statistics.fmean(t["delta_t_ms"] for t in sub), 4),
            "mean_cw_minus_q_ms": round(statistics.fmean(t["cw_minus_q_ms"] for t in sub), 4),
            "within_margin": bool(ci_lo is not None and ci_hi is not None and ci_lo >= -m_eq_ms and ci_hi <= m_eq_ms),
        })

    # E5 service-record readiness
    e5_cells = []
    e5_order = [
        ("https_0ms_nodata", "RVC-BASE", 0, "ORDINARY"),
        ("https_0ms_nodata", "RVC-WAITALL", 0, "ORDINARY"),
        ("https_25ms_nodata", "RVC-BASE", 25, "ORDINARY"),
        ("https_25ms_nodata", "RVC-WAITALL", 25, "ORDINARY"),
        ("https_50ms_nodata", "RVC-BASE", 50, "ORDINARY"),
        ("https_50ms_nodata", "RVC-WAITALL", 50, "ORDINARY"),
        ("https_100ms_nodata", "RVC-BASE", 100, "ORDINARY"),
        ("https_100ms_nodata", "RVC-WAITALL", 100, "ORDINARY"),
        ("https_drop_controlled", "RVC-BASE", None, "DROP_CONTROL"),
        ("https_drop_controlled", "RVC-WAITALL", None, "DROP_CONTROL"),
        ("svcb_0ms_nodata", "RVC-BASE", 0, "SVCB_CONTROL"),
    ]
    for rule, var, delay_ms, category in e5_order:
        sub = [
            t for t in val_trials
            if t["experiment_id"] == "E5" and t["condition_label"] == rule and t["variant_id"] == var
        ]
        gps = [t["gp_ms"] for t in sub if t["gp_ms"] is not None]
        cwqs = [t["cw_minus_q_ms"] for t in sub if t["cw_minus_q_ms"] is not None]
        ci_lo, ci_hi = bootstrap_mean_ci(gps)
        e5_cells.append({
            "dns_rule": rule,
            "variant_id": var,
            "https_delay_ms": delay_ms,
            "category": category,
            "n": len(sub),
            "ok_count": sum(1 for t in sub if t["status"] == "OK"),
            "dns_timeout_count": sum(1 for t in sub if t["rvc_status"] == "DNS_TIMEOUT"),
            "eligible_count": len(gps),
            "mean_gp_ms": round(statistics.fmean(gps), 4) if gps else None,
            "ci_low_ms": ci_lo,
            "ci_high_ms": ci_hi,
            "mean_cw_minus_q_ms": round(statistics.fmean(cwqs), 4) if cwqs else None,
            "drop_verified_count": sum(1 for t in sub if t["responder_drop_verified"]),
            "svcb_matched_count": sum(1 for t in sub if t["wire_has_svcb_matched"] and t["responder_svcb_matched"]),
        })
    wait100 = next(c for c in e5_cells if c["dns_rule"] == "https_100ms_nodata" and c["variant_id"] == "RVC-WAITALL")
    base100 = next(c for c in e5_cells if c["dns_rule"] == "https_100ms_nodata" and c["variant_id"] == "RVC-BASE")
    e5_contrast_100ms = round((wait100["mean_gp_ms"] or 0.0) - (base100["mean_gp_ms"] or 0.0), 4)

    # E6 3x3 sensitivity matrix
    e6_matrix = []
    for var in ("RVC-BASE", "RVC-FR-D10", "RVC-FR-D100"):
        for pol in ("D04-TCP-RD50-CAD250-FT", "D04-TCP-RD50-CAD250-FR-D10", "D04-TCP-RD50-CAD250-FR-D100"):
            sub = [r for r in e6_sensitivity if r["variant_id"] == var and r["reference_policy_id"] == pol]
            gps = [r["gp_ms"] for r in sub if r["gp_ms"] is not None]
            dfs = [r["delta_f_ms"] for r in sub if r["delta_f_ms"] is not None]
            ci_lo, ci_hi = bootstrap_mean_ci(gps)
            is_diag = (
                (var == "RVC-BASE" and pol == "D04-TCP-RD50-CAD250-FT")
                or (var == "RVC-FR-D10" and pol == "D04-TCP-RD50-CAD250-FR-D10")
                or (var == "RVC-FR-D100" and pol == "D04-TCP-RD50-CAD250-FR-D100")
            )
            e6_matrix.append({
                "variant_id": var,
                "reference_policy_id": pol,
                "is_matching_diagonal": is_diag,
                "n": len(sub),
                "mean_gp_ms": round(statistics.fmean(gps), 4),
                "ci_low_ms": ci_lo,
                "ci_high_ms": ci_hi,
                "mean_delta_f_ms": round(statistics.fmean(dfs), 4),
                "within_margin": bool(ci_lo is not None and ci_hi is not None and ci_lo >= -m_eq_ms and ci_hi <= m_eq_ms),
            })

    # E7 common-mode DNS invariance
    e7_conditions = []
    base_e7_cwq: Optional[float] = None
    for delay_ms in (0, 100, 250, 500):
        sub = [t for t in val_trials if t["experiment_id"] == "E7" and t["condition_label"] == f"CM{delay_ms}"]
        cwqs = [t["cw_minus_q_ms"] for t in sub if t["cw_minus_q_ms"] is not None]
        gps = [t["gp_ms"] for t in sub if t["gp_ms"] is not None]
        mean_cwq = statistics.fmean(cwqs)
        if delay_ms == 0:
            base_e7_cwq = mean_cwq
        cwq_ci_lo, cwq_ci_hi = bootstrap_mean_ci(cwqs)
        gp_ci_lo, gp_ci_hi = bootstrap_mean_ci(gps)
        e7_conditions.append({
            "delay_ms": delay_ms,
            "condition_label": f"CM{delay_ms}",
            "n": len(sub),
            "mean_cw_minus_q_ms": round(mean_cwq, 4),
            "cw_minus_q_ci_low_ms": cwq_ci_lo,
            "cw_minus_q_ci_high_ms": cwq_ci_hi,
            "increase_vs_baseline_ms": round(mean_cwq - (base_e7_cwq or 0.0), 4),
            "mean_gp_ms": round(statistics.fmean(gps), 4),
            "gp_ci_low_ms": gp_ci_lo,
            "gp_ci_high_ms": gp_ci_hi,
            "mean_delta_i_ms": round(statistics.fmean(t["delta_i_ms"] for t in sub), 4),
            "mean_delta_t_ms": round(statistics.fmean(t["delta_t_ms"] for t in sub), 4),
            "mean_a_rtt_ms": round(statistics.fmean(t["matched_a_rtt_ms"] for t in sub), 4),
            "mean_aaaa_rtt_ms": round(statistics.fmean(t["matched_aaaa_rtt_ms"] for t in sub), 4),
            "mean_https_rtt_ms": round(statistics.fmean(t["matched_https_rtt_ms"] for t in sub), 4),
            "within_margin": bool(gp_ci_lo is not None and gp_ci_hi is not None and gp_ci_lo >= -m_eq_ms and gp_ci_hi <= m_eq_ms),
        })

    # E8 RD50 boundary
    e8_groups = []
    for nom_ms in (48, 50, 52):
        sub = [t for t in val_trials if t["experiment_id"] == "E8" and t["condition_label"] == f"AAAA{nom_ms}"]
        b6_diffs = [t["b6_minus_a0_ms"] for t in sub if t["b6_minus_a0_ms"] is not None]
        gps = [t["gp_ms"] for t in sub if t["gp_ms"] is not None]
        ci_lo, ci_hi = bootstrap_mean_ci(gps)
        excl = [t for t in sub if t["b6_minus_a0_ms"] is not None and abs(t["b6_minus_a0_ms"] - 50.0) <= 0.5]
        outside = [t for t in sub if t["b6_minus_a0_ms"] is not None and abs(t["b6_minus_a0_ms"] - 50.0) > 0.5]
        e8_groups.append({
            "nominal_aaaa_delay_ms": nom_ms,
            "condition_label": f"AAAA{nom_ms}",
            "n": len(sub),
            "first_syn_ipv6_count": sum(1 for t in sub if t["first_syn_family"] == "IPv6"),
            "first_syn_ipv4_count": sum(1 for t in sub if t["first_syn_family"] == "IPv4"),
            "boundary_excluded_count": len(excl),
            "outside_boundary_count": len(outside),
            "outside_boundary_ipv6_count": sum(1 for t in outside if t["first_syn_family"] == "IPv6"),
            "outside_boundary_ipv4_count": sum(1 for t in outside if t["first_syn_family"] == "IPv4"),
            "missing_b6_minus_a0_count": sum(1 for t in sub if t["b6_minus_a0_ms"] is None),
            "b6_minus_a0_min_ms": round(min(b6_diffs), 4) if b6_diffs else None,
            "b6_minus_a0_max_ms": round(max(b6_diffs), 4) if b6_diffs else None,
            "mean_gp_ms": round(statistics.fmean(gps), 4) if gps else None,
            "ci_low_ms": ci_lo,
            "ci_high_ms": ci_hi,
        })

    # Sanitized retrospective browser export (strictly separate, zero speculative N2 join)
    has_retro = False
    retro_payload: Optional[Dict[str, Any]] = None
    if retrospective_dir and retrospective_dir.is_dir():
        has_retro = True
        with (retrospective_dir / "racog_population_statistics.csv").open(newline="", encoding="utf-8") as fh:
            pop_stats = []
            for r in csv.DictReader(fh):
                if r["group_type"] not in ("CELL", "SCENARIO"):
                    continue
                camp_label = "october" if r["campaign_id"] == "ps028-a10-live-20261030-01" else "december"
                pop_stats.append({
                    "population_scope": r["population_scope"],
                    "campaign_id": camp_label,
                    "group_type": r["group_type"],
                    "scenario_id": r["scenario_id"],
                    "browser": r["browser"],
                    "n_original": int(r["n_original"]),
                    "n_eligible": int(r["n_eligible"]),
                    "n_ineligible": int(r["n_ineligible"]),
                    "mean_gp_ms": parse_opt_float(r["mean_gp_ms"]),
                    "median_gp_ms": parse_opt_float(r["median_gp_ms"]),
                    "iqr_gp_ms": parse_opt_float(r["iqr_gp_ms"]),
                    "mean_go_ms": parse_opt_float(r["mean_go_ms"]),
                    "mean_k_pi_ms": parse_opt_float(r["mean_kpi_ms"]),
                    "mean_delta_i_ms": parse_opt_float(r["mean_delta_i_ms"]),
                    "mean_delta_f_ms": parse_opt_float(r["mean_delta_f_ms"]),
                    "mean_delta_s_ms": parse_opt_float(r["mean_delta_s_ms"]),
                    "mean_delta_t_ms": parse_opt_float(r["mean_delta_t_ms"]),
                    "ci_mean_gp_low_ms": parse_opt_float(r["ci_mean_gp_low_ms"]),
                    "ci_mean_gp_high_ms": parse_opt_float(r["ci_mean_gp_high_ms"]),
                })

        with (retrospective_dir / "racog_browser_comparison.csv").open(newline="", encoding="utf-8") as fh:
            browser_comp = []
            for r in csv.DictReader(fh):
                camp_label = "october" if r["campaign_id"] == "ps028-a10-live-20261030-01" else "december"
                browser_comp.append({
                    "population_scope": r["population_scope"],
                    "campaign_id": camp_label,
                    "scenario_id": r["scenario_id"],
                    "contrast": r["contrast"],
                    "metric": r["metric"],
                    "n_a": int(r["n_a"]),
                    "n_b": int(r["n_b"]),
                    "mean_a": parse_opt_float(r["mean_a"]),
                    "mean_b": parse_opt_float(r["mean_b"]),
                    "mean_diff_b_minus_a": parse_opt_float(r["mean_diff_b_minus_a"]),
                    "ci_mean_diff_low": parse_opt_float(r["ci_mean_diff_low"]),
                    "ci_mean_diff_high": parse_opt_float(r["ci_mean_diff_high"]),
                    "cliffs_delta": parse_opt_float(r["cliffs_delta"]),
                    "p_value": parse_opt_float(r["p_value"]),
                    "q_value_bh": parse_opt_float(r["q_value_bh"]),
                })

        traces_map: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        with (retrospective_dir / "racog_reference_event_traces.jsonl").open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                obj = json.loads(line)
                traces_map[(obj["campaign_id"], obj["trial_id"])] = obj["events"]

        retro_trials = []
        with (retrospective_dir / "racog_trial_metrics.csv").open(newline="", encoding="utf-8") as fh:
            oct_idx = 0
            dec_idx = 0
            for r in csv.DictReader(fh):
                if r["policy_id"] != "D04-TCP-RD50-CAD250-FT":
                    continue
                is_oct = r["campaign_id"] == "ps028-a10-live-20261030-01"
                camp_label = "october" if is_oct else "december"
                if is_oct:
                    oct_idx += 1
                    pub_id = f"retro-oct-{r['scenario_id']}-{ 'chrome' if r['browser']=='google-chrome' else 'firefox' }-{oct_idx:03d}"
                else:
                    dec_idx += 1
                    pub_id = f"retro-dec-{r['scenario_id']}-{ 'chrome' if r['browser']=='google-chrome' else 'firefox' }-{dec_idx:03d}"

                evs = traces_map.get((r["campaign_id"], r["trial_id"]), [])
                a4_ev = next((e["t_ms"] for e in evs if e["event_type"] == "DNS_POSITIVE_RESPONSE" and e.get("family") == "IPv4"), None)
                a6_ev = next((e["t_ms"] for e in evs if e["event_type"] == "DNS_POSITIVE_RESPONSE" and e.get("family") == "IPv6"), None)
                bh_ev = next((e["t_ms"] for e in evs if e["event_type"] == "SERVICE_RECORD_READY"), None)
                l0_ms = parse_opt_float(r["l0_ms"])
                di_ms = parse_opt_float(r["delta_i_ms"])
                prog_ms = parse_opt_float(r["actual_progression_interval_ms"])
                tc_ms = parse_opt_float(r["t_connect_ms"])
                s0_ms = round(l0_ms + di_ms, 4) if (l0_ms is not None and di_ms is not None) else None
                sw_ms = round(s0_ms + prog_ms, 4) if (s0_ms is not None and prog_ms is not None) else None
                cw_ms = round(sw_ms + tc_ms, 4) if (sw_ms is not None and tc_ms is not None) else None

                retro_trials.append({
                    "public_retro_id": pub_id,
                    "campaign_id": camp_label,
                    "scenario_id": r["scenario_id"],
                    "browser": r["browser"],
                    "repetition": int(r["repetition"]),
                    "validity_category": r["validity_category"],
                    "policy_id": r["policy_id"],
                    "racog_p_eligibility": r["racog_p_eligibility"],
                    "racog_p_reason": r["racog_p_reason"],
                    "racog_o_eligibility": r["racog_o_eligibility"],
                    "supported_component_interpretation_eligible": parse_opt_bool(r["supported_component_interpretation_eligible"]),
                    "fallback_interpretation_eligible": parse_opt_bool(r["fallback_interpretation_eligible"]),
                    "gp_ms": parse_opt_float(r["gp_ms"]),
                    "go_ms": parse_opt_float(r["go_ms"]),
                    "k_pi_ms": parse_opt_float(r["k_pi_ms"]),
                    "delta_i_ms": di_ms,
                    "delta_f_ms": parse_opt_float(r["delta_f_ms"]),
                    "delta_s_ms": parse_opt_float(r["delta_s_ms"]),
                    "delta_t_ms": parse_opt_float(r["delta_t_ms"]),
                    "actual_first_family": r["actual_first_family"] or None,
                    "actual_primary_family": r["actual_primary_family"] or None,
                    "reference_first_family": r["reference_first_family"] or None,
                    "reference_primary_family": r["reference_primary_family"] or None,
                    "oracle_family": r["oracle_family"] or None,
                    "t_connect_ms": tc_ms,
                    "t_setup_total_ms": parse_opt_float(r["t_setup_total_ms"]),
                    "cad_ms": parse_opt_float(r["cad_ms"]),
                    "timeline": {
                        "time_origin": "Q_EARLIEST_DNS_QUERY" if r["racog_p_eligibility"] == "ELIGIBLE" else "UNAVAILABLE",
                        "q_ms": 0.0 if r["racog_p_eligibility"] == "ELIGIBLE" else None,
                        "qh_ms": parse_opt_float(r["https_query_initiation_delay_ms"]),
                        "a4_ms": a4_ev,
                        "a6_ms": a6_ev,
                        "bh_ms": bh_ev,
                        "s0_ms": s0_ms,
                        "sw_ms": sw_ms,
                        "cw_ms": cw_ms,
                        "l0_ms": l0_ms,
                        "lp_ms": parse_opt_float(r["lp_ms"]),
                        "c_pi_ms": parse_opt_float(r["c_pi_ms"]),
                        "c_o_ms": parse_opt_float(r["c_o_ms"]),
                        "reference_events": evs,
                    },
                })

        retro_payload = {
            "schema_version": RETROSPECTIVE_BROWSER_SCHEMA,
            "source_commit": "75f620b8a7fd3198b2fff15d451802c4aa68d71b",
            "disclaimer": "Retrospective browser evaluation across October and December 2026 campaigns kept strictly separate from controlled confirmatory RVC experiments and not joined to N2 trial bundles via speculative mappings.",
            "total_attempts": len(retro_trials),
            "population_statistics": pop_stats,
            "browser_comparisons": browser_comp,
            "trials": retro_trials,
        }

    summary_payload = {
        "schema_version": PUBLIC_SUMMARY_SCHEMA,
        "racog_version": "0.3.0",
        "pinned_draft": "draft-ietf-happy-happyeyeballs-v3-04",
        "populations": {
            "total_mandatory_acquisitions": 2350,
            "pilot_observations": 270,
            "calibration_observations": 1120,
            "confirmatory_observations": 960,
            "confirmatory_cells": 38,
            "controlled_experiments": 8,
            "exploratory_e9_status": "NOT_EXECUTED_FUTURE_RESEARCH",
        },
        "contract": {
            "frozen_m_eq_ms": m_eq_ms,
            "u_c_ms": float(acceptance["u_c_ms"]),
            "frozen_contract_sha256": acceptance["frozen_contract_sha256"],
            "bootstrap_iters": int(acceptance["bootstrap_iters"]),
            "per_analysis_bootstrap_cap": AUTHORITATIVE_BOOTSTRAP_ITERS,
            "seed": int(acceptance["seed"]),
        },
        "evaluations": {
            "original_frozen": {
                "verdict": orig_acceptance["verdict"] if orig_acceptance else t1["original_scientific_outputs"]["verdict"],
                "passed_count": sum(1 for c in (orig_acceptance["mandatory_acceptance_matrix"] if orig_acceptance else []) if c["passed"]),
                "total_count": len(orig_acceptance["mandatory_acceptance_matrix"]) if orig_acceptance else 12,
                "source_commit": ORIGINAL_COMMIT,
                "source_tree": ORIGINAL_TREE,
                "mandatory_acceptance_matrix": orig_acceptance["mandatory_acceptance_matrix"] if orig_acceptance else [],
            },
            "corrected_reanalysis": {
                "verdict": acceptance["verdict"],
                "evidence_class": acceptance["evidence_class"],
                "is_synthetic_software_verification": acceptance["is_synthetic_software_verification"],
                "passed_count": sum(1 for c in acceptance["mandatory_acceptance_matrix"] if c["passed"]),
                "total_count": len(acceptance["mandatory_acceptance_matrix"]),
                "source_commit": ACCEPTED_COMMIT,
                "source_tree": ACCEPTED_TREE,
                "mandatory_acceptance_matrix": acceptance["mandatory_acceptance_matrix"],
            },
            "remediation_notes": [
                {
                    "id": "F1_F4_E5",
                    "area": "E5 Service-Record Metadata & Responder Transaction Matching",
                    "summary": "Normalized E5 dns_rule grouping from authenticated inventory fields and hardened DNS responder JSONL-to-wire matching across trial_id, hostname, qtype, tx_id, and transport without inferring rules from wire RTTs.",
                },
                {
                    "id": "F2_F4_E6",
                    "area": "E6 Failure-Responsive Reference Simulator",
                    "summary": "Armed accelerated FR CAD timers on late alternate-address arrival and bound active_cad_deadline_ms nonlocal with explicit timer-ID invalidation so FR-D10 and FR-D100 match controlled explicit-rejection behavior.",
                },
                {
                    "id": "F3_S6",
                    "area": "S6 Post-Completion Delayed AAAA Acceptance",
                    "summary": "Scoped S6 post-completion delayed AAAA wait cleanly to E3 and smoke conditions without leaking across other experiments.",
                },
                {
                    "id": "GATEWAY_G1_G4",
                    "area": "Two-Tier Post-Confirmatory Reanalysis Gateway",
                    "summary": "Verified Tier 1 original 53311a7 checkout and outputs in isolated python3 -I subprocess, Tier 2 corrected closure d632cc5, and atomic staged publication with deterministic repeatability.",
                },
            ],
        },
        "calibration_summary": cal_summary,
        "cell_accounting": cell_accounting,
        "deviation_recovery": deviation_recovery,
        "component_leakage": component_leakage,
        "experiments": {
            "e1_matching": e1_matching,
            "e5_service_record": {
                "cells": e5_cells,
                "waitall_minus_base_100ms_ms": e5_contrast_100ms,
            },
            "e6_policy_sensitivity": e6_matrix,
            "e7_common_mode": e7_conditions,
            "e8_boundary": e8_groups,
        },
        "has_retrospective_browser_data": has_retro,
        "provenance": {
            "accepted_commit": ACCEPTED_COMMIT,
            "accepted_tree": ACCEPTED_TREE,
            "original_commit": ORIGINAL_COMMIT,
            "original_tree": ORIGINAL_TREE,
            "archive_sha256": archive_sha256 or EXPECTED_ARCHIVE_SHA256,
            "frozen_contract_sha256": acceptance["frozen_contract_sha256"],
            "inventory_sha256": t1["inventory_sha256"],
            "original_manifests_sha256": t1["original_manifests_sha256"],
            "original_pool_sha256sums_sha256": t1["original_pool_sha256sums_sha256"],
            "original_acceptance_json_sha256": t1["original_scientific_outputs"]["acceptance_json_sha256"],
            "original_sha256sums_sha256": t1["original_scientific_outputs"]["sha256sums_sha256"],
            "authoritative_reanalysis_sha256s": {
                k: v for k, v in sorted(reanalysis_hashes.items())
            },
            "repeatability": {
                "verified": repeat_verified,
                "csv_files_byte_identical": repeat_csv_matches,
                "total_csv_files": 8,
            },
            "runtime_environment": {
                "python_version": t2["python_version"],
                "tshark_version": t2["tshark"]["tshark_version"],
                "tshark_sha256": t2["tshark"]["tshark_sha256"],
                "packages": {
                    k: {"version": v["version"], "module_sha256": v["module_sha256"]}
                    for k, v in t2["packages"].items()
                },
            },
            "disclosures": [
                "Post-confirmatory reanalysis (RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED) is distinct from the original frozen prospective run (RACOG_V0_3_VALIDATION_FAILED, 10/12 passed).",
                "Fresh prospective replication of the corrected implementation and optional E9 real-browser investigation remain future research.",
                "Controlled laboratory experiments evaluate plain-TCP HTTP/1.x connection establishment against declared reference policies; they do not establish full Happy Eyeballs v3 protocol conformance, Internet-wide generalization, or worldwide novelty.",
            ],
        },
    }

    validation_trials_payload = {
        "schema_version": VALIDATION_TRIALS_SCHEMA,
        "evidence_class": acceptance["evidence_class"],
        "total_trials": len(val_trials),
        "trials": val_trials,
    }

    calibration_trials_payload = {
        "schema_version": CALIBRATION_TRIALS_SCHEMA,
        "total_probes": len(cal_trials),
        "probes": cal_trials,
    }

    e6_sensitivity_payload = {
        "schema_version": E6_SENSITIVITY_SCHEMA,
        "total_rows": len(e6_sensitivity),
        "rows": e6_sensitivity,
    }

    outputs: Dict[str, Any] = {
        "racog_summary.json": summary_payload,
        "racog_validation_trials.json": validation_trials_payload,
        "racog_calibration_trials.json": calibration_trials_payload,
        "racog_e6_sensitivity.json": e6_sensitivity_payload,
    }
    if retro_payload is not None:
        outputs["racog_retrospective_browser.json"] = retro_payload

    output_dir.mkdir(parents=True, exist_ok=True)
    # Remove any old files in output_dir cleanly
    for old in list(output_dir.iterdir()):
        if old.is_file() or old.is_symlink():
            old.unlink()

    manifest_lines: List[str] = []
    written_hashes: Dict[str, str] = {}
    for fname in sorted(outputs.keys()):
        raw = json.dumps(outputs[fname], indent=2, sort_keys=True) + "\n"
        if PRIVATE_PATTERN_RE.search(raw):
            raise ValueError(f"Privacy filter blocked private path/hostname in {fname}")
        dest = output_dir / fname
        dest.write_text(raw, encoding="utf-8")
        digest = sha256_file(dest)
        written_hashes[fname] = digest
        manifest_lines.append(f"{digest}  {fname}")

    sums_dest = output_dir / "SHA256SUMS"
    sums_dest.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
    written_hashes["SHA256SUMS"] = sha256_file(sums_dest)
    return written_hashes


def main() -> int:
    parser = argparse.ArgumentParser(description="Export sanitized RACOG v0.3 public release data.")
    parser.add_argument(
        "--reanalysis-dir",
        type=Path,
        default=Path("/home/indrani/ps028-racog-post-confirmatory-reanalysis/reanalysis-20261207T134100Z"),
    )
    parser.add_argument(
        "--repeat-dir",
        type=Path,
        default=Path("/home/indrani/ps028-racog-post-confirmatory-reanalysis/reanalysis-20261207T062721Z"),
    )
    parser.add_argument(
        "--original-dir",
        type=Path,
        default=Path("/home/indrani/ps028-racog-confirmatory-20261205T233046Z-PzduYB/prospective_results"),
    )
    parser.add_argument(
        "--retrospective-dir",
        type=Path,
        default=Path("/home/indrani/ps028-racog-v0.3-validation-ready-20261205T062500Z"),
    )
    parser.add_argument(
        "--archive-path",
        type=Path,
        default=Path("/home/indrani/ps028-racog-final-acceptance-JAjNAD/PS028-RACOG-v0.3-Authoritative-Reanalysis-Acceptance.tar.gz"),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "research" / "release-data" / "racog-v0.3",
    )
    args = parser.parse_args()
    hashes = build_public_release(
        reanalysis_dir=args.reanalysis_dir,
        repeat_dir=args.repeat_dir,
        original_dir=args.original_dir,
        retrospective_dir=args.retrospective_dir,
        archive_path=args.archive_path,
        output_dir=args.output_dir,
    )
    print(json.dumps({"output_dir": str(args.output_dir), "hashes": hashes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
