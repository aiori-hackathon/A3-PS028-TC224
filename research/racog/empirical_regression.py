"""Explicit, fail-closed empirical regression runner for F1-F4 RACOG v0.3 verification.

Separated from the deterministic unit-test suite so genuine-capture checks:
- are requested explicitly and never silently skipped,
- require genuine TShark and authenticate preserved pools/contracts/baseline outputs,
- fail closed with BLOCKED status when any prerequisite or population is missing,
- verify untouched confirmatory strata, E5, E6, E7, and F3 S6 gates without mutating inputs.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.calibration import build_calibrated_handshake_reference, summarize_calibration_stratum
from research.racog.compute_racog import evaluate_trial_racog
from research.racog.dns_extractor import extract_dns_readiness
from research.racog.live_acquisition import LiveAcquisitionRunner
from research.racog.prospective_analysis import (
    _classify_wire_qtype_state,
    _compute_expected_recovery_deviation,
    _load_responder_events,
    _match_responder_event,
    normalize_e5_service_condition,
)
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    atomic_write_json,
    atomic_write_text,
    compute_sha256,
    expand_planned_inventory,
    extract_forced_family_probe,
    validate_safe_output_dir,
)
from research.racog.reanalysis_gateway import (
    ORIGINAL_ACCEPTANCE_JSON_SHA256,
    ORIGINAL_ACQUISITION_COMMIT,
    ORIGINAL_ACQUISITION_TREE,
    ORIGINAL_CALIBRATION_MANIFEST_SHA256,
    ORIGINAL_CONFIRMATORY_MANIFEST_SHA256,
    ORIGINAL_CONTRACT_SHA256,
    ORIGINAL_INVENTORY_SHA256,
    ORIGINAL_PILOT_MANIFEST_SHA256,
    ORIGINAL_PROSP_SHA256SUMS_SHA256,
    authenticate_original_tier1,
)
from research.racog.reference_policy import (
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.schema import EligibilityStatus, EstimationProfile, HandshakeReference
from research.racog.statistics import summarize_stratum_racog
from research.racog.tcp_extractor import extract_tcp_evidence
from research.racog.validation_analysis import (
    evaluate_component_leakage,
    evaluate_dual_ground_truth_recovery,
)


def _fval(x: Any) -> Optional[float]:
    if x is None or x == "":
        return None
    return float(x)


def _bval(x: Any) -> bool:
    if isinstance(x, bool):
        return x
    return str(x).strip().lower() == "true"


def _verify_prospective_sha256sums(prosp_dir: Path) -> Tuple[bool, List[str], Dict[str, str]]:
    """Verifies SHA256SUMS and original failure verdict in preserved prospective_results/."""
    errors: List[str] = []
    sums_path = prosp_dir / "SHA256SUMS"
    acc_path = prosp_dir / "racog_validation_acceptance.json"
    if not sums_path.is_file():
        return False, [f"Missing SHA256SUMS in {prosp_dir}"], {}
    if not acc_path.is_file():
        return False, [f"Missing racog_validation_acceptance.json in {prosp_dir}"], {}

    recorded: Dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS line: {line!r}")
            continue
        digest, rel = parts[0].strip(), parts[1].strip()
        target = (prosp_dir / rel).resolve()
        if not target.is_file() or not target.is_relative_to(prosp_dir.resolve()):
            errors.append(f"Missing or invalid file listed in SHA256SUMS: {rel}")
            continue
        actual = compute_sha256(target)
        if actual != digest:
            errors.append(f"SHA256 mismatch for {rel}: expected {digest}, got {actual}")
        recorded[rel] = actual

    try:
        acc = json.loads(acc_path.read_text(encoding="utf-8"))
        if acc.get("verdict") != "RACOG_V0_3_VALIDATION_FAILED":
            errors.append(f"Unexpected original verdict in {acc_path}: {acc.get('verdict')!r}")
        if float(acc.get("frozen_m_eq_ms", 0.0)) != 5.49:
            errors.append(f"Unexpected frozen_m_eq_ms in {acc_path}: {acc.get('frozen_m_eq_ms')!r}")
    except Exception as exc:
        errors.append(f"Failed parsing {acc_path}: {exc}")

    return len(errors) == 0, errors, recorded


def _load_calibrated_hrefs(prosp_dir: Path) -> Dict[str, HandshakeReference]:
    with (prosp_dir / "racog_calibration_summary.csv").open(encoding="utf-8") as fp:
        rows = list(csv.DictReader(fp))
    by_cf: Dict[Tuple[str, str], Dict[str, str]] = {(r["condition_id"], r["family"]): r for r in rows}
    out: Dict[str, HandshakeReference] = {}
    for cond in ("S0", "S1", "S2", "S3", "S4", "S6"):
        r4 = by_cf[(cond, "IPv4")]
        r6 = by_cf[(cond, "IPv6")]
        med4 = _fval(r4["median_ms"])
        med6 = _fval(r6["median_ms"])
        fmed6 = _fval(r6["failure_duration_median_ms"])
        out[cond] = HandshakeReference(
            profile=EstimationProfile.CALIBRATED,
            h_ipv4_ms=med4,
            h_ipv6_ms=med6,
            viable_ipv4=(med4 is not None),
            viable_ipv6=(med6 is not None),
            fail_duration_ipv6_ms=fmed6,
        )
    return out


def _probe_tshark() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    tshark = shutil.which("tshark")
    if not tshark:
        return None, None, "tshark binary not found in PATH"
    tp = Path(tshark).resolve()
    if not tp.is_file() or not os.access(tp, os.X_OK):
        return None, None, f"tshark resolved path is not executable file: {tp}"
    proc = subprocess.run([str(tp), "--version"], capture_output=True, text=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None, None, f"tshark --version failed (rc={proc.returncode}): {proc.stderr.strip()}"
    return str(tp), proc.stdout.splitlines()[0].strip(), None


def _write_csv_atomic(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    if not rows:
        atomic_write_text(path, "")
        return
    import io

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    atomic_write_text(path, buf.getvalue())


def run_explicit_empirical_regression(
    *,
    pilot_dir: Path,
    calibration_dir: Path,
    confirmatory_dir: Path,
    frozen_contract_path: Path,
    prospective_results_dir: Path,
    output_dir: Path,
    orig_recovery_dir: Optional[Path] = None,
    repo_root: Path = REPO_ROOT,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    bootstrap_iters: int = 500,
    seed: int = 20261205,
    expected_pilot_count: int = 270,
    expected_calibration_count: int = 1120,
    expected_confirmatory_count: int = 960,
    original_checkout_dir: Optional[Path] = None,
    dns_extractor_fn: Optional[Callable[..., Any]] = None,
    tcp_extractor_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """
    Runs authenticated, fail-closed empirical regression without mutating inputs.

    Authenticates frozen contract and all 3 acquisition pools via Tier 1 isolated
    original-source subprocess (`synthetic_fixture_mode=False`), derives calibration
    anew from genuine captures, and enforces exact contract acceptance margins.
    """
    if dns_extractor_fn is not None or tcp_extractor_fn is not None:
        raise ValueError("Empirical regression forbids extractor mocks or overrides; genuine TShark extraction is mandatory.")

    validate_safe_output_dir(
        output_dir,
        [repo_root, pilot_dir, calibration_dir, confirmatory_dir, frozen_contract_path, prospective_results_dir, orig_recovery_dir, inventory_path],
    )
    out_dir = output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    blocked_reasons: List[str] = []
    tshark_realpath, tshark_ver, tshark_err = _probe_tshark()
    if tshark_err:
        blocked_reasons.append(tshark_err)

    for label, p, is_dir in (
        ("pilot_dir", pilot_dir, True),
        ("calibration_dir", calibration_dir, True),
        ("confirmatory_dir", confirmatory_dir, True),
        ("prospective_results_dir", prospective_results_dir, True),
        ("frozen_contract_path", frozen_contract_path, False),
        ("inventory_path", inventory_path, False),
    ):
        if (is_dir and not Path(p).is_dir()) or (not is_dir and not Path(p).is_file()):
            blocked_reasons.append(f"Missing required {label}: {p}")

    if blocked_reasons:
        payload = {
            "status": "EMPIRICAL_REGRESSION_BLOCKED",
            "blocked_reasons": blocked_reasons,
            "tshark_version": tshark_ver,
        }
        atomic_write_json(out_dir / "empirical_regression_report.json", payload)
        return payload

    # Tier 1 isolated original-source (53311a7) authentication with synthetic_fixture_mode=False
    t1_ok, t1_errs, t1_info = authenticate_original_tier1(
        repo_root=Path(repo_root).resolve(),
        pilot_dir=pilot_dir.resolve(),
        calibration_dir=calibration_dir.resolve(),
        confirmatory_dir=confirmatory_dir.resolve(),
        frozen_contract_path=frozen_contract_path.resolve(),
        orig_results_dir=prospective_results_dir.resolve(),
        orig_recovery_dir=orig_recovery_dir.resolve() if orig_recovery_dir else None,
        inventory_path=inventory_path.resolve(),
        orig_commit=ORIGINAL_ACQUISITION_COMMIT,
        orig_tree=ORIGINAL_ACQUISITION_TREE,
        expected_contract_sha256=ORIGINAL_CONTRACT_SHA256,
        expected_inventory_sha256=ORIGINAL_INVENTORY_SHA256,
        expected_manifest_sha256s={
            "pilot": ORIGINAL_PILOT_MANIFEST_SHA256,
            "calibration": ORIGINAL_CALIBRATION_MANIFEST_SHA256,
            "confirmatory": ORIGINAL_CONFIRMATORY_MANIFEST_SHA256,
        },
        expected_acceptance_sha256=ORIGINAL_ACCEPTANCE_JSON_SHA256,
        expected_sums_sha256=ORIGINAL_PROSP_SHA256SUMS_SHA256,
        expected_pilot_count=expected_pilot_count,
        expected_calibration_count=expected_calibration_count,
        expected_confirmatory_count=expected_confirmatory_count,
        expected_confirmatory_cells=38,
        original_checkout_dir=original_checkout_dir,
    )
    if not t1_ok:
        payload = {
            "status": "EMPIRICAL_REGRESSION_BLOCKED",
            "blocked_reasons": t1_errs,
            "tshark_version": tshark_ver,
        }
        atomic_write_json(out_dir / "empirical_regression_report.json", payload)
        return payload

    prosp_digests_before = t1_info["original_scientific_outputs"]["file_sha256s"]
    contract = json.loads(frozen_contract_path.resolve().read_text(encoding="utf-8"))
    inventory = json.loads(inventory_path.resolve().read_text(encoding="utf-8"))
    expanded = expand_planned_inventory(inventory)
    pil_m = json.loads((pilot_dir / "manifest.json").resolve().read_text(encoding="utf-8"))
    cal_m = json.loads((calibration_dir / "manifest.json").resolve().read_text(encoding="utf-8"))
    conf_m = json.loads((confirmatory_dir / "manifest.json").resolve().read_text(encoding="utf-8"))

    m_eq = float(contract["acceptance_margins"]["m_eq_ms"])
    u_c_ms = float(contract["acceptance_margins"]["u_c_ms"])
    leak_margin = float(contract["acceptance_margins"]["leakage_margin_ms"])
    slope_margin = float(contract["acceptance_margins"]["leakage_slope_margin"])

    # Derive calibration references anew from genuine 1,120 calibration captures and cross-check CSV
    cal_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for cent in cal_m["entries"]:
        crow = extract_forced_family_probe(cent, calibration_dir.resolve(), extract_tcp_evidence, tshark_bin=tshark_realpath)
        cal_groups.setdefault((crow["condition_id"], crow["family"]), []).append(crow)
    cal_summaries: Dict[Tuple[str, str], Any] = {}
    for c_spec in expanded["calibration_cells"]:
        cond, fam = c_spec["scenario_id"], c_spec["family"]
        grp = cal_groups.get((cond, fam), [])
        h_s = [float(r["handshake_ms"]) for r in grp if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        f_s = [float(r["failure_duration_ms"]) for r in grp if r["status"] == "EXPLICIT_FAILURE_RST" and r["failure_duration_ms"] is not None]
        cal_summaries[(cond, fam)] = summarize_calibration_stratum(
            condition_id=cond, family=fam, handshake_samples_ms=h_s, n_planned=c_spec["planned_count"],
            n_failed=sum(1 for r in grp if r["status"] != "VALID_HANDSHAKE"), failure_durations_ms=f_s,
            calibration_id=str(cal_m.get("execution_id", "gate-d-cal")), seed=seed, bootstrap_iters=min(500, bootstrap_iters),
        )
    hrefs: Dict[str, HandshakeReference] = {
        cond: build_calibrated_handshake_reference(cal_summaries[(cond, "IPv4")], cal_summaries[(cond, "IPv6")], is_stochastic=False, calibration_id=cal_summaries[(cond, "IPv4")].calibration_id)
        for cond in ("S0", "S1", "S2", "S3", "S4", "S6")
    }
    csv_hrefs = _load_calibrated_hrefs(prospective_results_dir)
    cal_regression_mismatches: List[str] = []
    for cond, hr in hrefs.items():
        cr = csv_hrefs[cond]
        for attr in ("h_ipv4_ms", "h_ipv6_ms", "fail_duration_ipv6_ms"):
            v1, v2 = getattr(hr, attr), getattr(cr, attr)
            if (v1 is None) != (v2 is None) or (v1 is not None and v2 is not None and abs(float(v1) - float(v2)) > 1e-4):
                cal_regression_mismatches.append(f"{cond}.{attr}:{v1}!={v2}")
    with (prospective_results_dir / "racog_validation_trials.csv").open(encoding="utf-8") as fp:
        orig_trials = {r["trial_id"]: r for r in csv.DictReader(fp)}
    with (prospective_results_dir / "racog_e6_policy_sensitivity.csv").open(encoding="utf-8") as fp:
        orig_e6_sens = {(r["trial_id"], r["reference_policy_id"]): r for r in csv.DictReader(fp)}

    untouched_exps = {"E1", "E2", "E3", "E4", "E7", "E8"}
    untouched_mismatches: List[Dict[str, Any]] = []
    by_exp: Dict[str, List[Dict[str, Any]]] = {}
    e5_rows: List[Dict[str, Any]] = []
    e6_rows: List[Dict[str, Any]] = []
    e6_sens_rows: List[Dict[str, Any]] = []
    e7_rows: List[Dict[str, Any]] = []

    for ent in conf_m["entries"]:
        tid = str(ent["trial_id"])
        exp_id = str(ent["experiment_id"])
        var_id = str(ent["variant_id"])
        cond_id = str(ent["scenario_id"])
        hostname = str(ent.get("hostname", "trial.he.test"))
        pcap_abs = (confirmatory_dir / ent["pcap_path"]).resolve()
        psha = str(ent["pcap_sha256"])
        rvc_data = json.loads((confirmatory_dir / ent["rvc_json_path"]).resolve().read_text(encoding="utf-8"))
        rvc_status = str(rvc_data.get("status", "UNKNOWN"))
        ent_copy = {**ent, "_rvc_data": rvc_data}
        resp_events = _load_responder_events((confirmatory_dir / ent["responder_log_path"]).resolve()) if ent.get("responder_log_path") else []

        dsum = extract_dns_readiness(pcap_abs, tid, psha, hostname, tshark_bin=tshark_realpath)
        tsum = extract_tcp_evidence(pcap_abs, hostname, tshark_bin=tshark_realpath)
        href = hrefs[cond_id]

        if exp_id == "E6":
            pol = (
                POLICY_FR_D10_SERVICE_AWARE if var_id == "RVC-FR-D10"
                else (POLICY_FR_D100_SERVICE_AWARE if var_id == "RVC-FR-D100" else POLICY_FT_SERVICE_AWARE)
            )
        elif ent.get("policy_id") == POLICY_FT_A_AAAA_ONLY.policy_id:
            pol = POLICY_FT_A_AAAA_ONLY
        else:
            pol = POLICY_FT_SERVICE_AWARE

        mres = evaluate_trial_racog(
            dns_summary=dsum, tcp_summary=tsum, policy=pol, handshake_ref=href,
            capture_incomplete=False, expects_explicit_failure_ipv6=(cond_id == "S2"),
        )
        wire_https = _classify_wire_qtype_state(dsum.transactions, trial_id=tid, hostname=hostname, qtype="HTTPS", require_nodata=True)
        wire_svcb = _classify_wire_qtype_state(dsum.transactions, trial_id=tid, hostname=hostname, qtype="SVCB", require_nodata=True)

        resp_https_matched = _match_responder_event(
            resp_events, qtype="HTTPS", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="RESPONDED", require_nodata=True,
        )
        resp_svcb_matched = _match_responder_event(
            resp_events, qtype="SVCB", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="RESPONDED", require_nodata=True,
        )
        resp_drop_verified = _match_responder_event(
            resp_events, qtype="HTTPS", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="CONTROLLED_DROP", require_nodata=True,
        )
        cfg_x, real_x, rec_x, tgt_comp = _compute_expected_recovery_deviation(ent_copy, mres)
        cw_q = (tsum.cw_s - dsum.q_earliest_s) * 1000.0 if (tsum.cw_s is not None and dsum.q_earliest_s is not None) else None
        b6_a0 = (dsum.b6_s - dsum.a0_s) * 1000.0 if (dsum.b6_s is not None and dsum.a0_s is not None) else None
        trial_ok = (rvc_status == "OK" and mres.racog_p_eligibility == EligibilityStatus.ELIGIBLE and mres.decomposition_arithmetic_eligible)

        row = {
            "trial_id": tid, "experiment_id": exp_id, "variant_id": var_id, "condition_id": cond_id,
            "status": "OK" if trial_ok else f"FAIL({rvc_status}/{mres.racog_p_eligibility.value})",
            "rvc_status": rvc_status,
            "racog_p_eligibility": mres.racog_p_eligibility.value,
            "racog_o_eligibility": mres.racog_o_eligibility.value,
            "decomposition_arithmetic_eligible": mres.decomposition_arithmetic_eligible,
            "gp_ms": mres.gp_ms, "go_ms": mres.go_ms, "k_pi_ms": mres.k_pi_ms,
            "delta_i_ms": mres.delta_i_ms, "delta_f_ms": mres.delta_f_ms,
            "delta_s_ms": mres.delta_s_ms, "delta_t_ms": mres.delta_t_ms,
            "cw_minus_q_ms": round(cw_q, 4) if cw_q is not None else None,
            "first_syn_family": tsum.s0_family,
            "b6_minus_a0_ms": round(b6_a0, 4) if b6_a0 is not None else None,
            "configured_x": cfg_x, "realized_x": real_x, "recovered_x_hat": rec_x, "target_component": tgt_comp,
            "responder_https_matched": resp_https_matched,
            "responder_svcb_matched": resp_svcb_matched,
            "responder_drop_verified": resp_drop_verified,
            "wire_has_https": wire_https["has_qualifying_nodata_response"],
            "wire_has_https_query": wire_https["has_query"],
            "wire_has_https_any_response": wire_https["has_any_response"],
            "wire_has_svcb_matched": wire_svcb["has_qualifying_nodata_response"],
            "matched_a_rtt_ms": dsum.matched_a_rtt_ms,
            "matched_aaaa_rtt_ms": dsum.matched_aaaa_rtt_ms,
            "matched_https_rtt_ms": dsum.matched_https_rtt_ms,
            "dns_service_state": dsum.service_state.value,
        }
        by_exp.setdefault(exp_id, []).append({**ent_copy, "_row": row})

        if exp_id in untouched_exps:
            orig = orig_trials[tid]
            for c in ("status", "rvc_status", "racog_p_eligibility", "racog_o_eligibility", "first_syn_family", "target_component", "dns_service_state"):
                if (orig[c] or "") != (str(row[c]) if row[c] is not None else ""):
                    untouched_mismatches.append({"trial_id": tid, "col": c, "orig": orig[c], "new": row[c]})
            for c in ("decomposition_arithmetic_eligible", "responder_https_matched", "responder_svcb_matched", "responder_drop_verified", "wire_has_https", "wire_has_svcb_matched"):
                if _bval(orig[c]) != bool(row[c]):
                    untouched_mismatches.append({"trial_id": tid, "col": c, "orig": orig[c], "new": row[c]})
            for c in ("gp_ms", "go_ms", "k_pi_ms", "delta_i_ms", "delta_f_ms", "delta_s_ms", "delta_t_ms", "cw_minus_q_ms", "b6_minus_a0_ms", "configured_x", "realized_x", "recovered_x_hat", "matched_a_rtt_ms", "matched_aaaa_rtt_ms", "matched_https_rtt_ms"):
                ov, nv = _fval(orig[c]), (_fval(row[c]))
                if (ov is None) != (nv is None) or (ov is not None and nv is not None and abs(ov - nv) > 1e-4):
                    untouched_mismatches.append({"trial_id": tid, "col": c, "orig": ov, "new": nv})

        if exp_id == "E5":
            norm = normalize_e5_service_condition(ent_copy)
            e5_rows.append({**row, "dns_rule": norm["dns_rule"], "category": norm["category"], "https_delay_ms": norm["https_delay_ms"]})
        elif exp_id == "E6":
            e6_rows.append(row)
            for p_sens in (POLICY_FT_SERVICE_AWARE, POLICY_FR_D10_SERVICE_AWARE, POLICY_FR_D100_SERVICE_AWARE):
                s_res = evaluate_trial_racog(dsum, tsum, p_sens, href, capture_incomplete=False, expects_explicit_failure_ipv6=True)
                o_s = orig_e6_sens[(tid, p_sens.policy_id)]
                e6_sens_rows.append({
                    "trial_id": tid, "variant_id": var_id, "reference_policy_id": p_sens.policy_id,
                    "orig_gp_ms": _fval(o_s["gp_ms"]), "f4_gp_ms": s_res.gp_ms,
                    "eligibility": s_res.racog_p_eligibility.value,
                    "gp_identity_residual_ms": abs(s_res.gp_ms - (s_res.delta_i_ms + s_res.delta_f_ms + s_res.delta_s_ms + s_res.delta_t_ms)),
                })
        elif exp_id == "E7":
            e7_rows.append(row)

    with (prospective_results_dir / "racog_deviation_recovery.csv").open(encoding="utf-8") as fp:
        orig_rec = {(r["experiment_id"], r["truth_layer"]): r for r in csv.DictReader(fp)}
    with (prospective_results_dir / "racog_component_leakage.csv").open(encoding="utf-8") as fp:
        orig_leak = {(r["experiment_id"], r["observed_component"]): r for r in csv.DictReader(fp)}
    rec_leak_mismatches: List[Dict[str, Any]] = []
    for exp_id, comp_key, req_scen in (("E2", "delta_f", "S1"), ("E3", "delta_i", "S6"), ("E4", "delta_i", "S0")):
        items = [x for x in by_exp.get(exp_id, []) if x["_row"]["condition_id"] == req_scen]
        rows = [x["_row"] for x in items]
        other_keys = [k for k in ("delta_i", "delta_f", "delta_s", "delta_t") if k != comp_key]
        col_map = {"delta_i": "delta_i_ms", "delta_f": "delta_f_ms", "delta_s": "delta_s_ms", "delta_t": "delta_t_ms"}
        ctrl_rows = [r for r in rows if r["variant_id"] == "RVC-BASE"]
        ctrl_dict = {k: [r[col_map[k]] for r in ctrl_rows] for k in other_keys}
        dual = evaluate_dual_ground_truth_recovery(
            configured_x=[float(r["configured_x"]) for r in rows],
            realized_x=[float(r["realized_x"]) for r in rows],
            recovered_x_hat=[float(r["recovered_x_hat"]) for r in rows],
            equivalence_margin_ms=m_eq,
            bootstrap_iters=min(500, bootstrap_iters),
            seed=seed,
        )
        for layer in ("configured", "realized"):
            nd = dual[f"relative_to_{layer}"]
            od = orig_rec[(exp_id, layer)]
            if bool(nd["overall_recovery_pass"]) != _bval(od["overall_recovery_pass"]) or abs(float(nd["bias_ms"]) - float(od["bias_ms"])) > 1e-6:
                rec_leak_mismatches.append({"table": "recovery", "exp": exp_id, "layer": layer})
        l_out = evaluate_component_leakage(
            injected_component=comp_key,
            target_values=[r["configured_x"] for r in rows],
            other_components={k: [r[col_map[k]] for r in rows] for k in other_keys},
            leakage_margin_ms=leak_margin,
            slope_margin=slope_margin,
            control_components=ctrl_dict if ctrl_rows else None,
        )
        for lr in l_out:
            od = orig_leak[(exp_id, lr["observed_component"])]
            if abs(float(lr["mean_leakage_ms"]) - float(od["mean_leakage_ms"])) > 1e-6:
                rec_leak_mismatches.append({"table": "leakage", "exp": exp_id, "comp": lr["observed_component"]})

    # E5 summary across all 11 planned cells
    e5_cells_map: Dict[str, List[Dict[str, Any]]] = {}
    for r in e5_rows:
        e5_cells_map.setdefault(f"{r['variant_id']}|{r['dns_rule']}", []).append(r)
    e5_cells = []
    e5_ok = (len(e5_rows) == 220 and len(e5_cells_map) == 11)
    for key in sorted(e5_cells_map):
        grp = e5_cells_map[key]
        gps = [g["gp_ms"] for g in grp if g["gp_ms"] is not None]
        if len(grp) != 20:
            e5_ok = False
        if "drop_controlled" in key:
            exp_rvc = "OK" if key.startswith("RVC-BASE") else "DNS_TIMEOUT"
            cell_pass = all(
                g["rvc_status"] == exp_rvc
                and g["wire_has_https_query"]
                and not g["wire_has_https_any_response"]
                and not g["wire_has_https"]
                and g["responder_drop_verified"]
                and not g["responder_https_matched"]
                for g in grp
            )
        elif "svcb_0ms_nodata" in key:
            cell_pass = all(g["status"] == "OK" and g["wire_has_https"] and g["responder_https_matched"] and g["wire_has_svcb_matched"] and g["responder_svcb_matched"] for g in grp)
        else:
            cell_pass = all(g["status"] == "OK" and g["wire_has_https"] and g["responder_https_matched"] for g in grp)
        if not cell_pass:
            e5_ok = False
        e5_cells.append({"cell": key, "n": len(grp), "passed": cell_pass, "mean_gp_ms": round(statistics.fmean(gps), 4) if gps else None})

    wait100 = statistics.fmean(g["gp_ms"] for g in e5_cells_map.get("RVC-WAITALL|https_100ms_nodata", []))
    base100 = statistics.fmean(g["gp_ms"] for g in e5_cells_map.get("RVC-BASE|https_100ms_nodata", []))
    e5_wait_delta = wait100 - base100
    if e5_wait_delta <= 20.0:
        e5_ok = False

    # E6 90 observations + 270 sensitivity rows
    e6_summary = {}
    e6_ok = (len(e6_rows) == 90 and len(e6_sens_rows) == 270)
    for var in ("RVC-BASE", "RVC-FR-D10", "RVC-FR-D100"):
        vrows = [r for r in e6_rows if r["variant_id"] == var]
        st = summarize_stratum_racog(vrows, n_iters=min(500, bootstrap_iters), seed=seed)
        ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
        in_margin = (len(vrows) == 30 and ci_lo is not None and ci_hi is not None and ci_lo >= -m_eq and ci_hi <= m_eq)
        if not in_margin:
            e6_ok = False
        e6_summary[var] = {"n": len(vrows), "mean_gp_ms": round(st["mean_gp_ms"], 4), "ci_low_ms": round(ci_lo, 4), "ci_high_ms": round(ci_hi, 4), "within_margin": in_margin}
    max_e6_residual = max(r["gp_identity_residual_ms"] for r in e6_sens_rows) if e6_sens_rows else None

    # E7 80 observations
    e7_ok = (
        len(e7_rows) == 80
        and all(r["status"] == "OK" and r["wire_has_https"] and r["responder_https_matched"] for r in e7_rows)
    )

    # F3 read-only diagnostic on Pilot S6 (5), Confirmatory E1:S6 (30), and E3:S6 (120)
    with tempfile.TemporaryDirectory() as td_f3:
        runner = LiveAcquisitionRunner(mode="pilot", output_dir=Path(td_f3) / "r", uid=1000, gid=1000, username="tester", groupname="testergrp", dry_run=True)
        p_sched = {x["trial_id"]: x for x in json.loads((pilot_dir / "schedule.json").read_text(encoding="utf-8"))["schedule"]}
        c_sched = {x["trial_id"]: x for x in json.loads((confirmatory_dir / "schedule.json").read_text(encoding="utf-8"))["schedule"]}

        def _check_s6(entries_list: Sequence[Dict[str, Any]], sched_map: Dict[str, Any], base_dir: Path) -> Dict[str, Any]:
            orig_true = 0
            f3_pass = 0
            req_flags = set()
            for e in entries_list:
                if e.get("trial_acceptance_passed"):
                    orig_true += 1
                item = {**e, "client_kind": "rvc", "post_completion_dns_wait_ms": sched_map[e["trial_id"]].get("post_completion_dns_wait_ms", 0.0)}
                req_flags.add(bool(runner._requires_post_completion_delayed_aaaa(item)))
                out = runner._evaluate_trial_acceptance(
                    item, execution_completed=True, capture_status=e["capture_status"], kernel_drops=e["packets_dropped_by_kernel"],
                    pcap_sha256=e["pcap_sha256"], cap_meta=e["capture_metadata"], client_rc=e["client_exit_code"], curl_http_code=None,
                    rvc_abs=base_dir / e["rvc_json_path"], rvc_sha256=e["rvc_sha256"], needs_responder=False, responder_startup_ok=True, rlog_abs=None, rlog_sha256=None,
                )
                if out["trial_acceptance_passed"]:
                    f3_pass += 1
            return {"n": len(entries_list), "orig_manifest_passed": orig_true, "f3_passed": f3_pass, "requires_delayed_aaaa_values": sorted(req_flags)}

        pil_s6 = _check_s6([e for e in pil_m["entries"] if e.get("pilot_kind") == "rvc" and e.get("scenario_id") == "S6"], p_sched, pilot_dir)
        e1_s6 = _check_s6([e for e in conf_m["entries"] if e.get("experiment_id") == "E1" and e.get("scenario_id") == "S6"], c_sched, confirmatory_dir)
        e3_s6 = _check_s6([e for e in conf_m["entries"] if e.get("experiment_id") == "E3" and e.get("scenario_id") == "S6"], c_sched, confirmatory_dir)
        f3_ok = (
            pil_s6["n"] == 5 and pil_s6["orig_manifest_passed"] == 0 and pil_s6["f3_passed"] == 5
            and e1_s6["n"] == 30 and e1_s6["orig_manifest_passed"] == 0 and e1_s6["f3_passed"] == 30
            and e3_s6["n"] == 120 and e3_s6["f3_passed"] == 120 and e3_s6["requires_delayed_aaaa_values"] == [True]
        )

    prosp_ok_after, prosp_errs_after, prosp_digests_after = _verify_prospective_sha256sums(prospective_results_dir)
    preservation_ok = prosp_ok_after and (prosp_digests_before == prosp_digests_after)

    overall_pass = (not untouched_mismatches) and (not rec_leak_mismatches) and (not cal_regression_mismatches) and e5_ok and e6_ok and e7_ok and f3_ok and preservation_ok
    report = {
        "status": "EMPIRICAL_REGRESSION_PASSED" if overall_pass else "EMPIRICAL_REGRESSION_FAILED",
        "tshark_version": tshark_ver,
        "frozen_m_eq_ms": m_eq,
        "frozen_u_c_ms": u_c_ms,
        "frozen_leakage_margin_ms": leak_margin,
        "frozen_leakage_slope_margin": slope_margin,
        "tier1_original_commit": ORIGINAL_ACQUISITION_COMMIT,
        "calibration_regression_mismatches": cal_regression_mismatches,
        "populations": {
            "pilot": len(pil_m["entries"]),
            "calibration": len(cal_m["entries"]),
            "confirmatory": len(conf_m["entries"]),
            "untouched_confirmatory": sum(len(by_exp.get(k, [])) for k in untouched_exps),
        },
        "untouched_confirmatory": {
            "n": sum(len(by_exp.get(k, [])) for k in untouched_exps),
            "mismatch_count": len(untouched_mismatches),
            "recovery_leakage_mismatch_count": len(rec_leak_mismatches),
        },
        "e5_summary": {"n": len(e5_rows), "n_cells": len(e5_cells), "passed": e5_ok, "wait100_minus_base100_ms": round(e5_wait_delta, 4), "cells": e5_cells},
        "e6_summary": {"n_trials": len(e6_rows), "n_sensitivity_rows": len(e6_sens_rows), "max_identity_residual_ms": max_e6_residual, "passed": e6_ok, "variants": e6_summary},
        "e7_summary": {"n": len(e7_rows), "passed": e7_ok},
        "f3_diagnostic": {"passed": f3_ok, "pilot_s6": pil_s6, "confirmatory_e1_s6": e1_s6, "confirmatory_e3_s6": e3_s6},
        "original_preservation_ok": preservation_ok,
        "original_preservation_errors": prosp_errs_after,
    }
    _write_csv_atomic(out_dir / "e5_cells_summary.csv", e5_cells)
    _write_csv_atomic(out_dir / "e6_sensitivity_audit.csv", e6_sens_rows)
    atomic_write_json(out_dir / "empirical_regression_report.json", report)
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Explicit fail-closed empirical regression verification for RACOG v0.3 F4.")
    p.add_argument("--pilot-dir", type=Path, required=True)
    p.add_argument("--calibration-dir", type=Path, required=True)
    p.add_argument("--confirmatory-dir", type=Path, required=True)
    p.add_argument("--frozen-contract", type=Path, required=True)
    p.add_argument("--prospective-results-dir", type=Path, required=True)
    p.add_argument("--orig-recovery-dir", type=Path, default=None)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--inventory-path", type=Path, default=DEFAULT_INVENTORY_PATH)
    p.add_argument("--bootstrap-iters", type=int, default=500)
    p.add_argument("--seed", type=int, default=20261205)
    args = p.parse_args()

    res = run_explicit_empirical_regression(
        pilot_dir=args.pilot_dir,
        calibration_dir=args.calibration_dir,
        confirmatory_dir=args.confirmatory_dir,
        frozen_contract_path=args.frozen_contract,
        prospective_results_dir=args.prospective_results_dir,
        orig_recovery_dir=args.orig_recovery_dir,
        output_dir=args.output_dir,
        inventory_path=args.inventory_path,
        bootstrap_iters=args.bootstrap_iters,
        seed=args.seed,
    )
    print(json.dumps(res, indent=2))
    if res["status"] == "EMPIRICAL_REGRESSION_PASSED":
        return 0
    if res["status"] == "EMPIRICAL_REGRESSION_BLOCKED":
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
