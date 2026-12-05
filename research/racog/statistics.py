"""Statistical aggregation, joint component bootstrap, and campaign comparison for RACOG v0.3."""

from __future__ import annotations

import math
import random
import statistics
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.stats_utils import (
    benjamini_hochberg,
    hodges_lehmann_shift,
    mann_whitney_u_detailed,
    quantile_linear,
)

COMPONENT_KEYS = ("gp_ms", "go_ms", "k_pi_ms", "delta_i_ms", "delta_f_ms", "delta_s_ms", "delta_t_ms")

POPULATION_RULES: Dict[str, str] = {
    "ALL_ELIGIBLE_TOTAL": "racog_p_eligibility == ELIGIBLE (total policy-relative gap & complete algebraic decomposition)",
    "COMPLETE_DECOMPOSITION": "racog_p_eligibility == ELIGIBLE and all 4 decomposition components finite with |residual| < 1e-6",
    "STRICT_SUPPORTED_CHRONOLOGY": "COMPLETE_DECOMPOSITION and supported_component_interpretation_eligible (excludes RACE_MEMBERSHIP_UNCERTAIN)",
    "FALLBACK_INTERPRETATION_ELIGIBLE": "STRICT_SUPPORTED_CHRONOLOGY and fallback_interpretation_eligible (valid opposing-family fallback chronology)",
}


def row_matches_population(row: Dict[str, Any], population_scope: str) -> bool:
    """Evaluates whether a trial row belongs to the declared analytical population."""
    if row.get("racog_p_eligibility") != "ELIGIBLE":
        return False
    has_all_comp = all(
        row.get(k) is not None and math.isfinite(float(row[k]))
        for k in ("gp_ms", "delta_i_ms", "delta_f_ms", "delta_s_ms", "delta_t_ms")
    )
    if population_scope == "ALL_ELIGIBLE_TOTAL":
        return has_all_comp
    if not has_all_comp:
        return False
    arith_ok = row.get("decomposition_arithmetic_eligible")
    if arith_ok is not None and str(arith_ok).lower() not in ("true", "1"):
        return False
    if population_scope == "COMPLETE_DECOMPOSITION":
        return True

    # Strict supported chronology requires no uncertainty flags on Delta_I / Delta_F
    uncertain = row.get("race_membership_uncertain")
    if uncertain is True or str(uncertain).lower() == "true":
        return False
    for ck in ("delta_i_eligibility", "delta_f_eligibility", "delta_s_eligibility", "delta_t_eligibility"):
        cv = row.get(ck)
        if cv is not None and cv != "ELIGIBLE":
            return False
    supp = row.get("supported_component_interpretation_eligible")
    if supp is not None and str(supp).lower() not in ("true", "1"):
        return False
    if population_scope == "STRICT_SUPPORTED_CHRONOLOGY":
        return True

    if population_scope == "FALLBACK_INTERPRETATION_ELIGIBLE":
        fb = row.get("fallback_interpretation_eligible")
        return fb is True or str(fb).lower() == "true"

    raise ValueError(f"Unknown population_scope: {population_scope!r}")


def joint_component_bootstrap_ci(
    rows: Sequence[Dict[str, Any]],
    n_iters: int = 2000,
    seed: int = 20261204,
) -> Dict[str, Tuple[Optional[float], Optional[float]]]:
    """
    Jointly resamples complete per-trial component vectors within strata (if strata exist)
    so mean(GP) = mean(ΔI) + mean(ΔF) + mean(ΔS) + mean(ΔT) holds in every resample.
    Never adds independently calculated CI endpoints.
    """
    valid_rows = [
        r for r in rows
        if all(r.get(k) is not None and math.isfinite(float(r[k])) for k in ("gp_ms", "delta_i_ms", "delta_f_ms", "delta_s_ms", "delta_t_ms"))
    ]
    if not valid_rows:
        return {k: (None, None) for k in COMPONENT_KEYS}

    by_stratum: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for r in valid_rows:
        by_stratum[(str(r.get("scenario_id", "")), str(r.get("browser", "")))].append(r)

    rng = random.Random(seed)
    boot_means: Dict[str, List[float]] = {k: [] for k in COMPONENT_KEYS}
    strata_items = sorted(by_stratum.items())
    total_n = len(valid_rows)

    for _ in range(n_iters):
        sums: Dict[str, float] = {k: 0.0 for k in COMPONENT_KEYS}
        counts: Dict[str, int] = {k: 0 for k in COMPONENT_KEYS}
        for _, srows in strata_items:
            m = len(srows)
            for _j in range(m):
                picked = srows[rng.randrange(m)]
                for k in COMPONENT_KEYS:
                    v = picked.get(k)
                    if v is not None and math.isfinite(float(v)):
                        sums[k] += float(v)
                        counts[k] += 1
        for k in COMPONENT_KEYS:
            if counts[k] > 0:
                boot_means[k].append(sums[k] / counts[k])

    out: Dict[str, Tuple[Optional[float], Optional[float]]] = {}
    for k in COMPONENT_KEYS:
        vals = sorted(boot_means[k])
        if len(vals) < 10 or total_n == 0:
            out[k] = (None, None)
        else:
            out[k] = (quantile_linear(vals, 0.025), quantile_linear(vals, 0.975))
    return out


def summarize_stratum_racog(
    rows: Sequence[Dict[str, Any]],
    n_iters: int = 2000,
    seed: int = 20261204,
    population_scope: str = "ALL_ELIGIBLE_TOTAL",
) -> Dict[str, Any]:
    """
    Computes descriptive & additive mean decomposition summary for one stratum
    under an explicit population rule (`ALL_ELIGIBLE_TOTAL`, `COMPLETE_DECOMPOSITION`,
    `STRICT_SUPPORTED_CHRONOLOGY`, or `FALLBACK_INTERPRETATION_ELIGIBLE`).
    All four components are averaged over the exact same selected `elig_rows` denominator.
    Uses mean/median/IQR/SD/min/max (never p95 as primary statistic for n=20 cells).
    """
    n_original = len(rows)
    elig_rows = [r for r in rows if row_matches_population(r, population_scope)]
    n_eligible = len(elig_rows)
    n_ineligible = n_original - n_eligible
    inelig_reasons = Counter(
        (
            str(r.get("racog_p_eligibility", "UNKNOWN"))
            if r.get("racog_p_eligibility") != "ELIGIBLE"
            else (
                f"UNCERTAIN_RACE:{r.get('race_uncertainty_reason') or r.get('delta_i_eligibility', 'UNCERTAIN')}"
                if population_scope in ("STRICT_SUPPORTED_CHRONOLOGY", "FALLBACK_INTERPRETATION_ELIGIBLE")
                and (r.get("race_membership_uncertain") is True or str(r.get("race_membership_uncertain")).lower() == "true")
                else f"EXCLUDED_BY_{population_scope}"
            )
        )
        for r in rows
        if not row_matches_population(r, population_scope)
    )

    if n_eligible == 0:
        return {
            "population_scope": population_scope,
            "eligibility_rule": POPULATION_RULES.get(population_scope, population_scope),
            "n_original": n_original,
            "n_eligible": 0,
            "n_ineligible": n_ineligible,
            "ineligibility_reasons": dict(inelig_reasons),
            "mean_gp_ms": None,
            "median_gp_ms": None,
            "iqr_gp_ms": None,
            "sd_gp_ms": None,
            "min_gp_ms": None,
            "max_gp_ms": None,
            "mean_go_ms": None,
            "mean_kpi_ms": None,
            "mean_delta_i_ms": None,
            "mean_delta_f_ms": None,
            "mean_delta_s_ms": None,
            "mean_delta_t_ms": None,
            "mean_identity_residual_ms": None,
            "ci_mean_gp_low_ms": None,
            "ci_mean_gp_high_ms": None,
            "ci_mean_di_low_ms": None,
            "ci_mean_di_high_ms": None,
            "ci_mean_df_low_ms": None,
            "ci_mean_df_high_ms": None,
            "ci_mean_ds_low_ms": None,
            "ci_mean_ds_high_ms": None,
            "ci_mean_dt_low_ms": None,
            "ci_mean_dt_high_ms": None,
        }

    gps = sorted(float(r["gp_ms"]) for r in elig_rows)
    mean_gp = statistics.fmean(gps)
    med_gp = quantile_linear(gps, 0.50)
    iqr_gp = quantile_linear(gps, 0.75) - quantile_linear(gps, 0.25)
    sd_gp = statistics.stdev(gps) if n_eligible >= 2 else 0.0

    mean_di = statistics.fmean(float(r["delta_i_ms"]) for r in elig_rows)
    mean_df = statistics.fmean(float(r["delta_f_ms"]) for r in elig_rows)
    mean_ds = statistics.fmean(float(r["delta_s_ms"]) for r in elig_rows)
    mean_dt = statistics.fmean(float(r["delta_t_ms"]) for r in elig_rows)
    gos = [float(r["go_ms"]) for r in elig_rows if r.get("go_ms") is not None]
    kpis = [float(r["k_pi_ms"]) for r in elig_rows if r.get("k_pi_ms") is not None]

    cis = joint_component_bootstrap_ci(elig_rows, n_iters=n_iters, seed=seed)
    return {
        "population_scope": population_scope,
        "eligibility_rule": POPULATION_RULES.get(population_scope, population_scope),
        "n_original": n_original,
        "n_eligible": n_eligible,
        "n_ineligible": n_ineligible,
        "ineligibility_reasons": dict(inelig_reasons),
        "mean_gp_ms": round(mean_gp, 4),
        "median_gp_ms": round(med_gp, 4),
        "iqr_gp_ms": round(iqr_gp, 4),
        "sd_gp_ms": round(sd_gp, 4),
        "min_gp_ms": round(gps[0], 4),
        "max_gp_ms": round(gps[-1], 4),
        "mean_go_ms": round(statistics.fmean(gos), 4) if gos else None,
        "mean_kpi_ms": round(statistics.fmean(kpis), 4) if kpis else None,
        "mean_delta_i_ms": round(mean_di, 4),
        "mean_delta_f_ms": round(mean_df, 4),
        "mean_delta_s_ms": round(mean_ds, 4),
        "mean_delta_t_ms": round(mean_dt, 4),
        "mean_identity_residual_ms": round(mean_gp - (mean_di + mean_df + mean_ds + mean_dt), 9),
        "ci_mean_gp_low_ms": round(cis["gp_ms"][0], 4) if cis["gp_ms"][0] is not None else None,
        "ci_mean_gp_high_ms": round(cis["gp_ms"][1], 4) if cis["gp_ms"][1] is not None else None,
        "ci_mean_di_low_ms": round(cis["delta_i_ms"][0], 4) if cis["delta_i_ms"][0] is not None else None,
        "ci_mean_di_high_ms": round(cis["delta_i_ms"][1], 4) if cis["delta_i_ms"][1] is not None else None,
        "ci_mean_df_low_ms": round(cis["delta_f_ms"][0], 4) if cis["delta_f_ms"][0] is not None else None,
        "ci_mean_df_high_ms": round(cis["delta_f_ms"][1], 4) if cis["delta_f_ms"][1] is not None else None,
        "ci_mean_ds_low_ms": round(cis["delta_s_ms"][0], 4) if cis["delta_s_ms"][0] is not None else None,
        "ci_mean_ds_high_ms": round(cis["delta_s_ms"][1], 4) if cis["delta_s_ms"][1] is not None else None,
        "ci_mean_dt_low_ms": round(cis["delta_t_ms"][0], 4) if cis["delta_t_ms"][0] is not None else None,
        "ci_mean_dt_high_ms": round(cis["delta_t_ms"][1], 4) if cis["delta_t_ms"][1] is not None else None,
    }


def compare_two_groups_jointly(
    group_a_rows: Sequence[Dict[str, Any]],
    group_b_rows: Sequence[Dict[str, Any]],
    metric_keys: Sequence[str] = ("gp_ms", "delta_i_ms", "delta_f_ms", "delta_s_ms", "delta_t_ms"),
    n_iters: int = 2000,
    seed: int = 20261204,
    population_scope: str = "ALL_ELIGIBLE_TOTAL",
) -> Dict[str, Dict[str, Any]]:
    """
    Compares group_b - group_a (e.g., Partner - Historical, or Firefox - Chrome)
    within a declared analytical population (`population_scope`), computing joint
    component resampling, Cliff's delta, Hodges-Lehmann shift, and Mann-Whitney U.
    """
    elig_a = [r for r in group_a_rows if row_matches_population(r, population_scope)]
    elig_b = [r for r in group_b_rows if row_matches_population(r, population_scope)]

    rng = random.Random(seed)
    boot_diffs: Dict[str, List[float]] = {k: [] for k in metric_keys}
    if elig_a and elig_b:
        for _ in range(n_iters):
            samp_a = [elig_a[rng.randrange(len(elig_a))] for _ in range(len(elig_a))]
            samp_b = [elig_b[rng.randrange(len(elig_b))] for _ in range(len(elig_b))]
            for k in metric_keys:
                va = [float(r[k]) for r in samp_a if r.get(k) is not None]
                vb = [float(r[k]) for r in samp_b if r.get(k) is not None]
                if va and vb:
                    boot_diffs[k].append(statistics.fmean(vb) - statistics.fmean(va))

    results: Dict[str, Dict[str, Any]] = {}
    p_values: List[Optional[float]] = []
    keys_list = list(metric_keys)

    for k in keys_list:
        vals_a = [float(r[k]) for r in elig_a if r.get(k) is not None]
        vals_b = [float(r[k]) for r in elig_b if r.get(k) is not None]
        if not vals_a or not vals_b:
            results[k] = {
                "n_a": len(vals_a),
                "n_b": len(vals_b),
                "mean_a": None,
                "mean_b": None,
                "mean_diff_b_minus_a": None,
                "ci_mean_diff_low": None,
                "ci_mean_diff_high": None,
                "hl_shift_b_minus_a": None,
                "cliffs_delta": None,
                "p_value": None,
                "q_value_bh": None,
            }
            p_values.append(None)
            continue

        _, p_val, _, cliffs_delta = mann_whitney_u_detailed(vals_a, vals_b)
        hl = hodges_lehmann_shift(vals_a, vals_b)
        b_sorted = sorted(boot_diffs[k])
        ci_lo = quantile_linear(b_sorted, 0.025) if b_sorted else None
        ci_hi = quantile_linear(b_sorted, 0.975) if b_sorted else None
        p_values.append(p_val)
        results[k] = {
            "n_a": len(vals_a),
            "n_b": len(vals_b),
            "mean_a": round(statistics.fmean(vals_a), 4),
            "mean_b": round(statistics.fmean(vals_b), 4),
            "mean_diff_b_minus_a": round(statistics.fmean(vals_b) - statistics.fmean(vals_a), 4),
            "ci_mean_diff_low": round(ci_lo, 4) if ci_lo is not None else None,
            "ci_mean_diff_high": round(ci_hi, 4) if ci_hi is not None else None,
            "hl_shift_b_minus_a": round(hl, 4) if hl is not None else None,
            "cliffs_delta": round(cliffs_delta, 4) if cliffs_delta is not None else None,
            "p_value": p_val,
            "q_value_bh": None,
        }

    non_null_idx = [i for i, p in enumerate(p_values) if p is not None]
    if non_null_idx:
        q_non_null = benjamini_hochberg([float(p_values[i]) for i in non_null_idx])
        for idx, qv in zip(non_null_idx, q_non_null):
            results[keys_list[idx]]["q_value_bh"] = qv
    return results


def apply_per_metric_bh_fdr(
    rows: List[Dict[str, Any]],
    family_key: str = "metric",
    population_key: Optional[str] = "population_scope",
    family_prefix: str = "",
) -> None:
    """
    Applies Benjamini-Hochberg FDR independently per `(population_scope, metric)` family
    and records `fdr_family_name` and `fdr_family_size` so adjusted q-values are never
    transferred across distinct analytical populations or hypotheses families.
    """
    by_fam: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    for idx, row in enumerate(rows):
        if row.get("p_value") is not None:
            pop = str(row.get(population_key, "ALL_ELIGIBLE_TOTAL")) if population_key else "ALL_ELIGIBLE_TOTAL"
            met = str(row.get(family_key, ""))
            by_fam[(pop, met)].append(idx)
    for (pop, met), idxs in by_fam.items():
        pvals = [float(rows[i]["p_value"]) for i in idxs]
        qvals = benjamini_hochberg(pvals)
        fam_name = f"{family_prefix}{pop}:{met}" if family_prefix else f"{pop}:{met}"
        for i, qv in zip(idxs, qvals):
            rows[i]["q_value_bh"] = round(qv, 6)
            rows[i]["fdr_family_name"] = fam_name
            rows[i]["fdr_family_size"] = len(idxs)
