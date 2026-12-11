"""Validation analysis: deviation recovery, regression slope/intercept, leakage, and equivalence."""

from __future__ import annotations

import math
import random
import statistics
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.stats_utils import quantile_linear


def evaluate_deviation_recovery(
    injected_x: Sequence[float],
    recovered_x_hat: Sequence[float],
    equivalence_margin_ms: float,
    bootstrap_iters: int = 2000,
    seed: int = 20261204,
) -> Dict[str, Any]:
    """
    Evaluates known injected deviation recovery:
      error = x_hat - x
      x_hat = alpha + beta * x + error
    Requires valid equivalence check via bootstrap CI of bias inside [-margin, +margin].
    """
    if len(injected_x) != len(recovered_x_hat) or not injected_x:
        raise ValueError("injected_x and recovered_x_hat must be non-empty and equal length")

    xs = [float(v) for v in injected_x]
    ys = [float(v) for v in recovered_x_hat]
    n = len(xs)
    errs = [y - x for x, y in zip(xs, ys)]

    bias = statistics.fmean(errs)
    mae = statistics.fmean(abs(e) for e in errs)
    rmse = math.sqrt(statistics.fmean(e * e for e in errs))

    # OLS fit: y = alpha + beta * x
    mx = statistics.fmean(xs)
    my = statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx > 0.0:
        beta = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
        alpha = my - beta * mx
    else:
        beta = None
        alpha = None

    # Sign recovery for non-zero deviations >= 50 ms (and overall non-zero)
    nonzero_pairs = [(x, y) for x, y in zip(xs, ys) if abs(x) > 1e-9]
    ge50_pairs = [(x, y) for x, y in zip(xs, ys) if abs(x) >= 50.0 - 1e-9]
    sign_correct = sum(1 for x, y in nonzero_pairs if (x > 0 and y > 0) or (x < 0 and y < 0))
    sign_accuracy = (sign_correct / len(nonzero_pairs)) if nonzero_pairs else None
    ge50_correct = sum(1 for x, y in ge50_pairs if (x > 0 and y > 0) or (x < 0 and y < 0))
    sign_accuracy_ge50 = (ge50_correct / len(ge50_pairs)) if ge50_pairs else None

    rng = random.Random(seed)
    boot_bias: List[float] = []
    boot_alpha: List[float] = []
    boot_beta: List[float] = []
    for _ in range(bootstrap_iters):
        idxs = [rng.randrange(n) for _ in range(n)]
        bx = [xs[i] for i in idxs]
        by = [ys[i] for i in idxs]
        be = [by[k] - bx[k] for k in range(n)]
        boot_bias.append(statistics.fmean(be))
        bmx = statistics.fmean(bx)
        bmy = statistics.fmean(by)
        bsxx = sum((x - bmx) ** 2 for x in bx)
        if bsxx > 0.0:
            bb = sum((x - bmx) * (y - bmy) for x, y in zip(bx, by)) / bsxx
            ba = bmy - bb * bmx
            boot_beta.append(bb)
            boot_alpha.append(ba)

    boot_bias.sort()
    bias_ci_lo = quantile_linear(boot_bias, 0.025)
    bias_ci_hi = quantile_linear(boot_bias, 0.975)
    bias_equiv_pass = (bias_ci_lo >= -equivalence_margin_ms and bias_ci_hi <= equivalence_margin_ms)

    alpha_ci = (
        (quantile_linear(sorted(boot_alpha), 0.025), quantile_linear(sorted(boot_alpha), 0.975))
        if boot_alpha
        else (None, None)
    )
    beta_ci = (
        (quantile_linear(sorted(boot_beta), 0.025), quantile_linear(sorted(boot_beta), 0.975))
        if boot_beta
        else (None, None)
    )

    mae_pass = mae <= equivalence_margin_ms
    rmse_pass = rmse <= 1.5 * equivalence_margin_ms
    slope_pass = beta is not None and 0.95 <= beta <= 1.05
    intercept_pass = alpha is not None and abs(alpha) <= equivalence_margin_ms
    sign_pass = (sign_accuracy_ge50 == 1.0) if sign_accuracy_ge50 is not None else (sign_accuracy == 1.0 if sign_accuracy is not None else False)

    return {
        "n": n,
        "bias_ms": round(bias, 4),
        "bias_ci_low_ms": round(bias_ci_lo, 4),
        "bias_ci_high_ms": round(bias_ci_hi, 4),
        "mae_ms": round(mae, 4),
        "rmse_ms": round(rmse, 4),
        "alpha_ms": round(alpha, 4) if alpha is not None else None,
        "alpha_ci_low_ms": round(alpha_ci[0], 4) if alpha_ci[0] is not None else None,
        "alpha_ci_high_ms": round(alpha_ci[1], 4) if alpha_ci[1] is not None else None,
        "beta": round(beta, 6) if beta is not None else None,
        "beta_ci_low": round(beta_ci[0], 6) if beta_ci[0] is not None else None,
        "beta_ci_high": round(beta_ci[1], 6) if beta_ci[1] is not None else None,
        "sign_accuracy": round(sign_accuracy, 4) if sign_accuracy is not None else None,
        "sign_accuracy_ge50": round(sign_accuracy_ge50, 4) if sign_accuracy_ge50 is not None else None,
        "equivalence_margin_ms": equivalence_margin_ms,
        "bias_equivalence_pass": bias_equiv_pass,
        "mae_pass": mae_pass,
        "rmse_pass": rmse_pass,
        "slope_pass": slope_pass,
        "intercept_pass": intercept_pass,
        "sign_accuracy_pass": sign_pass,
        "overall_recovery_pass": bool(bias_equiv_pass and mae_pass and rmse_pass and slope_pass and intercept_pass and sign_pass),
    }


def _finite_list(values: Optional[Sequence[Optional[float]]]) -> Tuple[List[float], int]:
    """Extracts finite floats and counts missing/non-finite entries."""
    if values is None:
        return [], 0
    finite: List[float] = []
    bad = 0
    for v in values:
        if v is None:
            bad += 1
            continue
        try:
            fv = float(v)
        except (TypeError, ValueError):
            bad += 1
            continue
        if math.isfinite(fv):
            finite.append(fv)
        else:
            bad += 1
    return finite, bad


def evaluate_component_leakage(
    injected_component: str,
    target_values: Sequence[Optional[float]],
    other_components: Dict[str, Sequence[Optional[float]]],
    leakage_margin_ms: float = 3.0,
    slope_margin: float = 0.05,
    max_abs_leakage_margin_ms: Optional[float] = None,
    control_components: Optional[Dict[str, Sequence[Optional[float]]]] = None,
) -> List[Dict[str, Any]]:
    """
    Fail-closed cross-component leakage evaluation.

    Distinguishes baseline offset (`control_components` mean) from intervention-induced
    leakage and requires ALL of:
      1. Zero missing or non-finite values with matching length to `target_values`.
      2. |net_mean_leakage_ms| <= leakage_margin_ms (default 3.0 ms).
      3. |leakage_slope| <= slope_margin (default 0.05).
      4. residual_mae_ms (mean |y - baseline_offset|) <= leakage_margin_ms (prevents
         opposing-signed leakage from cancelling cleanly).
      5. Optionally max_abs_net_leakage_ms <= max_abs_leakage_margin_ms when provided.
    """
    t_vals, t_bad = _finite_list(target_values)
    target_valid = bool(target_values) and t_bad == 0 and len(t_vals) == len(target_values)
    mx = statistics.fmean(t_vals) if t_vals else 0.0
    sxx = sum((x - mx) ** 2 for x in t_vals) if t_vals else 0.0

    rows: List[Dict[str, Any]] = []
    if not other_components:
        return [
            {
                "injected_component": injected_component,
                "observed_component": "NONE",
                "n": 0,
                "n_expected": len(target_values),
                "n_missing_or_nonfinite": len(target_values),
                "baseline_offset_ms": None,
                "raw_mean_leakage_ms": None,
                "mean_leakage_ms": None,
                "residual_mae_ms": None,
                "max_abs_leakage_ms": None,
                "leakage_slope": None,
                "mean_within_margin": False,
                "slope_within_margin": False,
                "mae_within_margin": False,
                "within_margin": False,
                "status": "NO_OTHER_COMPONENTS_SUPPLIED",
            }
        ]

    for comp_name, raw_comp_vals in other_components.items():
        comp_vals, bad_cnt = _finite_list(raw_comp_vals)
        length_ok = raw_comp_vals is not None and len(raw_comp_vals) == len(target_values)
        data_complete = bool(target_valid and length_ok and bad_cnt == 0 and len(comp_vals) > 0)

        ctrl_offset = 0.0
        ctrl_ok = True
        if control_components is not None:
            raw_ctrl = control_components.get(comp_name)
            ctrl_vals, ctrl_bad = _finite_list(raw_ctrl)
            if not raw_ctrl or ctrl_bad > 0 or not ctrl_vals:
                ctrl_ok = False
            else:
                ctrl_offset = statistics.fmean(ctrl_vals)

        if not data_complete or not ctrl_ok:
            rows.append(
                {
                    "injected_component": injected_component,
                    "observed_component": comp_name,
                    "n": len(comp_vals),
                    "n_expected": len(target_values),
                    "n_missing_or_nonfinite": bad_cnt + (0 if length_ok else abs(len(target_values) - (len(raw_comp_vals) if raw_comp_vals else 0))) + t_bad,
                    "baseline_offset_ms": round(ctrl_offset, 4) if ctrl_ok else None,
                    "raw_mean_leakage_ms": None,
                    "mean_leakage_ms": None,
                    "residual_mae_ms": None,
                    "max_abs_leakage_ms": None,
                    "leakage_slope": None,
                    "mean_within_margin": False,
                    "slope_within_margin": False,
                    "mae_within_margin": False,
                    "within_margin": False,
                    "status": "MISSING_CONTROL_BASELINE" if not ctrl_ok else "MISSING_OR_NONFINITE_OBSERVATIONS",
                }
            )
            continue

        raw_mean = statistics.fmean(comp_vals)
        net_mean = raw_mean - ctrl_offset
        residuals = [v - ctrl_offset for v in comp_vals]
        res_mae = statistics.fmean(abs(r) for r in residuals)
        max_abs = max(abs(r) for r in residuals)
        slope = (sum((x - mx) * (y - raw_mean) for x, y in zip(t_vals, comp_vals)) / sxx) if sxx > 0.0 else 0.0

        mean_ok = abs(net_mean) <= leakage_margin_ms
        slope_ok = (sxx > 0.0 and abs(slope) <= slope_margin) or (sxx == 0.0 and abs(slope) <= slope_margin)
        mae_ok = res_mae <= leakage_margin_ms
        max_ok = (max_abs <= max_abs_leakage_margin_ms) if max_abs_leakage_margin_ms is not None else True
        all_ok = bool(mean_ok and slope_ok and mae_ok and max_ok)

        rows.append(
            {
                "injected_component": injected_component,
                "observed_component": comp_name,
                "n": len(comp_vals),
                "n_expected": len(target_values),
                "n_missing_or_nonfinite": 0,
                "baseline_offset_ms": round(ctrl_offset, 4),
                "raw_mean_leakage_ms": round(raw_mean, 4),
                "mean_leakage_ms": round(net_mean, 4),
                "residual_mae_ms": round(res_mae, 4),
                "max_abs_leakage_ms": round(max_abs, 4),
                "leakage_slope": round(slope, 6),
                "mean_within_margin": mean_ok,
                "slope_within_margin": slope_ok,
                "mae_within_margin": mae_ok,
                "within_margin": all_ok,
                "status": "PASS" if all_ok else "FAIL_LEAKAGE_EXCEEDED",
            }
        )
    return rows


def evaluate_dual_ground_truth_recovery(
    configured_x: Sequence[float],
    realized_x: Sequence[float],
    recovered_x_hat: Sequence[float],
    equivalence_margin_ms: float,
    bootstrap_iters: int = 2000,
    seed: int = 20261204,
) -> Dict[str, Any]:
    """
    Distinguishes intervention target (`configured_x`), independently recorded client
    execution (`realized_x`), and wire-captured estimate (`recovered_x_hat`).
    Computes recovery metrics both relative to configured deviation and relative to
    realized deviation, plus execution timing overhead (`realized_x - configured_x`).
    """
    if not (len(configured_x) == len(realized_x) == len(recovered_x_hat)) or not configured_x:
        raise ValueError("configured_x, realized_x, and recovered_x_hat must be non-empty and equal length")

    rel_cfg = evaluate_deviation_recovery(
        configured_x,
        recovered_x_hat,
        equivalence_margin_ms=equivalence_margin_ms,
        bootstrap_iters=bootstrap_iters,
        seed=seed,
    )
    rel_real = evaluate_deviation_recovery(
        realized_x,
        recovered_x_hat,
        equivalence_margin_ms=equivalence_margin_ms,
        bootstrap_iters=bootstrap_iters,
        seed=seed,
    )
    overheads = [float(r) - float(c) for c, r in zip(configured_x, realized_x)]
    mean_ov = statistics.fmean(overheads)
    sd_ov = statistics.stdev(overheads) if len(overheads) >= 2 else 0.0
    max_abs_ov = max(abs(v) for v in overheads)
    return {
        "n": len(configured_x),
        "equivalence_margin_ms": equivalence_margin_ms,
        "relative_to_configured": rel_cfg,
        "relative_to_realized": rel_real,
        "execution_overhead_realized_minus_configured": {
            "mean_ms": round(mean_ov, 4),
            "sd_ms": round(sd_ov, 4),
            "max_abs_ms": round(max_abs_ov, 4),
        },
    }
