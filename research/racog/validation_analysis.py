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

    # Sign recovery for non-zero deviations
    nonzero_pairs = [(x, y) for x, y in zip(xs, ys) if abs(x) > 1e-9]
    sign_correct = sum(1 for x, y in nonzero_pairs if (x > 0 and y > 0) or (x < 0 and y < 0))
    sign_accuracy = (sign_correct / len(nonzero_pairs)) if nonzero_pairs else None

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
        "equivalence_margin_ms": equivalence_margin_ms,
        "bias_equivalence_pass": bias_equiv_pass,
    }


def evaluate_component_leakage(
    injected_component: str,
    target_values: Sequence[float],
    other_components: Dict[str, Sequence[float]],
    leakage_margin_ms: float,
) -> List[Dict[str, Any]]:
    """Checks non-target component stability and slope leakage against injected deviation."""
    rows: List[Dict[str, Any]] = []
    mx = statistics.fmean(target_values)
    sxx = sum((x - mx) ** 2 for x in target_values)
    for comp_name, comp_vals in other_components.items():
        if len(comp_vals) != len(target_values) or not comp_vals:
            continue
        mean_v = statistics.fmean(comp_vals)
        max_abs = max(abs(v) for v in comp_vals)
        slope = (sum((x - mx) * (y - mean_v) for x, y in zip(target_values, comp_vals)) / sxx) if sxx > 0 else 0.0
        rows.append(
            {
                "injected_component": injected_component,
                "observed_component": comp_name,
                "n": len(comp_vals),
                "mean_leakage_ms": round(mean_v, 4),
                "max_abs_leakage_ms": round(max_abs, 4),
                "leakage_slope": round(slope, 6),
                "within_margin": abs(mean_v) <= leakage_margin_ms,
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
