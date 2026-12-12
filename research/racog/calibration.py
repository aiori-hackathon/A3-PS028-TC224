"""Forced-family TCP handshake calibration, uncertainty budget, and propagation."""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from research.racog.schema import (
    DnsReadinessSummary,
    EstimationProfile,
    HandshakeReference,
    ReferencePolicyConfig,
    SimulationResult,
)
from research.racog.reference_simulator import simulate_reference_policy
from research.stats_utils import quantile_linear


@dataclass
class CalibrationStratumSummary:
    condition_id: str
    family: str
    n_planned: int
    n_executed: int
    n_valid: int
    n_failed: int
    median_ms: Optional[float]
    iqr_ms: Optional[float]
    mad_ms: Optional[float]
    sd_ms: Optional[float]
    min_ms: Optional[float]
    max_ms: Optional[float]
    bootstrap_ci_low_ms: Optional[float]
    bootstrap_ci_high_ms: Optional[float]
    failure_duration_median_ms: Optional[float] = None
    failure_duration_iqr_ms: Optional[float] = None
    calibration_id: str = ""
    provenance: Dict[str, Any] = field(default_factory=dict)


MAX_PERMISSIBLE_UC_MS = 4.0
MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS = 10.0


@dataclass
class UncertaintyBudget:
    timer_wakeup_sd_ms: Optional[float]
    socket_dispatch_sd_ms: Optional[float]
    packet_timestamp_precision_ms: Optional[float]
    clock_alignment_uncertainty_ms: Optional[float]
    resolver_processing_iqr_ms: Optional[float]
    handshake_reference_iqr_ms: Optional[float]
    failure_duration_iqr_ms: Optional[float]
    combined_standard_uncertainty_ms: Optional[float]
    recommended_equivalence_margin_ms: Optional[float]
    unbounded_2_5_uc_ms: Optional[float] = None
    max_permissible_uc_ms: float = MAX_PERMISSIBLE_UC_MS
    environment_sufficient: bool = True
    status: str = "SUFFICIENT"
    missing_dimensions: List[str] = field(default_factory=list)
    assumptions: Dict[str, Any] = field(default_factory=dict)
    notes: str = ""


def summarize_calibration_stratum(
    condition_id: str,
    family: str,
    handshake_samples_ms: Sequence[float],
    n_planned: int,
    n_failed: int,
    failure_durations_ms: Sequence[float] = (),
    calibration_id: str = "",
    seed: int = 20261204,
    bootstrap_iters: int = 2000,
) -> CalibrationStratumSummary:
    """
    Summarizes forced-family calibration handshakes using median and spread.
    Never computes a median over zero valid handshakes.
    """
    vals = sorted(float(v) for v in handshake_samples_ms if math.isfinite(v) and v >= 0.0)
    n_valid = len(vals)
    n_exec = n_valid + n_failed

    if n_valid == 0:
        med = iqr = mad = sd = vmin = vmax = ci_lo = ci_hi = None
    else:
        med = quantile_linear(vals, 0.50)
        p25 = quantile_linear(vals, 0.25)
        p75 = quantile_linear(vals, 0.75)
        iqr = p75 - p25
        mad = quantile_linear(sorted(abs(x - med) for x in vals), 0.50)
        sd = statistics.stdev(vals) if n_valid >= 2 else 0.0
        vmin, vmax = vals[0], vals[-1]
        rng = random.Random(seed)
        boots = sorted(
            quantile_linear(sorted(vals[rng.randrange(n_valid)] for _ in range(n_valid)), 0.50)
            for _ in range(bootstrap_iters)
        )
        ci_lo = quantile_linear(boots, 0.025)
        ci_hi = quantile_linear(boots, 0.975)

    f_vals = sorted(float(v) for v in failure_durations_ms if math.isfinite(v) and v >= 0.0)
    if f_vals:
        f_med = quantile_linear(f_vals, 0.50)
        f_iqr = quantile_linear(f_vals, 0.75) - quantile_linear(f_vals, 0.25)
    else:
        f_med = f_iqr = None

    return CalibrationStratumSummary(
        condition_id=condition_id,
        family=family,
        n_planned=n_planned,
        n_executed=n_exec,
        n_valid=n_valid,
        n_failed=n_failed,
        median_ms=med,
        iqr_ms=iqr,
        mad_ms=mad,
        sd_ms=sd,
        min_ms=vmin,
        max_ms=vmax,
        bootstrap_ci_low_ms=ci_lo,
        bootstrap_ci_high_ms=ci_hi,
        failure_duration_median_ms=f_med,
        failure_duration_iqr_ms=f_iqr,
        calibration_id=calibration_id,
    )


def build_calibrated_handshake_reference(
    ipv4_summary: Optional[CalibrationStratumSummary],
    ipv6_summary: Optional[CalibrationStratumSummary],
    is_stochastic: bool = False,
    calibration_id: str = "",
) -> HandshakeReference:
    viable_v4 = bool(ipv4_summary and ipv4_summary.n_valid > 0 and ipv4_summary.median_ms is not None)
    viable_v6 = bool(ipv6_summary and ipv6_summary.n_valid > 0 and ipv6_summary.median_ms is not None)
    return HandshakeReference(
        profile=EstimationProfile.CALIBRATED,
        h_ipv4_ms=ipv4_summary.median_ms if viable_v4 and ipv4_summary else None,
        h_ipv6_ms=ipv6_summary.median_ms if viable_v6 and ipv6_summary else None,
        viable_ipv4=viable_v4,
        viable_ipv6=viable_v6,
        fail_duration_ipv6_ms=ipv6_summary.failure_duration_median_ms if ipv6_summary else None,
        fail_duration_ipv4_ms=ipv4_summary.failure_duration_median_ms if ipv4_summary else None,
        is_stochastic=is_stochastic,
        calibration_id=calibration_id or (ipv4_summary.calibration_id if ipv4_summary else None),
        h_ipv4_iqr_ms=ipv4_summary.iqr_ms if ipv4_summary else None,
        h_ipv6_iqr_ms=ipv6_summary.iqr_ms if ipv6_summary else None,
        n_cal_ipv4=ipv4_summary.n_valid if ipv4_summary else 0,
        n_cal_ipv6=ipv6_summary.n_valid if ipv6_summary else 0,
        notes="Calibrated median of independent forced-family handshakes.",
    )


def propagate_calibration_uncertainty(
    dns_summary: DnsReadinessSummary,
    policy: ReferencePolicyConfig,
    origin_s: float,
    samples_ipv4_ms: Sequence[float],
    samples_ipv6_ms: Sequence[float],
    viable_ipv4: bool = True,
    viable_ipv6: bool = True,
    failure_samples_ipv6_ms: Sequence[float] = (),
    expects_explicit_failure_ipv6: bool = False,
    n_draws: int = 500,
    seed: int = 20261204,
) -> Dict[str, Optional[float]]:
    """
    Propagates empirical calibration uncertainty through the complete reference simulator
    by bootstrap resampling calibration strata rather than treating medians as exact constants.
    """
    rng = random.Random(seed)
    c_pi_draws: List[float] = []
    v4_list = list(samples_ipv4_ms)
    v6_list = list(samples_ipv6_ms)
    f6_list = list(failure_samples_ipv6_ms)

    for _ in range(n_draws):
        h4 = quantile_linear(sorted(v4_list[rng.randrange(len(v4_list))] for _ in range(len(v4_list))), 0.50) if (viable_ipv4 and v4_list) else None
        h6 = quantile_linear(sorted(v6_list[rng.randrange(len(v6_list))] for _ in range(len(v6_list))), 0.50) if (viable_ipv6 and v6_list) else None
        f6 = quantile_linear(sorted(f6_list[rng.randrange(len(f6_list))] for _ in range(len(f6_list))), 0.50) if f6_list else None
        href = HandshakeReference(
            profile=EstimationProfile.CALIBRATED,
            h_ipv4_ms=h4,
            h_ipv6_ms=h6,
            viable_ipv4=viable_ipv4 and (h4 is not None),
            viable_ipv6=viable_ipv6 and (h6 is not None),
            fail_duration_ipv6_ms=f6,
        )
        sim: SimulationResult = simulate_reference_policy(
            dns_summary=dns_summary,
            policy=policy,
            handshake_ref=href,
            origin_s=origin_s,
            expects_explicit_failure_ipv6=expects_explicit_failure_ipv6,
        )
        if sim.c_pi_ms is not None:
            c_pi_draws.append(sim.c_pi_ms)

    if not c_pi_draws:
        return {"c_pi_median_ms": None, "c_pi_ci_low_ms": None, "c_pi_ci_high_ms": None, "c_pi_iqr_ms": None}
    c_pi_draws.sort()
    return {
        "c_pi_median_ms": quantile_linear(c_pi_draws, 0.50),
        "c_pi_ci_low_ms": quantile_linear(c_pi_draws, 0.025),
        "c_pi_ci_high_ms": quantile_linear(c_pi_draws, 0.975),
        "c_pi_iqr_ms": quantile_linear(c_pi_draws, 0.75) - quantile_linear(c_pi_draws, 0.25),
    }


def compute_uncertainty_budget(
    timer_wakeup_errors_ms: Sequence[float],
    socket_dispatch_errors_ms: Sequence[float],
    handshake_iqr_ms: Optional[float],
    resolver_iqr_ms: Optional[float] = None,
    failure_iqr_ms: Optional[float] = 0.0,
    packet_ts_precision_ms: Optional[float] = 0.001,
    clock_alignment_ms: Optional[float] = 0.5,
    *,
    require_failure_iqr: bool = False,
    max_permissible_uc_ms: float = MAX_PERMISSIBLE_UC_MS,
) -> UncertaintyBudget:
    """
    Computes conservative combined standard uncertainty u_c and frozen M_eq.

    Assumptions:
    - Independent error sources combined via root-sum-square (no negative covariance cancellation).
    - Robust Gaussian-equivalent scale IQR / 1.349 for skewed latency strata (handshake, DNS, RST).
    - Missing required telemetry dimensions MUST NOT be treated as 0.0 variability.
    - Upper ceiling: if u_c > max_permissible_uc_ms (default 4.0 ms => M_eq = 10.0 ms ceiling, 5x below
      50 ms target deviations), marks environment_sufficient=False and declines to expand M_eq.
    """
    missing: List[str] = []

    t_vals = [float(v) for v in timer_wakeup_errors_ms if v is not None and math.isfinite(float(v))]
    d_vals = [float(v) for v in socket_dispatch_errors_ms if v is not None and math.isfinite(float(v))]
    if len(t_vals) < 2:
        missing.append("timer_wakeup_errors_ms (n >= 2 required)")
    if len(d_vals) < 2:
        missing.append("socket_dispatch_errors_ms (n >= 2 required)")
    if handshake_iqr_ms is None or not math.isfinite(float(handshake_iqr_ms)) or float(handshake_iqr_ms) < 0.0:
        missing.append("handshake_iqr_ms")
    if resolver_iqr_ms is None or not math.isfinite(float(resolver_iqr_ms)) or float(resolver_iqr_ms) < 0.0:
        missing.append("resolver_iqr_ms")
    if require_failure_iqr and (
        failure_iqr_ms is None or not math.isfinite(float(failure_iqr_ms)) or float(failure_iqr_ms) < 0.0
    ):
        missing.append("failure_iqr_ms")
    elif failure_iqr_ms is not None and (not math.isfinite(float(failure_iqr_ms)) or float(failure_iqr_ms) < 0.0):
        missing.append("failure_iqr_ms")
    if packet_ts_precision_ms is None or not math.isfinite(float(packet_ts_precision_ms)) or float(packet_ts_precision_ms) <= 0.0:
        missing.append("packet_ts_precision_ms")
    if clock_alignment_ms is None or not math.isfinite(float(clock_alignment_ms)) or float(clock_alignment_ms) < 0.0:
        missing.append("clock_alignment_ms")

    t_sd = statistics.stdev(t_vals) if len(t_vals) >= 2 else None
    d_sd = statistics.stdev(d_vals) if len(d_vals) >= 2 else None
    h_iqr_f = float(handshake_iqr_ms) if (handshake_iqr_ms is not None and math.isfinite(float(handshake_iqr_ms)) and float(handshake_iqr_ms) >= 0.0) else None
    r_iqr_f = float(resolver_iqr_ms) if (resolver_iqr_ms is not None and math.isfinite(float(resolver_iqr_ms)) and float(resolver_iqr_ms) >= 0.0) else None
    f_iqr_f = float(failure_iqr_ms) if (failure_iqr_ms is not None and math.isfinite(float(failure_iqr_ms)) and float(failure_iqr_ms) >= 0.0) else None
    p_ts_f = float(packet_ts_precision_ms) if (packet_ts_precision_ms is not None and math.isfinite(float(packet_ts_precision_ms)) and float(packet_ts_precision_ms) > 0.0) else None
    clk_f = float(clock_alignment_ms) if (clock_alignment_ms is not None and math.isfinite(float(clock_alignment_ms)) and float(clock_alignment_ms) >= 0.0) else None

    assumptions = {
        "combination_rule": "root_sum_square_independent",
        "iqr_scale_divisor": 1.349,
        "ceiling_rationale": "u_c <= 4.0 ms keeps M_eq = max(5.0, 2.5*u_c) <= 10.0 ms (at least 5x headroom to resolve 50 ms deviations).",
        "missing_zero_coercion_prohibited": True,
    }

    if missing:
        return UncertaintyBudget(
            timer_wakeup_sd_ms=t_sd,
            socket_dispatch_sd_ms=d_sd,
            packet_timestamp_precision_ms=p_ts_f,
            clock_alignment_uncertainty_ms=clk_f,
            resolver_processing_iqr_ms=r_iqr_f,
            handshake_reference_iqr_ms=h_iqr_f,
            failure_duration_iqr_ms=f_iqr_f,
            combined_standard_uncertainty_ms=None,
            recommended_equivalence_margin_ms=None,
            unbounded_2_5_uc_ms=None,
            max_permissible_uc_ms=max_permissible_uc_ms,
            environment_sufficient=False,
            status="MISSING_UNCERTAINTY_SAMPLES",
            missing_dimensions=missing,
            assumptions=assumptions,
            notes=f"Refused to treat missing uncertainty dimensions as zero: {', '.join(missing)}.",
        )

    assert t_sd is not None and d_sd is not None and h_iqr_f is not None and r_iqr_f is not None and p_ts_f is not None and clk_f is not None
    h_sigma = h_iqr_f / 1.349
    r_sigma = r_iqr_f / 1.349
    f_sigma = (f_iqr_f / 1.349) if f_iqr_f is not None else 0.0
    combined = math.sqrt(t_sd**2 + d_sd**2 + h_sigma**2 + r_sigma**2 + f_sigma**2 + p_ts_f**2 + clk_f**2)
    unbounded_meq = round(2.5 * combined, 4)

    if combined > max_permissible_uc_ms:
        return UncertaintyBudget(
            timer_wakeup_sd_ms=t_sd,
            socket_dispatch_sd_ms=d_sd,
            packet_timestamp_precision_ms=p_ts_f,
            clock_alignment_uncertainty_ms=clk_f,
            resolver_processing_iqr_ms=r_iqr_f,
            handshake_reference_iqr_ms=h_iqr_f,
            failure_duration_iqr_ms=f_iqr_f,
            combined_standard_uncertainty_ms=combined,
            recommended_equivalence_margin_ms=None,
            unbounded_2_5_uc_ms=unbounded_meq,
            max_permissible_uc_ms=max_permissible_uc_ms,
            environment_sufficient=False,
            status="INSUFFICIENT_MEASUREMENT_ENVIRONMENT",
            missing_dimensions=[],
            assumptions=assumptions,
            notes=(
                f"Combined uncertainty u_c={combined:.4f} ms exceeds permissible upper bound "
                f"{max_permissible_uc_ms:.2f} ms (2.5*u_c={unbounded_meq:.2f} ms > 10.0 ms). "
                "Environment fails pilot readiness rather than expanding tolerance."
            ),
        )

    rec_margin = max(5.0, round(2.5 * combined, 2))
    return UncertaintyBudget(
        timer_wakeup_sd_ms=t_sd,
        socket_dispatch_sd_ms=d_sd,
        packet_timestamp_precision_ms=p_ts_f,
        clock_alignment_uncertainty_ms=clk_f,
        resolver_processing_iqr_ms=r_iqr_f,
        handshake_reference_iqr_ms=h_iqr_f,
        failure_duration_iqr_ms=f_iqr_f,
        combined_standard_uncertainty_ms=combined,
        recommended_equivalence_margin_ms=rec_margin,
        unbounded_2_5_uc_ms=unbounded_meq,
        max_permissible_uc_ms=max_permissible_uc_ms,
        environment_sufficient=True,
        status="SUFFICIENT",
        missing_dimensions=[],
        assumptions=assumptions,
        notes="Conservative combined standard uncertainty (root-sum-square) using IQR/1.349 robust scale within permissible ceiling.",
    )
