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


@dataclass
class UncertaintyBudget:
    timer_wakeup_sd_ms: float
    socket_dispatch_sd_ms: float
    packet_timestamp_precision_ms: float
    clock_alignment_uncertainty_ms: float
    resolver_processing_iqr_ms: float
    handshake_reference_iqr_ms: float
    failure_duration_iqr_ms: float
    combined_standard_uncertainty_ms: float
    recommended_equivalence_margin_ms: float
    notes: str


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
    handshake_iqr_ms: float,
    resolver_iqr_ms: float = 0.0,
    failure_iqr_ms: float = 0.0,
    packet_ts_precision_ms: float = 0.001,
    clock_alignment_ms: float = 0.5,
) -> UncertaintyBudget:
    t_sd = statistics.stdev(timer_wakeup_errors_ms) if len(timer_wakeup_errors_ms) >= 2 else 0.0
    d_sd = statistics.stdev(socket_dispatch_errors_ms) if len(socket_dispatch_errors_ms) >= 2 else 0.0
    h_sigma = handshake_iqr_ms / 1.349 if handshake_iqr_ms > 0 else 0.0
    r_sigma = resolver_iqr_ms / 1.349 if resolver_iqr_ms > 0 else 0.0
    f_sigma = failure_iqr_ms / 1.349 if failure_iqr_ms > 0 else 0.0
    combined = math.sqrt(t_sd**2 + d_sd**2 + h_sigma**2 + r_sigma**2 + f_sigma**2 + packet_ts_precision_ms**2 + clock_alignment_ms**2)
    return UncertaintyBudget(
        timer_wakeup_sd_ms=t_sd,
        socket_dispatch_sd_ms=d_sd,
        packet_timestamp_precision_ms=packet_ts_precision_ms,
        clock_alignment_uncertainty_ms=clock_alignment_ms,
        resolver_processing_iqr_ms=resolver_iqr_ms,
        handshake_reference_iqr_ms=handshake_iqr_ms,
        failure_duration_iqr_ms=failure_iqr_ms,
        combined_standard_uncertainty_ms=combined,
        recommended_equivalence_margin_ms=max(5.0, round(2.5 * combined, 2)),
        notes="Conservative combined standard uncertainty (root-sum-square) using IQR/1.349 robust scale.",
    )
