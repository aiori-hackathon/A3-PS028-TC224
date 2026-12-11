"""Prespecified reference-parameter sensitivity analysis for RACOG v0.3."""

from __future__ import annotations

import statistics
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.racog.compute_racog import evaluate_trial_racog
from research.racog.reference_policy import build_nominal_handshake_reference
from research.racog.schema import (
    DnsReadinessMode,
    DnsReadinessSummary,
    EligibilityStatus,
    HandshakeReference,
    PolicyKind,
    ReferencePolicyConfig,
    TcpEvidenceSummary,
)
from research.stats_utils import quantile_linear


def build_prespecified_sensitivity_grid() -> List[Tuple[str, ReferencePolicyConfig, Optional[float]]]:
    """
    Prespecified reference sensitivity grid:
    (variant_label, policy_config, s2_sensitivity_fail_duration_ms)
    """
    return [
        (
            "BASELINE_FT_RD50_CAD250_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD250-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 50.0, 250.0),
            None,
        ),
        (
            "RD25_CAD250_FT_SA",
            ReferencePolicyConfig("D04-TCP-RD25-CAD250-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 25.0, 250.0),
            None,
        ),
        (
            "RD100_CAD250_FT_SA",
            ReferencePolicyConfig("D04-TCP-RD100-CAD250-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 100.0, 250.0),
            None,
        ),
        (
            "RD50_CAD150_FT_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD150-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 50.0, 150.0),
            None,
        ),
        (
            "RD50_CAD200_FT_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD200-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 50.0, 200.0),
            None,
        ),
        (
            "RD50_CAD300_FT_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD300-FT", PolicyKind.FIXED_TIMER, DnsReadinessMode.SERVICE_AWARE, 50.0, 300.0),
            None,
        ),
        (
            "FT_RD50_CAD250_A4A6_ONLY",
            ReferencePolicyConfig("D04-TCP-RD50-CAD250-FT-A4A6", PolicyKind.FIXED_TIMER, DnsReadinessMode.A_AAAA_ONLY, 50.0, 250.0),
            None,
        ),
        (
            "FR_D10_S2FAIL10MS_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD250-FR-D10", PolicyKind.FAILURE_RESPONSIVE, DnsReadinessMode.SERVICE_AWARE, 50.0, 250.0, fr_dmin_ms=10.0),
            10.0,
        ),
        (
            "FR_D100_S2FAIL10MS_SA",
            ReferencePolicyConfig("D04-TCP-RD50-CAD250-FR-D100", PolicyKind.FAILURE_RESPONSIVE, DnsReadinessMode.SERVICE_AWARE, 50.0, 250.0, fr_dmin_ms=100.0),
            10.0,
        ),
    ]


def run_sensitivity_on_trials(
    trial_records: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Evaluates the prespecified sensitivity grid over reconstructed trial evidence.
    `trial_records` contains dicts with: campaign_id, scenario_id, browser,
    dns_summary (DnsReadinessSummary), tcp_summary (TcpEvidenceSummary), capture_incomplete.
    """
    grid = build_prespecified_sensitivity_grid()
    summary_rows: List[Dict[str, Any]] = []

    for label, policy_cfg, s2_fail_ms in grid:
        grouped: Dict[Tuple[str, str, str], List[float]] = {}
        grouped_di: Dict[Tuple[str, str, str], List[float]] = {}
        grouped_df: Dict[Tuple[str, str, str], List[float]] = {}
        grouped_dt: Dict[Tuple[str, str, str], List[float]] = {}

        for tr in trial_records:
            cid = tr["campaign_id"]
            sc = tr["scenario_id"]
            br = tr["browser"]
            href: HandshakeReference = build_nominal_handshake_reference(
                sc, s2_sensitivity_fail_duration_ms=s2_fail_ms
            )
            res = evaluate_trial_racog(
                dns_summary=tr["dns_summary"],
                tcp_summary=tr["tcp_summary"],
                policy=policy_cfg,
                handshake_ref=href,
                capture_incomplete=tr["capture_incomplete"],
                expects_explicit_failure_ipv6=(sc == "S2"),
            )
            key = (cid, sc, br)
            grouped.setdefault(key, [])
            grouped_di.setdefault(key, [])
            grouped_df.setdefault(key, [])
            grouped_dt.setdefault(key, [])
            if res.racog_p_eligibility == EligibilityStatus.ELIGIBLE and res.gp_ms is not None:
                grouped[key].append(res.gp_ms)
                if res.delta_i_ms is not None:
                    grouped_di[key].append(res.delta_i_ms)
                if res.delta_f_ms is not None:
                    grouped_df[key].append(res.delta_f_ms)
                if res.delta_t_ms is not None:
                    grouped_dt[key].append(res.delta_t_ms)

        for (cid, sc, br), gps in sorted(grouped.items()):
            s_gps = sorted(gps)
            summary_rows.append(
                {
                    "sensitivity_variant": label,
                    "policy_id": policy_cfg.policy_id,
                    "dns_mode": policy_cfg.dns_mode.value,
                    "rd_ms": policy_cfg.rd_ms,
                    "cad_ms": policy_cfg.cad_ms,
                    "fr_dmin_ms": policy_cfg.fr_dmin_ms if policy_cfg.policy_kind == PolicyKind.FAILURE_RESPONSIVE else None,
                    "s2_sensitivity_fail_ms": s2_fail_ms if sc == "S2" else None,
                    "campaign_id": cid,
                    "scenario_id": sc,
                    "browser": br,
                    "n_eligible": len(s_gps),
                    "mean_gp_ms": round(statistics.fmean(s_gps), 4) if s_gps else None,
                    "median_gp_ms": round(quantile_linear(s_gps, 0.50), 4) if s_gps else None,
                    "iqr_gp_ms": round(quantile_linear(s_gps, 0.75) - quantile_linear(s_gps, 0.25), 4) if s_gps else None,
                    "mean_delta_i_ms": round(statistics.fmean(grouped_di[(cid, sc, br)]), 4) if grouped_di[(cid, sc, br)] else None,
                    "mean_delta_f_ms": round(statistics.fmean(grouped_df[(cid, sc, br)]), 4) if grouped_df[(cid, sc, br)] else None,
                    "mean_delta_t_ms": round(statistics.fmean(grouped_dt[(cid, sc, br)]), 4) if grouped_dt[(cid, sc, br)] else None,
                }
            )
    return summary_rows
