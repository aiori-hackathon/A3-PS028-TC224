"""Declared Happy Eyeballs reference policies and handshake estimation profiles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from research.racog.schema import (
    DnsReadinessMode,
    EstimationProfile,
    HandshakeReference,
    PolicyKind,
    ReferencePolicyConfig,
)

POLICY_FT_SERVICE_AWARE = ReferencePolicyConfig(
    policy_id="D04-TCP-RD50-CAD250-FT",
    policy_kind=PolicyKind.FIXED_TIMER,
    dns_mode=DnsReadinessMode.SERVICE_AWARE,
    rd_ms=50.0,
    cad_ms=250.0,
)

POLICY_FR_D10_SERVICE_AWARE = ReferencePolicyConfig(
    policy_id="D04-TCP-RD50-CAD250-FR-D10",
    policy_kind=PolicyKind.FAILURE_RESPONSIVE,
    dns_mode=DnsReadinessMode.SERVICE_AWARE,
    rd_ms=50.0,
    cad_ms=250.0,
    fr_dmin_ms=10.0,
)

POLICY_FR_D100_SERVICE_AWARE = ReferencePolicyConfig(
    policy_id="D04-TCP-RD50-CAD250-FR-D100",
    policy_kind=PolicyKind.FAILURE_RESPONSIVE,
    dns_mode=DnsReadinessMode.SERVICE_AWARE,
    rd_ms=50.0,
    cad_ms=250.0,
    fr_dmin_ms=100.0,
)

POLICY_FT_A_AAAA_ONLY = ReferencePolicyConfig(
    policy_id="D04-TCP-RD50-CAD250-FT-A4A6",
    policy_kind=PolicyKind.FIXED_TIMER,
    dns_mode=DnsReadinessMode.A_AAAA_ONLY,
    rd_ms=50.0,
    cad_ms=250.0,
)


@dataclass(frozen=True)
class ScenarioConditionSpec:
    scenario_id: str
    nominal_rtt_ipv4_ms: Optional[float]
    nominal_rtt_ipv6_ms: Optional[float]
    viable_ipv4: bool
    viable_ipv6: bool
    is_stochastic: bool = False
    expects_explicit_failure_ipv6: bool = False
    nominal_fail_duration_ipv6_ms: Optional[float] = None


CANONICAL_SCENARIOS: Dict[str, ScenarioConditionSpec] = {
    "S0": ScenarioConditionSpec("S0", 20.0, 20.0, True, True),
    "S1": ScenarioConditionSpec("S1", 20.0, None, True, False),
    "S2": ScenarioConditionSpec(
        "S2", 20.0, None, True, False, expects_explicit_failure_ipv6=True, nominal_fail_duration_ipv6_ms=None
    ),
    "S3": ScenarioConditionSpec("S3", 20.0, 150.0, True, True),
    "S4": ScenarioConditionSpec("S4", 20.0, 600.0, True, True),
    "S5": ScenarioConditionSpec("S5", 20.0, 20.0, True, True, is_stochastic=True),
    "S6": ScenarioConditionSpec("S6", 20.0, 20.0, True, True),
}


def build_nominal_handshake_reference(
    scenario_id: str,
    s2_sensitivity_fail_duration_ms: Optional[float] = None,
) -> HandshakeReference:
    """
    Constructs an explicitly approximate nominal RTT-based HandshakeReference.
    Nominal RTT is NEVER represented as a measured handshake duration.
    """
    if scenario_id not in CANONICAL_SCENARIOS:
        raise ValueError(f"Unknown scenario_id: {scenario_id!r}")
    spec = CANONICAL_SCENARIOS[scenario_id]
    fail_dur = spec.nominal_fail_duration_ipv6_ms
    if spec.expects_explicit_failure_ipv6 and s2_sensitivity_fail_duration_ms is not None:
        fail_dur = s2_sensitivity_fail_duration_ms
    return HandshakeReference(
        profile=EstimationProfile.NOMINAL,
        h_ipv4_ms=spec.nominal_rtt_ipv4_ms,
        h_ipv6_ms=spec.nominal_rtt_ipv6_ms,
        viable_ipv4=spec.viable_ipv4,
        viable_ipv6=spec.viable_ipv6,
        fail_duration_ipv6_ms=fail_dur,
        fail_duration_ipv4_ms=None,
        is_stochastic=spec.is_stochastic,
        calibration_id=None,
        notes="Nominal configured path RTT approximation (not measured handshake duration).",
    )
