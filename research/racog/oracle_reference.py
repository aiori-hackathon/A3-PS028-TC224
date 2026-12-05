"""Clairvoyant oracle completion reference (CO) and modelled policy cost (Kpi)."""

from __future__ import annotations

from typing import Optional, Tuple

from research.racog.schema import (
    DnsReadinessSummary,
    EligibilityStatus,
    HandshakeReference,
    OracleResult,
)


def compute_clairvoyant_oracle(
    dns_summary: DnsReadinessSummary,
    handshake_ref: HandshakeReference,
    origin_s: float,
) -> OracleResult:
    """
    Computes CO = min(Af + Hf) over viable paths under the declared clairvoyant oracle model.

    Oracle Service-Readiness Assumption (`OMITTED_UNCONSTRAINED_ORACLE`):
    The clairvoyant oracle intentionally omits HTTPS/SVCB service-record gating (assuming
    an omniscient endpoint knows valid host connectivity and parameters once A/AAAA arrives).
    Consequently, when the non-clairvoyant policy reference `pi` waits for B_H (or RD=50ms
    before HTTPS settles), modelled policy cost K_pi = C_pi - C_O includes that policy
    service-readiness waiting cost in addition to preferred-family RD/CAD waiting cost.
    Explicitly an estimated oracle-regret benchmark, never an observed counterfactual.
    """
    if handshake_ref.is_stochastic:
        return OracleResult(
            eligibility=EligibilityStatus.REFERENCE_NOT_MODELLED_STOCHASTIC,
            reason="Stochastic loss scenario is excluded from deterministic oracle reference.",
            c_o_ms=None,
            oracle_family=None,
            oracle_service_gating_mode="OMITTED_UNCONSTRAINED_ORACLE",
        )

    if dns_summary.ambiguity_reasons:
        return OracleResult(
            eligibility=EligibilityStatus.DNS_TRANSACTION_AMBIGUOUS,
            reason=f"DNS ambiguity prevents unambiguous Af: {', '.join(dns_summary.ambiguity_reasons)}",
            c_o_ms=None,
            oracle_family=None,
            oracle_service_gating_mode="OMITTED_UNCONSTRAINED_ORACLE",
        )

    candidates: list[Tuple[float, int, str]] = []
    if handshake_ref.viable_ipv6 and handshake_ref.h_ipv6_ms is not None and dns_summary.a6_s is not None:
        a6_ms = (dns_summary.a6_s - origin_s) * 1000.0
        candidates.append((a6_ms + handshake_ref.h_ipv6_ms, 0, "IPv6"))  # prefer IPv6 on exact tie
    if handshake_ref.viable_ipv4 and handshake_ref.h_ipv4_ms is not None and dns_summary.a4_s is not None:
        a4_ms = (dns_summary.a4_s - origin_s) * 1000.0
        candidates.append((a4_ms + handshake_ref.h_ipv4_ms, 1, "IPv4"))

    if not candidates:
        if dns_summary.a0_s is None:
            return OracleResult(
                eligibility=EligibilityStatus.DNS_READINESS_UNOBSERVABLE,
                reason="No positive DNS address arrival for any viable path.",
                c_o_ms=None,
                oracle_family=None,
                oracle_service_gating_mode="OMITTED_UNCONSTRAINED_ORACLE",
            )
        return OracleResult(
            eligibility=EligibilityStatus.CONNECTION_FAILED,
            reason="No viable family with positive DNS arrival under oracle model.",
            c_o_ms=None,
            oracle_family=None,
            oracle_service_gating_mode="OMITTED_UNCONSTRAINED_ORACLE",
        )

    candidates.sort(key=lambda item: (item[0], item[1]))
    c_o_ms, _, o_fam = candidates[0]
    return OracleResult(
        eligibility=EligibilityStatus.ELIGIBLE,
        reason="OK",
        c_o_ms=c_o_ms,
        oracle_family=o_fam,
        oracle_service_gating_mode="OMITTED_UNCONSTRAINED_ORACLE",
    )
