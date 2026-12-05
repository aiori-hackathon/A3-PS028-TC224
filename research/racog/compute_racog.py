"""Single-trial RACOG computation, 4-component decomposition, and companion metrics."""

from __future__ import annotations

from typing import Any, Dict, Optional

from research.racog.oracle_reference import compute_clairvoyant_oracle
from research.racog.reference_simulator import simulate_reference_policy
from research.racog.schema import (
    DnsReadinessSummary,
    EligibilityStatus,
    HandshakeReference,
    RacogMetricsResult,
    ReferencePolicyConfig,
    TcpEvidenceSummary,
)


def compute_trial_origin_s(
    dns_summary: DnsReadinessSummary,
    tcp_summary: TcpEvidenceSummary,
) -> float:
    """Returns canonical earliest-event capture clock origin (seconds) for one trial."""
    origin_candidates = [
        t for t in (dns_summary.q_earliest_s, dns_summary.a0_s, tcp_summary.s0_s, tcp_summary.sw_s) if t is not None
    ]
    return min(origin_candidates) if origin_candidates else 0.0


def compute_companion_metrics(
    dns_summary: DnsReadinessSummary,
    tcp_summary: TcpEvidenceSummary,
    sim_p_family: Optional[str],
    sim_eligible: bool,
) -> Dict[str, Any]:
    """Computes mandatory companion timing, DNS sub-interval separation, & state metrics."""
    q_s = dns_summary.q_earliest_s
    qh_s = dns_summary.qh_s
    ah_s = dns_summary.ah_s
    a0_s = dns_summary.a0_s
    a4_s = dns_summary.a4_s
    a6_s = dns_summary.a6_s
    s0_s = tcp_summary.s0_s
    sw_s = tcp_summary.sw_s
    cw_s = tcp_summary.cw_s

    def _diff_ms(t_hi: Optional[float], t_lo: Optional[float]) -> Optional[float]:
        if t_hi is None or t_lo is None:
            return None
        return (t_hi - t_lo) * 1000.0

    dns_to_both_pos = None
    if q_s is not None and a4_s is not None and a6_s is not None:
        dns_to_both_pos = (max(a4_s, a6_s) - q_s) * 1000.0

    cad_ms = None
    if (
        tcp_summary.first_syn_ipv6_s is not None
        and tcp_summary.first_syn_ipv4_s is not None
        and tcp_summary.first_syn_ipv4_s >= tcp_summary.first_syn_ipv6_s
    ):
        cad_ms = (tcp_summary.first_syn_ipv4_s - tcp_summary.first_syn_ipv6_s) * 1000.0

    t_connect_first_completed = _diff_ms(tcp_summary.cw_first_completed_s, tcp_summary.sw_first_completed_s)

    return {
        "dns_to_first_address_ms": _diff_ms(a0_s, q_s),
        "dns_to_both_positive_addresses_ms": dns_to_both_pos,
        "dns_to_primary_handshake_ms": _diff_ms(cw_s, q_s),
        "matched_a_rtt_ms": dns_summary.matched_a_rtt_ms,
        "matched_aaaa_rtt_ms": dns_summary.matched_aaaa_rtt_ms,
        "matched_https_rtt_ms": dns_summary.matched_https_rtt_ms,
        "https_query_initiation_delay_ms": _diff_ms(qh_s, q_s),
        "https_answer_availability_interval_ms": _diff_ms(ah_s, q_s),
        "https_query_after_a0_ms": _diff_ms(qh_s, a0_s),
        "address_arrival_diff_a6_minus_a4_ms": _diff_ms(a6_s, a4_s),
        "t_connect_ms": _diff_ms(cw_s, sw_s),
        "t_setup_total_ms": _diff_ms(cw_s, s0_s),
        "cad_ms": cad_ms,
        "actual_pre_attempt_interval_ms": _diff_ms(s0_s, a0_s),
        "actual_progression_interval_ms": _diff_ms(sw_s, s0_s),
        "actual_primary_family": tcp_summary.w_family,
        "reference_primary_family": sim_p_family,
        "actual_connection_success": bool(tcp_summary.primary_handshake_completed and cw_s is not None),
        "reference_completion_state": "COMPLETED" if sim_eligible else "INELIGIBLE_OR_FAILED",
        "earliest_completed_handshake_family": tcp_summary.w_first_completed_family,
        "earliest_completed_t_connect_ms": t_connect_first_completed,
        "primary_differs_from_earliest_completed": (
            tcp_summary.primary_stream_id is not None
            and tcp_summary.first_completed_stream_id is not None
            and tcp_summary.primary_stream_id != tcp_summary.first_completed_stream_id
        ),
    }


def _select_handshake_duration(href: HandshakeReference, family: Optional[str]) -> Optional[float]:
    if family == "IPv4":
        return href.h_ipv4_ms
    if family == "IPv6":
        return href.h_ipv6_ms
    return None


def evaluate_trial_racog(
    dns_summary: DnsReadinessSummary,
    tcp_summary: TcpEvidenceSummary,
    policy: ReferencePolicyConfig,
    handshake_ref: HandshakeReference,
    capture_incomplete: bool = False,
    expects_explicit_failure_ipv6: bool = False,
) -> RacogMetricsResult:
    """
    Computes RACOG-P, RACOG-O, Kpi, and the 4-component decomposition for one trial,
    evaluating eligibility independently per metric and component.
    """
    # Select deterministic trial-local clock origin
    origin_s = compute_trial_origin_s(dns_summary, tcp_summary)

    def _ms(t_s: Optional[float]) -> Optional[float]:
        return (t_s - origin_s) * 1000.0 if t_s is not None else None

    s0_ms = _ms(tcp_summary.s0_s)
    sw_ms = _ms(tcp_summary.sw_s)
    cw_ms = _ms(tcp_summary.cw_s)
    w_fam = tcp_summary.w_family

    # Check actual TCP observation eligibility
    obs_status = EligibilityStatus.ELIGIBLE
    obs_reason = "OK"
    if capture_incomplete:
        obs_status = EligibilityStatus.CAPTURE_INCOMPLETE
        obs_reason = "PCAP missing, empty, or capture loss detected."
    elif not tcp_summary.primary_flow_correlated and not tcp_summary.primary_handshake_completed:
        obs_status = EligibilityStatus.PRIMARY_FLOW_UNRESOLVED
        obs_reason = "No primary HTTP flow or completed TCP handshake observed."
    elif not tcp_summary.primary_handshake_completed or cw_ms is None or sw_ms is None or w_fam is None:
        obs_status = EligibilityStatus.HANDSHAKE_INCOMPLETE
        obs_reason = "Primary TCP handshake incomplete (no sequence-validated final ACK)."
    elif s0_ms is None or cw_ms < sw_ms or sw_ms < s0_ms:
        obs_status = EligibilityStatus.INVALID_EVENT_CHRONOLOGY
        obs_reason = f"Invalid TCP chronology: S0={s0_ms}, Sw={sw_ms}, Cw={cw_ms}."

    # Evaluate policy simulation & oracle independently
    if capture_incomplete:
        sim_elig = EligibilityStatus.CAPTURE_INCOMPLETE
        sim_reason = obs_reason
        ora_elig = EligibilityStatus.CAPTURE_INCOMPLETE
        ora_reason = obs_reason
        sim_res = None
        ora_res = None
    else:
        sim_res = simulate_reference_policy(
            dns_summary=dns_summary,
            policy=policy,
            handshake_ref=handshake_ref,
            origin_s=origin_s,
            expects_explicit_failure_ipv6=expects_explicit_failure_ipv6,
        )
        sim_elig = sim_res.eligibility
        sim_reason = sim_res.reason
        ora_res = compute_clairvoyant_oracle(
            dns_summary=dns_summary,
            handshake_ref=handshake_ref,
            origin_s=origin_s,
        )
        ora_elig = ora_res.eligibility
        ora_reason = ora_res.reason

    # Check chronological validity between S0 and DNS A0 when no literal/cache exception applies
    if obs_status == EligibilityStatus.ELIGIBLE and dns_summary.a0_s is not None and tcp_summary.s0_s is not None:
        if tcp_summary.s0_s < dns_summary.a0_s - 1e-6:
            obs_status = EligibilityStatus.INVALID_EVENT_CHRONOLOGY
            obs_reason = "Earliest target SYN precedes earliest qualifying positive DNS response (cached or non-DNS origin)."

    # RACOG-P & RACOG-O eligibility
    if obs_status != EligibilityStatus.ELIGIBLE:
        racog_p_elig, racog_p_reason = obs_status, obs_reason
        racog_o_elig, racog_o_reason = obs_status, obs_reason
    else:
        racog_p_elig, racog_p_reason = sim_elig, sim_reason
        racog_o_elig, racog_o_reason = ora_elig, ora_reason

    hw_ms = _select_handshake_duration(handshake_ref, w_fam)
    hp_ms = _select_handshake_duration(handshake_ref, sim_res.p_family) if sim_res else None

    if racog_p_elig == EligibilityStatus.ELIGIBLE and hw_ms is None:
        racog_p_elig = EligibilityStatus.REFERENCE_UNAVAILABLE
        racog_p_reason = f"Handshake reference unavailable for winning family {w_fam}."

    # Component-level independent eligibility
    delta_i_elig = EligibilityStatus.ELIGIBLE
    delta_f_elig = EligibilityStatus.ELIGIBLE
    delta_s_elig = EligibilityStatus.ELIGIBLE
    delta_t_elig = EligibilityStatus.ELIGIBLE

    delta_i_ms: Optional[float] = None
    delta_f_ms: Optional[float] = None
    delta_s_ms: Optional[float] = None
    delta_t_ms: Optional[float] = None
    gp_ms: Optional[float] = None
    go_ms: Optional[float] = None
    k_pi_ms: Optional[float] = None
    decomp_res: Optional[float] = None
    dual_res: Optional[float] = None

    if racog_p_elig == EligibilityStatus.ELIGIBLE and sim_res is not None and sim_res.c_pi_ms is not None and cw_ms is not None:
        gp_ms = cw_ms - sim_res.c_pi_ms
    else:
        if racog_p_elig != EligibilityStatus.ELIGIBLE:
            delta_i_elig = racog_p_elig
            delta_f_elig = racog_p_elig
            delta_s_elig = racog_p_elig

    # Delta_T can be computed whenever observed handshake (Sw, Cw) and Hw are valid (even if DNS unobservable)
    if obs_status == EligibilityStatus.ELIGIBLE and hw_ms is not None and cw_ms is not None and sw_ms is not None and not handshake_ref.is_stochastic:
        delta_t_ms = (cw_ms - sw_ms) - hw_ms
        delta_t_elig = EligibilityStatus.ELIGIBLE
    else:
        delta_t_elig = (
            EligibilityStatus.REFERENCE_NOT_MODELLED_STOCHASTIC
            if handshake_ref.is_stochastic
            else (obs_status if obs_status != EligibilityStatus.ELIGIBLE else EligibilityStatus.REFERENCE_UNAVAILABLE)
        )

    if racog_p_elig == EligibilityStatus.ELIGIBLE and sim_res is not None and sim_res.l0_ms is not None and sim_res.lp_ms is not None:
        assert s0_ms is not None and sw_ms is not None and hw_ms is not None and hp_ms is not None and gp_ms is not None
        delta_i_ms = s0_ms - sim_res.l0_ms
        delta_f_ms = (sw_ms - s0_ms) - (sim_res.lp_ms - sim_res.l0_ms)
        delta_s_ms = hw_ms - hp_ms
        assert delta_t_ms is not None
        decomp_res = gp_ms - (delta_i_ms + delta_f_ms + delta_s_ms + delta_t_ms)
        if tcp_summary.race_membership_uncertain:
            delta_i_elig = EligibilityStatus.RACE_MEMBERSHIP_UNCERTAIN
            delta_f_elig = EligibilityStatus.RACE_MEMBERSHIP_UNCERTAIN

    if racog_o_elig == EligibilityStatus.ELIGIBLE and ora_res is not None and ora_res.c_o_ms is not None and cw_ms is not None:
        go_ms = cw_ms - ora_res.c_o_ms
        if sim_res is not None and sim_res.eligibility == EligibilityStatus.ELIGIBLE and sim_res.c_pi_ms is not None:
            k_pi_ms = sim_res.c_pi_ms - ora_res.c_o_ms
            if gp_ms is not None:
                dual_res = go_ms - (k_pi_ms + gp_ms)

    # Fallback-specific interpretation guard
    fb_eligible = False
    fb_note = "Not a dual-attempt fallback progression."
    if (
        racog_p_elig == EligibilityStatus.ELIGIBLE
        and sim_res is not None
        and not tcp_summary.race_membership_uncertain
        and tcp_summary.s0_family is not None
        and w_fam is not None
        and tcp_summary.s0_family != w_fam
        and sim_res.first_launched_family is not None
        and sim_res.p_family is not None
        and sim_res.first_launched_family != sim_res.p_family
        and sw_ms is not None
        and s0_ms is not None
        and sw_ms >= s0_ms
    ):
        fb_eligible = True
        fb_note = f"Valid fallback progression: actual {tcp_summary.s0_family}->{w_fam}, reference {sim_res.first_launched_family}->{sim_res.p_family}."

    decomp_arith_elig = bool(
        racog_p_elig == EligibilityStatus.ELIGIBLE
        and gp_ms is not None
        and delta_i_ms is not None
        and delta_f_ms is not None
        and delta_s_ms is not None
        and delta_t_ms is not None
        and decomp_res is not None
        and abs(decomp_res) < 1e-6
    )
    supp_interp_elig = bool(
        decomp_arith_elig
        and delta_i_elig == EligibilityStatus.ELIGIBLE
        and delta_f_elig == EligibilityStatus.ELIGIBLE
        and delta_s_elig == EligibilityStatus.ELIGIBLE
        and delta_t_elig == EligibilityStatus.ELIGIBLE
    )
    if supp_interp_elig:
        supp_interp_note = "OK: all components jointly eligible under supported race chronology."
    elif decomp_arith_elig:
        supp_interp_note = (
            f"Decomposition arithmetic valid (GP = dI + dF + dS + dT), but component interpretation "
            f"restricted: {tcp_summary.race_uncertainty_reason or delta_i_elig.value}."
        )
    else:
        supp_interp_note = f"Decomposition unavailable: {racog_p_reason}"

    return RacogMetricsResult(
        policy_id=policy.policy_id,
        profile=handshake_ref.profile,
        dns_mode=policy.dns_mode,
        racog_p_eligibility=racog_p_elig,
        racog_p_reason=racog_p_reason,
        racog_o_eligibility=racog_o_elig,
        racog_o_reason=racog_o_reason,
        delta_i_eligibility=delta_i_elig,
        delta_f_eligibility=delta_f_elig,
        delta_s_eligibility=delta_s_elig,
        delta_t_eligibility=delta_t_elig,
        fallback_interpretation_eligible=fb_eligible,
        fallback_interpretation_note=fb_note,
        gp_ms=gp_ms,
        go_ms=go_ms,
        k_pi_ms=k_pi_ms,
        delta_i_ms=delta_i_ms,
        delta_f_ms=delta_f_ms,
        delta_s_ms=delta_s_ms,
        delta_t_ms=delta_t_ms,
        decomposition_residual_ms=decomp_res,
        dual_ref_residual_ms=dual_res,
        c_pi_ms=sim_res.c_pi_ms if sim_res else None,
        c_o_ms=ora_res.c_o_ms if ora_res else None,
        l0_ms=sim_res.l0_ms if sim_res else None,
        lp_ms=sim_res.lp_ms if sim_res else None,
        p_family=sim_res.p_family if sim_res else None,
        o_family=ora_res.oracle_family if ora_res else None,
        decomposition_arithmetic_eligible=decomp_arith_elig,
        supported_component_interpretation_eligible=supp_interp_elig,
        supported_component_interpretation_note=supp_interp_note,
        oracle_service_gating_mode=(ora_res.oracle_service_gating_mode if ora_res else "OMITTED_UNCONSTRAINED_ORACLE"),
    )
