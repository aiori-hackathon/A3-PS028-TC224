"""Event-driven non-clairvoyant Happy Eyeballs reference policy simulator."""

from __future__ import annotations

import heapq
from typing import Any, Dict, List, Optional, Tuple

from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessMode,
    DnsReadinessSummary,
    EligibilityStatus,
    HandshakeReference,
    PolicyKind,
    ReferencePolicyConfig,
    SimulationResult,
    SimulatorEvent,
)

# Deterministic tie-breaking priorities at identical timestamps
PRIORITY_SUCCESS = 1
PRIORITY_FAILURE = 2
PRIORITY_DNS_ARRIVAL = 3
PRIORITY_RD_EXPIRE = 4
PRIORITY_CAD_EXPIRE = 5
PRIORITY_DEADLINE = 6


def simulate_reference_policy(
    dns_summary: DnsReadinessSummary,
    policy: ReferencePolicyConfig,
    handshake_ref: HandshakeReference,
    origin_s: float,
    expects_explicit_failure_ipv6: bool = False,
) -> SimulationResult:
    """
    Runs the non-clairvoyant discrete-event Happy Eyeballs reference simulator.
    All event times are converted to milliseconds relative to `origin_s`.
    """

    def _empty(status: EligibilityStatus, reason: str) -> SimulationResult:
        return SimulationResult(
            policy_id=policy.policy_id,
            eligibility=status,
            reason=reason,
            a0_ms=None,
            dr_ms=None,
            er_ms=None,
            l0_ms=None,
            l_ipv6_ms=None,
            l_ipv4_ms=None,
            lp_ms=None,
            p_family=None,
            c_pi_ms=None,
            first_launched_family=None,
        )

    if handshake_ref.is_stochastic:
        return _empty(
            EligibilityStatus.REFERENCE_NOT_MODELLED_STOCHASTIC,
            "Stochastic loss scenario is not modelled by the deterministic single-attempt policy reference.",
        )

    if dns_summary.ambiguity_reasons:
        return _empty(
            EligibilityStatus.DNS_TRANSACTION_AMBIGUOUS,
            f"DNS transaction ambiguity: {', '.join(dns_summary.ambiguity_reasons)}",
        )

    if policy.dns_mode == DnsReadinessMode.SERVICE_AWARE:
        if dns_summary.has_unsupported_service_params or dns_summary.service_state == DnsAnswerState.UNSUPPORTED_SERVICE_INFO:
            return _empty(
                EligibilityStatus.UNSUPPORTED_SERVICE_PARAMETERS,
                f"Unsupported HTTPS/SVCB parameters: {', '.join(dns_summary.unsupported_service_reasons)}",
            )
        if dns_summary.service_state == DnsAnswerState.QUERY_NOT_OBSERVED:
            return _empty(
                EligibilityStatus.SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE,
                "HTTPS/SVCB query not observed under SERVICE_AWARE reference.",
            )

    if dns_summary.a6_state == DnsAnswerState.QUERY_NOT_OBSERVED:
        return _empty(
            EligibilityStatus.DNS_READINESS_UNOBSERVABLE,
            "Preferred IPv6 (AAAA) query was not observed.",
        )

    if dns_summary.a0_s is None:
        if dns_summary.a4_state == DnsAnswerState.NEGATIVE and dns_summary.a6_state == DnsAnswerState.NEGATIVE:
            return _empty(
                EligibilityStatus.CONNECTION_FAILED,
                "No positive address available (both A and AAAA returned negative answers).",
            )
        return _empty(
            EligibilityStatus.DNS_READINESS_UNOBSERVABLE,
            "No positive address availability (A0) observed.",
        )

    if (
        policy.policy_kind == PolicyKind.FAILURE_RESPONSIVE
        and expects_explicit_failure_ipv6
        and not handshake_ref.viable_ipv6
        and handshake_ref.fail_duration_ipv6_ms is None
    ):
        return _empty(
            EligibilityStatus.REFERENCE_UNAVAILABLE,
            "FR policy requires an explicit failure reference duration for rejected IPv6 path.",
        )

    def _to_ms(t_s: Optional[float]) -> Optional[float]:
        if t_s is None:
            return None
        return (t_s - origin_s) * 1000.0

    a4_ms = _to_ms(dns_summary.a4_s)
    a6_ms = _to_ms(dns_summary.a6_s)
    b6_ms = _to_ms(dns_summary.b6_s)
    bh_ms = _to_ms(dns_summary.bh_s) if policy.dns_mode == DnsReadinessMode.SERVICE_AWARE else None
    a0_ms = _to_ms(dns_summary.a0_s)
    assert a0_ms is not None
    dr_ms = a0_ms + policy.rd_ms

    return _run_event_loop(
        policy=policy,
        handshake_ref=handshake_ref,
        a4_ms=a4_ms,
        a6_ms=a6_ms,
        b6_ms=b6_ms,
        bh_ms=bh_ms,
        a0_ms=a0_ms,
        dr_ms=dr_ms,
    )


def _run_event_loop(
    policy: ReferencePolicyConfig,
    handshake_ref: HandshakeReference,
    a4_ms: Optional[float],
    a6_ms: Optional[float],
    b6_ms: Optional[float],
    bh_ms: Optional[float],
    a0_ms: float,
    dr_ms: float,
) -> SimulationResult:
    pq: List[Tuple[float, int, int, str, Optional[str], Dict[str, Any]]] = []
    seq = 0
    events_log: List[SimulatorEvent] = []

    def push(t_ms: float, prio: int, ev_type: str, fam: Optional[str] = None, details: Optional[Dict[str, Any]] = None) -> None:
        nonlocal seq
        seq += 1
        heapq.heappush(pq, (float(t_ms), prio, seq, ev_type, fam, details or {}))

    if a4_ms is not None:
        push(a4_ms, PRIORITY_DNS_ARRIVAL, "DNS_POSITIVE_RESPONSE", "IPv4")
    if a6_ms is not None:
        push(a6_ms, PRIORITY_DNS_ARRIVAL, "DNS_POSITIVE_RESPONSE", "IPv6")
    elif b6_ms is not None:
        push(b6_ms, PRIORITY_DNS_ARRIVAL, "DNS_NEGATIVE_RESPONSE", "IPv6")
    if policy.dns_mode == DnsReadinessMode.SERVICE_AWARE and bh_ms is not None:
        push(bh_ms, PRIORITY_DNS_ARRIVAL, "SERVICE_RECORD_READY", None)

    push(dr_ms, PRIORITY_RD_EXPIRE, "RD_EXPIRATION", None)
    deadline_ms = a0_ms + policy.observation_deadline_ms
    push(deadline_ms, PRIORITY_DEADLINE, "OBSERVATION_DEADLINE", None)

    pos_avail: Dict[str, float] = {}
    b6_settled = False
    bh_settled = (policy.dns_mode == DnsReadinessMode.A_AAAA_ONLY)

    launch_started = False
    l0_ms: Optional[float] = None
    l_times: Dict[str, float] = {}
    first_launched_family: Optional[str] = None
    launched_families: List[str] = []
    successful_families: List[str] = []
    failed_families: Dict[str, float] = {}

    resolved = False
    winner_family: Optional[str] = None
    c_pi_ms: Optional[float] = None
    lp_ms: Optional[float] = None
    cad_timer_id = 0
    active_cad_id: Optional[int] = None
    active_cad_deadline_ms: Optional[float] = None

    er_candidates = [a0_ms]
    if b6_ms is None:
        er_ms: Optional[float] = None
    else:
        er_candidates.append(b6_ms)
        if policy.dns_mode == DnsReadinessMode.SERVICE_AWARE:
            if bh_ms is None:
                er_ms = None
            else:
                er_candidates.append(bh_ms)
                er_ms = max(er_candidates)
        else:
            er_ms = max(er_candidates)

    def _attempt_launch(fam: str, t_now: float) -> None:
        nonlocal launch_started, l0_ms, first_launched_family, cad_timer_id, active_cad_id
        if resolved or fam in l_times:
            return
        if not launch_started:
            launch_started = True
            l0_ms = t_now
            first_launched_family = fam
        l_times[fam] = t_now
        launched_families.append(fam)
        events_log.append(SimulatorEvent(t_now, PRIORITY_DNS_ARRIVAL, len(events_log) + 1, "CONNECTION_LAUNCH", fam))

        viable = handshake_ref.viable_ipv6 if fam == "IPv6" else handshake_ref.viable_ipv4
        h_dur = handshake_ref.h_ipv6_ms if fam == "IPv6" else handshake_ref.h_ipv4_ms
        fail_dur = handshake_ref.fail_duration_ipv6_ms if fam == "IPv6" else handshake_ref.fail_duration_ipv4_ms

        if viable and h_dur is not None:
            push(t_now + h_dur, PRIORITY_SUCCESS, "HANDSHAKE_SUCCESS", fam)
        elif not viable and fail_dur is not None:
            push(t_now + fail_dur, PRIORITY_FAILURE, "EXPLICIT_CONNECTION_FAILURE", fam)

        # Schedule CAD for alternate family if not yet launched
        other = "IPv4" if fam == "IPv6" else "IPv6"
        if other not in l_times:
            cad_timer_id += 1
            active_cad_id = cad_timer_id
            active_cad_deadline_ms = t_now + policy.cad_ms
            push(active_cad_deadline_ms, PRIORITY_CAD_EXPIRE, "CAD_EXPIRATION", other, {"timer_id": cad_timer_id})

    while pq:
        t_now, prio, seq_id, ev_type, fam, details = heapq.heappop(pq)

        if resolved and ev_type not in ("OBSERVATION_DEADLINE",):
            if ev_type in ("DNS_POSITIVE_RESPONSE", "CAD_EXPIRATION", "RD_EXPIRATION"):
                events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, "CANDIDATE_SUPPRESSION", fam, {"suppressed": ev_type}))
            continue

        if ev_type == "HANDSHAKE_SUCCESS":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, fam))
            assert fam is not None
            successful_families.append(fam)
            resolved = True
            winner_family = fam
            c_pi_ms = t_now
            lp_ms = l_times[fam]
            active_cad_id = None
            active_cad_deadline_ms = None
            other = "IPv4" if fam == "IPv6" else "IPv6"
            if other not in l_times:
                events_log.append(SimulatorEvent(t_now, PRIORITY_DEADLINE, len(events_log) + 1, "CANDIDATE_SUPPRESSION", other, {"reason": "prior_success"}))
            else:
                events_log.append(SimulatorEvent(t_now, PRIORITY_DEADLINE, len(events_log) + 1, "CANCELLATION", other, {"reason": "prior_success"}))
            break

        if ev_type == "EXPLICIT_CONNECTION_FAILURE":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, fam))
            assert fam is not None
            failed_families[fam] = t_now
            if policy.policy_kind == PolicyKind.FAILURE_RESPONSIVE:
                other = "IPv4" if fam == "IPv6" else "IPv6"
                if other not in l_times and first_launched_family == fam:
                    t_base = l_times[fam]
                    t_earliest_allowed = t_base + policy.fr_dmin_ms
                    t_cad = t_base + policy.cad_ms
                    t_target = max(t_earliest_allowed, min(t_cad, t_now))
                    if other in pos_avail:
                        t_launch = max(pos_avail[other], t_target)
                        if t_launch <= t_now + 1e-12:
                            active_cad_id = None
                            active_cad_deadline_ms = None
                            _attempt_launch(other, t_now)
                        elif active_cad_deadline_ms is None or t_launch < active_cad_deadline_ms - 1e-12:
                            cad_timer_id += 1
                            active_cad_id = cad_timer_id
                            active_cad_deadline_ms = t_launch
                            push(t_launch, PRIORITY_CAD_EXPIRE, "CAD_EXPIRATION", other, {"timer_id": cad_timer_id, "accelerated": True})

        elif ev_type == "DNS_POSITIVE_RESPONSE":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, fam))
            assert fam is not None
            pos_avail[fam] = t_now
            if fam == "IPv6":
                b6_settled = True
            if launch_started:
                events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, "LATE_CANDIDATE_AVAILABILITY", fam))
                # If alternate family waited past CAD/FR deadline or still awaits accelerated FR deadline
                if fam not in l_times and first_launched_family is not None:
                    t_first = l_times[first_launched_family]
                    fr_failed = policy.policy_kind == PolicyKind.FAILURE_RESPONSIVE and first_launched_family in failed_families
                    if fr_failed:
                        t_min = max(t_first + policy.fr_dmin_ms, min(t_first + policy.cad_ms, failed_families[first_launched_family]))
                    else:
                        t_min = t_first + policy.cad_ms
                    if t_now >= t_min - 1e-12:
                        active_cad_id = None
                        active_cad_deadline_ms = None
                        _attempt_launch(fam, t_now)
                    elif fr_failed and (active_cad_deadline_ms is None or t_min < active_cad_deadline_ms - 1e-12):
                        cad_timer_id += 1
                        active_cad_id = cad_timer_id
                        active_cad_deadline_ms = t_min
                        push(t_min, PRIORITY_CAD_EXPIRE, "CAD_EXPIRATION", fam, {"timer_id": cad_timer_id, "accelerated": True})
            else:
                # Check ER readiness: positive addr + b6_settled + bh_settled
                if pos_avail and b6_settled and bh_settled:
                    start_fam = "IPv6" if "IPv6" in pos_avail else "IPv4"
                    _attempt_launch(start_fam, t_now)

        elif ev_type == "DNS_NEGATIVE_RESPONSE":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, fam))
            if fam == "IPv6":
                b6_settled = True
            if not launch_started and pos_avail and b6_settled and bh_settled:
                start_fam = "IPv6" if "IPv6" in pos_avail else "IPv4"
                _attempt_launch(start_fam, t_now)

        elif ev_type == "SERVICE_RECORD_READY":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, None))
            bh_settled = True
            if not launch_started and pos_avail and b6_settled and bh_settled:
                start_fam = "IPv6" if "IPv6" in pos_avail else "IPv4"
                _attempt_launch(start_fam, t_now)

        elif ev_type == "RD_EXPIRATION":
            if not launch_started:
                events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, None))
                if pos_avail:
                    start_fam = "IPv6" if "IPv6" in pos_avail else "IPv4"
                    _attempt_launch(start_fam, t_now)

        elif ev_type == "CAD_EXPIRATION":
            if details.get("timer_id") != active_cad_id:
                continue
            active_cad_id = None
            active_cad_deadline_ms = None
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, fam))
            assert fam is not None
            if fam in pos_avail and fam not in l_times:
                _attempt_launch(fam, t_now)

        elif ev_type == "OBSERVATION_DEADLINE":
            events_log.append(SimulatorEvent(t_now, prio, len(events_log) + 1, ev_type, None))
            break

    if not resolved:
        return SimulationResult(
            policy_id=policy.policy_id,
            eligibility=EligibilityStatus.CONNECTION_FAILED,
            reason="Reference policy did not achieve handshake completion before observation deadline.",
            a0_ms=a0_ms,
            dr_ms=dr_ms,
            er_ms=er_ms,
            l0_ms=l0_ms,
            l_ipv6_ms=l_times.get("IPv6"),
            l_ipv4_ms=l_times.get("IPv4"),
            lp_ms=None,
            p_family=None,
            c_pi_ms=None,
            first_launched_family=first_launched_family,
            launched_families=launched_families,
            successful_families=successful_families,
            events=events_log,
        )

    return SimulationResult(
        policy_id=policy.policy_id,
        eligibility=EligibilityStatus.ELIGIBLE,
        reason="OK",
        a0_ms=a0_ms,
        dr_ms=dr_ms,
        er_ms=er_ms,
        l0_ms=l0_ms,
        l_ipv6_ms=l_times.get("IPv6"),
        l_ipv4_ms=l_times.get("IPv4"),
        lp_ms=lp_ms,
        p_family=winner_family,
        c_pi_ms=c_pi_ms,
        first_launched_family=first_launched_family,
        launched_families=launched_families,
        successful_families=successful_families,
        events=events_log,
    )
