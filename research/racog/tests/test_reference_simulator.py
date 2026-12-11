"""Event-driven reference simulator boundary & convention tests."""

import unittest

from research.racog.reference_policy import (
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.reference_simulator import simulate_reference_policy
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    EligibilityStatus,
    EstimationProfile,
    HandshakeReference,
    PolicyKind,
)


def _make_dns(
    a4_ms=1.0,
    a6_ms=2.0,
    b6_ms=2.0,
    bh_ms=1.0,
    a4_state=DnsAnswerState.POSITIVE,
    a6_state=DnsAnswerState.POSITIVE,
    service_state=DnsAnswerState.NEGATIVE,
    unsupported=False,
):
    pos = [t for t in (a4_ms, a6_ms) if t is not None]
    a0 = min(pos) if pos else None
    return DnsReadinessSummary(
        target_hostname="trial.he.test",
        q_earliest_s=0.0,
        q4_s=0.0,
        q6_s=0.0,
        qh_s=0.0 if service_state != DnsAnswerState.QUERY_NOT_OBSERVED else None,
        a4_s=(a4_ms / 1000.0) if a4_ms is not None else None,
        a6_s=(a6_ms / 1000.0) if a6_ms is not None else None,
        ah_s=(bh_ms / 1000.0) if bh_ms is not None else None,
        b6_s=(b6_ms / 1000.0) if b6_ms is not None else None,
        bh_s=(bh_ms / 1000.0) if bh_ms is not None else None,
        a0_s=(a0 / 1000.0) if a0 is not None else None,
        a4_state=a4_state,
        a6_state=a6_state,
        service_state=service_state,
        has_unsupported_service_params=unsupported,
        unsupported_service_reasons=["SVCB_ALIAS_MODE"] if unsupported else [],
    )


class TestReferenceSimulator(unittest.TestCase):
    def test_rd50_boundary_just_before_exact_and_just_after(self):
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)

        # Just before RD50: A4=10, A6=59.9 -> AAAA wins early readiness at 59.9
        sim_before = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=59.9, b6_ms=59.9, bh_ms=10.0), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertEqual(sim_before.first_launched_family, "IPv6")
        self.assertAlmostEqual(sim_before.l0_ms, 59.9)

        # Exactly at RD50: A4=10, A6=60.0 -> DNS arrival priority < RD expiration -> IPv6 wins at 60.0!
        sim_exact = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=60.0, b6_ms=60.0, bh_ms=10.0), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertEqual(sim_exact.first_launched_family, "IPv6")
        self.assertAlmostEqual(sim_exact.l0_ms, 60.0)

        # Just after RD50: A4=10, A6=60.1 -> RD expires at 60.0, launches IPv4!
        sim_after = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=60.1, b6_ms=60.1, bh_ms=10.0), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertEqual(sim_after.first_launched_family, "IPv4")
        self.assertAlmostEqual(sim_after.l0_ms, 60.0)
        self.assertAlmostEqual(sim_after.c_pi_ms, 80.0)

    def test_service_record_readiness_delays_launch_up_to_rd(self):
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)
        # A4=10, A6=15, HTTPS arrives at 35 (< 10+50=60) -> launches at 35
        sim_35 = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=15.0, b6_ms=15.0, bh_ms=35.0), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertAlmostEqual(sim_35.l0_ms, 35.0)
        # A4=10, A6=15, HTTPS arrives at 120 (> 10+50=60) -> RD expires at 60
        sim_120 = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=15.0, b6_ms=15.0, bh_ms=120.0), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertAlmostEqual(sim_120.l0_ms, 60.0)
        # A/AAAA-only ignores bh_ms=120 and launches at 15
        sim_a4a6 = simulate_reference_policy(_make_dns(a4_ms=10.0, a6_ms=15.0, b6_ms=15.0, bh_ms=120.0), POLICY_FT_A_AAAA_ONLY, href, 0.0)
        self.assertAlmostEqual(sim_a4a6.l0_ms, 15.0)

    def test_negative_dns_and_no_positive_addresses(self):
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)
        # Negative AAAA at 12 ms -> launches IPv4 immediately at 12 ms without waiting RD50
        sim_neg6 = simulate_reference_policy(
            _make_dns(a4_ms=10.0, a6_ms=None, b6_ms=12.0, bh_ms=10.0, a6_state=DnsAnswerState.NEGATIVE),
            POLICY_FT_SERVICE_AWARE,
            href,
            0.0,
        )
        self.assertEqual(sim_neg6.first_launched_family, "IPv4")
        self.assertAlmostEqual(sim_neg6.l0_ms, 12.0)

        # Both negative -> CONNECTION_FAILED
        sim_none = simulate_reference_policy(
            _make_dns(a4_ms=None, a6_ms=None, b6_ms=12.0, bh_ms=10.0, a4_state=DnsAnswerState.NEGATIVE, a6_state=DnsAnswerState.NEGATIVE),
            POLICY_FT_SERVICE_AWARE,
            href,
            0.0,
        )
        self.assertEqual(sim_none.eligibility, EligibilityStatus.CONNECTION_FAILED)

    def test_ipv4_first_late_aaaa_and_simultaneous_success_cad(self):
        # IPv4 blackholed, A4=0, A6=400 -> IPv4 launches at L4=50, CAD=300, A6 arrives at 400 -> L6=400!
        href_v4_dead = HandshakeReference(EstimationProfile.NOMINAL, None, 20.0, False, True)
        sim_late = simulate_reference_policy(
            _make_dns(a4_ms=0.0, a6_ms=400.0, b6_ms=400.0, bh_ms=0.0),
            POLICY_FT_SERVICE_AWARE,
            href_v4_dead,
            0.0,
        )
        self.assertEqual(sim_late.first_launched_family, "IPv4")
        self.assertAlmostEqual(sim_late.l_ipv4_ms, 50.0)
        self.assertAlmostEqual(sim_late.l_ipv6_ms, 400.0)
        self.assertAlmostEqual(sim_late.c_pi_ms, 420.0)

        # Simultaneous completion & CAD expiration: H6 == CAD (250 ms) -> IPv6 completes, IPv4 suppressed!
        href_tie = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 250.0, True, True)
        sim_tie = simulate_reference_policy(_make_dns(a4_ms=1.0, a6_ms=2.0, b6_ms=2.0, bh_ms=1.0), POLICY_FT_SERVICE_AWARE, href_tie, 0.0)
        self.assertEqual(sim_tie.p_family, "IPv6")
        self.assertIsNone(sim_tie.l_ipv4_ms)
        self.assertTrue(any(ev.event_type == "CANDIDATE_SUPPRESSION" for ev in sim_tie.events))

    def test_ft_vs_fr_spacing_10ms_and_100ms(self):
        # S2 IPv6 RST at fail_duration = 20 ms
        href_s2 = HandshakeReference(EstimationProfile.NOMINAL, 20.0, None, True, False, fail_duration_ipv6_ms=20.0)
        dns = _make_dns(a4_ms=1.0, a6_ms=2.0, b6_ms=2.0, bh_ms=1.0)
        sim_ft = simulate_reference_policy(dns, POLICY_FT_SERVICE_AWARE, href_s2, 0.0, expects_explicit_failure_ipv6=True)
        sim_fr10 = simulate_reference_policy(dns, POLICY_FR_D10_SERVICE_AWARE, href_s2, 0.0, expects_explicit_failure_ipv6=True)
        sim_fr100 = simulate_reference_policy(dns, POLICY_FR_D100_SERVICE_AWARE, href_s2, 0.0, expects_explicit_failure_ipv6=True)

        self.assertAlmostEqual(sim_ft.l_ipv4_ms, 2.0 + 250.0)
        self.assertAlmostEqual(sim_fr10.l_ipv4_ms, 2.0 + 20.0)   # max(1, 2+10, min(252, 22)) = 22
        self.assertAlmostEqual(sim_fr100.l_ipv4_ms, 2.0 + 100.0) # max(1, 2+100, min(252, 22)) = 102
        self.assertAlmostEqual(sim_fr100.c_pi_ms - sim_fr10.c_pi_ms, 80.0)

    def test_unsupported_service_and_unobserved_query(self):
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)
        sim_unsup = simulate_reference_policy(_make_dns(unsupported=True), POLICY_FT_SERVICE_AWARE, href, 0.0)
        self.assertEqual(sim_unsup.eligibility, EligibilityStatus.UNSUPPORTED_SERVICE_PARAMETERS)

        sim_no_q = simulate_reference_policy(
            _make_dns(bh_ms=None, service_state=DnsAnswerState.QUERY_NOT_OBSERVED),
            POLICY_FT_SERVICE_AWARE,
            href,
            0.0,
        )
        self.assertEqual(sim_no_q.eligibility, EligibilityStatus.SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE)

    def test_f2_fr_late_address_matrix_both_directions_and_edge_cases(self):
        # 1. Exact Case A vs Case B reproduction with calibrated S2 reference values
        href_cal = HandshakeReference(EstimationProfile.CALIBRATED, 20.4685, None, True, False, fail_duration_ipv6_ms=0.0476)
        dns_case_a = _make_dns(a4_ms=1.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.3)
        dns_case_b = _make_dns(a4_ms=2.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.3)
        for dns_case, label in ((dns_case_a, "CaseA"), (dns_case_b, "CaseB")):
            s_ft = simulate_reference_policy(dns_case, POLICY_FT_SERVICE_AWARE, href_cal, 0.0, expects_explicit_failure_ipv6=True)
            s_10 = simulate_reference_policy(dns_case, POLICY_FR_D10_SERVICE_AWARE, href_cal, 0.0, expects_explicit_failure_ipv6=True)
            s_100 = simulate_reference_policy(dns_case, POLICY_FR_D100_SERVICE_AWARE, href_cal, 0.0, expects_explicit_failure_ipv6=True)
            self.assertAlmostEqual(s_ft.l_ipv4_ms - s_ft.l_ipv6_ms, 250.0, places=6, msg=label)
            self.assertAlmostEqual(s_10.l_ipv4_ms - s_10.l_ipv6_ms, 10.0, places=6, msg=label)
            self.assertAlmostEqual(s_100.l_ipv4_ms - s_100.l_ipv6_ms, 100.0, places=6, msg=label)

        # 2. Systematic 9-position availability grid across FR-D10, FR-D100, FT controls, and multiple fail_dur
        for fail_dur in (0.0476, 5.0, 25.0, 260.0):
            href = HandshakeReference(EstimationProfile.CALIBRATED, 20.4685, None, True, False, fail_duration_ipv6_ms=fail_dur)
            l6_exp = 1.5
            f6_exp = l6_exp + fail_dur
            for pol in (POLICY_FT_SERVICE_AWARE, POLICY_FR_D10_SERVICE_AWARE, POLICY_FR_D100_SERVICE_AWARE):
                dmin = pol.fr_dmin_ms or 0.0
                # All 8 finite positions covering before L6, (L6,F6), at F6, (F6,dmin), at dmin, (dmin,CAD), at CAD, after CAD
                a4_grid = sorted({
                    0.5,
                    l6_exp + 0.02,
                    f6_exp,
                    f6_exp + 0.5,
                    l6_exp + max(1.0, dmin),
                    l6_exp + max(2.0, dmin + 20.0),
                    l6_exp + 250.0,
                    l6_exp + 275.0,
                })
                for a4_ms in a4_grid:
                    dns = _make_dns(a4_ms=a4_ms, a6_ms=l6_exp, b6_ms=l6_exp, bh_ms=1.0)
                    sim = simulate_reference_policy(dns, pol, href, 0.0, expects_explicit_failure_ipv6=True)
                    self.assertEqual(sim.eligibility, EligibilityStatus.ELIGIBLE)
                    self.assertEqual(sim.launched_families, ["IPv6", "IPv4"])
                    self.assertEqual(len(sim.launched_families), len(set(sim.launched_families)))
                    if pol.policy_kind == PolicyKind.FAILURE_RESPONSIVE:
                        exp_l4 = max(a4_ms, l6_exp + pol.fr_dmin_ms, min(l6_exp + pol.cad_ms, f6_exp))
                    else:
                        exp_l4 = max(a4_ms, l6_exp + pol.cad_ms)
                    self.assertAlmostEqual(sim.l_ipv4_ms, exp_l4, places=6, msg=f"{pol.policy_id} a4={a4_ms} fail={fail_dur}")
                    self.assertAlmostEqual(sim.c_pi_ms, exp_l4 + 20.4685, places=6)
                    # Chronological monotonicity
                    ts = [ev.timestamp_ms for ev in sim.events]
                    self.assertEqual(ts, sorted(ts))

                # Never available alternate (a4_ms=None) -> CONNECTION_FAILED at deadline
                dns_none = _make_dns(a4_ms=None, a6_ms=l6_exp, b6_ms=l6_exp, bh_ms=1.0, a4_state=DnsAnswerState.NEGATIVE)
                sim_fail = simulate_reference_policy(dns_none, pol, href, 0.0, expects_explicit_failure_ipv6=True)
                self.assertEqual(sim_fail.eligibility, EligibilityStatus.CONNECTION_FAILED)
                self.assertIsNone(sim_fail.l_ipv4_ms)

        # Fixed A_AAAA_ONLY negative control ignores delayed bh_ms and obeys CAD=250ms
        sim_a4a6 = simulate_reference_policy(_make_dns(a4_ms=2.0, a6_ms=1.2, b6_ms=1.2, bh_ms=40.0), POLICY_FT_A_AAAA_ONLY, href_cal, 0.0)
        self.assertAlmostEqual(sim_a4a6.l_ipv4_ms - sim_a4a6.l_ipv6_ms, 250.0, places=6)

        # 3. Symmetrical opposite direction: IPv4 launches first at RD50 (51.0 ms), fails at 51.0476, late IPv6 arrives at 52.0 ms
        href_v4_fail = HandshakeReference(EstimationProfile.CALIBRATED, None, 20.0, False, True, fail_duration_ipv4_ms=0.0476)
        for pol, exp_space in ((POLICY_FT_SERVICE_AWARE, 250.0), (POLICY_FR_D10_SERVICE_AWARE, 10.0), (POLICY_FR_D100_SERVICE_AWARE, 100.0)):
            dns_v4_first = _make_dns(a4_ms=1.0, a6_ms=52.0, b6_ms=52.0, bh_ms=1.0)
            sim_rev = simulate_reference_policy(dns_v4_first, pol, href_v4_fail, 0.0)
            self.assertEqual(sim_rev.first_launched_family, "IPv4")
            self.assertAlmostEqual(sim_rev.l_ipv4_ms, 51.0, places=6)
            self.assertAlmostEqual(sim_rev.l_ipv6_ms - sim_rev.l_ipv4_ms, exp_space, places=6)

        # 4. Prior successful handshake suppresses/cancels alternate FR launch
        href_fast_ok = HandshakeReference(EstimationProfile.CALIBRATED, 20.0, 5.0, True, True)
        sim_win = simulate_reference_policy(_make_dns(a4_ms=2.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.3), POLICY_FR_D10_SERVICE_AWARE, href_fast_ok, 0.0)
        self.assertEqual(sim_win.p_family, "IPv6")
        self.assertIsNone(sim_win.l_ipv4_ms)
        self.assertTrue(any(ev.event_type == "CANDIDATE_SUPPRESSION" for ev in sim_win.events))

        # 5. Late alternate arriving past 30,000 ms observation deadline hits CONNECTION_FAILED
        dns_past_dl = _make_dns(a4_ms=30050.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.3)
        sim_dl = simulate_reference_policy(dns_past_dl, POLICY_FR_D10_SERVICE_AWARE, href_cal, 0.0, expects_explicit_failure_ipv6=True)
        self.assertEqual(sim_dl.eligibility, EligibilityStatus.CONNECTION_FAILED)

    def test_f4_2_cad_timer_identity_and_deadline_state_transitions(self) -> None:
        # 1. Slow failure (fail_dur=260ms > CAD=250ms) must NOT arm a redundant duplicate CAD timer (outer active_cad_deadline_ms=251.2)
        href_slow = HandshakeReference(EstimationProfile.CALIBRATED, 20.0, None, True, False, fail_duration_ipv6_ms=260.0)
        sim_slow = simulate_reference_policy(_make_dns(a4_ms=5.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.0), POLICY_FR_D10_SERVICE_AWARE, href_slow, 0.0, expects_explicit_failure_ipv6=True)
        cad_evs_slow = [ev for ev in sim_slow.events if ev.event_type == "CAD_EXPIRATION"]
        self.assertEqual(len(cad_evs_slow), 1)
        self.assertEqual(cad_evs_slow[0].details.get("timer_id"), 1)
        self.assertFalse(cad_evs_slow[0].details.get("accelerated", False))
        self.assertAlmostEqual(sim_slow.l_ipv4_ms, 251.2, places=6)
        self.assertEqual(sim_slow.launched_families, ["IPv6", "IPv4"])

        # 2. Fast failure (fail_dur=5ms < CAD) with late A4=2.0 (before F6) and A4=7.0 (after F6): stale timer_id=1 invalidated, timer_id=2 accelerated fires
        href_5 = HandshakeReference(EstimationProfile.CALIBRATED, 20.0, None, True, False, fail_duration_ipv6_ms=5.0)
        for a4_ms, pol, exp_l4 in (
            (2.0, POLICY_FR_D10_SERVICE_AWARE, 11.2),
            (7.0, POLICY_FR_D10_SERVICE_AWARE, 11.2),
            (7.0, POLICY_FR_D100_SERVICE_AWARE, 101.2),
        ):
            sim = simulate_reference_policy(_make_dns(a4_ms=a4_ms, a6_ms=1.2, b6_ms=1.2, bh_ms=1.0), pol, href_5, 0.0, expects_explicit_failure_ipv6=True)
            cad_evs = [ev for ev in sim.events if ev.event_type == "CAD_EXPIRATION"]
            self.assertEqual(len(cad_evs), 1)
            self.assertEqual(cad_evs[0].details.get("timer_id"), 2)
            self.assertTrue(cad_evs[0].details.get("accelerated"))
            self.assertAlmostEqual(sim.l_ipv4_ms, exp_l4, places=6)
            self.assertEqual(sim.launched_families, ["IPv6", "IPv4"])

        # 3. Late A4 arriving AFTER accelerated threshold (fail_dur=5ms, FR-D10 -> t_min=11.2, a4=15.0): clears active CAD timer, no duplicate launch
        sim_immed = simulate_reference_policy(_make_dns(a4_ms=15.0, a6_ms=1.2, b6_ms=1.2, bh_ms=1.0), POLICY_FR_D10_SERVICE_AWARE, href_5, 0.0, expects_explicit_failure_ipv6=True)
        self.assertEqual([ev for ev in sim_immed.events if ev.event_type == "CAD_EXPIRATION"], [])
        self.assertAlmostEqual(sim_immed.l_ipv4_ms, 15.0, places=6)
        self.assertEqual(sim_immed.launched_families, ["IPv6", "IPv4"])
