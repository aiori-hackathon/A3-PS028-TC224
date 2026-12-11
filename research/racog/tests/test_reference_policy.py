"""Reference policy definitions and estimation profile unit tests."""

import unittest

from research.racog.reference_policy import (
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
    build_nominal_handshake_reference,
)
from research.racog.reference_simulator import simulate_reference_policy
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessMode,
    DnsReadinessSummary,
    EligibilityStatus,
    EstimationProfile,
    PolicyKind,
)


def _healthy_dns(a4=10.002, a6=10.003, bh=10.001):
    return DnsReadinessSummary(
        target_hostname="trial.he.test",
        q_earliest_s=10.000,
        q4_s=10.000,
        q6_s=10.000,
        qh_s=10.000,
        a4_s=a4,
        a6_s=a6,
        ah_s=bh,
        b6_s=a6,
        bh_s=bh,
        a0_s=min(t for t in (a4, a6) if t is not None),
        a4_state=DnsAnswerState.POSITIVE if a4 is not None else DnsAnswerState.NEGATIVE,
        a6_state=DnsAnswerState.POSITIVE if a6 is not None else DnsAnswerState.NEGATIVE,
        service_state=DnsAnswerState.NEGATIVE if bh is not None else DnsAnswerState.QUERY_NOT_OBSERVED,
        has_unsupported_service_params=False,
    )


class TestReferencePolicy(unittest.TestCase):
    def test_mandatory_policy_parameters_and_profiles(self):
        self.assertEqual(POLICY_FT_SERVICE_AWARE.policy_id, "D04-TCP-RD50-CAD250-FT")
        self.assertEqual(POLICY_FT_SERVICE_AWARE.rd_ms, 50.0)
        self.assertEqual(POLICY_FT_SERVICE_AWARE.cad_ms, 250.0)
        self.assertEqual(POLICY_FR_D10_SERVICE_AWARE.fr_dmin_ms, 10.0)
        self.assertEqual(POLICY_FR_D100_SERVICE_AWARE.fr_dmin_ms, 100.0)
        self.assertEqual(POLICY_FT_A_AAAA_ONLY.dns_mode, DnsReadinessMode.A_AAAA_ONLY)

        ref_s0 = build_nominal_handshake_reference("S0")
        self.assertEqual(ref_s0.profile, EstimationProfile.NOMINAL)
        self.assertEqual(ref_s0.h_ipv4_ms, 20.0)
        self.assertEqual(ref_s0.h_ipv6_ms, 20.0)
        self.assertIn("not measured handshake", ref_s0.notes.lower())

    def test_s5_stochastic_unmodelled_and_s2_fr_unavailable_without_fail_ref(self):
        dns = _healthy_dns()
        ref_s5 = build_nominal_handshake_reference("S5")
        self.assertTrue(ref_s5.is_stochastic)
        sim_s5 = simulate_reference_policy(dns, POLICY_FT_SERVICE_AWARE, ref_s5, origin_s=10.0)
        self.assertEqual(sim_s5.eligibility, EligibilityStatus.REFERENCE_NOT_MODELLED_STOCHASTIC)

        ref_s2 = build_nominal_handshake_reference("S2")
        sim_s2_fr = simulate_reference_policy(
            dns, POLICY_FR_D10_SERVICE_AWARE, ref_s2, origin_s=10.0, expects_explicit_failure_ipv6=True
        )
        self.assertEqual(sim_s2_fr.eligibility, EligibilityStatus.REFERENCE_UNAVAILABLE)

        # Fixed-timer S2 works without explicit failure duration
        sim_s2_ft = simulate_reference_policy(
            dns, POLICY_FT_SERVICE_AWARE, ref_s2, origin_s=10.0, expects_explicit_failure_ipv6=True
        )
        self.assertEqual(sim_s2_ft.eligibility, EligibilityStatus.ELIGIBLE)
        self.assertEqual(sim_s2_ft.p_family, "IPv4")
        self.assertAlmostEqual(sim_s2_ft.c_pi_ms, 3.0 + 250.0 + 20.0)
