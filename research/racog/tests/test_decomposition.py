"""Mathematical identities, invariances, and signed decomposition unit tests."""

import unittest

from research.racog.compute_racog import evaluate_trial_racog
from research.racog.reference_policy import POLICY_FT_SERVICE_AWARE
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    EligibilityStatus,
    EstimationProfile,
    HandshakeReference,
    TcpEvidenceSummary,
)


def _build_pair(shift_s: float = 0.0, dns_common_s: float = 0.0, s0_ms: float = 5.0, sw_ms: float = 205.0, cw_ms: float = 223.0, w_fam: str = "IPv4"):
    dns = DnsReadinessSummary(
        target_hostname="trial.he.test",
        q_earliest_s=shift_s + 0.0,
        q4_s=shift_s + 0.0,
        q6_s=shift_s + 0.0,
        qh_s=shift_s + 0.0,
        a4_s=shift_s + dns_common_s + 0.002,
        a6_s=shift_s + dns_common_s + 0.003,
        ah_s=shift_s + dns_common_s + 0.001,
        b6_s=shift_s + dns_common_s + 0.003,
        bh_s=shift_s + dns_common_s + 0.001,
        a0_s=shift_s + dns_common_s + 0.002,
        a4_state=DnsAnswerState.POSITIVE,
        a6_state=DnsAnswerState.POSITIVE,
        service_state=DnsAnswerState.NEGATIVE,
        has_unsupported_service_params=False,
    )
    tcp = TcpEvidenceSummary(
        target_ips=("10.0.2.10", "2001:db8:2::10"),
        s0_s=shift_s + dns_common_s + s0_ms / 1000.0,
        s0_family="IPv6",
        s0_stream_id="0",
        s0_frame=10,
        sw_s=shift_s + dns_common_s + sw_ms / 1000.0,
        cw_s=shift_s + dns_common_s + cw_ms / 1000.0,
        w_family=w_fam,
        primary_stream_id="1" if w_fam == "IPv4" else "0",
        primary_http_status=200,
        primary_handshake_completed=True,
        primary_flow_correlated=True,
        sw_first_completed_s=shift_s + dns_common_s + sw_ms / 1000.0,
        cw_first_completed_s=shift_s + dns_common_s + cw_ms / 1000.0,
        w_first_completed_family=w_fam,
        first_completed_stream_id="1" if w_fam == "IPv4" else "0",
        first_syn_ipv4_s=(shift_s + dns_common_s + sw_ms / 1000.0) if w_fam == "IPv4" else None,
        first_syn_ipv6_s=shift_s + dns_common_s + s0_ms / 1000.0,
        first_server_rst_ipv6_s=None,
        first_server_rst_ipv4_s=None,
        race_membership_uncertain=False,
        race_uncertainty_reason=None,
    )
    return dns, tcp


class TestDecomposition(unittest.TestCase):
    def test_four_component_and_dual_reference_identities_with_negative_values(self):
        # S1-like condition where client CAD=200 ms (<250) and handshake=18 ms (<20) -> negative RACOG-P!
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, None, True, False)
        dns, tcp = _build_pair(s0_ms=3.0, sw_ms=203.0, cw_ms=221.0, w_fam="IPv4")
        res = evaluate_trial_racog(dns, tcp, POLICY_FT_SERVICE_AWARE, href)

        self.assertEqual(res.racog_p_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertEqual(res.racog_o_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertTrue(res.fallback_interpretation_eligible)

        # Cpi = 3 + 250 + 20 = 273; Cw = 221 -> GP = -52 ms (negative preserved, never clamped)
        self.assertAlmostEqual(res.gp_ms, -52.0, places=6)
        self.assertAlmostEqual(res.delta_i_ms, 0.0, places=6)
        self.assertAlmostEqual(res.delta_f_ms, -50.0, places=6)
        self.assertAlmostEqual(res.delta_s_ms, 0.0, places=6)
        self.assertAlmostEqual(res.delta_t_ms, -2.0, places=6)
        self.assertAlmostEqual(res.decomposition_residual_ms, 0.0, places=9)

        # CO = A4(2) + 20 = 22; GO = 221 - 22 = 199; Kpi = 273 - 22 = 251; Kpi + GP = 251 - 52 = 199
        self.assertAlmostEqual(res.go_ms, 199.0, places=6)
        self.assertAlmostEqual(res.k_pi_ms, 251.0, places=6)
        self.assertAlmostEqual(res.dual_ref_residual_ms, 0.0, places=9)

    def test_time_origin_and_common_mode_dns_invariance(self):
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)
        d0, t0 = _build_pair(shift_s=0.0, dns_common_s=0.0, s0_ms=6.0, sw_ms=6.0, cw_ms=27.0, w_fam="IPv6")
        d_shift, t_shift = _build_pair(shift_s=1793307200.0, dns_common_s=0.0, s0_ms=6.0, sw_ms=6.0, cw_ms=27.0, w_fam="IPv6")
        d_cm, t_cm = _build_pair(shift_s=0.0, dns_common_s=0.500, s0_ms=6.0, sw_ms=6.0, cw_ms=27.0, w_fam="IPv6")

        r0 = evaluate_trial_racog(d0, t0, POLICY_FT_SERVICE_AWARE, href)
        r_shift = evaluate_trial_racog(d_shift, t_shift, POLICY_FT_SERVICE_AWARE, href)
        r_cm = evaluate_trial_racog(d_cm, t_cm, POLICY_FT_SERVICE_AWARE, href)

        for r_other in (r_shift, r_cm):
            self.assertAlmostEqual(r_other.gp_ms, r0.gp_ms, places=3)
            self.assertAlmostEqual(r_other.go_ms, r0.go_ms, places=3)
            self.assertAlmostEqual(r_other.k_pi_ms, r0.k_pi_ms, places=3)
            self.assertAlmostEqual(r_other.delta_i_ms, r0.delta_i_ms, places=3)
            self.assertAlmostEqual(r_other.delta_f_ms, r0.delta_f_ms, places=3)
            self.assertAlmostEqual(r_other.delta_s_ms, r0.delta_s_ms, places=3)
            self.assertAlmostEqual(r_other.delta_t_ms, r0.delta_t_ms, places=3)
