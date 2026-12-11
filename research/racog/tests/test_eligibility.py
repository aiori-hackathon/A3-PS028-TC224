"""Eligibility status independence and missingness contract tests."""

import unittest

from research.racog.compute_racog import evaluate_trial_racog
from research.racog.reference_policy import POLICY_FR_D10_SERVICE_AWARE, POLICY_FT_SERVICE_AWARE
from research.racog.schema import (
    DnsAnswerState,
    DnsReadinessSummary,
    EligibilityStatus,
    EstimationProfile,
    HandshakeReference,
    TcpEvidenceSummary,
)


class TestEligibility(unittest.TestCase):
    def test_delta_t_remains_eligible_when_dns_unobservable(self):
        dns = DnsReadinessSummary(
            target_hostname="trial.he.test",
            q_earliest_s=None,
            q4_s=None,
            q6_s=None,
            qh_s=None,
            a4_s=None,
            a6_s=None,
            ah_s=None,
            b6_s=None,
            bh_s=None,
            a0_s=None,
            a4_state=DnsAnswerState.QUERY_NOT_OBSERVED,
            a6_state=DnsAnswerState.QUERY_NOT_OBSERVED,
            service_state=DnsAnswerState.QUERY_NOT_OBSERVED,
            has_unsupported_service_params=False,
        )
        tcp = TcpEvidenceSummary(
            target_ips=("10.0.2.10", "2001:db8:2::10"),
            s0_s=10.000,
            s0_family="IPv6",
            s0_stream_id="0",
            s0_frame=1,
            sw_s=10.000,
            cw_s=10.022,
            w_family="IPv6",
            primary_stream_id="0",
            primary_http_status=200,
            primary_handshake_completed=True,
            primary_flow_correlated=True,
            sw_first_completed_s=10.000,
            cw_first_completed_s=10.022,
            w_first_completed_family="IPv6",
            first_completed_stream_id="0",
            first_syn_ipv4_s=None,
            first_syn_ipv6_s=10.000,
            first_server_rst_ipv6_s=None,
            first_server_rst_ipv4_s=None,
            race_membership_uncertain=False,
            race_uncertainty_reason=None,
        )
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, 20.0, True, True)
        res = evaluate_trial_racog(dns, tcp, POLICY_FT_SERVICE_AWARE, href)

        self.assertEqual(res.racog_p_eligibility, EligibilityStatus.SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE)
        self.assertIsNone(res.gp_ms)
        self.assertEqual(res.delta_t_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertAlmostEqual(res.delta_t_ms, 2.0, places=6)

    def test_racog_o_independent_from_fr_reference_unavailability(self):
        dns = DnsReadinessSummary(
            target_hostname="trial.he.test",
            q_earliest_s=10.0,
            q4_s=10.0,
            q6_s=10.0,
            qh_s=10.0,
            a4_s=10.001,
            a6_s=10.002,
            ah_s=10.001,
            b6_s=10.002,
            bh_s=10.001,
            a0_s=10.001,
            a4_state=DnsAnswerState.POSITIVE,
            a6_state=DnsAnswerState.POSITIVE,
            service_state=DnsAnswerState.NEGATIVE,
            has_unsupported_service_params=False,
        )
        tcp = TcpEvidenceSummary(
            target_ips=("10.0.2.10", "2001:db8:2::10"),
            s0_s=10.002,
            s0_family="IPv6",
            s0_stream_id="0",
            s0_frame=1,
            sw_s=10.020,
            cw_s=10.041,
            w_family="IPv4",
            primary_stream_id="1",
            primary_http_status=200,
            primary_handshake_completed=True,
            primary_flow_correlated=True,
            sw_first_completed_s=10.020,
            cw_first_completed_s=10.041,
            w_first_completed_family="IPv4",
            first_completed_stream_id="1",
            first_syn_ipv4_s=10.020,
            first_syn_ipv6_s=10.002,
            first_server_rst_ipv6_s=10.012,
            first_server_rst_ipv4_s=None,
            race_membership_uncertain=False,
            race_uncertainty_reason=None,
        )
        href = HandshakeReference(EstimationProfile.NOMINAL, 20.0, None, True, False, fail_duration_ipv6_ms=None)
        res = evaluate_trial_racog(dns, tcp, POLICY_FR_D10_SERVICE_AWARE, href, expects_explicit_failure_ipv6=True)
        self.assertEqual(res.racog_p_eligibility, EligibilityStatus.REFERENCE_UNAVAILABLE)
        self.assertEqual(res.racog_o_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertAlmostEqual(res.go_ms, 20.0, places=6)
