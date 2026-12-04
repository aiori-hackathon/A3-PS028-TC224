"""Calibration summarization, uncertainty budget, and propagation tests."""

import unittest

from research.racog.calibration import (
    build_calibrated_handshake_reference,
    compute_uncertainty_budget,
    propagate_calibration_uncertainty,
    summarize_calibration_stratum,
)
from research.racog.reference_policy import POLICY_FT_SERVICE_AWARE
from research.racog.schema import DnsAnswerState, DnsReadinessSummary


class TestCalibration(unittest.TestCase):
    def test_zero_success_path_never_computes_median(self):
        s_dead = summarize_calibration_stratum("S1", "IPv6", [], n_planned=20, n_failed=20)
        self.assertIsNone(s_dead.median_ms)
        self.assertEqual(s_dead.n_failed, 20)
        self.assertEqual(s_dead.n_valid, 0)

        s_ok = summarize_calibration_stratum("S1", "IPv4", [20.1, 20.3, 20.5, 20.7, 20.9], n_planned=5, n_failed=0)
        self.assertAlmostEqual(s_ok.median_ms, 20.5)
        href = build_calibrated_handshake_reference(s_ok, s_dead, calibration_id="cal-01")
        self.assertTrue(href.viable_ipv4)
        self.assertFalse(href.viable_ipv6)
        self.assertIsNone(href.h_ipv6_ms)

    def test_uncertainty_budget_and_propagation(self):
        budget = compute_uncertainty_budget(
            timer_wakeup_errors_ms=[0.2, 0.4, 0.3, 0.5],
            socket_dispatch_errors_ms=[0.1, 0.2, 0.15, 0.25],
            handshake_iqr_ms=1.2,
            resolver_iqr_ms=0.4,
            failure_iqr_ms=0.0,
        )
        self.assertGreater(budget.combined_standard_uncertainty_ms, 0.5)
        self.assertGreaterEqual(budget.recommended_equivalence_margin_ms, 5.0)

        dns = DnsReadinessSummary(
            target_hostname="trial.he.test",
            q_earliest_s=0.0, q4_s=0.0, q6_s=0.0, qh_s=0.0,
            a4_s=0.001, a6_s=0.002, ah_s=0.001, b6_s=0.002, bh_s=0.001, a0_s=0.001,
            a4_state=DnsAnswerState.POSITIVE, a6_state=DnsAnswerState.POSITIVE, service_state=DnsAnswerState.NEGATIVE,
            has_unsupported_service_params=False,
        )
        prop = propagate_calibration_uncertainty(
            dns_summary=dns,
            policy=POLICY_FT_SERVICE_AWARE,
            origin_s=0.0,
            samples_ipv4_ms=[19.8, 20.0, 20.5],
            samples_ipv6_ms=[20.2, 20.8, 21.4, 22.0],
            n_draws=200,
            seed=42,
        )
        self.assertIsNotNone(prop["c_pi_median_ms"])
        self.assertLessEqual(prop["c_pi_ci_low_ms"], prop["c_pi_median_ms"])
        self.assertLessEqual(prop["c_pi_median_ms"], prop["c_pi_ci_high_ms"])
