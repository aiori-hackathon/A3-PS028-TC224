#!/usr/bin/env python3
"""
Unit and Regression Test Suite for PS-028 Scientific Campaign Comparison Pipeline
Work Package I: Scientific Comparison Pipeline

Tests statistical routines (Wilson CIs, bootstrap median CIs),
cohort classification rules, and end-to-end comparison against synthetic campaigns.
"""

import math
from pathlib import Path
import tempfile
import unittest

from lab import compare_campaigns
from lab.test_verify_partner_handover import make_synthetic_campaign


class TestStatisticalRoutines(unittest.TestCase):
    """Tests deterministic pure-Python statistical calculations."""

    def test_compute_percentile_and_median(self):
        vals = [10.0, 20.0, 30.0, 40.0, 50.0]
        med = compare_campaigns.compute_median(vals)
        self.assertEqual(med, 30.0)

        q1 = compare_campaigns.compute_percentile(vals, 25.0)
        q3 = compare_campaigns.compute_percentile(vals, 75.0)
        self.assertEqual(q1, 20.0)
        self.assertEqual(q3, 40.0)

        iqr = compare_campaigns.compute_iqr(vals)
        self.assertEqual(iqr, 20.0)

    def test_wilson_score_interval(self):
        # 20 out of 20 IPv6 wins
        p, low, high = compare_campaigns.compute_wilson_ci(20, 20)
        self.assertEqual(p, 1.0)
        self.assertGreater(low, 0.8)
        self.assertLessEqual(high, 1.0)

        # 10 out of 20 (p = 0.50)
        p50, low50, high50 = compare_campaigns.compute_wilson_ci(10, 20)
        self.assertEqual(p50, 0.5)
        self.assertLess(low50, 0.5)
        self.assertGreater(high50, 0.5)

        # Zero sample
        pz, lz, hz = compare_campaigns.compute_wilson_ci(0, 0)
        self.assertEqual(pz, 0.0)

    def test_wilson_score_interval_99_pct_synthetic_fixtures(self):
        """
        Validate Wilson 99% confidence interval against known synthetic statistical fixtures.
        (Fixture labels: synthetic binomial trials k/n, non-seeded, analytical score test inversion).
        """
        # Synthetic fixture 1: S5 50% loss trial cohort (k=10, n=20, confidence=0.99)
        p, low99, high99 = compare_campaigns.compute_wilson_ci(10, 20, confidence=0.99)
        self.assertEqual(p, 0.5)
        self.assertAlmostEqual(low99, 0.2504, places=3)
        self.assertAlmostEqual(high99, 0.7496, places=3)

        # Synthetic fixture 2: Unanimous cohort (k=20, n=20, confidence=0.99)
        p20, low99_20, high99_20 = compare_campaigns.compute_wilson_ci(20, 20, confidence=0.99)
        self.assertEqual(p20, 1.0)
        self.assertAlmostEqual(low99_20, 0.7509, places=3)
        self.assertEqual(high99_20, 1.0)

        # Synthetic fixture 3: Zero success cohort (k=0, n=20, confidence=0.99)
        p0, low99_0, high99_0 = compare_campaigns.compute_wilson_ci(0, 20, confidence=0.99)
        self.assertEqual(p0, 0.0)
        self.assertEqual(low99_0, 0.0)
        self.assertAlmostEqual(high99_0, 0.2491, places=3)

        # Monotonicity check: 99% CI must be strictly wider than 95% CI
        _, low95, high95 = compare_campaigns.compute_wilson_ci(10, 20, confidence=0.95)
        self.assertLess(low99, low95)
        self.assertGreater(high99, high95)

    def test_bootstrap_median_confidence_interval(self):
        vals = [20.0, 20.5, 21.0, 21.5, 22.0, 22.5, 23.0]
        low, high = compare_campaigns.compute_bootstrap_median_ci(vals, iterations=200, seed=42)
        self.assertIsNotNone(low)
        self.assertIsNotNone(high)
        self.assertLessEqual(low, high)
        self.assertGreaterEqual(low, 20.0)
        self.assertLessEqual(high, 23.0)

    def test_two_sample_bootstrap_median_ci(self):
        # Two identical samples must have median difference near 0
        s1 = [20.0, 20.5, 21.0, 21.5, 22.0] * 4
        s2 = [20.0, 20.5, 21.0, 21.5, 22.0] * 4
        diff, low, high = compare_campaigns.compute_two_sample_bootstrap_median_ci(s1, s2, iterations=500, seed=42)
        self.assertEqual(diff, 0.0)
        self.assertLess(low, 1.0)
        self.assertGreater(high, -1.0)

        # Shifted sample (s2 shifted by +15ms)
        s3 = [v + 15.0 for v in s1]
        diff15, low15, high15 = compare_campaigns.compute_two_sample_bootstrap_median_ci(s1, s3, iterations=500, seed=42)
        self.assertEqual(diff15, 15.0)
        self.assertGreater(low15, 13.0)
        self.assertLess(high15, 17.0)

    def test_agresti_caffo_diff_ci(self):
        # Unanimous cohorts (20/20 vs 20/20): non-zero Agresti-Caffo interval width
        d0, l0, h0 = compare_campaigns.compute_agresti_caffo_diff_ci(20, 20, 20, 20)
        self.assertEqual(d0, 0.0)
        self.assertLess(l0, 0.0)
        self.assertGreater(h0, 0.0)
        self.assertAlmostEqual(l0, -0.1033, places=4)
        self.assertAlmostEqual(h0, 0.1033, places=4)

        # Zero-event cohorts (0/20 vs 0/20): symmetric non-zero interval
        dz, lz, hz = compare_campaigns.compute_agresti_caffo_diff_ci(0, 20, 0, 20)
        self.assertEqual(dz, 0.0)
        self.assertAlmostEqual(lz, -0.1033, places=4)
        self.assertAlmostEqual(hz, 0.1033, places=4)

        # Divergent cohorts (100% vs 0%)
        d_div, l_div, h_div = compare_campaigns.compute_agresti_caffo_diff_ci(20, 20, 0, 20)
        self.assertEqual(d_div, -1.0)
        self.assertLess(h_div, -0.7)

        # Reversal symmetry
        d_rev, l_rev, h_rev = compare_campaigns.compute_agresti_caffo_diff_ci(0, 20, 20, 20)
        self.assertEqual(d_rev, 1.0)
        self.assertAlmostEqual(l_rev, -h_div, places=4)
        self.assertAlmostEqual(h_rev, -l_div, places=4)

        # Unequal sample sizes
        du, lu, hu = compare_campaigns.compute_agresti_caffo_diff_ci(5, 20, 15, 30)
        self.assertEqual(du, 0.25)
        self.assertLess(lu, 0.25)
        self.assertGreater(hu, 0.25)

        # Invalid denominators and counts rejected
        with self.assertRaises(ValueError):
            compare_campaigns.compute_agresti_caffo_diff_ci(0, 0, 0, 20)
        with self.assertRaises(ValueError):
            compare_campaigns.compute_agresti_caffo_diff_ci(21, 20, 0, 20)

        # 50% vs 50%
        d50, l50, h50 = compare_campaigns.compute_agresti_caffo_diff_ci(10, 20, 10, 20)
        self.assertEqual(d50, 0.0)
        self.assertAlmostEqual(l50, -0.248, places=2)
        self.assertAlmostEqual(h50, 0.248, places=2)


class TestCohortEvaluation(unittest.TestCase):
    """Tests scientific replication classification rules across scenarios."""

    def test_replicated_cohort_classification(self):
        base_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.5, "iqr": 1.2, "ci_95": (20.0, 21.0)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        part_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.8, "iqr": 1.5, "ci_95": (20.1, 21.3)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        res = compare_campaigns.evaluate_cohort("S0", "google-chrome", base_stats, part_stats)
        self.assertEqual(res["classification"], "REPLICATED")

    def test_systematic_shift_cohort_classification(self):
        base_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 1.0, "ci_95": (19.5, 20.5)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        part_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 35.0, "iqr": 2.0, "ci_95": (34.0, 36.0)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        res = compare_campaigns.evaluate_cohort("S0", "google-chrome", base_stats, part_stats)
        self.assertEqual(res["classification"], "SYSTEMATIC_SHIFT")

    def test_behavioral_divergence_in_s1_fallback(self):
        base_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 1.0, "ci_95": (19.5, 20.5)},
            "winning_family": {"ipv6_count": 0, "ipv4_count": 20, "ipv6_proportion": 0.0, "ipv6_wilson_ci_95": (0.0, 0.17)}
        }
        part_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 1.0, "ci_95": (19.5, 20.5)},
            "winning_family": {"ipv6_count": 5, "ipv4_count": 15, "ipv6_proportion": 0.25, "ipv6_wilson_ci_95": (0.11, 0.47)}
        }
        res = compare_campaigns.evaluate_cohort("S1", "google-chrome", base_stats, part_stats)
        self.assertEqual(res["classification"], "BEHAVIORAL_DIVERGENCE")

    def test_inconclusive_cohort_on_extreme_variance(self):
        base_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 1.0, "ci_95": (19.5, 20.5)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        part_stats = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 95.0, "ci_95": (10.0, 110.0)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)}
        }
        res = compare_campaigns.evaluate_cohort("S0", "google-chrome", base_stats, part_stats)
        self.assertEqual(res["classification"], "INCONCLUSIVE")


class TestEndToEndComparison(unittest.TestCase):
    """Tests end-to-end campaign comparison against generated synthetic campaigns."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_comp_test_"))

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_compare_identical_campaigns_yields_replicated(self):
        import json
        camp1 = make_synthetic_campaign(self.temp_dir, campaign_id="camp1", repetitions=20)
        camp2 = make_synthetic_campaign(self.temp_dir, campaign_id="camp2", repetitions=20)

        # Unpopulated synthetic campaigns lack metrics/winning_family and must fail closed as INCONCLUSIVE
        unpop_report = compare_campaigns.compare_campaigns(camp1, camp2)
        self.assertEqual(unpop_report["overall_classification"], "INCONCLUSIVE")
        unpop_md = compare_campaigns.format_markdown_report(unpop_report)
        self.assertIn("N/A", unpop_md)
        json.loads(json.dumps(unpop_report, allow_nan=False))

        # Populate synthetic trials with valid t_connect_ms and winning_address_family
        for camp in (camp1, camp2):
            for res_file in (camp / "trials").glob("*/result.json"):
                data = json.loads(res_file.read_text(encoding="utf-8"))
                sc = data.get("scenario_id", "S0")
                data["metrics"] = {"t_connect_ms": 20.5}
                data["http_outcome"] = {"winning_address_family": "IPv4" if sc in ("S1", "S2", "S4") else "IPv6"}
                res_file.write_text(json.dumps(data), encoding="utf-8")

        report = compare_campaigns.compare_campaigns(camp1, camp2)
        self.assertIn("overall_classification", report)
        self.assertEqual(len(report["cohort_evaluations"]), 14)
        self.assertEqual(report["overall_classification"], "REPLICATED")

        md = compare_campaigns.format_markdown_report(report)
        self.assertIn("PS-028 Happy Eyeballs: Campaign Comparison & Replication Report", md)
        self.assertIn("| Scenario | Browser |", md)


class TestB1MissingnessEquivalenceAndBootstrap(unittest.TestCase):
    """Deterministic synthetic fixture tests for N1.4-B1 statistical correctness."""

    def _make_trials(self, t_conns, *, cad_vals=None, cad_inapp=False, winners=None):
        trials = []
        for idx, tc in enumerate(t_conns):
            win = (winners[idx] if winners is not None else "IPv6")
            cad = (cad_vals[idx] if cad_vals is not None else None)
            m = {"t_connect_ms": tc, "cad_ms": cad}
            if cad_inapp:
                m["cad_eligibility"] = "STRUCTURALLY_INAPPLICABLE"
            trials.append({
                "metrics": m,
                "http_outcome": {"winning_address_family": win} if win is not None else {},
            })
        return trials

    def test_missing_latency_never_yields_equivalence(self):
        # Both missing, historical missing, partner missing
        empty_t = self._make_trials([None] * 20)
        valid_t = self._make_trials([20.0] * 20)
        for b_tr, p_tr in [(empty_t, empty_t), (empty_t, valid_t), (valid_t, empty_t)]:
            b_st = compare_campaigns.extract_cohort_metrics(b_tr)
            p_st = compare_campaigns.extract_cohort_metrics(p_tr)
            res = compare_campaigns.evaluate_cohort("S0", "google-chrome", b_st, p_st)
            self.assertEqual(res["classification"], "INCONCLUSIVE")
            self.assertFalse(res["latency_evaluation"]["resolved"])
            self.assertFalse(res["latency_evaluation"]["equivalent"])
            self.assertIsNone(res["latency_evaluation"]["delta_median_ms"])
            self.assertEqual(res["latency_evaluation"]["bootstrap_ci_90_ms"], (None, None))
            self.assertIn("MISSING_REQUIRED_LATENCY", res["reason_codes"])

    def test_behavioral_divergence_preserved_when_latency_missing(self):
        b_st = compare_campaigns.extract_cohort_metrics(self._make_trials([None] * 20, winners=["IPv4"] * 20))
        p_st = compare_campaigns.extract_cohort_metrics(self._make_trials([None] * 20, winners=["IPv6"] * 20))
        res = compare_campaigns.evaluate_cohort("S1", "google-chrome", b_st, p_st)
        self.assertEqual(res["classification"], "BEHAVIORAL_DIVERGENCE")
        self.assertIn("DETERMINISTIC_IMPAIRMENT_VIOLATION", res["reason_codes"])

    def test_structural_inapplicability_and_malformed_vs_zero(self):
        # Genuine observed 0.0 vs unavailable/nonfinite/malformed
        t_zero = self._make_trials([0.0] * 10, cad_inapp=True)
        st_zero = compare_campaigns.extract_cohort_metrics(t_zero)
        self.assertEqual(st_zero["t_connect_ms"]["median"], 0.0)
        self.assertEqual(st_zero["t_connect_ms"]["missingness"]["status"], "OBSERVED")
        self.assertEqual(st_zero["cad_ms"]["missingness"]["status"], "STRUCTURALLY_INAPPLICABLE")

        t_bad = self._make_trials([float("nan"), float("inf"), -1.0, "bad", True, None, 20.0, 21.0])
        st_bad = compare_campaigns.extract_cohort_metrics(t_bad)
        self.assertEqual(st_bad["t_connect_ms"]["values_count"], 2)
        self.assertEqual(st_bad["t_connect_ms"]["missingness"]["malformed_count"], 5)
        self.assertEqual(st_bad["t_connect_ms"]["missingness"]["missing_count"], 1)
        self.assertEqual(st_bad["t_connect_ms"]["missingness"]["status"], "PARTIALLY_MISSING")

    def test_equivalence_strict_interior_and_invalid_margins(self):
        b_st = {
            "trial_count": 20,
            "t_connect_ms": {"median": 20.0, "iqr": 1.0, "ci_95": (19.5, 20.5)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)},
        }
        # Touching boundary (med_diff == 5.0 == margin) must NOT be REPLICATED
        p_touch = {
            "trial_count": 20,
            "t_connect_ms": {"median": 25.0, "iqr": 1.0, "ci_95": (24.5, 25.5)},
            "winning_family": {"ipv6_count": 20, "ipv4_count": 0, "ipv6_proportion": 1.0, "ipv6_wilson_ci_95": (0.83, 1.0)},
        }
        res_touch = compare_campaigns.evaluate_cohort("S0", "google-chrome", b_st, p_touch)
        self.assertFalse(res_touch["latency_evaluation"]["equivalent"])
        self.assertEqual(res_touch["classification"], "SYSTEMATIC_SHIFT")

        # Point estimate zero with wide bootstrap CI crossing margin -> NOT equivalent
        s1 = [10.0, 30.0] * 10
        s2 = [10.0, 30.0] * 10
        b_wide = compare_campaigns.extract_cohort_metrics(self._make_trials(s1))
        p_wide = compare_campaigns.extract_cohort_metrics(self._make_trials(s2))
        res_wide = compare_campaigns.evaluate_cohort("S0", "google-chrome", b_wide, p_wide)
        self.assertEqual(res_wide["latency_evaluation"]["delta_median_ms"], 0.0)
        self.assertFalse(res_wide["latency_evaluation"]["equivalent"])

        # Invalid margins rejected
        with self.assertRaises(ValueError):
            compare_campaigns.evaluate_cohort("S0", "google-chrome", b_st, p_touch, delta_abs_margin_override=0.0)
        with self.assertRaises(ValueError):
            compare_campaigns.evaluate_cohort("S0", "google-chrome", b_st, p_touch, delta_p_margin_override=1.5)

    def test_bootstrap_linear_interpolation_and_stability(self):
        # Hand-computed linear interpolation: [10, 20, 30, 40], p=25 -> pos=0.75 -> 17.5
        self.assertAlmostEqual(compare_campaigns.compute_percentile([40.0, 10.0, 30.0, 20.0], 25.0), 17.5)
        self.assertAlmostEqual(compare_campaigns.compute_percentile([10.0, 20.0, 30.0], 0.0), 10.0)
        self.assertAlmostEqual(compare_campaigns.compute_percentile([10.0, 20.0, 30.0], 100.0), 30.0)
        self.assertAlmostEqual(compare_campaigns.compute_percentile([5.0, 5.0, 5.0], 37.5), 5.0)

        # Deterministic under fixed seed & stable across 2000 vs 10000 resamples
        s1 = [20.0 + i * 0.2 for i in range(20)]
        s2 = [21.0 + i * 0.2 for i in range(20)]
        r_a = compare_campaigns.compute_two_sample_bootstrap_median_ci(s1, s2, iterations=2000, confidence=0.90, seed=42)
        r_b = compare_campaigns.compute_two_sample_bootstrap_median_ci(s1, s2, iterations=2000, confidence=0.90, seed=42)
        self.assertEqual(r_a, r_b)
        r_10k = compare_campaigns.compute_two_sample_bootstrap_median_ci(s1, s2, iterations=10000, confidence=0.90, seed=42)
        self.assertAlmostEqual(r_a[0], r_10k[0], places=4)
        self.assertLess(abs(r_a[1] - r_10k[1]), 0.5)
        self.assertLess(abs(r_a[2] - r_10k[2]), 0.5)


if __name__ == "__main__":
    unittest.main()
