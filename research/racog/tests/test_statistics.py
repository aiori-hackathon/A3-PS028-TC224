"""Statistical aggregation, joint resampling, recovery, and sensitivity unit tests."""

import unittest

from research.racog.sensitivity_analysis import build_prespecified_sensitivity_grid
from research.racog.statistics import compare_two_groups_jointly, summarize_stratum_racog
from research.racog.validation_analysis import evaluate_component_leakage, evaluate_deviation_recovery


class TestRacogStatistics(unittest.TestCase):
    def test_known_deviation_recovery_and_leakage(self):
        xs = [-100.0, -50.0, 0.0, 50.0, 100.0] * 4
        ys = [x + 0.5 for x in xs]
        rec = evaluate_deviation_recovery(xs, ys, equivalence_margin_ms=5.0, bootstrap_iters=200, seed=123)
        self.assertAlmostEqual(rec["bias_ms"], 0.5, places=4)
        self.assertAlmostEqual(rec["mae_ms"], 0.5, places=4)
        self.assertAlmostEqual(rec["beta"], 1.0, places=5)
        self.assertAlmostEqual(rec["alpha_ms"], 0.5, places=4)
        self.assertTrue(rec["bias_equivalence_pass"])

        leak = evaluate_component_leakage("delta_f", xs, {"delta_i": [0.1] * len(xs), "delta_t": [-0.2] * len(xs)}, leakage_margin_ms=2.0)
        self.assertEqual(len(leak), 2)
        self.assertTrue(all(row["within_margin"] for row in leak))

    def test_joint_component_bootstrap_and_mean_identity(self):
        rows = []
        for i in range(20):
            di = -2.0 + (i % 5)
            df = 5.0 - (i % 3)
            ds = 0.0
            dt = 0.8 + 0.1 * (i % 4)
            rows.append(
                {
                    "scenario_id": "S1",
                    "browser": "google-chrome",
                    "racog_p_eligibility": "ELIGIBLE",
                    "gp_ms": di + df + ds + dt,
                    "go_ms": di + df + ds + dt + 250.0,
                    "k_pi_ms": 250.0,
                    "delta_i_ms": di,
                    "delta_f_ms": df,
                    "delta_s_ms": ds,
                    "delta_t_ms": dt,
                }
            )
        # Add one ineligible row that must be counted in n_ineligible without zero coercion
        rows.append({"scenario_id": "S1", "browser": "google-chrome", "racog_p_eligibility": "HANDSHAKE_INCOMPLETE", "gp_ms": None})

        s1 = summarize_stratum_racog(rows, n_iters=300, seed=99)
        s2 = summarize_stratum_racog(rows, n_iters=300, seed=99)
        self.assertEqual(s1, s2)  # determinism
        self.assertEqual(s1["n_original"], 21)
        self.assertEqual(s1["n_eligible"], 20)
        self.assertEqual(s1["n_ineligible"], 1)
        self.assertAlmostEqual(s1["mean_identity_residual_ms"], 0.0, places=7)

        comp = compare_two_groups_jointly(rows[:-1], rows[:-1], n_iters=200, seed=99)
        self.assertEqual(comp["gp_ms"]["mean_diff_b_minus_a"], 0.0)

    def test_prespecified_sensitivity_grid_present(self):
        grid = build_prespecified_sensitivity_grid()
        labels = [g[0] for g in grid]
        self.assertIn("BASELINE_FT_RD50_CAD250_SA", labels)
        self.assertIn("FT_RD50_CAD250_A4A6_ONLY", labels)
        self.assertIn("FR_D10_S2FAIL10MS_SA", labels)
        self.assertIn("FR_D100_S2FAIL10MS_SA", labels)
