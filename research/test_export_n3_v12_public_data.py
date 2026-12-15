#!/usr/bin/env python3
"""Deterministic, reconciliation, and privacy-safety tests for the N3 v1.2 public dataset."""

import json
import statistics
import tempfile
import unittest
from pathlib import Path

from research.export_n3_public_data import DEFAULT_PRIV_ROOT
from research.export_n3_v12_public_data import export_public_bundle_v12

REPO_ROOT = Path(__file__).resolve().parent.parent
N3_V12_DIR = REPO_ROOT / "research" / "release-data" / "n3-v1.2"


class TestExportN3V12PublicData(unittest.TestCase):
    def test_committed_v12_cell_summaries_reconcile_with_trial_series(self) -> None:
        bundle = json.loads((N3_V12_DIR / "n3_observatory_bundle.json").read_text(encoding="utf-8"))
        self.assertEqual(bundle["schema_version"], "ps028-n37-public-dataset-v1.2")
        self.assertEqual(bundle["errata_addressed"], ["E-N3-001", "E-N3-002"])
        self.assertTrue(bundle["campaigns_kept_separate"])

        all_cells = (
            bundle["n33_crossover"]["cells"]
            + bundle["n34_dns_rtt"]["cells"]
            + bundle["n35_syn_loss"]["cells"]
        )
        self.assertEqual(len(all_cells), 42)

        metrics = (
            "t_connect_ms",
            "t_setup_total_ms",
            "cad_ms",
            "dns_to_payload_ms",
            "dns_response_to_payload_ms",
            "dns_a_ms",
            "dns_aaaa_ms",
            "a_to_aaaa_gap_ms",
            "dns_duration_diff_ms",
        )
        for cell in all_cells:
            ts = cell["trial_series"]
            for m in metrics:
                summary = cell.get(m)
                arr = ts.get(m) or []
                if summary is None or summary.get("median") is None:
                    if m in ("dns_a_ms", "dns_aaaa_ms", "a_to_aaaa_gap_ms", "dns_duration_diff_ms") and cell["campaign"] != "N3.4":
                        continue
                    self.assertEqual(len(arr), 0, f"Unexpected non-empty series for {m}")
                    continue
                self.assertEqual(summary["n"], len(arr), f"Count mismatch for {m}")
                self.assertEqual(arr, sorted(arr), f"Unsorted series for {m}")
                expected_med = round(statistics.median(arr), 2)
                self.assertAlmostEqual(
                    summary["median"],
                    expected_med,
                    places=2,
                    msg=f"Median mismatch for {cell['campaign']} {cell['browser']} rtt={cell['ipv6_rtt_ms']} {m}",
                )

            for tl in cell["representative_timelines"]:
                events = tl["events"]
                self.assertGreater(len(events), 0)
                payload_events = [e for e in events if e["event_type"] == "HTTP_FIRST_PAYLOAD"]
                if payload_events and tl.get("dns_to_payload_ms") is not None:
                    self.assertAlmostEqual(payload_events[0]["t_ms"], tl["dns_to_payload_ms"], places=2)

        # Verify specific reconciled N3.4 Firefox 300ms RTT / 250ms AAAA delay cell
        ff_300_250 = [
            c for c in bundle["n34_dns_rtt"]["cells"]
            if c["browser"] == "firefox" and c["ipv6_rtt_ms"] == 300 and c["dns_aaaa_delay_ms"] == 250
        ][0]
        self.assertEqual(ff_300_250["dns_to_payload_ms"]["median"], 543.42)
        self.assertEqual(ff_300_250["dns_response_to_payload_ms"]["median"], 291.64)
        self.assertEqual(ff_300_250["a_to_aaaa_gap_ms"]["median"], 251.17)
        self.assertEqual(ff_300_250["dns_duration_diff_ms"]["median"], 251.14)

        # Verify crossover estimates remain unchanged
        self.assertEqual(bundle["n33_crossover"]["browsers"]["google-chrome"]["linear_interp_crossover_ms"], 312.5)
        self.assertEqual(bundle["n33_crossover"]["browsers"]["firefox"]["linear_interp_crossover_ms"], 422.06)
        self.assertEqual(bundle["n33_crossover"]["paired_block_difference_firefox_minus_chrome"]["point_estimate_ms"], 109.56)

    def test_deterministic_export_when_private_evidence_present(self) -> None:
        if not (DEFAULT_PRIV_ROOT / "n33-confirmation-scientific-acceptance").exists():
            self.skipTest("Private acceptance evidence not present on this host")

        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1 = export_public_bundle_v12(DEFAULT_PRIV_ROOT, Path(d1))
            r2 = export_public_bundle_v12(DEFAULT_PRIV_ROOT, Path(d2))
            self.assertEqual(r1["manifest_sha256"], r2["manifest_sha256"])
            self.assertEqual(r1["sha256sums_digest"], r2["sha256sums_digest"])
            self.assertEqual(r1["file_count"], 19)


if __name__ == "__main__":
    unittest.main()
