#!/usr/bin/env python3
"""Deterministic and privacy-safety tests for the N3 v1.1 public dataset exporter."""

import json
import tempfile
import unittest
from pathlib import Path

from research.export_n3_public_data import DEFAULT_PRIV_ROOT, scan_privacy
from research.export_n3_v11_public_data import export_public_bundle_v11


class TestExportN3V11PublicData(unittest.TestCase):
    def test_deterministic_export_and_schema(self) -> None:
        if not (DEFAULT_PRIV_ROOT / "n33-confirmation-scientific-acceptance").exists():
            self.skipTest("Private acceptance evidence not present on this host")

        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1 = export_public_bundle_v11(DEFAULT_PRIV_ROOT, Path(d1))
            r2 = export_public_bundle_v11(DEFAULT_PRIV_ROOT, Path(d2))
            self.assertEqual(r1["manifest_sha256"], r2["manifest_sha256"])
            self.assertEqual(r1["sha256sums_digest"], r2["sha256sums_digest"])
            self.assertEqual(r1["file_count"], 19)

            bundle = json.loads((Path(d1) / "n3_observatory_bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["schema_version"], "ps028-n37-public-dataset-v1.1")
            self.assertTrue(bundle["campaigns_kept_separate"])
            self.assertEqual(bundle["summary"]["total_eligible_slots"], 1020)
            self.assertEqual(bundle["summary"]["total_measured_cells"], 42)
            self.assertEqual(len(bundle["n33_crossover"]["cells"]), 18)
            self.assertEqual(len(bundle["n34_dns_rtt"]["cells"]), 12)
            self.assertEqual(len(bundle["n35_syn_loss"]["cells"]), 12)

            for cell in bundle["n33_crossover"]["cells"] + bundle["n34_dns_rtt"]["cells"] + bundle["n35_syn_loss"]["cells"]:
                ts = cell["trial_series"]
                self.assertEqual(ts["t_connect_ms"], sorted(ts["t_connect_ms"]))
                self.assertEqual(ts["t_setup_total_ms"], sorted(ts["t_setup_total_ms"]))
                self.assertGreater(len(ts["t_setup_total_ms"]), 0)
                self.assertGreater(len(cell["representative_timelines"]), 0)

            rfc = json.loads((Path(d1) / "n3_rfc_standards_assessment.json").read_text(encoding="utf-8"))
            self.assertIn("MUST NOT be described as a published RFC", rfc["ietf_draft_status_policy"])
            self.assertIn("RTT_CROSSOVER", rfc["mode_assessments"])
            self.assertIn("DNS_RTT_INTERACTION", rfc["mode_assessments"])
            self.assertIn("SYN_LOSS_CHARACTERIZATION", rfc["mode_assessments"])

    def test_privacy_scan_rejects_forbidden_patterns(self) -> None:
        for bad in (
            "/home/user/secret",
            "/usr/local/libexec/ps028",
            "n3-slot-0001",
            "10.0.1.2",
            "2001:db8:2::10",
            "capture.pcap",
        ):
            with self.assertRaises(ValueError):
                scan_privacy(bad, "test")


if __name__ == "__main__":
    unittest.main()
