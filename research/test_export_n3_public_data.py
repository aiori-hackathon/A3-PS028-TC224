#!/usr/bin/env python3
import json
import tempfile
import unittest
from pathlib import Path

from research.export_n3_public_data import (
    DEFAULT_PRIV_ROOT,
    export_public_bundle,
    scan_privacy,
)


class TestExportN3PublicData(unittest.TestCase):
    def test_privacy_scanner_rejects_forbidden_patterns(self):
        for bad in (
            "/home/promotheshchatterjee/secret",
            "ps028-private-evidence/file.json",
            "capture.pcap",
            "2001:db8:2::10",
            "2026-12-12T10:58:41Z",
            "n3-slot-0001",
        ):
            with self.assertRaises(ValueError):
                scan_privacy(bad, "test")

    def test_deterministic_export_and_exact_counts(self):
        if not (DEFAULT_PRIV_ROOT / "n33-confirmation-scientific-acceptance").exists():
            self.skipTest("Private acceptance evidence not present on this host")
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            r1 = export_public_bundle(DEFAULT_PRIV_ROOT, Path(d1))
            r2 = export_public_bundle(DEFAULT_PRIV_ROOT, Path(d2))
            self.assertEqual(r1["manifest_sha256"], r2["manifest_sha256"])
            self.assertEqual(r1["sha256sums_digest"], r2["sha256sums_digest"])
            bundle = json.loads((Path(d1) / "n3_observatory_bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["summary"]["total_eligible_slots"], 1020)
            self.assertEqual(bundle["summary"]["total_physical_attempts"], 1022)
            self.assertEqual(bundle["summary"]["total_measured_cells"], 42)
            self.assertTrue(bundle["campaigns_kept_separate"])


if __name__ == "__main__":
    unittest.main()
