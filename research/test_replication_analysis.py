#!/usr/bin/env python3
"""Deterministic unit tests for PS-028 R1-R3 comparative analysis pipeline."""

import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from research.stats_utils import (
    benjamini_hochberg,
    bootstrap_diff_ci,
    cluster_bootstrap_proportion_diff_ci,
    fisher_exact_two_sided,
    format_p_value,
    hodges_lehmann_shift,
    mann_whitney_u,
    mann_whitney_u_detailed,
    newcombe_diff_ci,
    stratified_bootstrap_diff_ci,
    stratified_cluster_bootstrap_proportion_diff_ci,
    summarize_continuous,
    wilson_ci,
)
from research.analyze_replication import (
    REQUIRED_CSVS,
    _classify_dns_response_family,
    run_analysis,
)


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _write_synthetic_campaign(root: Path, camp_id: str, include_incomplete: bool = False):
    raw = root / "raw"
    der = root / "derived"
    (raw / "trials").mkdir(parents=True, exist_ok=True)
    der.mkdir(parents=True, exist_ok=True)

    slots = []
    attempt_rows = []
    conn_rows = []
    s5_rows = []
    tl_rows = []

    idx = 0
    for sc in ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]:
        for br in ["google-chrome", "firefox"]:
            idx += 1
            tid = f"trial-{camp_id}-{sc}-{br}"
            atts = []
            if include_incomplete and idx == 1:
                fail_tid = f"{tid}-fail"
                atts.append({
                    "attempt_number": 1,
                    "trial_id": fail_tid,
                    "status": "FAILED",
                    "validity": "CLEANUP_FAILURE",
                })
                attempt_rows.append({
                    "attempt_id": f"slot-{idx:04d}-att01",
                    "slot_id": f"slot-{idx:04d}",
                    "slot_index": str(idx),
                    "campaign_id": camp_id,
                    "scenario_id": sc,
                    "browser": br,
                    "repetition": "1",
                    "attempt_number": "1",
                    "trial_id": fail_tid,
                    "status": "FAILED",
                    "validity_category": "CLEANUP_FAILURE",
                    "classification": "INCONCLUSIVE",
                    "http_status": "",
                    "t_connect_ms": "",
                    "t_setup_total_ms": "",
                    "syn_to_synack_ms": "",
                    "cad_ms": "",
                    "pcap_sha256": "",
                    "start_time": "2026-12-03T00:00:00Z",
                    "end_time": "2026-12-03T00:00:01Z",
                })
                att_num = 2
            else:
                att_num = 1

            atts.append({
                "attempt_number": att_num,
                "trial_id": tid,
                "status": "COMPLETED",
                "validity": "VALID_LIVE",
            })
            slots.append({"slot_id": f"slot-{idx:04d}", "scenario_id": sc, "browser": br, "attempts": atts})

            tdir = raw / "trials" / tid
            tdir.mkdir(parents=True, exist_ok=True)
            (tdir / "result.json").write_text(json.dumps({
                "trial_id": tid,
                "browser": {"name": br, "version": "TestBrowser 1.0"},
                "evidence_paths": {"trial_dir": f"/sandbox/{camp_id}/trials/{tid}"},
            }), encoding="utf-8")

            is_fb = sc in ("S1", "S2", "S4")
            cls = "IPV6_TO_IPV4_FALLBACK" if is_fb else "DIRECT_IPV6"
            attempt_rows.append({
                "attempt_id": f"slot-{idx:04d}-att{att_num:02d}",
                "slot_id": f"slot-{idx:04d}",
                "slot_index": str(idx),
                "campaign_id": camp_id,
                "scenario_id": sc,
                "browser": br,
                "repetition": "1",
                "attempt_number": str(att_num),
                "trial_id": tid,
                "status": "COMPLETED",
                "validity_category": "VALID_LIVE",
                "classification": cls,
                "http_status": "200",
                "t_connect_ms": "22.00",
                "t_setup_total_ms": "320.00" if is_fb else "22.00",
                "syn_to_synack_ms": "20.00",
                "cad_ms": "300.00" if is_fb else "",
                "pcap_sha256": "a" * 64,
                "start_time": "2026-12-03T00:00:00Z",
                "end_time": "2026-12-03T00:00:02Z",
            })

            conn_rows.append({
                "trial_id": tid,
                "pcap_sha256": "a" * 64,
                "tcp_stream": "0",
                "family": "IPv4" if is_fb else "IPv6",
                "syn_time": "100.000000",
                "synack_time": "100.020000",
                "final_ack_time": "100.022000",
                "outcome": "ESTABLISHED_PRIMARY",
                "is_primary": "True",
                "retransmitted_syn_count": "0",
            })
            if sc == "S5":
                s5_rows.append({
                    "trial_id": tid,
                    "browser": br,
                    "repetition": "1",
                    "pcap_sha256": "a" * 64,
                    "tcp_stream": "0",
                    "family": "IPv6",
                    "flow_category": "PRIMARY",
                    "retransmitted_syn_count": "1",
                })
                s5_rows.append({
                    "trial_id": tid,
                    "browser": br,
                    "repetition": "1",
                    "pcap_sha256": "a" * 64,
                    "tcp_stream": "1",
                    "family": "IPv6",
                    "flow_category": "UNMATCHED",
                    "retransmitted_syn_count": "0",
                })

            tl_rows.extend([
                {"trial_id": tid, "event_type": "BROWSER_LAUNCH", "event_timestamp_epoch": "100.000000", "details": ""},
                {"trial_id": tid, "event_type": "DNS_QUERY", "event_timestamp_epoch": "100.100000", "details": f"DNS query A for {tid}.he.test via UDP"},
                {"trial_id": tid, "event_type": "DNS_QUERY", "event_timestamp_epoch": "100.100100", "details": f"DNS query AAAA for {tid}.he.test via UDP"},
                {"trial_id": tid, "event_type": "DNS_RESPONSE", "event_timestamp_epoch": "100.102000", "details": f"DNS response NOERROR (1 answers: ['10.0.2.10'])"},
                {"trial_id": tid, "event_type": "DNS_RESPONSE", "event_timestamp_epoch": "100.103000", "details": f"DNS response NOERROR (1 answers: ['2001:db8:2::10'])"},
                {"trial_id": tid, "event_type": "TCP_FIRST_PAYLOAD", "event_timestamp_epoch": "100.150000", "details": ""},
                {"trial_id": tid, "event_type": "BROWSER_EXIT", "event_timestamp_epoch": "101.500000", "details": ""},
            ])

    (raw / "campaign_manifest.json").write_text(json.dumps({
        "campaign_id": camp_id,
        "schema_version": "1.1.0",
        "matrix_slots": slots,
        "execution_mode": "LIVE",
        "is_simulation": False,
    }), encoding="utf-8")

    csv_data = {
        "attempts.csv": attempt_rows,
        "connection_attempts.csv": conn_rows,
        "s5_flow_dissection.csv": s5_rows,
        "trial_timeline.csv": tl_rows,
        "rfc8305_assessment.csv": [{"check_id": "C1"}],
    }
    for name, rows in csv_data.items():
        p = der / name
        with open(p, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        (der / f"{name}.provenance.json").write_text(json.dumps({
            "target_file": name,
            "sha256": _sha256_bytes(p.read_bytes()),
            "row_count": len(rows),
            "provenance_status": "VERIFIED",
            "git_dirty": False,
            "git_commit": "e" * 40,
        }), encoding="utf-8")
    return raw, der


class TestReplicationAnalysis(unittest.TestCase):
    def test_missing_cad_never_coerced_to_zero(self):
        summ = summarize_continuous([10.0, 20.0, 30.0], total_eligible=5)
        self.assertEqual(summ["n_eligible"], 5)
        self.assertEqual(summ["n_available"], 3)
        self.assertEqual(summ["n_missing"], 2)
        self.assertEqual(summ["median"], 20.0)
        self.assertEqual(summ["min"], 10.0)

    def test_statistical_primitives_accuracy(self):
        p, lo, hi = wilson_ci(10, 20)
        self.assertAlmostEqual(p, 0.5)
        self.assertGreater(lo, 0.25)
        self.assertLess(hi, 0.75)

        diff, d_lo, d_hi = newcombe_diff_ci(10, 20, 15, 20)
        self.assertAlmostEqual(diff, 0.25)
        self.assertLess(d_lo, diff)
        self.assertGreater(d_hi, diff)

        p_eq = fisher_exact_two_sided(10, 10, 10, 10)
        self.assertAlmostEqual(p_eq, 1.0, places=6)
        p_ext = fisher_exact_two_sided(20, 0, 0, 20)
        self.assertLess(p_ext, 1e-10)

        _, p_mw, delta = mann_whitney_u([1, 2, 3, 4], [10, 11, 12, 13])
        self.assertAlmostEqual(delta, 1.0)
        self.assertLess(p_mw, 0.05)
        self.assertAlmostEqual(hodges_lehmann_shift([1, 2, 3], [11, 12, 13]), 10.0)

        q = benjamini_hochberg([0.001, 0.04, 0.5])
        self.assertEqual(len(q), 3)
        self.assertLessEqual(q[0], q[1])
        self.assertLessEqual(q[1], q[2])

    def test_s5_cluster_bootstrap_and_determinism(self):
        c1 = [(1, 2), (0, 3), (1, 1), (0, 2)]
        c2 = [(1, 2), (1, 3), (0, 2), (1, 2)]
        d1, l1, h1 = cluster_bootstrap_proportion_diff_ci(c1, c2, n_boot=500, seed=42)
        d2, l2, h2 = cluster_bootstrap_proportion_diff_ci(c1, c2, n_boot=500, seed=42)
        self.assertEqual((d1, l1, h1), (d2, l2, h2))

    def test_end_to_end_synthetic_exclusion_and_determinism(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h_raw, h_der = _write_synthetic_campaign(tmp / "h", "hist-synth", include_incomplete=True)
            p_raw, p_der = _write_synthetic_campaign(tmp / "p", "part-synth", include_incomplete=False)
            scen = tmp / "scenarios.yaml"
            scen.write_text("scenarios:\n  S0:\n    name: healthy\n", encoding="utf-8")

            out1 = tmp / "out1"
            out2 = tmp / "out2"
            run_analysis(h_raw, h_der, p_raw, p_der, scen, out1, n_boot=200, seed=123, generate_figures=False)
            run_analysis(h_raw, h_der, p_raw, p_der, scen, out2, n_boot=200, seed=123, generate_figures=False)

            # Deterministic SHA256SUMS across runs
            self.assertEqual(
                (out1 / "SHA256SUMS").read_bytes(),
                (out2 / "SHA256SUMS").read_bytes(),
            )

            # Incomplete attempt excluded from valid-trial denominator (14 valid, 1 incomplete)
            with open(out1 / "r1_outcome_comparison.csv", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            overall = next(r for r in rows if r["group_type"] == "OVERALL")
            self.assertEqual(overall["hist_total_attempts"], "15")
            self.assertEqual(overall["hist_incomplete_attempts"], "1")
            self.assertEqual(overall["hist_valid_trials"], "14")
            self.assertEqual(overall["part_valid_trials"], "14")

    def test_boundary_proportions_and_small_sample_fisher(self):
        # All-failure (0/20) and all-success (20/20) Wilson bounds
        p0, l0, h0 = wilson_ci(0, 20)
        self.assertEqual(p0, 0.0)
        self.assertEqual(l0, 0.0)
        self.assertAlmostEqual(h0, 0.1611, places=3)

        p1, l1, h1 = wilson_ci(20, 20)
        self.assertEqual(p1, 1.0)
        self.assertAlmostEqual(l1, 0.8389, places=3)
        self.assertEqual(h1, 1.0)

        # Newcombe diff CI for 20/20 vs 19/20 (+5 pp)
        d, dl, dh = newcombe_diff_ci(19, 20, 20, 20)
        self.assertAlmostEqual(d, 0.05, places=6)
        self.assertAlmostEqual(dl, -0.116289, places=4)
        self.assertAlmostEqual(dh, 0.236131, places=4)

        # Small-sample Fisher exact (lady tasting tea 4,0 / 0,4 -> 2/70 = 0.028571)
        self.assertAlmostEqual(fisher_exact_two_sided(4, 0, 0, 4), 2.0 / 70.0, places=6)

    def test_tied_constant_extreme_mw_and_estimand_separation(self):
        # Constant / identical distributions -> p=1.0, delta=0.0
        _, p_const, log10_c, d_const = mann_whitney_u_detailed([5.0] * 10, [5.0] * 10)
        self.assertEqual(p_const, 1.0)
        self.assertEqual(log10_c, 0.0)
        self.assertEqual(d_const, 0.0)

        # Extreme separation (n=280 vs 280): log10_p must be finite and negative, never rounded to 0.0 string
        _, p_ext, log10_ext, d_ext = mann_whitney_u_detailed(list(range(280)), list(range(1000, 1280)))
        self.assertEqual(d_ext, 1.0)
        self.assertLess(log10_ext, -50.0)
        self.assertNotEqual(format_p_value(p_ext, log10_ext), "0.0")

        # Median difference != Hodges-Lehmann shift on asymmetric distributions
        x = [1.0, 2.0, 100.0]
        y = [10.0, 11.0, 12.0]
        med_diff = 11.0 - 2.0  # 9.0
        hl = hodges_lehmann_shift(x, y)  # median of {9,10,11, 8,9,10, -90,-89,-88} = 9.0? let's check skewed
        x2 = [1.0, 2.0, 3.0, 100.0, 200.0]
        y2 = [10.0, 11.0, 12.0, 13.0, 14.0]
        hl2 = hodges_lehmann_shift(x2, y2)
        self.assertNotAlmostEqual(12.0 - 3.0, hl2, places=3)

    def test_stratified_bootstrap_and_manifest_reconciliation_rejection(self):
        import statistics
        strata_x = [[1.0, 2.0], [100.0, 102.0]]
        strata_y = [[2.0, 3.0], [101.0, 103.0]]
        obs, lo, hi = stratified_bootstrap_diff_ci(strata_x, strata_y, statistics.fmean, n_boot=300, seed=77)
        self.assertAlmostEqual(obs, 1.0, places=6)
        self.assertLessEqual(lo, obs)
        self.assertGreaterEqual(hi, obs)

        # Corrupt provenance sidecar row count must fail closed
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h_raw, h_der = _write_synthetic_campaign(tmp / "h", "hist-bad")
            p_raw, p_der = _write_synthetic_campaign(tmp / "p", "part-ok")
            prov_p = h_der / "attempts.csv.provenance.json"
            pdata = json.loads(prov_p.read_text(encoding="utf-8"))
            pdata["row_count"] = 999
            prov_p.write_text(json.dumps(pdata), encoding="utf-8")
            scen = tmp / "scenarios.yaml"
            scen.write_text("scenarios:\n  S0:\n    name: healthy\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_analysis(h_raw, h_der, p_raw, p_der, scen, tmp / "out", generate_figures=False)

    def test_f1_dynamic_provenance_and_r5_narrative_consistency(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h_raw, h_der = _write_synthetic_campaign(tmp / "h", "hist-dyn", include_incomplete=True)
            p_raw, p_der = _write_synthetic_campaign(tmp / "p", "part-dyn", include_incomplete=False)
            scen = tmp / "scenarios.yaml"
            scen.write_text("scenarios:\n  S0:\n    name: healthy\n", encoding="utf-8")
            out = tmp / "out"
            run_analysis(h_raw, h_der, p_raw, p_der, scen, out, n_boot=100, seed=42, generate_figures=False)

            prov = json.loads((out / "dataset_inventory_provenance.json").read_text(encoding="utf-8"))
            self.assertIn(prov["research_code_provenance"], ("CLEAN_COMMIT", "UNCOMMITTED_DIRTY"))
            self.assertIn("analyze_replication.py", prov["research_source_sha256"])
            self.assertEqual(prov["historical_measurement_release"], "UNRESOLVED_FROM_RAW_RECORDS")

            # Narrative consistency: synthetic campaign has 14 valid trials, not 280
            r5_text = (out / "HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md").read_text(encoding="utf-8")
            self.assertIn("hist-dyn", r5_text)
            self.assertIn("14 `VALID_LIVE` trials", r5_text)

    def test_f2_duplicate_substituted_trial_and_inconsistent_sidecar_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h_raw, h_der = _write_synthetic_campaign(tmp / "h", "hist-f2")
            p_raw, p_der = _write_synthetic_campaign(tmp / "p", "part-f2")
            scen = tmp / "scenarios.yaml"
            scen.write_text("scenarios:\n  S0:\n    name: healthy\n", encoding="utf-8")

            # 1. Inconsistent git_commit across sidecars
            prov_c = h_der / "connection_attempts.csv.provenance.json"
            pdata = json.loads(prov_c.read_text(encoding="utf-8"))
            pdata["git_commit"] = "f" * 40
            prov_c.write_text(json.dumps(pdata), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_sc:
                run_analysis(h_raw, h_der, p_raw, p_der, scen, tmp / "out1", generate_figures=False)
            self.assertIn("Inconsistent exporter git_commit", str(ctx_sc.exception))

            # Restore git_commit and test substituted trial_id in attempts.csv
            pdata["git_commit"] = "e" * 40
            prov_c.write_text(json.dumps(pdata), encoding="utf-8")
            att_p = p_der / "attempts.csv"
            with open(att_p, "r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            rows[0]["trial_id"] = "trial-substituted-xyz"
            with open(att_p, "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
                w.writeheader()
                w.writerows(rows)
            aprov_p = p_der / "attempts.csv.provenance.json"
            apdata = json.loads(aprov_p.read_text(encoding="utf-8"))
            apdata["sha256"] = _sha256_bytes(att_p.read_bytes())
            aprov_p.write_text(json.dumps(apdata), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_sub:
                run_analysis(h_raw, h_der, p_raw, p_der, scen, tmp / "out2", generate_figures=False)
            self.assertIn("unexpected trial_id", str(ctx_sub.exception))

    def test_f3_dns_response_family_edge_cases(self):
        self.assertEqual(_classify_dns_response_family("DNS response NOERROR (1 answers: ['2001:db8:2::10'])"), "AAAA")
        self.assertEqual(_classify_dns_response_family("DNS response NOERROR (1 answers: ['10.0.2.10'])"), "A")
        self.assertIsNone(_classify_dns_response_family("DNS response NOERROR (0 answers: [])"))
        self.assertIsNone(_classify_dns_response_family("DNS response without colons: or dots"))

    def test_f5_cad_eligibility_and_stratified_cluster_bootstrap(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            h_raw, h_der = _write_synthetic_campaign(tmp / "h", "hist-f5")
            p_raw, p_der = _write_synthetic_campaign(tmp / "p", "part-f5")
            scen = tmp / "scenarios.yaml"
            scen.write_text("scenarios:\n  S0:\n    name: healthy\n", encoding="utf-8")
            out = tmp / "out"
            run_analysis(h_raw, h_der, p_raw, p_der, scen, out, n_boot=100, seed=7, generate_figures=False)

            with open(out / "r2_timing_summary.csv", encoding="utf-8") as f:
                r2 = list(csv.DictReader(f))
            cad_s0 = next(r for r in r2 if r["metric_id"] == "cad_ms" and r["scenario_id"] == "S0" and r["group_type"] == "SCENARIO" and r["campaign"] == "historical")
            self.assertEqual(cad_s0["n_valid_trials"], "2")
            self.assertEqual(cad_s0["n_structurally_inapplicable"], "2")
            self.assertEqual(cad_s0["n_eligible"], "0")
            self.assertEqual(cad_s0["n_available"], "0")

        # Browser-stratified cluster bootstrap determinism & bounds
        st1 = [[(1, 2), (0, 2)], [(1, 3), (0, 2)]]
        st2 = [[(1, 2), (1, 2)], [(0, 2), (1, 3)]]
        d1, l1, h1 = stratified_cluster_bootstrap_proportion_diff_ci(st1, st2, n_boot=300, seed=99)
        d2, l2, h2 = stratified_cluster_bootstrap_proportion_diff_ci(st1, st2, n_boot=300, seed=99)
        self.assertEqual((d1, l1, h1), (d2, l2, h2))
        self.assertLessEqual(l1, d1)
        self.assertGreaterEqual(h1, d1)

    def test_svg_xml_escaping_and_invalid_xml_rejection(self):
        import xml.etree.ElementTree as ET
        from unittest.mock import patch
        from research.visualize_r4 import _fig09_missingness_matrix, validate_svg_xml

        # 1. Invalid XML (unescaped '&') must fail closed before rendering
        with self.assertRaises(ValueError):
            validate_svg_xml('<svg xmlns="http://www.w3.org/2000/svg"><text>A & B</text></svg>')

        # 2. _fig09_missingness_matrix produces valid XML with escaped '&amp;'
        r2_sample = []
        for sc in ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]:
            for camp in ["historical", "partner"]:
                r2_sample.append({
                    "metric_id": "cad_ms",
                    "group_type": "SCENARIO",
                    "scenario_id": sc,
                    "campaign": camp,
                    "n_available": 0 if sc in ("S0", "S3", "S6") else 40,
                    "n_eligible": 0 if sc in ("S0", "S3", "S6") else 40,
                    "n_structurally_inapplicable": 40 if sc in ("S0", "S3", "S6") else 0,
                })
                r2_sample.append({
                    "metric_id": "t_connect_ms",
                    "group_type": "SCENARIO",
                    "scenario_id": sc,
                    "campaign": camp,
                    "n_available": 40,
                    "n_eligible": 40,
                    "n_structurally_inapplicable": 0,
                })

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            with patch("research.visualize_r4._render_png", side_effect=lambda s, p, w, h: validate_svg_xml(s.read_text(encoding="utf-8"))):
                svg_p, _, _, _ = _fig09_missingness_matrix(r2_sample, out_dir)
            svg_text = svg_p.read_text(encoding="utf-8")
            ET.fromstring(svg_text)
            self.assertIn("100% Eligible &amp; Available", svg_text)


if __name__ == "__main__":
    unittest.main()
