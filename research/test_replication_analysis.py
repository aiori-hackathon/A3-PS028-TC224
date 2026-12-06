#!/usr/bin/env python3
"""Deterministic unit tests for PS-028 R1-R3 comparative analysis pipeline."""

import csv
import hashlib
import json
import statistics
import tempfile
import unittest
from pathlib import Path

import research.analyze_replication as ar
import research.stats_utils as su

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


class TestB2EvidenceAwareComparativeAnalysis(unittest.TestCase):
    """Deterministic synthetic fixture tests for N1.4-B2 ingestion and statistical inference."""

    def _make_mock_campaigns(self):
        hist = {"manifest_info": {"manifest_sha256": "h_sha"}, "valid_attempts": []}
        part = {"manifest_info": {"manifest_sha256": "p_sha"}, "valid_attempts": []}
        for sc in ("S0", "S1"):
            for br in ("google-chrome", "firefox"):
                for rep in (1, 2):
                    hist["valid_attempts"].append({
                        "trial_id": f"h-{sc}-{br}-{rep}",
                        "scenario_id": sc,
                        "browser": br,
                        "repetition": str(rep),
                    })
                    part["valid_attempts"].append({
                        "trial_id": f"p-{sc}-{br}-{rep}",
                        "scenario_id": sc,
                        "browser": br,
                        "repetition": str(rep),
                    })
        return hist, part

    def _write_n11_fixture(self, d: Path, hist, part, *, schema="ps028-n1.1-dns-v1", extra_rows=None, omit_last=False):
        d.mkdir(parents=True, exist_ok=True)
        (d / "provenance.json").write_text(json.dumps({
            "schema": schema,
            "evidence_class": "RECORDED_LIVE_OFFLINE_DERIVATION",
            "inputs": {
                "historical": {"campaign_manifest_sha256": "h_sha"},
                "partner": {"campaign_manifest_sha256": "p_sha"},
            },
        }), encoding="utf-8")
        rows = []
        for label, camp in (("historical", hist), ("partner", part)):
            for r in camp["valid_attempts"]:
                for mid in ar.N11_METRICS:
                    val = "0.0" if mid == "dns_a_transaction_latency_ms" else ("" if mid == "dns_answer_to_primary_syn_ms" else "10.0")
                    nr = "STRUCTURALLY_INAPPLICABLE" if val == "" else ""
                    rows.append([label, r["scenario_id"], r["browser"], r["repetition"], r["trial_id"], "pcap", mid, val, nr, "", ""])
        if omit_last:
            rows.pop()
        if extra_rows:
            rows.extend(extra_rows)
        with (d / "trial_dns_metrics.csv").open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["campaign", "scenario", "browser", "repetition", "trial_id", "pcap_sha256", "metric", "value_ms", "null_reason", "legacy_metric", "legacy_ms"])
            w.writerows(rows)

    def _write_n12c_fixture(self, d: Path, hist, part, *, schema_version="ps028-tcp-stream-evidence-v1", dup_stream=False):
        d.mkdir(parents=True, exist_ok=True)
        (d / "provenance.json").write_text(json.dumps({
            "schema_version": schema_version,
            "evidence_class": "RECORDED_LIVE_OFFLINE_DERIVATION",
            "inputs": {
                "historical": {"raw_manifest_sha256": "h_sha"},
                "partner": {"raw_manifest_sha256": "p_sha"},
            },
        }), encoding="utf-8")
        wins, strs = [], []
        for label, camp in (("historical", hist), ("partner", part)):
            for r in camp["valid_attempts"]:
                wins.append(json.dumps({
                    "schema_version": schema_version,
                    "campaign": label,
                    "scenario": r["scenario_id"],
                    "browser": r["browser"],
                    "repetition": int(r["repetition"]),
                    "trial": r["trial_id"],
                    "capture_window": {
                        "pcap_span_ms": 500.0,
                        "last_packet_to_harness_stop_ms": 100.0,
                        "harness_markers_bracket_packets": True,
                    },
                }))
                # SYN/ACK without final ACK -> handshake NOT_OBSERVED, RST/FIN independent
                strs.append(json.dumps({
                    "schema_version": schema_version,
                    "campaign": label,
                    "scenario": r["scenario_id"],
                    "browser": r["browser"],
                    "repetition": int(r["repetition"]),
                    "trial": r["trial_id"],
                    "stream_id": "0",
                    "address_family": "IPv6",
                    "handshake": "NOT_OBSERVED" if r["scenario_id"] == "S1" else "VERIFIED",
                    "pre_establishment_followup": "UNRESOLVED_AT_OBSERVATION_BOUNDARY" if r["scenario_id"] == "S1" else "HANDSHAKE_OBSERVED",
                    "availability": "PACKET_WINDOW_OBSERVED",
                    "observed_syn_retransmission_count": 0,
                    "termination_packets": [{"kind": "RST"}] if r["scenario_id"] == "S1" else [],
                }))
                if dup_stream and label == "historical" and r["repetition"] == "1" and r["scenario_id"] == "S0":
                    strs.append(strs[-1])
        (d / "trial_capture_windows.jsonl").write_text("\n".join(wins) + "\n", encoding="utf-8")
        (d / "stream_evidence.jsonl").write_text("\n".join(strs) + "\n", encoding="utf-8")
        (d / "incomplete_attempts.jsonl").write_text("", encoding="utf-8")

    def test_n11_and_n12c_ingestion_positive_and_negative(self):
        hist, part = self._make_mock_campaigns()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write_n11_fixture(base / "n11_ok", hist, part)
            loaded_n11 = ar._load_n11_evidence(base / "n11_ok", hist, part)
            self.assertEqual(loaded_n11["by_trial"]["historical"]["h-S0-google-chrome-1"]["dns_a_transaction_latency_ms"]["value_ms"], 0.0)
            self.assertIsNone(loaded_n11["by_trial"]["historical"]["h-S0-google-chrome-1"]["dns_answer_to_primary_syn_ms"]["value_ms"])

            # Unsupported schema, missing record, duplicate record, cross-campaign conflict
            self._write_n11_fixture(base / "n11_bad_schema", hist, part, schema="bad-schema")
            with self.assertRaises(ValueError):
                ar._load_n11_evidence(base / "n11_bad_schema", hist, part)

            self._write_n11_fixture(base / "n11_missing", hist, part, omit_last=True)
            with self.assertRaises(ValueError):
                ar._load_n11_evidence(base / "n11_missing", hist, part)

            dup_row = [["historical", "S0", "google-chrome", "1", "h-S0-google-chrome-1", "pcap", "dns_a_transaction_latency_ms", "1.0", "", "", ""]]
            self._write_n11_fixture(base / "n11_dup", hist, part, extra_rows=dup_row)
            with self.assertRaises(ValueError):
                ar._load_n11_evidence(base / "n11_dup", hist, part)

            cross_row = [["historical", "S0", "google-chrome", "1", "p-S0-google-chrome-1", "pcap", "dns_a_transaction_latency_ms", "1.0", "", "", ""]]
            self._write_n11_fixture(base / "n11_cross", hist, part, extra_rows=cross_row)
            with self.assertRaises(ValueError):
                ar._load_n11_evidence(base / "n11_cross", hist, part)

            # N1.2-C positive & duplicate stream rejection
            self._write_n12c_fixture(base / "n12c_ok", hist, part)
            loaded_n12c = ar._load_n12c_evidence(base / "n12c_ok", hist, part)
            self.assertEqual(len(loaded_n12c["windows_by_tid"]["historical"]), 8)

            self._write_n12c_fixture(base / "n12c_dup", hist, part, dup_stream=True)
            with self.assertRaises(ValueError):
                ar._load_n12c_evidence(base / "n12c_dup", hist, part)

    def test_weighted_stratum_diff_ci_and_empty_strata(self):
        # Complete strata with equal weights (allow_partial=False)
        sx_full = [[10.0, 10.0, 10.0], [20.0, 20.0, 20.0]]
        sy_full = [[20.0, 20.0, 20.0], [50.0, 50.0, 50.0]]
        obs, lo, hi, k = su.weighted_stratum_diff_ci(sx_full, sy_full, statistics.median, n_boot=200, seed=42)
        self.assertEqual(k, 2)
        self.assertAlmostEqual(obs, 20.0)
        self.assertAlmostEqual(lo, 20.0)
        self.assertAlmostEqual(hi, 20.0)

        # Missing stratum with allow_partial=False must return None (never silently renormalize)
        sx_part = [[10.0, 10.0, 10.0], [20.0, 20.0, 20.0], []]
        sy_part = [[20.0, 20.0, 20.0], [50.0, 50.0, 50.0], [100.0]]
        self.assertEqual(su.weighted_stratum_diff_ci(sx_part, sy_part, statistics.median, n_boot=200, seed=42, allow_partial=False), (None, None, None, 2))

        # Explicitly opted-in available-strata estimand (allow_partial=True)
        obs_p, lo_p, hi_p, k_p = su.weighted_stratum_diff_ci(sx_part, sy_part, statistics.median, n_boot=200, seed=42, allow_partial=True)
        self.assertEqual(k_p, 2)
        self.assertAlmostEqual(obs_p, 20.0)

        # Deterministic under same seed
        obs2, lo2, hi2, k2 = su.weighted_stratum_diff_ci(sx_full, sy_full, statistics.median, n_boot=200, seed=42)
        self.assertEqual((obs, lo, hi, k), (obs2, lo2, hi2, k2))

        # All empty -> None
        self.assertEqual(su.weighted_stratum_diff_ci([[]], [[]], statistics.median), (None, None, None, 0))

    def test_heterogeneous_pooled_mwu_suppressed_and_null_json_safe(self):
        hist, part = self._make_mock_campaigns()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write_n11_fixture(base / "n11", hist, part)
            self._write_n12c_fixture(base / "n12c", hist, part)
            n11_d = ar._load_n11_evidence(base / "n11", hist, part)
            n12c_d = ar._load_n12c_evidence(base / "n12c", hist, part)

            comp_rows = ar._compute_n11_dns_comparison(n11_d, hist, part, n_boot=50, seed=42)
            pooled = [r for r in comp_rows if r["group_type"] != "CELL"]
            cells = [r for r in comp_rows if r["group_type"] == "CELL"]
            # Numeric/null field type contract: suppressed pooled p-values are None (never strings)
            self.assertTrue(all(r["mann_whitney_p"] is None for r in pooled))
            self.assertTrue(all(r["bh_fdr_q_within_cells"] is None for r in pooled))
            self.assertTrue(all(r["eligibility_status"] == "SUPPRESSED_HETEROGENEOUS_POOLING" for r in pooled))
            self.assertTrue(all(isinstance(r["mann_whitney_p"], float) for r in cells))
            self.assertTrue(all(isinstance(r["bh_fdr_q_within_cells"], float) for r in cells))
            json.loads(json.dumps(comp_rows, allow_nan=False))

            str_rows, win_rows, _ = ar._compute_n12c_summaries(n12c_d, hist, part, n_boot=50, seed=42)
            s1_row = next(r for r in str_rows if r["group_type"] == "SCENARIO" and r["scenario_id"] == "S1" and r["campaign"] == "historical")
            self.assertEqual(s1_row["handshake_not_observed"], 4)
            self.assertEqual(s1_row["followup_unresolved_at_boundary"], 4)
            self.assertEqual(s1_row["streams_with_rst_or_fin"], 4)
            json.loads(json.dumps({"s": str_rows, "w": win_rows}, allow_nan=False))

    def test_bh_fdr_family_accounting_and_missing_strata_estimand(self):
        # 1. Conservative BH-FDR with total_hypotheses > len(p_values) and small p-value precision
        q_full = su.benjamini_hochberg([1e-12, 0.01], total_hypotheses=14)
        self.assertAlmostEqual(q_full[0], 1.4e-11, places=15)
        self.assertAlmostEqual(q_full[1], 0.07, places=10)

        # 2. Full 7-scenario x 2-browser mock with 1 missing eligible stratum in partner
        hist = {"manifest_info": {"manifest_sha256": "h"}, "valid_attempts": [], "trial_metrics": {}, "cad_eligibility": {}}
        part = {"manifest_info": {"manifest_sha256": "p"}, "valid_attempts": [], "trial_metrics": {}, "cad_eligibility": {}}
        for sc in ar.SCENARIOS_ORDER:
            for br in ar.BROWSERS_ORDER:
                for rep in (1, 2, 3):
                    htid, ptid = f"h-{sc}-{br}-{rep}", f"p-{sc}-{br}-{rep}"
                    hist["valid_attempts"].append({"trial_id": htid, "scenario_id": sc, "browser": br, "repetition": str(rep)})
                    part["valid_attempts"].append({"trial_id": ptid, "scenario_id": sc, "browser": br, "repetition": str(rep)})
                    hist["cad_eligibility"][htid] = "ELIGIBLE" if sc in ("S4", "S5") else "STRUCTURALLY_INAPPLICABLE"
                    part["cad_eligibility"][ptid] = "ELIGIBLE" if sc in ("S4", "S5") else "STRUCTURALLY_INAPPLICABLE"
                    # Drop partner S0:firefox t_connect_ms completely to simulate missing eligible stratum
                    hist["trial_metrics"][htid] = {"t_connect_ms": 20.0 + rep, "cad_ms": 300.0 if sc in ("S4", "S5") else None}
                    part["trial_metrics"][ptid] = {
                        "t_connect_ms": None if (sc == "S0" and br == "firefox") else 25.0 + rep,
                        "cad_ms": 350.0 if sc in ("S4", "S5") else None,
                    }

        rows = ar._compute_continuous_comparison_rows(
            ["t_connect_ms", "cad_ms"],
            lambda _lbl, c, tid, mid: c["trial_metrics"][tid][mid],
            lambda _lbl, c, elig, mid: sum(1 for r in elig if c["cad_eligibility"][r["trial_id"]] == "STRUCTURALLY_INAPPLICABLE") if mid == "cad_ms" else 0,
            hist, part, n_boot=50, seed=42, evidence_aware=True, family_prefix="TEST",
        )
        s0_all = next(r for r in rows if r["metric_id"] == "t_connect_ms" and r["group_type"] == "SCENARIO" and r["scenario_id"] == "S0")
        self.assertEqual(s0_all["estimand_coverage"], "PARTIAL")
        self.assertEqual(s0_all["missing_strata"], "S0:firefox")
        self.assertIn("S0:firefox:MISSING_PARTNER", s0_all["missingness_reasons"])
        # Fixed-stratum estimand is None when a stratum is missing; available-strata estimand is populated
        self.assertIsNone(s0_all["within_stratum_eq_weight_median_diff"])
        self.assertIsNone(s0_all["median_diff_part_minus_hist"])
        self.assertIsNotNone(s0_all["available_strata_eq_weight_median_diff"])
        # Family accounting: 14 planned, 0 inapplicable, 14 eligible, 13 performed, adjustment uses 14
        self.assertEqual(s0_all["planned_family_size"], 14)
        self.assertEqual(s0_all["eligible_hypotheses"], 14)
        self.assertEqual(s0_all["performed_tests_count"], 13)
        self.assertEqual(s0_all["adjustment_hypotheses_count"], 14)

        # cad_ms: 14 planned, 10 structurally inapplicable (S0,S1,S2,S3,S6), 4 eligible (S4,S5)
        cad_s4 = next(r for r in rows if r["metric_id"] == "cad_ms" and r["group_type"] == "SCENARIO" and r["scenario_id"] == "S4")
        self.assertEqual(cad_s4["structurally_inapplicable_hypotheses"], 10)
        self.assertEqual(cad_s4["eligible_hypotheses"], 4)
        self.assertEqual(cad_s4["performed_tests_count"], 4)
        self.assertEqual(cad_s4["estimand_coverage"], "COMPLETE")
        self.assertIsNotNone(cad_s4["within_stratum_eq_weight_median_diff"])


class TestB3DistributionalAndSensitivity(unittest.TestCase):
    def test_ecdf_coordinates_correctness(self) -> None:
        from research.stats_utils import ecdf_coordinates

        self.assertEqual(ecdf_coordinates([]), [])
        single = ecdf_coordinates([42.0])
        self.assertEqual(single, [{"x": 42.0, "count_at_x": 1, "cum_count": 1, "ecdf_y": 1.0, "n": 1}])

        # Unsorted, ties, genuine zero, and negative value
        coords = ecdf_coordinates([10.0, 0.0, -5.0, 10.0, 20.0])
        self.assertEqual([c["x"] for c in coords], [-5.0, 0.0, 10.0, 20.0])
        self.assertEqual([c["count_at_x"] for c in coords], [1, 1, 2, 1])
        self.assertEqual([c["cum_count"] for c in coords], [1, 2, 4, 5])
        self.assertEqual([c["ecdf_y"] for c in coords], [0.2, 0.4, 0.8, 1.0])

        with self.assertRaises(ValueError):
            ecdf_coordinates([1.0, float("nan")])
        with self.assertRaises(ValueError):
            ecdf_coordinates([1.0, float("inf")])

    def test_order_statistic_quantile_ci_and_bootstrap_reproducibility(self) -> None:
        from research.stats_utils import bootstrap_quantile_ci, order_statistic_quantile_ci, quantile_linear

        self.assertEqual(order_statistic_quantile_ci([], 0.5), (None, None, None, "UNAVAILABLE_EMPTY"))
        self.assertEqual(order_statistic_quantile_ci([5.0], 0.5), (None, None, None, "UNBOUNDED_BOTH"))

        # Identical observations
        vals_same = [10.0] * 20
        self.assertEqual(quantile_linear(vals_same, 0.95), 10.0)

        # n=20, q=0.95 -> 1 - 0.95^20 = 0.6415 < 0.95 -> upper bound must be None (UNBOUNDED_UPPER), never observed_max
        vals_20 = [float(i) for i in range(1, 21)]
        lo95, hi95, cov95, st95 = order_statistic_quantile_ci(vals_20, 0.95, 0.95)
        self.assertEqual(st95, "UNBOUNDED_UPPER")
        self.assertIsNotNone(lo95)
        self.assertIsNone(hi95)
        self.assertLess(cov95, 1.0)

        # n=20, q=0.50 -> bounded both sides
        lo50, hi50, cov50, st50 = order_statistic_quantile_ci(vals_20, 0.50, 0.95)
        self.assertEqual(st50, "BOUNDED")
        self.assertIsNotNone(lo50)
        self.assertIsNotNone(hi50)
        self.assertGreaterEqual(cov50, 0.95)

        # Fixed-seed bootstrap reproducibility
        b1 = bootstrap_quantile_ci(vals_20, 0.50, n_boot=500, seed=20261203)
        b2 = bootstrap_quantile_ci(vals_20, 0.50, n_boot=500, seed=20261203)
        self.assertEqual(b1, b2)

    def test_observation_window_sensitivity_no_future_leakage(self) -> None:
        from research.analyze_replication import _compute_b3_observation_window_sensitivity

        hist = {
            "valid_attempts": [
                {"trial_id": "t_h1", "scenario_id": "S4", "browser": "firefox"},
            ]
        }
        part = {
            "valid_attempts": [
                {"trial_id": "t_p1", "scenario_id": "S4", "browser": "firefox"},
            ]
        }
        n12c_data = {
            "windows_by_tid": {
                "historical": {"t_h1": {"capture_window": {"pcap_span_ms": 500.0}}},
                "partner": {"t_p1": {"capture_window": {"pcap_span_ms": 500.0}}},
            },
            "streams_by_tid": {
                "historical": {
                    "t_h1": [
                        # Stream 1: initial SYN at 100ms (followup=400ms), SYN/ACK at 250ms (+150ms), final ACK at 450ms (+350ms).
                        # At H=200ms: SYN/ACK observed, handshake NOT verified (must not leak +350ms final ACK!).
                        # At H=400ms: handshake verified.
                        {
                            "initial_syn_observed": True,
                            "initial_syn": {"capture_offset_ms": 100.0},
                            "matching_synack": {"capture_offset_ms": 250.0},
                            "matching_final_ack": {"capture_offset_ms": 450.0},
                            "handshake": "VERIFIED",
                            "termination_packets": [],
                        },
                        # Stream 2: initial SYN at 420ms (followup=80ms < 200ms -> excluded at H>=200ms), directional RST at 460ms (+40ms)
                        {
                            "initial_syn_observed": True,
                            "initial_syn": {"capture_offset_ms": 420.0},
                            "matching_synack": None,
                            "matching_final_ack": None,
                            "handshake": "UNVERIFIED",
                            "termination_packets": [{"kind": "RST", "capture_offset_ms": 460.0}],
                        },
                        # Stream 3: missing initial SYN -> excluded from applicable streams
                        {
                            "initial_syn_observed": False,
                            "initial_syn": None,
                            "matching_synack": None,
                            "matching_final_ack": None,
                            "handshake": "UNVERIFIED",
                            "termination_packets": [],
                        },
                    ]
                },
                "partner": {
                    "t_p1": [
                        # Directional FIN at +120ms without verified handshake
                        {
                            "initial_syn_observed": True,
                            "initial_syn": {"capture_offset_ms": 50.0},
                            "matching_synack": {"capture_offset_ms": 120.0},
                            "matching_final_ack": None,
                            "handshake": "UNVERIFIED",
                            "termination_packets": [{"kind": "FIN", "capture_offset_ms": 170.0}],
                        }
                    ]
                },
            },
        }
        rows = _compute_b3_observation_window_sensitivity(n12c_data, hist, part)
        h_200 = next(r for r in rows if r["campaign"] == "historical" and r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["horizon_ms"] == 200)
        self.assertEqual(h_200["planned_streams"], 3)
        self.assertEqual(h_200["applicable_streams"], 2)
        self.assertEqual(h_200["streams_missing_initial_syn"], 1)
        self.assertEqual(h_200["eligible_horizon_streams"], 1)
        self.assertEqual(h_200["excluded_short_window_streams"], 1)
        self.assertEqual(h_200["synack_observed_within_horizon"], 1)
        # Future-leakage guard: final ACK at +350ms MUST NOT be counted at H=200ms
        self.assertEqual(h_200["verified_handshake_within_horizon"], 0)
        self.assertEqual(h_200["unresolved_within_horizon"], 1)
        self.assertFalse(h_200["recorder_cutoff_known"])

        h_400 = next(r for r in rows if r["campaign"] == "historical" and r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["horizon_ms"] == 400)
        self.assertEqual(h_400["verified_handshake_within_horizon"], 1)

        p_200 = next(r for r in rows if r["campaign"] == "partner" and r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["horizon_ms"] == 200)
        self.assertEqual(p_200["directional_fin_without_hs_within_horizon"], 1)
        self.assertEqual(p_200["verified_handshake_within_horizon"], 0)
        # Task D: no_verified_hs_within_horizon (1) is distinct from unresolved_within_horizon (0) when directional FIN is present
        self.assertEqual(p_200["no_verified_hs_within_horizon"], 1)
        self.assertEqual(p_200["unresolved_within_horizon"], 0)
        self.assertEqual(p_200["followup_metric_semantics"], "OBSERVED_PACKET_SPAN_FOLLOWUP_PROXY")
        self.assertEqual(p_200["selection_effect_scope"], "RETROSPECTIVE_CONDITIONED_ON_FULL_CAPTURE_PACKET_SPAN")

    def test_pooled_interval_suppression_cad_applicability_and_s5_bounds(self) -> None:
        from research.analyze_replication import (
            BROWSERS_ORDER,
            SCENARIOS_ORDER,
            _compute_b3_cad_applicability,
            _compute_b3_ecdf_and_distributions,
            _compute_b3_missingness_sensitivity,
        )

        def _make_camp() -> dict:
            valid = []
            tmetrics = {}
            cad_elig = {}
            for sc in SCENARIOS_ORDER:
                for br in BROWSERS_ORDER:
                    for rep in range(1, 21):
                        tid = f"{sc}-{br}-{rep}"
                        valid.append({"trial_id": tid, "scenario_id": sc, "browser": br, "repetition": str(rep)})
                        if sc in ("S0", "S3", "S6"):
                            cad_v = None
                            cad_elig[tid] = "STRUCTURALLY_INAPPLICABLE"
                        elif sc == "S5" and rep > 5:
                            cad_v = None
                            cad_elig[tid] = "STRUCTURALLY_INAPPLICABLE"
                        else:
                            cad_v = 300.0 + rep
                            cad_elig[tid] = "ELIGIBLE"
                        tmetrics[tid] = {
                            "t_connect_ms": 20.0 + (100.0 if sc == "S4" else 0.0) + 0.1 * rep,
                            "t_setup_total_ms": 25.0 + 0.1 * rep,
                            "syn_to_synack_ms": 19.0 + 0.1 * rep,
                            "cad_ms": cad_v,
                            "dns_a_latency_ms": 1.0,
                            "dns_aaaa_latency_ms": 2.0,
                            "dns_resolution_window_ms": 2.0,
                            "dns_query_to_first_payload_ms": 25.0,
                            "dns_resp_to_first_payload_ms": 23.0,
                            "browser_harness_duration_ms": 1000.0 + rep,
                        }
            return {"valid_attempts": valid, "trial_metrics": tmetrics, "cad_eligibility": cad_elig}

        hist, part = _make_camp(), _make_camp()
        _, dist_rows, tail_rows = _compute_b3_ecdf_and_distributions(hist, part, None, n_boot=50, seed=20261203)

        # Task A: pooled OVERALL t_connect_ms must suppress exact binomial order-statistic CI
        ov_p50 = next(
            r for r in tail_rows
            if r["comparison_type"] == "SINGLE_CAMPAIGN" and r["campaign"] == "historical"
            and r["metric_id"] == "t_connect_ms" and r["group_type"] == "OVERALL" and r["quantile_name"] == "p50"
        )
        self.assertEqual(ov_p50["order_stat_ci_status"], "SUPPRESSED_HETEROGENEOUS_STRATA")
        self.assertEqual(ov_p50["order_stat_interval_type"], "SUPPRESSED_HETEROGENEOUS_STRATA")
        self.assertIsNone(ov_p50["order_stat_ci_low"])
        self.assertIsNone(ov_p50["order_stat_ci_high"])
        self.assertIsNotNone(ov_p50["point_estimate"])

        # Task A: CELL p95 (n=20) retains one-sided lower bound and null upper limit
        c_p95 = next(
            r for r in tail_rows
            if r["comparison_type"] == "SINGLE_CAMPAIGN" and r["campaign"] == "historical"
            and r["metric_id"] == "t_connect_ms" and r["group_type"] == "CELL"
            and r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["quantile_name"] == "p95"
        )
        self.assertEqual(c_p95["order_stat_ci_status"], "UNBOUNDED_UPPER")
        self.assertEqual(c_p95["order_stat_interval_type"], "ONE_SIDED_LOWER_ONLY")
        self.assertIsNotNone(c_p95["order_stat_ci_low"])
        self.assertIsNone(c_p95["order_stat_ci_high"])

        # Task B: CAD applicability distinguishes S0 inapplicable stratum vs S5 partial trials in eligible stratum
        cad_app = _compute_b3_cad_applicability(hist, part)
        s0_c = next(r for r in cad_app if r["campaign"] == "historical" and r["group_type"] == "CELL" and r["scenario_id"] == "S0" and r["browser"] == "firefox")
        self.assertEqual(s0_c["stratum_eligibility_status"], "STRATUM_STRUCTURALLY_INAPPLICABLE")
        self.assertEqual(s0_c["contractually_eligible_strata"], 0)
        s5_c = next(r for r in cad_app if r["campaign"] == "historical" and r["group_type"] == "CELL" and r["scenario_id"] == "S5" and r["browser"] == "firefox")
        self.assertEqual(s5_c["stratum_eligibility_status"], "COMPLETE_ELIGIBLE_STRATA")
        self.assertEqual(s5_c["structurally_inapplicable_trials"], 15)
        self.assertEqual(s5_c["usable_cad_measurements"], 5)
        ov_cad = next(r for r in cad_app if r["campaign"] == "historical" and r["group_type"] == "OVERALL")
        self.assertEqual(ov_cad["all_planned_strata"], 14)
        self.assertEqual(ov_cad["contractually_eligible_strata"], 8)
        self.assertEqual(ov_cad["observed_applicable_strata"], 8)
        self.assertEqual(ov_cad["missing_required_strata"], 0)

        # Task C: Complete S5 stream evidence records with UNRESOLVED_AT_OBSERVATION_BOUNDARY and directional RST/FIN
        s5_tid = next(r["trial_id"] for r in hist["valid_attempts"] if r["scenario_id"] == "S5")
        n12c_data = {
            "streams_by_tid": {
                "historical": {
                    s5_tid: [
                        {"availability": "PACKET_WINDOW_OBSERVED", "handshake": "VERIFIED", "pre_establishment_followup": "HANDSHAKE_OBSERVED", "termination_packets": []},
                        {"availability": "PACKET_WINDOW_OBSERVED", "handshake": "VERIFIED", "pre_establishment_followup": "HANDSHAKE_OBSERVED", "termination_packets": []},
                        {"availability": "PACKET_WINDOW_OBSERVED", "handshake": "NOT_OBSERVED", "pre_establishment_followup": "DIRECTIONAL_RST_OR_FIN_OBSERVED", "termination_packets": [{"kind": "RST"}]},
                        {"availability": "PACKET_WINDOW_OBSERVED", "handshake": "NOT_OBSERVED", "pre_establishment_followup": "UNRESOLVED_AT_OBSERVATION_BOUNDARY", "termination_packets": []},
                    ]
                },
                "partner": {},
            }
        }
        miss_rows = _compute_b3_missingness_sensitivity(hist, part, None, n12c_data, dist_rows)
        obs_r = next(r for r in miss_rows if r["campaign"] == "historical" and r["analysis_target"] == "s5_stream_observed_verified_handshake_pct")
        self.assertEqual(obs_r["complete_case_p50"], 50.0)
        self.assertIsNone(obs_r["worst_case_low"])
        self.assertIsNone(obs_r["worst_case_high"])
        bnd_r = next(r for r in miss_rows if r["campaign"] == "historical" and r["analysis_target"] == "s5_stream_underlying_handshake_outcome_bounds_pct")
        # 2 verified positive, 0 confirmed negative (1 directional RST + 1 unresolved = 2 unknown) -> [50.0%, 100.0%]
        self.assertEqual(bnd_r["worst_case_low"], 50.0)
        self.assertEqual(bnd_r["worst_case_high"], 100.0)
        self.assertEqual(bnd_r["sensitivity_status"], "PARTIAL_IDENTIFICATION_UNDERLYING_OUTCOME")


if __name__ == "__main__":
    unittest.main()
