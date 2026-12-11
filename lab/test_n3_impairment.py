#!/usr/bin/env python3
"""
N3.1-B Deterministic Verification Suite for Parameterized Multidimensional Impairments.
Note: Uses mocks/controlled fixtures for offline verification; does NOT claim
live kernel networking, DNS server, or browser operational acceptance.
"""

import json
import math
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import lab.impair as impair
import lab.privileged_helper as priv_helper
import lab.run_campaign as run_campaign


VALID_BASE = {
    "ipv4_rtt_ms": 20,
    "ipv6_rtt_ms": 150,
    "dns_a_delay_ms": 0,
    "dns_aaaa_delay_ms": 250,
    "ipv6_syn_packet_loss_pct": 25,
}


class TestN3ParameterValidationAndIdentity(unittest.TestCase):
    def test_valid_boundary_values_and_canonical_identity(self):
        lo = {
            "ipv4_rtt_ms": 20,
            "ipv6_rtt_ms": 20,
            "dns_a_delay_ms": 0,
            "dns_aaaa_delay_ms": 0,
            "ipv6_syn_packet_loss_pct": 0,
        }
        hi = {
            "ipv4_rtt_ms": 200,
            "ipv6_rtt_ms": 1000,
            "dns_a_delay_ms": 2000,
            "dns_aaaa_delay_ms": 2000,
            "ipv6_syn_packet_loss_pct": 100,
        }
        cid_lo, cjson_lo, sha_lo = impair.canonical_n3_condition_id(lo)
        cid_hi, cjson_hi, sha_hi = impair.canonical_n3_condition_id(hi)
        self.assertEqual(cid_lo, "N3-v1-v4rtt20-v6rtt20-da0-daaaa0-synloss0")
        self.assertEqual(cid_hi, "N3-v1-v4rtt200-v6rtt1000-da2000-daaaa2000-synloss100")
        self.assertNotEqual(sha_lo, sha_hi)
        self.assertFalse(cid_lo.startswith("S"))
        # Key-order invariance
        reordered = dict(reversed(list(lo.items())))
        self.assertEqual(impair.canonical_n3_condition_id(reordered), (cid_lo, cjson_lo, sha_lo))

    def test_rejects_booleans_floats_nan_inf_strings_unknown_and_missing(self):
        bad_cases = [
            "not_a_dict",
            {k: v for k, v in VALID_BASE.items() if k != "ipv6_rtt_ms"},  # missing
            {**VALID_BASE, "extra_key": 1},  # unknown
            {**VALID_BASE, "ipv4_rtt_ms": True},  # bool
            {**VALID_BASE, "ipv6_syn_packet_loss_pct": False},  # bool
            {**VALID_BASE, "ipv6_rtt_ms": 150.0},  # float
            {**VALID_BASE, "ipv6_rtt_ms": math.nan},  # nan
            {**VALID_BASE, "ipv6_rtt_ms": math.inf},  # inf
            {**VALID_BASE, "dns_a_delay_ms": "100; rm -rf /"},  # string/shell
            {**VALID_BASE, "ipv4_rtt_ms": 19},  # below min
            {**VALID_BASE, "ipv4_rtt_ms": 201},  # above max
            {**VALID_BASE, "ipv6_rtt_ms": 19},
            {**VALID_BASE, "ipv6_rtt_ms": 1001},
            {**VALID_BASE, "dns_a_delay_ms": -1},
            {**VALID_BASE, "dns_aaaa_delay_ms": 2001},
            {**VALID_BASE, "ipv6_syn_packet_loss_pct": -1},
            {**VALID_BASE, "ipv6_syn_packet_loss_pct": 101},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(impair.ImpairmentError):
                    impair.validate_n3_parameters(bad)


class TestN3RTTSemanticsAndNftablesModel(unittest.TestCase):
    def test_symmetric_and_odd_integer_rtt_without_double_baseline(self):
        even_plan = impair.compute_n3_directional_delays(20, 600)
        self.assertEqual(even_plan["delays"], {
            "ps028-rt-sv4": "10ms",
            "ps028-sv-rt4": "10ms",
            "ps028-rt-sv6": "300ms",
            "ps028-sv-rt6": "300ms",
        })
        self.assertEqual(even_plan["additional_delay_vs_baseline_ms"], {"ipv4": 0, "ipv6": 580})

        odd_plan = impair.compute_n3_directional_delays(21, 151)
        self.assertEqual(odd_plan["directional_ms"], {
            "ipv4_forward_ms": 10,
            "ipv4_reverse_ms": 11,
            "ipv6_forward_ms": 75,
            "ipv6_reverse_ms": 76,
        })
        self.assertEqual(odd_plan["configured_total_rtt_ms"], {"ipv4": 21, "ipv6": 151})

    def test_nftables_zero_100_and_intermediate_syn_loss(self):
        s0 = impair.build_n3_nftables_script(0, include_counters=False)
        self.assertEqual(s0["script"], "")
        self.assertEqual(s0["loss_mode"], "NONE_ZERO_PCT")

        s0_ctr = impair.build_n3_nftables_script(0, include_counters=True)
        self.assertEqual(s0_ctr["loss_mode"], "ZERO_PCT_NO_DROP")
        self.assertNotIn(" drop", s0_ctr["script"])
        self.assertIn("syn_total", s0_ctr["script"])

        s100 = impair.build_n3_nftables_script(100, include_counters=True)
        self.assertEqual(s100["loss_mode"], "UNCONDITIONAL_100_PCT_DROP")
        self.assertNotIn("numgen", s100["script"])
        self.assertIn('counter name "syn_dropped" drop', s100["script"])

        s35 = impair.build_n3_nftables_script(35, include_counters=True)
        self.assertEqual(s35["loss_mode"], "RANDOM_MOD_100_LT_35")
        self.assertIn("numgen random mod 100 < 35", s35["script"])
        self.assertIn('oifname "ps028-rt-sv6"', s35["script"])
        self.assertIn("tcp dport 80 tcp flags syn / syn,ack", s35["script"])


def _synthetic_nft_json(loss_pct: int, include_counters: bool = True) -> str:
    """
    Synthetic libnftables-json fixture matching `nft -j list table inet ps028_impair`
    for deterministic offline unit testing (NOT live kernel nftables output).
    """
    base_pred = [
        {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "ps028-rt-sv6"}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "saddr"}}, "right": "2001:db8:1::2"}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "ip6", "field": "daddr"}}, "right": "2001:db8:2::10"}},
        {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 80}},
        {"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, "syn,ack"]}, "right": "syn"}},
    ]
    entries = [
        {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
        {"table": {"family": "inet", "name": "ps028_impair", "handle": 1}},
    ]
    if include_counters:
        for i, cname in enumerate(("syn_total", "syn_dropped", "syn_not_dropped"), start=2):
            entries.append({"counter": {"family": "inet", "name": cname, "table": "ps028_impair", "handle": i, "packets": i * 3, "bytes": i * 180}})
    entries.append({"chain": {"family": "inet", "table": "ps028_impair", "name": "forward", "handle": 10, "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}})

    def _add_rule(handle, extra_expr):
        entries.append({"rule": {"family": "inet", "table": "ps028_impair", "chain": "forward", "handle": handle, "expr": base_pred + extra_expr}})

    if loss_pct == 0:
        if include_counters:
            _add_rule(11, [{"counter": "syn_total"}])
            _add_rule(12, [{"counter": "syn_not_dropped"}])
    elif loss_pct == 100:
        if include_counters:
            _add_rule(11, [{"counter": "syn_total"}])
            _add_rule(12, [{"counter": "syn_dropped"}, {"drop": None}])
        else:
            _add_rule(11, [{"drop": None}])
    else:
        numgen = {"match": {"op": "<", "left": {"numgen": {"mode": "random", "mod": 100, "offset": 0}}, "right": loss_pct}}
        if include_counters:
            _add_rule(11, [{"counter": "syn_total"}])
            _add_rule(12, [numgen, {"counter": "syn_dropped"}, {"drop": None}])
            _add_rule(13, [{"counter": "syn_not_dropped"}])
        else:
            _add_rule(11, [numgen, {"drop": None}])
    return json.dumps({"nftables": entries})


class TestN3PrivilegedHelperCompositionAndRollback(unittest.TestCase):
    def test_privileged_side_independent_validation_and_argument_safety(self):
        with self.assertRaises(priv_helper.PrivilegedHelperError):
            priv_helper.apply_n3_impairment_privileged(
                ipv4_rtt_ms=True,
                ipv6_rtt_ms=100,
                dns_a_delay_ms=0,
                dns_aaaa_delay_ms=0,
                ipv6_syn_packet_loss_pct=0,
                caller_holds_lock=True,
            )

    def test_successful_transactional_composition_and_readback(self):
        def fake_netns_cmd(netns, cmd, dry_run=False, check=True, stdin_data=None):
            if cmd[:3] == ["tc", "qdisc", "show"]:
                iface = cmd[4]
                ms = "10ms" if "4" in iface else "75ms"
                return 0, f"qdisc netem 8001: root refcnt 2 limit 1000 delay {ms}\n", ""
            if cmd[:2] == ["nft", "-f"]:
                return 0, "", ""
            if cmd[:4] == ["nft", "-j", "list", "table"]:
                return 0, _synthetic_nft_json(25, include_counters=True), ""
            return 0, "", ""

        fake_dns_cfg = {"rules": {"A": {"delay_ms": 50}, "AAAA": {"delay_ms": 250}}}
        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged") as mock_rst, \
                 patch("lab.impair.apply_netem_delays") as mock_tc, \
                 patch("lab.impair.execute_netns_cmd", side_effect=fake_netns_cmd), \
                 patch("lab.impair.apply_dns_delays") as mock_dns, \
                 patch("lab.impair.load_dns_config", return_value=fake_dns_cfg), \
                 patch("lab.impair.save_state") as mock_save:
                res = priv_helper.apply_n3_impairment_privileged(
                    ipv4_rtt_ms=20,
                    ipv6_rtt_ms=150,
                    dns_a_delay_ms=50,
                    dns_aaaa_delay_ms=250,
                    ipv6_syn_packet_loss_pct=25,
                    caller_holds_lock=True,
                    lock_file=lock_p,
                    is_test_fixture=True,
                )
        mock_rst.assert_called_once()
        mock_tc.assert_called_once()
        mock_dns.assert_called_once()
        mock_save.assert_called_once()
        self.assertEqual(res["schema_version"], "ps028-n3-impairment-v1.0")
        self.assertEqual(res["verification_status"], "CONFIGURED_AND_READBACK_VERIFIED")
        self.assertEqual(res["measured_calibration"]["status"], "DEFERRED_TO_LIVE_CALIBRATION_N3_2A")
        self.assertIsNone(res["measured_calibration"]["measured_ipv6_rtt_ms"])

    def test_readback_mismatch_dns_failure_nft_failure_and_rollback_failure(self):
        # 1. tc readback mismatch triggers rollback
        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged") as mock_rst, \
                 patch("lab.impair.apply_netem_delays"), \
                 patch("lab.impair.execute_netns_cmd", return_value=(0, "qdisc netem delay 10ms\n", "")):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.apply_n3_impairment_privileged(
                        ipv4_rtt_ms=20, ipv6_rtt_ms=200, dns_a_delay_ms=0,
                        dns_aaaa_delay_ms=0, ipv6_syn_packet_loss_pct=0,
                        caller_holds_lock=True, lock_file=lock_p, is_test_fixture=True,
                    )
                self.assertIn("tc readback mismatch", str(ctx.exception))
                self.assertEqual(mock_rst.call_count, 2)  # initial reset + rollback

        # 2. nftables failure triggers rollback
        def tc_ok_nft_fail(netns, cmd, dry_run=False, check=True, stdin_data=None):
            if cmd[:3] == ["tc", "qdisc", "show"]:
                return 0, "qdisc netem delay 10ms\n", ""
            return 1, "", "nft syntax error"

        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged") as mock_rst, \
                 patch("lab.impair.apply_netem_delays"), \
                 patch("lab.impair.execute_netns_cmd", side_effect=tc_ok_nft_fail):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.apply_n3_impairment_privileged(
                        ipv4_rtt_ms=20, ipv6_rtt_ms=20, dns_a_delay_ms=0,
                        dns_aaaa_delay_ms=0, ipv6_syn_packet_loss_pct=50,
                        caller_holds_lock=True, lock_file=lock_p, is_test_fixture=True,
                    )
                self.assertIn("nftables N3 apply failed", str(ctx.exception))
                self.assertEqual(mock_rst.call_count, 2)

        # 3. DNS reload failure + rollback failure (fail-closed)
        def tc_and_nft_ok(netns, cmd, dry_run=False, check=True, stdin_data=None):
            if cmd[:3] == ["tc", "qdisc", "show"]:
                return 0, "qdisc netem delay 10ms\n", ""
            if cmd[:4] == ["nft", "-j", "list", "table"]:
                return 0, _synthetic_nft_json(10, include_counters=True), ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged", side_effect=[{"status": "OK"}, RuntimeError("cleanup broken")]), \
                 patch("lab.impair.apply_netem_delays"), \
                 patch("lab.impair.execute_netns_cmd", side_effect=tc_and_nft_ok), \
                 patch("lab.impair.apply_dns_delays", side_effect=impair.DNSReloadError("SIGHUP failed")):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.apply_n3_impairment_privileged(
                        ipv4_rtt_ms=20, ipv6_rtt_ms=20, dns_a_delay_ms=100,
                        dns_aaaa_delay_ms=0, ipv6_syn_packet_loss_pct=10,
                        caller_holds_lock=True, lock_file=lock_p, is_test_fixture=True,
                    )
                self.assertIn("rollback baseline restoration FAILED", str(ctx.exception))

    def test_s5_counter_setup_refuses_to_overwrite_active_n3_impairment(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.impair.get_current_state", return_value={"active_scenario": "N3-v1-...", "metadata": {"mode": "N3_PARAMETERIZED"}}):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.setup_s5_counters_privileged(
                        caller_holds_lock=True, lock_file=lock_p, is_test_fixture=True
                    )
                self.assertIn("Refusing to flush nftables forward chain", str(ctx.exception))

    def test_installed_helper_14_file_closure_with_n3_impairment(self):
        installed_files = [
            "lab/identity.py",
            "lab/concurrency.py",
            "lab/impair.py",
            "lab/run_trial.py",
            "lab/analyze.py",
            "lab/teardown.py",
            "lab/scenarios.yaml",
            "lab/dns_config.json",
            "lab/dns_server.py",
            "lab/cl_resolv.conf",
            "lab/nginx.conf",
            "lab/www/index.html",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab" / "www").mkdir(parents=True)
            (root / "lab" / "__init__.py").write_text("", encoding="utf-8")
            shutil.copy2(REPO_ROOT / "lab" / "privileged_helper.py", root / "privileged_helper.py")
            for rel in installed_files:
                shutil.copy2(REPO_ROOT / rel, root / rel)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import sys; sys.path.insert(0, '.'); import privileged_helper, lab.impair; "
                    "cid, _, _ = lab.impair.canonical_n3_condition_id({'ipv4_rtt_ms': 20, 'ipv6_rtt_ms': 150, 'dns_a_delay_ms': 0, 'dns_aaaa_delay_ms': 0, 'ipv6_syn_packet_loss_pct': 0}); "
                    "print(cid)",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("N3-v1-v4rtt20-v6rtt150-da0-daaaa0-synloss0", proc.stdout)

    def test_dry_run_apply_n3_and_historical_s0_s6_and_strict_partner_untouched(self):
        ev = impair.apply_n3_impairment(VALID_BASE, dry_run=True)
        self.assertTrue(ev["is_dry_run"])
        self.assertEqual(ev["verification_status"], "DRY_RUN_NOT_APPLIED")
        self.assertEqual(ev["measured_calibration"]["status"], "SYNTHETIC_DRY_RUN_NOT_LIVE_CALIBRATION")
        self.assertEqual(run_campaign.CANONICAL_SCENARIO_IDS, ["S0", "S1", "S2", "S3", "S4", "S5", "S6"])
        with self.assertRaises(run_campaign.CampaignConfigError):
            run_campaign.CampaignRunner(
                scenarios=["N3-v1-v4rtt20-v6rtt20-da0-daaaa0-synloss0"],
                is_simulation=True,
            )


class TestN3NftablesSemanticReadback(unittest.TestCase):
    """Task A & C: Exact nftables JSON semantic readback across all 6 classes and mismatch modes."""

    def test_all_six_configuration_classes_verify(self):
        for pct in (0, 35, 100):
            for ctrs in (True, False):
                if pct == 0 and not ctrs:
                    # 0% + no counters -> table absent verified in apply_n3_impairment_privileged
                    raw = _synthetic_nft_json(0, include_counters=False)
                    res = impair.verify_n3_nftables_readback(raw, 0, include_counters=False)
                    self.assertTrue(res["verified"])
                    self.assertEqual(res["rule_count"], 0)
                else:
                    raw = _synthetic_nft_json(pct, include_counters=ctrs)
                    res = impair.verify_n3_nftables_readback(raw, pct, include_counters=ctrs)
                    self.assertTrue(res["verified"])
                    self.assertEqual(res["loss_pct"], pct)
                    self.assertEqual(res["include_counters"], ctrs)

    def test_rejects_all_semantic_mismatches(self):
        # 1. Wrong probability (chain exists, 25% vs 50%)
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(_synthetic_nft_json(25, True), 50, True)

        # 2. Incorrect random modulus (mod 1000 instead of 100)
        bad_mod = json.loads(_synthetic_nft_json(25, True))
        bad_mod["nftables"][-2]["rule"]["expr"][5]["match"]["left"]["numgen"]["mod"] = 1000
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(json.dumps(bad_mod), 25, True)

        # 3. Wrong TCP dport predicate (443 instead of 80)
        bad_port = json.loads(_synthetic_nft_json(25, True))
        bad_port["nftables"][-2]["rule"]["expr"][3]["match"]["right"] = 443
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(json.dumps(bad_port), 25, True)

        # 4. Incorrect drop-rule ordering (syn_not_dropped before drop rule)
        bad_order = json.loads(_synthetic_nft_json(25, True))
        bad_order["nftables"][-2], bad_order["nftables"][-1] = bad_order["nftables"][-1], bad_order["nftables"][-2]
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(json.dumps(bad_order), 25, True)

        # 5. Missing required counter
        missing_ctr = json.loads(_synthetic_nft_json(25, True))
        missing_ctr["nftables"] = [e for e in missing_ctr["nftables"] if e.get("counter", {}).get("name") != "syn_not_dropped"]
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(json.dumps(missing_ctr), 25, True)

        # 6. Unexpected conflicting rule
        extra_rule = json.loads(_synthetic_nft_json(100, False))
        extra_rule["nftables"].append(extra_rule["nftables"][-1])
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_readback(json.dumps(extra_rule), 100, False)

        # 7. Malformed or unavailable readback
        for bad_raw in ("", "not json", '{"nftables": "bad"}'):
            with self.assertRaises(impair.ImpairmentError):
                impair.verify_n3_nftables_readback(bad_raw, 25, True)

    def test_privileged_nft_readback_mismatch_triggers_rollback(self):
        def bad_nft_readback(netns, cmd, dry_run=False, check=True, stdin_data=None):
            if cmd[:3] == ["tc", "qdisc", "show"]:
                return 0, "qdisc netem delay 10ms\n", ""
            if cmd[:4] == ["nft", "-j", "list", "table"]:
                # Returns 25% when 50% was requested!
                return 0, _synthetic_nft_json(25, True), ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged") as mock_rst, \
                 patch("lab.impair.apply_netem_delays"), \
                 patch("lab.impair.execute_netns_cmd", side_effect=bad_nft_readback):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.apply_n3_impairment_privileged(
                        ipv4_rtt_ms=20, ipv6_rtt_ms=20, dns_a_delay_ms=0,
                        dns_aaaa_delay_ms=0, ipv6_syn_packet_loss_pct=50,
                        caller_holds_lock=True, lock_file=lock_p, is_test_fixture=True,
                    )
                self.assertIn("nftables N3 semantic readback mismatch", str(ctx.exception))
                self.assertEqual(mock_rst.call_count, 2)


if __name__ == "__main__":
    unittest.main()
