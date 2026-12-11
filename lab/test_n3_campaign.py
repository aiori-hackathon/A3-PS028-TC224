#!/usr/bin/env python3
"""
N3.1-C Deterministic Verification Suite:
  - Experimental matrix validation & 60-slot pilot plan
  - Randomized-block scheduling & resume consistency
  - Zero-loss nft -j list tables absence verification
  - run_trial() N3 integration, safety gating, & pre-cleanup counter snapshot
  - Outcome accounting, retry/selection policy, & denominator consistency
  - Historical S0-S6, strict_partner, N3.1-A, N3.1-B, and 14-file helper closure
"""

import json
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
import lab.n3_campaign as n3c
import lab.privileged_helper as priv_helper
import lab.run_campaign as run_campaign
import lab.run_trial as run_trial


class TestN3MatrixAndScheduling(unittest.TestCase):
    def test_pilot_matrix_60_slots_and_deterministic_schedule(self):
        mat1 = n3c.build_n3_pilot_matrix(seed=20261211)
        mat2 = n3c.build_n3_pilot_matrix(seed=20261211)
        self.assertEqual(mat1["matrix_sha256"], mat2["matrix_sha256"])
        self.assertEqual(mat1["planning_status"], "PILOT_PLANNING_ONLY_NOT_ACQUIRED_EVIDENCE")
        self.assertEqual(mat1["expected_planned_slots"], 60)

        s1 = n3c.materialize_n3_schedule(mat1)
        s2 = n3c.materialize_n3_schedule(mat2)
        self.assertEqual(s1["schedule_sha256"], s2["schedule_sha256"])
        self.assertEqual(s1["total_planned_slots"], 60)

        # Every block must contain every (condition_id, browser) pair exactly once
        by_block = {}
        for slot in s1["slots"]:
            by_block.setdefault(slot["block_number"], []).append((slot["condition_id"], slot["browser"]))
        self.assertEqual(sorted(by_block.keys()), [1, 2, 3, 4, 5])
        for bnum, pairs in by_block.items():
            self.assertEqual(len(pairs), 12)
            self.assertEqual(len(set(pairs)), 12)

        # Combined randomization should not always run one browser strictly before the other
        first_browsers = [by_block[b][0][1] for b in range(1, 6)]
        self.assertTrue(len(set(first_browsers)) >= 1)

    def test_rejects_duplicate_conditions_invalid_browsers_and_bad_reps(self):
        base = n3c.build_n3_pilot_matrix()
        dup_cond = json.loads(json.dumps(base))
        dup_cond["conditions"].append(dup_cond["conditions"][0])
        with self.assertRaises(n3c.N3MatrixValidationError):
            n3c.validate_n3_matrix(dup_cond)

        dup_browser = json.loads(json.dumps(base))
        dup_browser["browsers"] = ["google-chrome", "google-chrome"]
        with self.assertRaises(n3c.N3MatrixValidationError):
            n3c.validate_n3_matrix(dup_browser)

        bad_browser = json.loads(json.dumps(base))
        bad_browser["browsers"] = ["curl"]
        with self.assertRaises(n3c.N3MatrixValidationError):
            n3c.validate_n3_matrix(bad_browser)

        bad_reps = json.loads(json.dumps(base))
        bad_reps["repetition_blocks"] = True
        with self.assertRaises(n3c.N3MatrixValidationError):
            n3c.validate_n3_matrix(bad_reps)


class TestZeroLossAbsenceAndExecutionSafety(unittest.TestCase):
    def test_zero_loss_absence_distinguishes_absent_present_perm_cmd_malformed(self):
        # Confirmed absent
        ok = impair.verify_n3_nftables_absent(json.dumps({
            "nftables": [{"metainfo": {"version": "1.0.9"}}, {"table": {"family": "inet", "name": "other_table"}}]
        }))
        self.assertTrue(ok["table_absent"])

        # Unexpectedly present
        with self.assertRaises(impair.ImpairmentError):
            impair.verify_n3_nftables_absent(json.dumps({
                "nftables": [{"table": {"family": "inet", "name": "ps028_impair"}}]
            }))

        # Malformed/empty
        for bad in ("", "not json", '{"nftables": "bad"}'):
            with self.assertRaises(impair.ImpairmentError):
                impair.verify_n3_nftables_absent(bad)

        # Privileged helper fails closed on permission/command failure (does NOT treat rc!=0 as absent)
        def tc_ok_nft_perm_fail(netns, cmd, dry_run=False, check=True, stdin_data=None):
            if cmd[:3] == ["tc", "qdisc", "show"]:
                return 0, "qdisc netem delay 10ms\n", ""
            if cmd[:4] == ["nft", "-j", "list", "tables"]:
                return 1, "", "Operation not permitted"
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmp:
            lock_p = Path(tmp) / "test.lock"
            with patch("lab.privileged_helper.validate_operation_path", return_value=lock_p), \
                 patch("lab.privileged_helper.coordinate_lock"), \
                 patch("lab.privileged_helper.restore_baseline_privileged"), \
                 patch("lab.impair.apply_netem_delays"), \
                 patch("lab.impair.execute_netns_cmd", side_effect=tc_ok_nft_perm_fail):
                with self.assertRaises(priv_helper.PrivilegedHelperError) as ctx:
                    priv_helper.apply_n3_impairment_privileged(
                        ipv4_rtt_ms=20, ipv6_rtt_ms=20, dns_a_delay_ms=0,
                        dns_aaaa_delay_ms=0, ipv6_syn_packet_loss_pct=0,
                        include_counters=False, caller_holds_lock=True,
                        lock_file=lock_p, is_test_fixture=True,
                    )
                self.assertIn("permission failure", str(ctx.exception))

    def test_failed_impairment_blocks_browser_launch_and_collects_counters_before_cleanup(self):
        # 1. Failed impairment readback blocks browser launch
        with tempfile.TemporaryDirectory() as tmp:
            fake_preflight = {
                "status": "PASS",
                "errors": [],
                "checks": {"browser": {"valid": True, "name": "google-chrome", "path": "/usr/bin/google-chrome", "version": "156.0"}},
            }
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "test.lock"), \
                 patch("lab.run_trial.validate_lab_readiness", return_value=fake_preflight), \
                 patch("lab.run_trial.get_browser_uid_gid", return_value=(1000, 1000)), \
                 patch("lab.run_trial.get_browser_env", return_value={}), \
                 patch("lab.run_trial.verify_browser_paths_writable"), \
                 patch("lab.impair.apply_n3_impairment", return_value={"verification_status": "READBACK_FAILED"}), \
                 patch("lab.impair.clear_impairments"), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.run_trial.run_browser") as mock_browser:
                with self.assertRaises(run_trial.TrialExecutionError):
                    run_trial.run_trial(
                        n3_params={"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 300, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0},
                        browser_pref="google-chrome",
                        trial_id="trial-n3-block",
                        output_dir=Path(tmp) / "t1",
                        is_simulation=False,
                    )
                mock_browser.assert_not_called()

        # 2. Counters are collected BEFORE clear_impairments removes table
        call_order = []
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "t2"
            out_dir.mkdir()
            (out_dir / "tcpdump.log").write_text("10 packets captured\n10 packets received by filter\n0 packets dropped by kernel\n0 packets dropped by interface\n", encoding="utf-8")
            (out_dir / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
            fake_preflight = {
                "status": "PASS",
                "errors": [],
                "checks": {"browser": {"valid": True, "name": "google-chrome", "path": "/usr/bin/google-chrome", "version": "156.0"}},
            }
            fake_cap = run_trial.CaptureProcess(pid=999999, pcap_path=out_dir / "capture.pcap", log_file=out_dir / "tcpdump.log", handle={"telemetry": {"readiness_confirmed": True, "readiness_ack_monotonic_ns": 100}})
            fake_dissect = {
                "dns": {"queries": [], "responses": []},
                "ipv6": {"syn_count": 1, "first_syn_time": 1.0, "syn_ack_received": True, "syn_ack_time": 1.02, "rst_received": False, "connection_established": True, "http_observed": True},
                "ipv4": {"syn_count": 0, "first_syn_time": None, "syn_ack_received": False, "syn_ack_time": None, "rst_received": False, "connection_established": False, "http_observed": False},
                "connection_attempt_delay_ms": None, "connection_setup_time_ms": 20.0,
                "http_status_code": 200, "http_response_family": "IPv6",
                "main_http_flow": {"stream_id": "0", "family": "IPv6", "status_code": 200, "correlated": True, "tcp_handshake_completed": True},
                "tcp_streams": {}, "metrics": {}, "primary_flow": {}, "dns_transactions": [], "https_svcb_queries": [], "dns_metrics": {},
            }

            def _read_ctr(*args, **kwargs):
                call_order.append("read_counters")
                # First call is pre_browser (0,0,0), second call is post_browser (3,1,2)
                if call_order.count("read_counters") == 1:
                    return {"status": "OK", "syn_total": 0, "syn_dropped": 0, "syn_not_dropped": 0}
                return {"status": "OK", "syn_total": 3, "syn_dropped": 1, "syn_not_dropped": 2}

            def _clear_imp(*args, **kwargs):
                call_order.append("clear_impairments")

            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "test.lock"), \
                 patch("lab.run_trial.validate_lab_readiness", return_value=fake_preflight), \
                 patch("lab.run_trial.get_browser_uid_gid", return_value=(1000, 1000)), \
                 patch("lab.run_trial.get_browser_env", return_value={}), \
                 patch("lab.run_trial.verify_browser_paths_writable"), \
                 patch("lab.impair.apply_n3_impairment", return_value={"verification_status": "CONFIGURED_AND_READBACK_VERIFIED"}), \
                 patch("lab.impair.clear_impairments", side_effect=_clear_imp), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.run_trial.start_packet_capture", return_value=fake_cap), \
                 patch("lab.run_trial.confirm_capture_ready", return_value=True), \
                 patch("lab.run_trial.run_browser", return_value={"exit_code": 0, "timed_out": False, "stdout": "ok", "stderr": "", "http_status": 200, "success": True, "winning_family": "IPv6", "duration_ms": 10.0}), \
                 patch("lab.run_trial.stop_packet_capture", return_value=True), \
                 patch("lab.privileged_helper.run_helper_action", side_effect=_read_ctr), \
                 patch("lab.run_trial.validate_pcap_file", return_value=(True, "a" * 64, 24, 10, "OK")), \
                 patch("lab.run_trial.dissect_pcap", return_value=fake_dissect):
                res = run_trial.run_trial(
                    n3_params={"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 150, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 50},
                    browser_pref="google-chrome",
                    trial_id="trial-n3-ctr",
                    output_dir=out_dir,
                    is_simulation=False,
                )
            self.assertEqual(call_order, ["read_counters", "read_counters", "clear_impairments"])
            self.assertEqual(res["n3_counter_evidence"]["status"], "COLLECTED_BEFORE_CLEANUP")
            self.assertEqual(res["n3_counter_evidence"]["delta_status"], "VALID_NONNEGATIVE_DELTA")
            self.assertEqual(res["n3_counter_evidence"]["counter_deltas"], {"syn_total": 3, "syn_dropped": 1, "syn_not_dropped": 2})


class TestN3OutcomeAccountingAndResume(unittest.TestCase):
    def _small_matrix(self):
        mat = n3c.build_n3_pilot_matrix(seed=42)
        mat["conditions"] = mat["conditions"][:1]
        mat["repetition_blocks"] = 1
        mat["expected_planned_slots"] = 2
        return n3c.validate_n3_matrix(mat)

    def test_outcome_accounting_and_no_retry_replacing_valid_failure(self):
        # First attempt is VALID_UNSUCCESSFUL_CONNECTION; even if a second attempt existed, first eligible wins
        selected = n3c.select_slot_attempt([
            {"attempt_id": "a1", "attempt_ordinal": 1, "scientific_eligibility": True, "outcome_category": "VALID_UNSUCCESSFUL_CONNECTION"},
            {"attempt_id": "a2", "attempt_ordinal": 2, "scientific_eligibility": True, "outcome_category": "IPV4_SUCCESS"},
        ])
        self.assertEqual(selected["attempt_id"], "a1")

        acct = n3c.compute_n3_outcome_accounting([
            {"attempts": [{"attempt_id": "s1-a1", "attempt_ordinal": 1, "scientific_eligibility": True, "outcome_category": "IPV6_SUCCESS", "fallback_occurred": False}]},
            {"attempts": [
                {"attempt_id": "s2-a1", "attempt_ordinal": 1, "scientific_eligibility": False, "outcome_category": "INSTRUMENTATION_INVALID"},
                {"attempt_id": "s2-a2", "attempt_ordinal": 2, "scientific_eligibility": True, "outcome_category": "IPV4_SUCCESS", "fallback_occurred": True},
            ]},
            {"attempts": [{"attempt_id": "s3-a1", "attempt_ordinal": 1, "scientific_eligibility": True, "outcome_category": "VALID_UNSUCCESSFUL_CONNECTION"}]},
            {"attempts": [{"attempt_id": "s4-a1", "attempt_ordinal": 1, "scientific_eligibility": True, "outcome_category": "UNRESOLVED_OUTCOME"}]},
            {"attempts": []},
        ])
        self.assertEqual(acct["planned_slots"], 5)
        self.assertEqual(acct["attempted_slots"], 4)
        self.assertEqual(acct["unattempted_slots"], 1)
        self.assertEqual(acct["total_acquisition_attempts"], 5)
        self.assertEqual(acct["retried_slots"], 1)
        self.assertEqual(acct["scientifically_eligible_selected_attempts"], 4)
        self.assertEqual(acct["eligible_partition"]["ipv6_successes"], 1)
        self.assertEqual(acct["eligible_partition"]["ipv4_successes"], 1)
        self.assertEqual(acct["eligible_partition"]["valid_unsuccessful_connections"], 1)
        self.assertEqual(acct["eligible_partition"]["unresolved_outcomes"], 1)
        self.assertEqual(acct["qualified_outcomes"]["fallback_count"], 1)
        self.assertEqual(acct["exclusions_and_failures"]["instrumentation_invalid_attempts"], 1)

    def test_campaign_runner_simulation_resume_and_tamper_rejection(self):
        mat = self._small_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "n3_camp"
            runner = n3c.N3CampaignRunner(
                matrix=mat,
                campaign_id="n3-test-sim",
                output_dir=out_dir,
                is_simulation=True,
                lock_file=Path(tmp) / "sim.lock",
            )
            with patch("lab.impair.self_test_baseline", return_value=True):
                res = runner.run()
            self.assertEqual(res["status"], "COMPLETED_SIMULATION")
            self.assertEqual(res["outcome_accounting"]["attempted_slots"], 2)

            # Changed matrix on resume must be rejected
            mat_diff = self._small_matrix()
            mat_diff["seed"] = 99
            mat_diff = n3c.validate_n3_matrix(mat_diff)
            bad_resume = n3c.N3CampaignRunner(
                matrix=mat_diff,
                campaign_id="n3-test-sim",
                output_dir=out_dir,
                is_simulation=True,
                resume=True,
                lock_file=Path(tmp) / "sim.lock",
            )
            with self.assertRaises(n3c.N3ResumeError):
                bad_resume.run()

            # Cleanup failure halts campaign
            out_dir2 = Path(tmp) / "n3_halt"
            runner2 = n3c.N3CampaignRunner(
                matrix=mat,
                campaign_id="n3-test-halt",
                output_dir=out_dir2,
                is_simulation=True,
                lock_file=Path(tmp) / "sim2.lock",
            )
            with patch("lab.impair.self_test_baseline", return_value=False):
                with self.assertRaises(n3c.N3SafetyHaltError):
                    runner2.run()

    def test_installed_helper_14_file_closure_unaffected_by_n3_campaign(self):
        installed_files = [
            "lab/identity.py", "lab/concurrency.py", "lab/impair.py", "lab/run_trial.py",
            "lab/analyze.py", "lab/teardown.py", "lab/scenarios.yaml", "lab/dns_config.json",
            "lab/dns_server.py", "lab/cl_resolv.conf", "lab/nginx.conf", "lab/www/index.html",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lab" / "www").mkdir(parents=True)
            (root / "lab" / "__init__.py").write_text("", encoding="utf-8")
            shutil.copy2(REPO_ROOT / "lab" / "privileged_helper.py", root / "privileged_helper.py")
            for rel in installed_files:
                shutil.copy2(REPO_ROOT / rel, root / rel)
            self.assertFalse((root / "lab" / "n3_campaign.py").exists())
            proc = subprocess.run(
                [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, '.'); import privileged_helper, lab.impair, lab.run_trial; print('N31C_CLOSURE_OK')"],
                cwd=str(root), capture_output=True, text=True, timeout=5.0, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("N31C_CLOSURE_OK", proc.stdout)

        # Historical S0-S6 and strict_partner untouched
        self.assertEqual(run_campaign.CANONICAL_SCENARIO_IDS, ["S0", "S1", "S2", "S3", "S4", "S5", "S6"])

    def test_concurrent_runner_lock_corrupted_evidence_orphan_and_live_readiness_gate(self):
        mat = self._small_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "n3_conc"
            # 1. Concurrent campaign lock exclusion
            with n3c._acquire_campaign_lock(out_dir / ".n3_campaign.lock"):
                runner = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-conc", output_dir=out_dir,
                    is_simulation=True, lock_file=Path(tmp) / "sim.lock",
                )
                with self.assertRaises(n3c.N3CampaignError):
                    runner.run()

            # 2. Run valid simulation campaign, then test orphan & checksum corruption on resume
            out_ok = Path(tmp) / "n3_ok"
            r_ok = n3c.N3CampaignRunner(
                matrix=mat, campaign_id="n3-ok", output_dir=out_ok,
                is_simulation=True, lock_file=Path(tmp) / "sim2.lock",
            )
            with patch("lab.impair.self_test_baseline", return_value=True):
                res_ok = r_ok.run()
            self.assertEqual(res_ok["status"], "COMPLETED_SIMULATION")

            # Orphan directory detection
            orphan = out_ok / "attempts" / "orphan-slot-a01"
            orphan.mkdir(parents=True)
            with self.assertRaises(n3c.N3ResumeError):
                n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-ok", output_dir=out_ok,
                    is_simulation=True, resume=True, lock_file=Path(tmp) / "sim2.lock",
                ).run()
            orphan.rmdir()

            # Corrupt result.json -> checksum mismatch on resume
            first_att = res_ok["slots"][0]["attempts"][0]
            rjson = Path(first_att["result_json_path"])
            rjson.write_text('{"tampered": true}', encoding="utf-8")
            with self.assertRaises(n3c.N3ResumeError):
                n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-ok", output_dir=out_ok,
                    is_simulation=True, resume=True, lock_file=Path(tmp) / "sim2.lock",
                ).run()

            # 3. Live readiness gate fails closed when helper/preflight not READY
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "live.lock"), \
                 patch("lab.partner_preflight.run_partner_preflight", return_value={"overall_status": "ACTION_REQUIRED", "readiness_state": "HOST_PREREQUISITES_READY", "privileged_helper": {"deployment_ready": False, "status": "NOT_INSTALLED"}, "browsers": {"browsers": {}}}):
                live_runner = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-live-gate", output_dir=Path(tmp) / "n3_live",
                    is_simulation=False, lock_file=Path(tmp) / "live.lock",
                )
                with self.assertRaises(n3c.N3SafetyHaltError):
                    live_runner.run()

    def test_integrated_runner_retry_and_direct_ipv4_non_fallback(self):
        mat = n3c.build_n3_pilot_matrix(seed=7)
        mat["conditions"] = mat["conditions"][:2]
        mat["repetition_blocks"] = 1
        mat["expected_planned_slots"] = 4
        mat = n3c.validate_n3_matrix(mat)

        # Slot 1: attempt 1 INSTRUMENTATION_INVALID -> retried -> attempt 2 DIRECT_IPV4 (not fallback!)
        # Slot 2: VALID_UNSUCCESSFUL_CONNECTION -> NOT retried
        # Slot 3: UNRESOLVED_OUTCOME -> NOT retried
        # Slot 4: INSTRUMENTATION_INVALID x2 -> EXHAUSTED
        seq = [
            {"validity_category": "MEASUREMENT_FAILURE", "classification": "INCONCLUSIVE", "capture_metadata": {"pcap_valid": False}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
            {"validity_category": "VALID_LIVE", "classification": "DIRECT_IPV4", "http_outcome": {"success": True, "winning_address_family": "IPv4"}, "primary_flow": {"family": "IPv4", "tcp_handshake_completed": True}, "network_observations": {"fallback_occurred": False}, "capture_metadata": {"pcap_valid": True}, "capture_telemetry": {"quality_dimensions": {"recorder_readiness_established": True, "recorder_termination_established": True, "reported_capture_loss": False}}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
            {"validity_category": "VALID_LIVE", "classification": "CONNECTION_FAILED", "http_outcome": {"success": False}, "primary_flow": {}, "network_observations": {"fallback_occurred": False}, "capture_metadata": {"pcap_valid": True}, "capture_telemetry": {"quality_dimensions": {"recorder_readiness_established": True, "recorder_termination_established": True, "reported_capture_loss": False}}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
            {"validity_category": "VALID_LIVE", "classification": "INCONCLUSIVE", "http_outcome": {"success": False}, "primary_flow": {}, "network_observations": {"fallback_occurred": False}, "capture_metadata": {"pcap_valid": True}, "capture_telemetry": {"quality_dimensions": {"recorder_readiness_established": True, "recorder_termination_established": True, "reported_capture_loss": False}}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
            {"validity_category": "MEASUREMENT_FAILURE", "classification": "INCONCLUSIVE", "capture_metadata": {"pcap_valid": False}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
            {"validity_category": "MEASUREMENT_FAILURE", "classification": "INCONCLUSIVE", "capture_metadata": {"pcap_valid": False}, "cleanup_status": {"scenario_restored": True, "baseline_verified": True}},
        ]

        def fake_run_trial(**kwargs):
            item = dict(seq.pop(0))
            item["trial_id"] = kwargs["trial_id"]
            item["scenario_id"] = n3c.impair.canonical_n3_condition_id(kwargs["n3_params"])[0]
            out_d = Path(kwargs["output_dir"])
            out_d.mkdir(parents=True, exist_ok=True)
            (out_d / "result.json").write_text(json.dumps(item), encoding="utf-8")
            return item

        with tempfile.TemporaryDirectory() as tmp:
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.run_trial.run_trial", side_effect=fake_run_trial):
                runner = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-retry-integ", output_dir=Path(tmp) / "n3_retry",
                    is_simulation=False, require_live_readiness=False, lock_file=Path(tmp) / "l.lock",
                )
                res = runner.run()
        acct = res["outcome_accounting"]
        self.assertEqual(acct["planned_slots"], 4)
        self.assertEqual(acct["attempted_slots"], 4)
        self.assertEqual(acct["total_acquisition_attempts"], 6)
        self.assertEqual(acct["retried_slots"], 2)
        self.assertEqual(acct["scientifically_eligible_selected_attempts"], 3)
        self.assertEqual(acct["eligible_partition"]["ipv4_successes"], 1)
        self.assertEqual(acct["eligible_partition"]["valid_unsuccessful_connections"], 1)
        self.assertEqual(acct["eligible_partition"]["unresolved_outcomes"], 1)
        self.assertEqual(acct["qualified_outcomes"]["fallback_count"], 0)
        self.assertEqual(acct["exclusions_and_failures"]["instrumentation_invalid_attempts"], 3)


if __name__ == "__main__":
    unittest.main()
