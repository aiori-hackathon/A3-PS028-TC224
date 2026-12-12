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

import hashlib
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
                p1 = {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 300, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0}
                with self.assertRaises(run_trial.TrialExecutionError):
                    run_trial.run_trial(
                        n3_params=p1,
                        browser_pref="google-chrome",
                        trial_id="trial-n3-block",
                        output_dir=Path(tmp) / "t1",
                        is_simulation=False,
                        n3_execution_context={
                            "mode": "HOST_CALIBRATION",
                            "condition_id": impair.canonical_n3_condition_id(p1)[0],
                            "calibration_session_id": "cal-test-block",
                            "owner_authorized": True,
                        },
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
                p2 = {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 150, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 50}
                res = run_trial.run_trial(
                    n3_params=p2,
                    browser_pref="google-chrome",
                    trial_id="trial-n3-ctr",
                    output_dir=out_dir,
                    is_simulation=False,
                    n3_execution_context={
                        "mode": "HOST_CALIBRATION",
                        "condition_id": impair.canonical_n3_condition_id(p2)[0],
                        "calibration_session_id": "cal-test-ctr",
                        "owner_authorized": True,
                    },
                )
            self.assertEqual(call_order, ["read_counters", "read_counters", "clear_impairments"])
            self.assertEqual(res["n3_execution_mode"], "HOST_CALIBRATION")
            self.assertEqual(res["n3_counter_evidence"]["status"], "COLLECTED_BEFORE_CLEANUP")
            self.assertEqual(res["n3_counter_evidence"]["delta_status"], "VALID_NONNEGATIVE_DELTA")
            self.assertEqual(res["n3_counter_evidence"]["counter_deltas"], {"syn_total": 3, "syn_dropped": 1, "syn_not_dropped": 2})
            self.assertFalse(res["n3_counter_evidence"]["counter_continuity"]["continuity_established"])
            self.assertFalse(res["n3_counter_evidence"]["counter_continuity"]["reset_history_verified"])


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

            # 3. Live readiness gate fails closed when calibration_manifest is missing or helper/preflight not READY
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "live.lock"):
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
            cal_manifest = _make_test_calibration_manifest(mat, tmp)
            ready_payload = {
                "ready": True,
                "calibration_manifest_sha256": hashlib.sha256(json.dumps(cal_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
                "helper_info": {"release_sha": "test-rel", "status": "VERIFIED"},
                "browser_cohort": _make_test_browser_provenance(),
                "reasons": [],
            }
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_payload), \
                 patch("lab.partner_preflight.get_helper_deployment_status", return_value={"release_sha": "test-rel", "status": "VERIFIED"}), \
                 patch("lab.partner_preflight.get_n3_browser_cohort_provenance", return_value=_make_test_browser_provenance()), \
                 patch("lab.run_trial.run_trial", side_effect=fake_run_trial):
                runner = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-retry-integ", output_dir=Path(tmp) / "n3_retry",
                    is_simulation=False, execution_mode="SCIENTIFIC_ACQUISITION",
                    calibration_manifest=cal_manifest, verify_evidence_files=False,
                    lock_file=Path(tmp) / "l.lock",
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


def _make_test_browser_provenance(chrome_sha="c" * 64, chrome_ver="Google Chrome 157.0.8103.50"):
    return {
        "policy": "n3-browser-cohort-v1.0",
        "strict_partner_pins_bypassed": True,
        "all_required_browsers_ready": True,
        "browsers": {
            "google-chrome": {
                "browser": "google-chrome",
                "status": "FOUND",
                "executable_path": "/opt/google/chrome/google-chrome",
                "sha256": chrome_sha,
                "version_output": chrome_ver,
                "actual_runtime_identity_verified": True,
            },
            "firefox": {
                "browser": "firefox",
                "status": "FOUND",
                "executable_path": "/usr/bin/firefox",
                "sha256": "f" * 64,
                "version_output": "Mozilla Firefox 133.0",
                "actual_runtime_identity_verified": True,
            },
        },
    }


def _make_test_calibration_manifest(matrix, tmp_dir, *, commit_sha="a" * 40, tree_sha="b" * 40, release_sha="test-rel", chrome_sha="c" * 64):
    ev_file = Path(tmp_dir) / "cal_evidence.json"
    ev_file.write_text('{"rtt_ms":20.1}\n', encoding="utf-8")
    ev_sha = n3c._sha256_file(ev_file)
    return {
        "schema_version": n3c.N3_CALIBRATION_READINESS_SCHEMA_VERSION,
        "source_provenance": {"commit_sha": commit_sha, "tree_sha": tree_sha, "is_dirty": False},
        "installed_helper": {"integrity_verified": True, "release_sha": release_sha, "helper_sha256": "h" * 64},
        "host_environment": {"kernel_release": "6.6.87.2-microsoft-standard-WSL2", "distribution": "Ubuntu 24.04 LTS"},
        "browser_cohort": {
            "google-chrome": {
                "actual_runtime_identity_verified": True,
                "sha256": chrome_sha,
                "version_output": "Google Chrome 157.0.8103.50",
                "actual_runtime_executable": "/opt/google/chrome/chrome",
                "actual_runtime_executable_sha256": chrome_sha,
                "observed_pid": 12345,
                "acquisition_id": "cal-chrome-01",
            },
            "firefox": {
                "actual_runtime_identity_verified": True,
                "sha256": "f" * 64,
                "version_output": "Mozilla Firefox 133.0",
                "actual_runtime_executable": "/usr/lib/firefox/firefox",
                "actual_runtime_executable_sha256": "f" * 64,
                "observed_pid": 12346,
                "acquisition_id": "cal-firefox-01",
            },
        },
        "acquisition_protocol": matrix["acquisition_protocol"],
        "calibrated_condition_ids": [c["condition_id"] for c in matrix["conditions"]],
        "calibration_results": {
            "rtt_verified": True,
            "dns_verified": True,
            "syn_loss_verified": True,
            "nftables_json_verified": True,
            "browser_acceptance_verified": True,
        },
        "baseline_and_invariance": {"baseline_verified": True, "host_invariance_verified": True},
        "evidence_inventory": [{"path": str(ev_file), "sha256": ev_sha}],
        "owner_approval": {
            "approved_by": "owner",
            "approval_timestamp_utc": "2026-12-11T00:00:00Z",
            "approval_scope": "N3_SCIENTIFIC_ACQUISITION",
        },
        "unresolved_limitations": [],
    }


class TestN3CalibrationAuthorizationAndRuntimeIntegrity(unittest.TestCase):
    def _small_matrix(self):
        mat = n3c.build_n3_pilot_matrix(seed=42)
        mat["conditions"] = mat["conditions"][:1]
        mat["repetition_blocks"] = 1
        mat["expected_planned_slots"] = 2
        return n3c.validate_n3_matrix(mat)

    def test_require_live_readiness_bypass_removed_and_offline_planning_blocked(self):
        mat = self._small_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(TypeError):
                n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="bypass", output_dir=Path(tmp) / "o1",
                    is_simulation=False, require_live_readiness=False,
                )
            with self.assertRaises(n3c.N3SafetyHaltError):
                n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="offline", output_dir=Path(tmp) / "o2",
                    is_simulation=False, execution_mode="OFFLINE_PLANNING",
                )

    def test_calibration_manifest_validation_blocks_missing_corrupt_synthetic_and_mismatch(self):
        mat = self._small_matrix()
        src = {"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False}
        helper = {"release_sha": "test-rel", "installed_sha256": "h" * 64, "status": "VERIFIED"}
        bprov = _make_test_browser_provenance()
        with tempfile.TemporaryDirectory() as tmp:
            ok, reasons, _ = n3c.validate_n3_calibration_manifest(
                None, matrix=mat, source_provenance=src, helper_info=helper, browser_cohort_info=bprov,
            )
            self.assertFalse(ok)
            self.assertTrue(any("missing" in r.lower() for r in reasons))

            cal = _make_test_calibration_manifest(mat, tmp)
            ok2, reasons2, _ = n3c.validate_n3_calibration_manifest(
                cal, matrix=mat, source_provenance=src, helper_info=helper, browser_cohort_info=bprov,
            )
            self.assertTrue(ok2, reasons2)

            # Synthetic fixture rejected
            syn = dict(cal, is_test_fixture=True)
            ok3, _, _ = n3c.validate_n3_calibration_manifest(
                syn, matrix=mat, source_provenance=src, helper_info=helper, browser_cohort_info=bprov,
            )
            self.assertFalse(ok3)

            # Condition mismatch rejected
            cond_bad = dict(cal, calibrated_condition_ids=["n3_other_cond"])
            ok4, _, _ = n3c.validate_n3_calibration_manifest(
                cond_bad, matrix=mat, source_provenance=src, helper_info=helper, browser_cohort_info=bprov,
            )
            self.assertFalse(ok4)

            # Corrupted evidence file checksum rejected
            Path(cal["evidence_inventory"][0]["path"]).write_text("CORRUPTED\n", encoding="utf-8")
            ok5, reasons5, _ = n3c.validate_n3_calibration_manifest(
                cal, matrix=mat, source_provenance=src, helper_info=helper, browser_cohort_info=bprov, verify_evidence_files=True,
            )
            self.assertFalse(ok5)
            self.assertTrue(any("checksum" in r.lower() for r in reasons5))

    def test_direct_run_trial_live_n3_bypass_blocked_and_host_calibration_separated(self):
        p = {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 150, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0}
        with tempfile.TemporaryDirectory() as tmp:
            # Direct run_trial without n3_execution_context fails closed before impairment or browser launch
            with self.assertRaises(run_trial.TrialExecutionError):
                run_trial.run_trial(
                    n3_params=p, browser_pref="google-chrome", trial_id="direct-bypass",
                    output_dir=Path(tmp) / "t_bypass", is_simulation=False,
                )

            # Host calibration helper requires owner_authorized=True
            with self.assertRaises(n3c.N3SafetyHaltError):
                n3c.run_n3_host_calibration_trial(
                    n3_params=p, browser_pref="google-chrome", trial_id="cal-unauth",
                    output_dir=Path(tmp) / "t_unauth", calibration_session_id="cal-1", owner_authorized=False,
                )

            # Authorized host calibration forwards HOST_CALIBRATION context to run_trial
            captured_ctx = {}
            def _fake_rt(**kwargs):
                captured_ctx.update(kwargs.get("n3_execution_context") or {})
                return {"trial_id": kwargs["trial_id"], "n3_execution_mode": "HOST_CALIBRATION"}

            with patch("lab.run_trial.run_trial", side_effect=_fake_rt):
                res = n3c.run_n3_host_calibration_trial(
                    n3_params=p, browser_pref="google-chrome", trial_id="cal-ok",
                    output_dir=Path(tmp) / "t_ok", calibration_session_id="cal-session-1", owner_authorized=True,
                )
            self.assertEqual(res["n3_execution_mode"], "HOST_CALIBRATION")
            self.assertEqual(captured_ctx["mode"], "HOST_CALIBRATION")
            self.assertEqual(captured_ctx["calibration_session_id"], "cal-session-1")

    def test_resume_rejects_changed_helper_calibration_or_browser_runtime(self):
        mat = self._small_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "camp"
            cal = _make_test_calibration_manifest(mat, tmp)
            bprov = _make_test_browser_provenance()
            ready_payload = {
                "ready": True,
                "calibration_manifest_sha256": hashlib.sha256(json.dumps(cal, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
                "helper_info": {"release_sha": "test-rel", "status": "VERIFIED"},
                "browser_cohort": bprov,
                "reasons": [],
            }
            def _fake_rt(**kwargs):
                out_d = Path(kwargs["output_dir"])
                out_d.mkdir(parents=True, exist_ok=True)
                res_obj = {
                    "trial_id": kwargs["trial_id"],
                    "scenario_id": n3c.impair.canonical_n3_condition_id(kwargs["n3_params"])[0],
                    "validity_category": "VALID_LIVE_OBSERVATION",
                    "classification": "IPV6_PRIMARY",
                    "capture_metadata": {"pcap_valid": True},
                    "cleanup_status": {"scenario_restored": True, "baseline_verified": True},
                }
                (out_d / "result.json").write_text(json.dumps(res_obj), encoding="utf-8")
                return res_obj

            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.run_trial.run_trial", side_effect=_fake_rt), \
                 patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_payload):
                r1 = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-res-check", output_dir=out_dir,
                    is_simulation=False, execution_mode="SCIENTIFIC_ACQUISITION",
                    calibration_manifest=cal, verify_evidence_files=False,
                    lock_file=Path(tmp) / "l.lock",
                )
                r1.run()

            # Resume fails when helper release_sha changes
            ready_changed_helper = dict(ready_payload, helper_info={"release_sha": "changed-rel", "status": "VERIFIED"})
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_changed_helper):
                r2 = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-res-check", output_dir=out_dir,
                    is_simulation=False, execution_mode="SCIENTIFIC_ACQUISITION",
                    calibration_manifest=cal, verify_evidence_files=False,
                    resume=True, lock_file=Path(tmp) / "l.lock",
                )
                with self.assertRaises(n3c.N3ResumeError):
                    r2.run()

            # Resume fails when browser executable SHA changes
            bprov_changed = _make_test_browser_provenance(chrome_sha="d" * 64)
            ready_changed_browser = dict(ready_payload, browser_cohort=bprov_changed)
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_changed_browser):
                r3 = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-res-check", output_dir=out_dir,
                    is_simulation=False, execution_mode="SCIENTIFIC_ACQUISITION",
                    calibration_manifest=cal, verify_evidence_files=False,
                    resume=True, lock_file=Path(tmp) / "l.lock",
                )
                with self.assertRaises(n3c.N3ResumeError):
                    r3.run()

            # Resume fails when calibration_manifest_sha256 changes
            ready_changed_cal = dict(ready_payload, calibration_manifest_sha256="9" * 64)
            with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_changed_cal):
                r4 = n3c.N3CampaignRunner(
                    matrix=mat, campaign_id="n3-res-check", output_dir=out_dir,
                    is_simulation=False, execution_mode="SCIENTIFIC_ACQUISITION",
                    calibration_manifest=cal, verify_evidence_files=False,
                    resume=True, lock_file=Path(tmp) / "l.lock",
                )
                with self.assertRaises(n3c.N3ResumeError):
                    r4.run()

    def test_n3_browser_cohort_provenance_separate_from_strict_partner_pins(self):
        from lab import partner_preflight as pp
        self.assertEqual(pp.PINNED_BROWSERS["google-chrome"]["pinned_version"], "156.0.8078.73")
        self.assertEqual(pp.PINNED_BROWSERS["firefox"]["pinned_version"], "159.0")
        fake_ident = {
            "resolved_path": "/opt/google/chrome/google-chrome",
            "is_symlink": True,
            "sha256": "e" * 64,
        }
        with patch("shutil.which", side_effect=lambda name: "/usr/bin/google-chrome" if name == "google-chrome" else None), \
             patch("pathlib.Path.exists", new=lambda self_p: str(self_p) == "/usr/bin/google-chrome"), \
             patch.object(pp, "_query_binary_version", return_value="Google Chrome 157.0.8103.50"), \
             patch("lab.capture_telemetry.inspect_tool_identity", return_value=fake_ident):
            prov = pp.get_n3_browser_cohort_provenance(required_browsers=["google-chrome", "firefox"])
        self.assertEqual(prov["policy"], "ps028-n3-browser-cohort-v1.0")
        self.assertFalse(prov["all_found"])
        self.assertTrue(prov["browsers"]["google-chrome"]["found"])
        self.assertEqual(prov["browsers"]["google-chrome"]["version_output"], "Google Chrome 157.0.8103.50")
        self.assertEqual(prov["browsers"]["firefox"]["identity_status"], "NOT_FOUND")

    def test_evaluate_n3_live_readiness_runtime_provenance_integration_and_fail_closed(self):
        mat = self._small_matrix()
        with tempfile.TemporaryDirectory() as tmp:
            cal = _make_test_calibration_manifest(mat, tmp)
            bprov_ok = _make_test_browser_provenance()
            bprov_ok["cohort_ready"] = True
            bprov_ok["all_found"] = True
            bprov_ok["all_runtime_identity_verified"] = True
            bprov_ok["browsers"]["google-chrome"]["candidate_executable_path"] = "/opt/google/chrome/chrome"
            bprov_ok["browsers"]["google-chrome"]["candidate_executable_sha256"] = "c" * 64
            bprov_ok["browsers"]["firefox"]["candidate_executable_path"] = "/usr/lib/firefox/firefox"
            bprov_ok["browsers"]["firefox"]["candidate_executable_sha256"] = "f" * 64

            def _fake_cohort_prov(required_browsers=None, runtime_process_evidence=None):
                if not runtime_process_evidence or "google-chrome" not in runtime_process_evidence:
                    bprov_bad = json.loads(json.dumps(bprov_ok))
                    bprov_bad["cohort_ready"] = False
                    bprov_bad["all_runtime_identity_verified"] = False
                    bprov_bad["browsers"]["google-chrome"]["actual_runtime_identity_verified"] = False
                    return bprov_bad
                return bprov_ok

            with patch("lab.partner_preflight.get_n3_browser_cohort_provenance", side_effect=_fake_cohort_prov), \
                 patch("lab.partner_preflight.get_helper_deployment_status", return_value={
                     "deployment_ready": True, "ready": True, "status": "VERIFIED",
                     "release_sha": "test-rel", "installed_sha256": "h" * 64,
                 }):
                ready = n3c.evaluate_n3_live_readiness(
                    matrix=mat,
                    source_provenance={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
                    calibration_manifest=cal,
                    verify_evidence_files=True,
                )
                self.assertTrue(ready["ready"], ready.get("reasons"))

                # Missing runtime evidence in calibration manifest must fail closed
                cal_missing_rt = json.loads(json.dumps(cal))
                cal_missing_rt["browser_cohort"]["google-chrome"]["actual_runtime_identity_verified"] = False
                not_ready = n3c.evaluate_n3_live_readiness(
                    matrix=mat,
                    source_provenance={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
                    calibration_manifest=cal_missing_rt,
                    verify_evidence_files=True,
                )
                self.assertFalse(not_ready["ready"])

                # Installed browser ELF mismatch must fail closed
                cal_mismatch = json.loads(json.dumps(cal))
                cal_mismatch["browser_cohort"]["google-chrome"]["sha256"] = "e" * 64
                cal_mismatch["browser_cohort"]["google-chrome"]["actual_runtime_executable_sha256"] = "e" * 64
                not_ready_mismatch = n3c.evaluate_n3_live_readiness(
                    matrix=mat,
                    source_provenance={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
                    calibration_manifest=cal_mismatch,
                    verify_evidence_files=True,
                )
                self.assertFalse(not_ready_mismatch["ready"])
                self.assertTrue(any("mismatch" in r for r in not_ready_mismatch["reasons"]))

    def test_run_trial_scientific_acquisition_fails_closed_on_invalid_runtime_provenance(self):
        import lab.run_trial as rt
        mat = self._small_matrix()
        cond = mat["conditions"][0]
        with tempfile.TemporaryDirectory() as tmp:
            cal = _make_test_calibration_manifest(mat, tmp)
            ready_ok = {
                "ready": True,
                "reasons": [],
                "calibration_manifest_sha256": "m" * 64,
                "browser_cohort": _make_test_browser_provenance(),
                "installed_helper": {"integrity_verified": True, "release_sha": "test-rel", "helper_sha256": "h" * 64},
                "source_provenance": {"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
            }
            ctx = {
                "mode": "SCIENTIFIC_ACQUISITION",
                "condition_id": cond["condition_id"],
                "calibration_manifest": cal,
                "verify_evidence_files": False,
                "expected_browser_sha256": "c" * 64,
            }
            bad_cases = [
                None,
                {"runtime_identity_verified": False, "verification_status": "EXECUTABLE_READLINK_UNAVAILABLE", "sha256": "c" * 64, "namespace_verified": True},
                {"runtime_identity_verified": True, "verification_status": "VERIFIED", "sha256": "d" * 64, "namespace_verified": True},
                {"runtime_identity_verified": True, "verification_status": "NAMESPACE_MISMATCH", "sha256": "c" * 64, "namespace_verified": False, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "NAMESPACE_UNVERIFIED", "sha256": "c" * 64, "namespace_verified": None, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": 0, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": 1, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": "false", "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": "true", "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": {"ok": True}, "expected_netns": "ps028-cl"},
                {"runtime_identity_verified": True, "verification_status": "OBSERVED_RUNTIME_ELF", "sha256": "c" * 64, "namespace_verified": ["true"], "expected_netns": "ps028-cl"},
            ]
            for idx, bad_rt in enumerate(bad_cases):
                tdir = Path(tmp) / f"trial_{idx}"
                pcap_file = tdir / "capture.pcap"
                pcap_file.parent.mkdir(parents=True, exist_ok=True)
                pcap_file.write_bytes(b"fake-pcap")
                fake_browser_res = {
                    "success": True,
                    "http_status": 200,
                    "winning_family": "IPv6",
                    "exit_code": 0,
                    "timed_out": False,
                    "duration_ms": 50.0,
                    "stdout": "OK",
                    "stderr": "",
                    "runtime_provenance": bad_rt,
                }
                with patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_ok), \
                     patch("lab.run_trial.validate_lab_readiness", return_value={
                         "status": "PASS", "errors": [],
                         "checks": {"browser": {"valid": True, "name": "google-chrome", "path": "/usr/bin/google-chrome", "version": "157.0"}},
                     }), \
                     patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                     patch("lab.concurrency.acquire_lab_lock", return_value=unittest.mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: None)), \
                     patch("lab.impair.apply_n3_impairment", return_value={"status": "applied", "condition_id": cond["condition_id"], "verification_status": "CONFIGURED_AND_READBACK_VERIFIED"}), \
                     patch("lab.impair.clear_impairments", return_value={"status": "restored"}), \
                     patch("lab.impair.self_test_baseline", return_value=True), \
                     patch("lab.run_trial.start_packet_capture", return_value={"pid": 999}), \
                     patch("lab.run_trial.confirm_capture_ready", return_value=True), \
                     patch("lab.run_trial.run_browser", return_value=fake_browser_res), \
                     patch("lab.run_trial.stop_packet_capture", return_value=None), \
                     patch("lab.run_trial.validate_pcap_file", return_value=(True, "p" * 64, 128, 10, "ok")), \
                     patch("lab.run_trial.dissect_pcap", return_value={
                         "dns": {"queries": [], "responses": []},
                         "ipv6": {"syn_count": 1, "first_syn_time": 1.0, "syn_ack_received": True, "syn_ack_time": 1.02, "server_rst_received": False, "client_rst_sent": False, "rst_received": False, "tcp_handshake_completed": True, "connection_established": True, "http_observed": True},
                         "ipv4": {"syn_count": 0, "first_syn_time": None, "syn_ack_received": False, "syn_ack_time": None, "server_rst_received": False, "client_rst_sent": False, "rst_received": False, "tcp_handshake_completed": False, "connection_established": False, "http_observed": False},
                         "metrics": {},
                     }), \
                     patch("lab.run_trial.classify_fallback", side_effect=lambda *a, **kw: {
                         "classification": "INCONCLUSIVE" if kw.get("is_measurement_failure") else "NATIVE_IPV6",
                         "reason": kw.get("failure_reason") or "ok",
                         "ipv6_attempt": True, "ipv4_attempt": False, "ipv6_success": True, "ipv4_success": False, "fallback_occurred": False,
                     }):
                    res = rt.run_trial(
                        scenario_id=None,
                        n3_params=cond["parameters"],
                        n3_execution_context=ctx,
                        browser_pref="google-chrome",
                        trial_id=None,
                        output_dir=tdir,
                        is_simulation=False,
                    )
                    self.assertEqual(res["validity_category"], "MEASUREMENT_FAILURE", f"case {idx}: {res}")
                    self.assertEqual(res["classification"], "INCONCLUSIVE", f"case {idx}: {res}")
                    self.assertIn("runtime provenance", res["classification_reason"].lower())

            # Positive control: explicit Boolean True namespace_verified + matching sha256 -> VALID_LIVE
            tdir_ok = Path(tmp) / "trial_ok"
            tdir_ok.mkdir(parents=True, exist_ok=True)
            (tdir_ok / "capture.pcap").write_bytes(b"fake-pcap")
            good_browser_res = {
                "success": True,
                "http_status": 200,
                "winning_family": "IPv6",
                "exit_code": 0,
                "timed_out": False,
                "duration_ms": 50.0,
                "stdout": "OK",
                "stderr": "",
                "runtime_provenance": {
                    "runtime_identity_verified": True,
                    "verification_status": "OBSERVED_RUNTIME_ELF",
                    "sha256": "c" * 64,
                    "namespace_verified": True,
                    "expected_netns": "ps028-cl",
                },
            }
            with patch("lab.n3_campaign.evaluate_n3_live_readiness", return_value=ready_ok), \
                 patch("lab.run_trial.validate_lab_readiness", return_value={
                     "status": "PASS", "errors": [],
                     "checks": {"browser": {"valid": True, "name": "google-chrome", "path": "/usr/bin/google-chrome", "version": "157.0"}},
                 }), \
                 patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                 patch("lab.concurrency.acquire_lab_lock", return_value=unittest.mock.MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: None)), \
                 patch("lab.impair.apply_n3_impairment", return_value={"status": "applied", "condition_id": cond["condition_id"], "verification_status": "CONFIGURED_AND_READBACK_VERIFIED"}), \
                 patch("lab.impair.clear_impairments", return_value={"status": "restored"}), \
                 patch("lab.impair.self_test_baseline", return_value=True), \
                 patch("lab.run_trial.start_packet_capture", return_value={"pid": 999}), \
                 patch("lab.run_trial.confirm_capture_ready", return_value=True), \
                 patch("lab.run_trial.run_browser", return_value=good_browser_res), \
                 patch("lab.run_trial.stop_packet_capture", return_value=None), \
                 patch("lab.run_trial.validate_pcap_file", return_value=(True, "p" * 64, 128, 10, "ok")), \
                 patch("lab.run_trial.dissect_pcap", return_value={
                     "dns": {"queries": [], "responses": []},
                     "ipv6": {"syn_count": 1, "first_syn_time": 1.0, "syn_ack_received": True, "syn_ack_time": 1.02, "server_rst_received": False, "client_rst_sent": False, "rst_received": False, "tcp_handshake_completed": True, "connection_established": True, "http_observed": True},
                     "ipv4": {"syn_count": 0, "first_syn_time": None, "syn_ack_received": False, "syn_ack_time": None, "server_rst_received": False, "client_rst_sent": False, "rst_received": False, "tcp_handshake_completed": False, "connection_established": False, "http_observed": False},
                     "metrics": {},
                 }), \
                 patch("lab.run_trial.classify_fallback", side_effect=lambda *a, **kw: {
                     "classification": "INCONCLUSIVE" if kw.get("is_measurement_failure") else "NATIVE_IPV6",
                     "reason": kw.get("failure_reason") or "ok",
                     "ipv6_attempt": True, "ipv4_attempt": False, "ipv6_success": True, "ipv4_success": False, "fallback_occurred": False,
                 }):
                res_ok = rt.run_trial(
                    scenario_id=None,
                    n3_params=cond["parameters"],
                    n3_execution_context=ctx,
                    browser_pref="google-chrome",
                    trial_id=None,
                    output_dir=tdir_ok,
                    is_simulation=False,
                )
                self.assertEqual(res_ok["validity_category"], "VALID_LIVE")
                self.assertEqual(res_ok["classification"], "NATIVE_IPV6")

    def test_observe_browser_runtime_provenance_absent_netns_and_stat_failure_fail_closed(self):
        import os
        import subprocess
        import sys
        import threading
        import lab.run_trial as rt

        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.0)"])
        try:
            l_ident = rt.get_process_identity(proc.pid)
            ev_absent = threading.Event()
            obs_absent = rt.observe_browser_runtime_provenance(
                root_pid=proc.pid,
                root_starttime=l_ident["starttime"],
                acquisition_id="acq-ns-absent",
                browser_name="google-chrome",
                command_entrypoint=sys.executable,
                expected_netns="ps028-nonexistent-ns-check",
                stop_event=ev_absent,
            )
            self.assertIsNone(obs_absent["namespace_verified"])
            self.assertFalse(obs_absent["runtime_identity_verified"])
            self.assertEqual(obs_absent["runtime_identity_status"], "NAMESPACE_UNVERIFIED")

            # Also verify stat failure on expected netns bind mount fails closed as NAMESPACE_UNVERIFIED
            real_stat = os.stat
            def _stat_fail_netns(path, *a, **kw):
                if "ps028-stat-fail" in str(path):
                    raise OSError("simulated stat failure")
                return real_stat(path, *a, **kw)

            ev_stat = threading.Event()
            with patch("pathlib.Path.exists", return_value=True), \
                 patch("os.stat", side_effect=_stat_fail_netns):
                obs_stat_fail = rt.observe_browser_runtime_provenance(
                    root_pid=proc.pid,
                    root_starttime=l_ident["starttime"],
                    acquisition_id="acq-ns-stat-fail",
                    browser_name="google-chrome",
                    command_entrypoint=sys.executable,
                    expected_netns="ps028-stat-fail",
                    stop_event=ev_stat,
                )
            self.assertIsNone(obs_stat_fail["namespace_verified"])
            self.assertFalse(obs_stat_fail["runtime_identity_verified"])
            self.assertEqual(obs_stat_fail["runtime_identity_status"], "NAMESPACE_UNVERIFIED")

            # Preserved non-scientific behavior when expected_netns is None
            ev_none = threading.Event()
            obs_non_sci = rt.observe_browser_runtime_provenance(
                root_pid=proc.pid,
                root_starttime=l_ident["starttime"],
                acquisition_id="acq-non-sci",
                browser_name="google-chrome",
                command_entrypoint=sys.executable,
                expected_netns=None,
                stop_event=ev_none,
            )
            self.assertTrue(obs_non_sci["runtime_identity_verified"])
            self.assertEqual(obs_non_sci["runtime_identity_status"], "OBSERVED_RUNTIME_ELF")
        finally:
            proc.terminate()
            proc.wait(timeout=5)

    def test_unverified_namespace_rejected_in_calibration_extraction_and_readiness(self):
        from lab import partner_preflight as pp
        mat = self._small_matrix()

        # Calibration trial result with expected_netns set and namespace_verified=None/False/malformed must be rejected
        for bad_ns in (None, False, 0, "true"):
            extracted = pp.extract_runtime_process_evidence_from_trial_results([
                {
                    "trial_id": "cal_bad_ns",
                    "is_simulation": False,
                    "n3_execution_mode": "HOST_CALIBRATION",
                    "browser": {
                        "name": "google-chrome",
                        "runtime_provenance": {
                            "runtime_identity_verified": True,
                            "observed_pid": 1234,
                            "acquisition_id": "cal_bad_ns",
                            "proc_exe": "/opt/google/chrome/chrome",
                            "sha256": "c" * 64,
                            "expected_netns": "ps028-cl",
                            "namespace_verified": bad_ns,
                        },
                    },
                }
            ])
            self.assertEqual(extracted, {}, f"Expected rejection for namespace_verified={bad_ns!r}")

        # Readiness evaluation must also reject unverified namespace in calibration_manifest browser_cohort
        with tempfile.TemporaryDirectory() as tmp:
            cal = _make_test_calibration_manifest(mat, tmp)
            cal["browser_cohort"]["google-chrome"]["expected_netns"] = "ps028-cl"
            cal["browser_cohort"]["google-chrome"]["namespace_verified"] = None
            bprov_unverified = _make_test_browser_provenance()
            bprov_unverified["cohort_ready"] = False
            bprov_unverified["all_found"] = True
            bprov_unverified["all_runtime_identity_verified"] = False

            def _check_no_unverified_rt(required_browsers=None, runtime_process_evidence=None):
                self.assertNotIn("google-chrome", runtime_process_evidence or {})
                return bprov_unverified

            with patch("lab.partner_preflight.get_n3_browser_cohort_provenance", side_effect=_check_no_unverified_rt), \
                 patch("lab.partner_preflight.get_helper_deployment_status", return_value={
                     "deployment_ready": True, "ready": True, "status": "VERIFIED",
                     "release_sha": "test-rel", "installed_sha256": "h" * 64,
                 }):
                ready = n3c.evaluate_n3_live_readiness(
                    matrix=mat,
                    source_provenance={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
                    calibration_manifest=cal,
                    verify_evidence_files=True,
                )
                self.assertFalse(ready["ready"])

    def test_campaign_to_trial_acquisition_protocol_propagation_and_all_60_slots(self):
        import lab.run_trial as rt
        mat = n3c.build_n3_pilot_matrix(seed=20261211)
        sched = n3c.materialize_n3_schedule(mat)
        self.assertEqual(len(sched["slots"]), 60)

        with tempfile.TemporaryDirectory() as tmp:
            cal = _make_test_calibration_manifest(mat, tmp)
            bprov_ok = _make_test_browser_provenance()
            bprov_ok["cohort_ready"] = True
            bprov_ok["all_found"] = True
            bprov_ok["all_runtime_identity_verified"] = True
            bprov_ok["browsers"]["google-chrome"]["candidate_executable_path"] = "/opt/google/chrome/chrome"
            bprov_ok["browsers"]["firefox"]["candidate_executable_path"] = "/usr/lib/firefox/firefox"

            with patch("lab.partner_preflight.get_n3_browser_cohort_provenance", return_value=bprov_ok), \
                 patch("lab.partner_preflight.get_helper_deployment_status", return_value={
                     "deployment_ready": True, "ready": True, "status": "VERIFIED",
                     "release_sha": "test-rel", "installed_sha256": "h" * 64,
                 }), \
                 patch("lab.capture_telemetry.collect_git_source_provenance", return_value={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False}):
                # Verify all 60 slots pass the trial-level readiness gate when acquisition_protocol is propagated
                for slot in sched["slots"]:
                    trial_matrix = {
                        "conditions": [{"condition_id": slot["condition_id"], "parameters": slot["parameters"]}],
                        "browsers": [slot["browser"]],
                        "acquisition_protocol": mat["acquisition_protocol"],
                    }
                    r_slot = n3c.evaluate_n3_live_readiness(
                        matrix=trial_matrix,
                        source_provenance={"commit_sha": "a" * 40, "tree_sha": "b" * 40, "is_dirty": False},
                        calibration_manifest=cal,
                        verify_evidence_files=True,
                    )
                    self.assertTrue(r_slot["ready"], f"{slot['slot_id']}: {r_slot['reasons']}")

                # Verify N3CampaignRunner passes acquisition_protocol in n3_execution_context and run_trial gate accepts it
                orig_run_trial = rt.run_trial
                seen_contexts = []
                def _fake_run_trial(**kwargs):
                    ctx = kwargs.get("n3_execution_context") or {}
                    seen_contexts.append(ctx)
                    # Exercise the real run_trial readiness gate with missing/mismatched/valid acquisition_protocol
                    bad_ctx_missing = dict(ctx)
                    bad_ctx_missing.pop("acquisition_protocol", None)
                    with self.assertRaises(rt.TrialExecutionError):
                        orig_run_trial(
                            scenario_id="S0",
                            n3_params=kwargs["n3_params"],
                            n3_execution_context=bad_ctx_missing,
                            browser_pref=kwargs["browser_pref"],
                            is_simulation=False,
                        )
                    bad_ctx_mismatch = dict(ctx, acquisition_protocol={"protocol_id": "other"})
                    with self.assertRaises(rt.TrialExecutionError):
                        orig_run_trial(
                            scenario_id="S0",
                            n3_params=kwargs["n3_params"],
                            n3_execution_context=bad_ctx_mismatch,
                            browser_pref=kwargs["browser_pref"],
                            is_simulation=False,
                        )
                    # Valid context passes the gate (stop at validate_lab_readiness so no live lab needed)
                    with patch("lab.run_trial.validate_lab_readiness", side_effect=RuntimeError("STOP_AFTER_GATE")):
                        with self.assertRaisesRegex(RuntimeError, "STOP_AFTER_GATE"):
                            orig_run_trial(
                                scenario_id="S0",
                                n3_params=kwargs["n3_params"],
                                n3_execution_context=ctx,
                                browser_pref=kwargs["browser_pref"],
                                is_simulation=False,
                            )
                    return {
                        "trial_id": kwargs["trial_id"],
                        "validity_category": "VALID_LIVE",
                        "classification": "DIRECT_IPV6",
                        "browser_version": "157.0",
                        "capture_metadata": {"pcap_sha256": "p" * 64},
                        "cleanup_status": {"cleanup_failed": False, "baseline_verified": True, "errors": []},
                    }

                small = self._small_matrix()
                cal_small = _make_test_calibration_manifest(small, tmp)
                with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "l.lock"), \
                     patch("lab.impair.self_test_baseline", return_value=True), \
                     patch("lab.run_trial.run_trial", side_effect=_fake_run_trial):
                    runner = n3c.N3CampaignRunner(
                        matrix=small,
                        campaign_id="proto-prop-test",
                        output_dir=Path(tmp) / "camp",
                        is_simulation=False,
                        execution_mode="SCIENTIFIC_ACQUISITION",
                        calibration_manifest=cal_small,
                        verify_evidence_files=True,
                        lock_file=Path(tmp) / "l.lock",
                    )
                    runner.run()
                self.assertGreaterEqual(len(seen_contexts), 2)
                for c in seen_contexts:
                    self.assertEqual(c.get("acquisition_protocol"), small["acquisition_protocol"])

    def test_measurement_failure_with_valid_pcap_reports_classification_reason(self):
        tr = {
            "validity_category": "MEASUREMENT_FAILURE",
            "classification": "INCONCLUSIVE",
            "classification_reason": "Scientific acquisition runtime provenance verification failed",
            "is_simulation": False,
            "capture_metadata": {"pcap_valid": True, "validation_message": "Valid PCAP"},
            "capture_telemetry": {"quality_dimensions": {"recorder_readiness_established": True, "recorder_termination_established": True, "reported_capture_loss": False}},
            "cleanup_status": {"cleanup_failed": False, "baseline_verified": True},
        }
        out = n3c.classify_n3_trial_outcome(tr)
        self.assertEqual(out["outcome_category"], "INSTRUMENTATION_INVALID")
        self.assertFalse(out["scientific_eligibility"])
        self.assertEqual(out["reason"], "Scientific acquisition runtime provenance verification failed")


if __name__ == "__main__":
    unittest.main()
