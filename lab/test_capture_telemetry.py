#!/usr/bin/env python3
"""
N3.1-A Deterministic & Unprivileged Real-Process Tests for Capture Lifecycle Instrumentation.
Covers Tasks B-K:
  - Clock-domain bracketed anchors & discontinuity detection
  - Truthful drop-counter null semantics (v2) vs v1 compatibility
  - Runtime tool & browser provenance (wrapper vs ELF, cached SHA-256, version failures)
  - Capture telemetry v2.0 exact-cutoff null preservation & quality dimensions
  - Genuine unprivileged process lifecycle (SIGINT, escalation SIGTERM/SIGKILL, raw exit code)
  - Historical S0-S6 simulation compatibility
"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import lab.capture_telemetry as ct
import lab.privileged_helper as priv_helper
import lab.run_trial as run_trial


class TestDropCounterNullSemantics(unittest.TestCase):
    """Task E: Missing/malformed drop statistics remain null, never coerced to 0."""

    def test_explicit_zero_kernel_and_interface_drops(self):
        log_text = (
            "120 packets captured\n"
            "120 packets received by filter\n"
            "0 packets dropped by kernel\n"
            "0 packets dropped by interface\n"
        )
        res = ct.parse_tcpdump_drop_statistics_v2(log_text)
        self.assertTrue(res["log_available"])
        self.assertEqual(res["packets_captured"], 120)
        self.assertEqual(res["packets_received_by_filter"], 120)
        self.assertEqual(res["packets_dropped_by_kernel"], 0)
        self.assertEqual(res["packets_dropped_by_interface"], 0)
        self.assertEqual(res["counter_status"]["packets_dropped_by_kernel"], "EXPLICIT_ZERO")
        self.assertEqual(res["counter_status"]["packets_dropped_by_interface"], "EXPLICIT_ZERO")
        self.assertFalse(res["reported_capture_loss"])
        self.assertTrue(res["loss_accounting_complete"])
        self.assertIn("ZERO_KERNEL_DROPS_DOES_NOT_ESTABLISH_COMPLETE_END_TO_END_CAPTURE", res["notes"])

    def test_missing_interface_drops_remains_null(self):
        log_text = (
            "100 packets captured\n"
            "100 packets received by filter\n"
            "0 packets dropped by kernel\n"
        )
        res = ct.parse_tcpdump_drop_statistics_v2(log_text)
        self.assertIsNone(res["packets_dropped_by_interface"])
        self.assertEqual(res["counter_status"]["packets_dropped_by_interface"], "MISSING_STATISTIC")
        self.assertFalse(res["loss_accounting_complete"])
        self.assertFalse(res["reported_capture_loss"])
        self.assertIn("OMITTED_INTERFACE_DROP_COUNTER_DOES_NOT_IMPLY_LACK_OF_SUPPORT", res["notes"])

    def test_missing_kernel_drops_remains_null_and_indeterminate(self):
        log_text = "100 packets captured\n100 packets received by filter\n"
        res = ct.parse_tcpdump_drop_statistics_v2(log_text)
        self.assertIsNone(res["packets_dropped_by_kernel"])
        self.assertEqual(res["counter_status"]["packets_dropped_by_kernel"], "MISSING_STATISTIC")
        self.assertIsNone(res["reported_capture_loss"])

    def test_nonzero_kernel_and_interface_drops(self):
        log_text = (
            "80 packets captured\n"
            "90 packets received by filter\n"
            "7 packets dropped by kernel\n"
            "3 packets dropped by interface\n"
        )
        res = ct.parse_tcpdump_drop_statistics_v2(log_text)
        self.assertEqual(res["packets_dropped_by_kernel"], 7)
        self.assertEqual(res["packets_dropped_by_interface"], 3)
        self.assertEqual(res["total_packets_dropped"], 10)
        self.assertEqual(res["counter_status"]["packets_dropped_by_kernel"], "EXPLICIT_NONZERO")
        self.assertEqual(res["counter_status"]["packets_dropped_by_interface"], "EXPLICIT_NONZERO")
        self.assertTrue(res["reported_capture_loss"])
        self.assertTrue(res["loss_accounting_complete"])

    def test_malformed_and_unavailable_recorder_output(self):
        res_empty = ct.parse_tcpdump_drop_statistics_v2("")
        self.assertFalse(res_empty["log_available"])
        self.assertIsNone(res_empty["packets_captured"])
        self.assertEqual(res_empty["counter_status"]["packets_captured"], "RECORDER_OUTPUT_UNAVAILABLE")

        res_bad = ct.parse_tcpdump_drop_statistics_v2(
            "abc packets captured\n10 packets received by filter\n0 packets dropped by kernel\n"
        )
        self.assertIsNone(res_bad["packets_captured"])
        self.assertEqual(res_bad["counter_status"]["packets_captured"], "MALFORMED_STATISTIC")
        self.assertIsNone(res_bad["reported_capture_loss"])


class TestClockDomainInstrumentation(unittest.TestCase):
    """Task F: Bracketed anchors, uncertainty bounds, and wall-clock discontinuity detection."""

    def test_bracketed_anchor_and_correlation(self):
        a1 = ct.sample_clock_anchor()
        time.sleep(0.01)
        a2 = ct.sample_clock_anchor()
        self.assertLessEqual(a1["monotonic_before_ns"], a1["monotonic_after_ns"])
        self.assertGreaterEqual(a1["bracket_width_ns"], 0)
        self.assertEqual(a1["precision_note"], "NANOSECOND_REPRESENTATION_NOT_NANOSECOND_ACCURACY")

        corr = ct.evaluate_clock_correlation(a1, a2)
        self.assertEqual(corr["status"], "CORRELATED_WITHIN_TOLERANCE")
        self.assertFalse(corr["wall_clock_discontinuity_detected"])

    def test_wall_clock_discontinuity_detected(self):
        a1 = {
            "monotonic_midpoint_ns": 1_000_000_000,
            "utc_epoch_ns": 1_700_000_000_000_000_000,
            "bracket_width_ns": 1_000,
        }
        a2 = {
            "monotonic_midpoint_ns": 1_100_000_000,  # +100ms monotonic
            "utc_epoch_ns": 1_700_000_002_000_000_000,  # +2000ms UTC jump!
            "bracket_width_ns": 1_000,
        }
        corr = ct.evaluate_clock_correlation(a1, a2)
        self.assertEqual(corr["status"], "DISCONTINUITY_DETECTED")
        self.assertTrue(corr["wall_clock_discontinuity_detected"])


class TestRuntimeProvenance(unittest.TestCase):
    """Task G: Actual tool identity, wrapper-vs-ELF distinction, cache invalidation, failure handling."""

    def test_wrapper_script_vs_elf_and_missing_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrapper = Path(tmp) / "fake_browser.sh"
            wrapper.write_text("#!/bin/sh\necho 'FakeBrowser 1.0'\n", encoding="utf-8")
            wrapper.chmod(0o755)

            info_wrap = ct.inspect_tool_identity(str(wrapper), query_version=True)
            self.assertEqual(info_wrap["binary_kind"], "WRAPPER_SCRIPT")
            self.assertEqual(info_wrap["identity_level"], "WRAPPER_SCRIPT_ONLY")
            self.assertIsNotNone(info_wrap["sha256"])
            self.assertEqual(info_wrap["version_output"], "FakeBrowser 1.0")

            # Modify wrapper -> cached hash must invalidate!
            old_sha = info_wrap["sha256"]
            wrapper.write_text("#!/bin/sh\necho 'FakeBrowser 2.0'\n", encoding="utf-8")
            info_wrap2 = ct.inspect_tool_identity(str(wrapper), query_version=True)
            self.assertNotEqual(old_sha, info_wrap2["sha256"])

        info_missing = ct.inspect_tool_identity("/nonexistent/ps028_missing_tool_xyz")
        self.assertEqual(info_missing["identity_level"], "MISSING_OR_INACCESSIBLE")
        self.assertIsNone(info_missing["sha256"])
        self.assertIsNotNone(info_missing["version_error"])

    def test_elf_binary_python_identity(self):
        info_py = ct.inspect_tool_identity(sys.executable, query_version=True)
        self.assertEqual(info_py["binary_kind"], "ELF_BINARY")
        self.assertEqual(info_py["identity_level"], "ELF_BINARY_VERIFIED")
        self.assertIsNotNone(info_py["sha256"])
        self.assertIn("Python", info_py["version_output"] or "")


class TestCaptureTelemetryContractAndCompat(unittest.TestCase):
    """Tasks B, C, D, H, I: Exact cutoff null preservation & simulation compatibility."""

    def test_exact_cutoff_never_fabricated_and_bounded_interval_documented(self):
        a1 = ct.sample_clock_anchor()
        a2 = ct.sample_clock_anchor()
        tel = ct.build_capture_telemetry_v2(
            recorder_id="ps028-cl:ps028-cl-rt:tcpdump",
            netns="ps028-cl",
            interface="ps028-cl-rt",
            capture_filter="port 53 or port 80",
            is_simulation=False,
            lifecycle_events={
                "capture_init_request": {"monotonic_ns": 100, "utc_ns": 1000, "observation_type": "DIRECT_MEASUREMENT"},
                "capture_stop_request": {"monotonic_ns": 500_000_100, "utc_ns": 500_001_000, "observation_type": "DIRECT_MEASUREMENT"},
            },
            start_anchor=a1,
            end_anchor=a2,
            helper_start_telemetry={"readiness_ack_monotonic_ns": 100_000_100, "readiness_confirmed": True},
            helper_stop_telemetry={
                "stop_request_monotonic_ns": 500_000_100,
                "raw_returncode": None,
                "exit_status_disposition": "RAW_EXIT_STATUS_UNAVAILABLE",
                "termination_confirmed": True,
            },
            drop_stats_v2=ct.parse_tcpdump_drop_statistics_v2(
                "50 packets captured\n50 packets received by filter\n0 packets dropped by kernel\n"
            ),
            artifact_validation={"pcap_valid": True, "packet_count": 50, "pcap_sha256": "abc"},
            runtime_provenance={"tools": {"tcpdump": {"version_output": "tcpdump version 4.99.4"}}},
            timestamp_support={"clock_domain_verified": False},
        )
        self.assertEqual(tel["schema_version"], "ps028-capture-telemetry-v2.0")
        rec = tel["recorders"]["ps028-cl:ps028-cl-rt:tcpdump"]
        self.assertIsNone(rec["exact_cutoff"]["exact_cutoff_monotonic_ns"])
        self.assertIsNone(rec["exact_cutoff"]["exact_cutoff_utc_ns"])
        self.assertFalse(rec["exact_cutoff"]["available"])
        self.assertEqual(rec["bounded_observation"]["observed_readiness_to_stop_request_ms"], 400.0)
        self.assertFalse(rec["bounded_observation"]["continuous_capture_lower_bound_established"])
        self.assertIsNone(rec["exit_status"]["raw_returncode"])
        self.assertEqual(rec["exit_status"]["disposition"], "RAW_EXIT_STATUS_UNAVAILABLE")
        self.assertEqual(
            tel["quality_dimensions"]["lifecycle_observation_completeness"],
            "COMPLETE_LIFECYCLE_WITH_UNKNOWN_LOSS_DIMENSIONS",
        )

    def test_early_recorder_exit_prevents_lower_bound_and_complete_lifecycle(self):
        a1 = ct.sample_clock_anchor()
        a2 = ct.sample_clock_anchor()
        tel = ct.build_capture_telemetry_v2(
            recorder_id="ps028-cl:ps028-cl-rt:tcpdump",
            netns="ps028-cl",
            interface="ps028-cl-rt",
            capture_filter="port 53 or port 80",
            is_simulation=False,
            lifecycle_events={
                "capture_stop_request": {"monotonic_ns": 500_000_100, "utc_ns": 500_001_000, "observation_type": "DIRECT_MEASUREMENT"},
            },
            start_anchor=a1,
            end_anchor=a2,
            helper_start_telemetry={"readiness_ack_monotonic_ns": 100_000_100, "readiness_confirmed": True},
            helper_stop_telemetry={
                "stop_request_monotonic_ns": 500_000_100,
                "process_exit_observed": {"monotonic_ns": 300_000_100, "utc_ns": 300_001_000},
                "raw_returncode": None,
                "exit_status_disposition": "ALREADY_EXITED",
                "termination_confirmed": True,
            },
            drop_stats_v2=ct.parse_tcpdump_drop_statistics_v2(
                "10 packets captured\n10 packets received by filter\n0 packets dropped by kernel\n0 packets dropped by interface\n"
            ),
            artifact_validation={"pcap_valid": True, "packet_count": 10, "pcap_sha256": "abc"},
            runtime_provenance={"tools": {"tcpdump": {"version_output": "tcpdump version 4.99.4"}}},
            timestamp_support={"clock_domain_verified": False},
        )
        rec = tel["recorders"]["ps028-cl:ps028-cl-rt:tcpdump"]
        self.assertFalse(rec["bounded_observation"]["continuous_capture_lower_bound_established"])
        self.assertEqual(
            tel["quality_dimensions"]["lifecycle_observation_completeness"],
            "ABNORMAL_OR_EARLY_RECORDER_EXIT",
        )

    def test_ordinary_forced_and_unavailable_exit_keep_lower_bound_false(self):
        a1 = ct.sample_clock_anchor()
        a2 = ct.sample_clock_anchor()
        for disp, rc, expected_comp in [
            ("EXPECTED_SIGNAL_SHUTDOWN", -signal.SIGINT, "COMPLETE_LIFECYCLE_ZERO_REPORTED_KERNEL_AND_INTERFACE_DROPS"),
            ("FORCED_TERMINATION", -signal.SIGKILL, "ABNORMAL_OR_EARLY_RECORDER_EXIT"),
            ("RAW_EXIT_STATUS_UNAVAILABLE", None, "COMPLETE_LIFECYCLE_ZERO_REPORTED_KERNEL_AND_INTERFACE_DROPS"),
        ]:
            with self.subTest(disposition=disp):
                tel = ct.build_capture_telemetry_v2(
                    recorder_id="ps028-cl:ps028-cl-rt:tcpdump",
                    netns="ps028-cl",
                    interface="ps028-cl-rt",
                    capture_filter="port 53 or port 80",
                    is_simulation=False,
                    lifecycle_events={
                        "capture_stop_request": {"monotonic_ns": 500_000_100, "utc_ns": 500_001_000, "observation_type": "DIRECT_MEASUREMENT"},
                    },
                    start_anchor=a1,
                    end_anchor=a2,
                    helper_start_telemetry={"readiness_ack_monotonic_ns": 100_000_100, "readiness_confirmed": True},
                    helper_stop_telemetry={
                        "stop_request_monotonic_ns": 500_000_100,
                        "process_exit_observed": {"monotonic_ns": 510_000_100, "utc_ns": 510_001_000},
                        "raw_returncode": rc,
                        "exit_status_disposition": disp,
                        "termination_confirmed": True,
                    },
                    drop_stats_v2=ct.parse_tcpdump_drop_statistics_v2(
                        "10 packets captured\n10 packets received by filter\n0 packets dropped by kernel\n0 packets dropped by interface\n"
                    ),
                    artifact_validation={"pcap_valid": True, "packet_count": 10, "pcap_sha256": "abc"},
                    runtime_provenance={"tools": {"tcpdump": {"version_output": "tcpdump version 4.99.4"}}},
                    timestamp_support={"clock_domain_verified": False},
                )
                rec = tel["recorders"]["ps028-cl:ps028-cl-rt:tcpdump"]
                self.assertEqual(rec["bounded_observation"]["observed_readiness_to_stop_request_ms"], 400.0)
                self.assertFalse(rec["bounded_observation"]["continuous_capture_lower_bound_established"])
                self.assertIsNone(rec["exact_cutoff"]["exact_cutoff_monotonic_ns"])
                self.assertEqual(tel["quality_dimensions"]["lifecycle_observation_completeness"], expected_comp)

    def test_tcpdump_j_capability_does_not_verify_selected_clock(self):
        fake_proc = subprocess.CompletedProcess(
            args=["tcpdump", "-J", "-i", "lo"],
            returncode=0,
            stdout="Time stamp types for lo (use option -j to set):\n  host (Host)\n  adapter_unsynced (Adapter unsynced)\n",
            stderr="",
        )
        with patch("subprocess.run", return_value=fake_proc):
            res = ct.inspect_capture_timestamp_support(tcpdump_path="/usr/bin/tcpdump", interface="lo")
        self.assertFalse(res["clock_domain_verified"])
        self.assertEqual(res["verification_status"], "CAPABILITY_LISTED_ACTUAL_SELECTED_CLOCK_UNVERIFIED")
        self.assertIn("host", res["supported_timestamp_types"])

    def test_simulation_trial_emits_capture_telemetry_v2_and_preserves_v1_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "trial_sim"
            res = run_trial.run_trial(
                scenario_id="S0",
                browser_pref="google-chrome",
                trial_id="trial-n31a-sim-test",
                output_dir=out_dir,
                is_simulation=True,
                skip_baseline_check=True,
            )
            self.assertEqual(res["schema_version"], "1.1.0")
            self.assertEqual(res["capture_telemetry_version"], "ps028-capture-telemetry-v2.0")
            self.assertIn("capture_telemetry", res)
            self.assertEqual(
                res["capture_telemetry"]["quality_dimensions"]["lifecycle_observation_completeness"],
                "SIMULATION_SYNTHETIC",
            )


class TestUnprivilegedRealProcessLifecycle(unittest.TestCase):
    """
    Genuine unprivileged process lifecycle tests using controlled local Python child processes
    (does NOT claim tcpdump, namespace, browser, or privileged-helper operational acceptance).
    """

    def _spawn_dummy_recorder(self, ignore_sigint: bool = False, ignore_sigterm: bool = False) -> subprocess.Popen:
        script = (
            "import signal, sys, time\n"
            + ("signal.signal(signal.SIGINT, signal.SIG_IGN)\n" if ignore_sigint else "")
            + ("signal.signal(signal.SIGTERM, signal.SIG_IGN)\n" if ignore_sigterm else "")
            + "sys.stderr.write('listening on lo\\n'); sys.stderr.flush()\n"
            + "while True: time.sleep(0.05)\n"
        )
        return subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def test_real_process_sigint_shutdown_and_raw_returncode(self):
        proc = self._spawn_dummy_recorder()
        try:
            line = proc.stderr.readline()
            self.assertIn("listening on", line)
            tel: dict = {}
            with patch("lab.run_trial.is_safe_capture_process", return_value=True):
                ok = priv_helper.stop_capture_process_pinned(
                    pid=proc.pid,
                    timeout=1.5,
                    telemetry_out=tel,
                )
            self.assertTrue(ok)
            self.assertTrue(tel["termination_confirmed"])
            self.assertEqual(tel["raw_returncode"], -signal.SIGINT)
            self.assertEqual(tel["exit_status_disposition"], "EXPECTED_SIGNAL_SHUTDOWN")
            self.assertEqual([s["signal"] for s in tel["signal_attempts"]], ["SIGINT"])
            self.assertLessEqual(
                tel["stop_request"]["monotonic_ns"],
                tel["process_exit_observed"]["monotonic_ns"],
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_real_process_signal_escalation_to_sigkill(self):
        proc = self._spawn_dummy_recorder(ignore_sigint=True, ignore_sigterm=True)
        try:
            line = proc.stderr.readline()
            self.assertIn("listening on", line)
            tel: dict = {}
            with patch("lab.run_trial.is_safe_capture_process", return_value=True):
                ok = priv_helper.stop_capture_process_pinned(
                    pid=proc.pid,
                    timeout=0.3,
                    telemetry_out=tel,
                )
            self.assertTrue(ok)
            self.assertEqual(tel["raw_returncode"], -signal.SIGKILL)
            self.assertEqual(tel["exit_status_disposition"], "FORCED_TERMINATION")
            self.assertEqual(
                [s["signal"] for s in tel["signal_attempts"]],
                ["SIGINT", "SIGTERM", "SIGKILL"],
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


class TestRunTrialDropPathwayAndInstalledClosure(unittest.TestCase):
    """Task B & Task C: End-to-end run_trial drop accounting & isolated installed-helper closure."""

    def test_run_trial_live_pathway_drop_counter_variants(self):
        cases = [
            ("missing_iface", "10 packets captured\n10 packets received by filter\n0 packets dropped by kernel\n", None, False),
            ("malformed_cap", "bad packets captured\n10 packets received by filter\n0 packets dropped by kernel\n", None, None),
            ("explicit_zero", "10 packets captured\n10 packets received by filter\n0 packets dropped by kernel\n0 packets dropped by interface\n", 0, False),
            ("nonzero_kernel", "8 packets captured\n10 packets received by filter\n2 packets dropped by kernel\n", None, True),
        ]
        for label, log_text, exp_iface_v2, exp_loss_v2 in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                out_dir = Path(tmp) / f"trial_{label}"
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / "tcpdump.log").write_text(log_text, encoding="utf-8")
                (out_dir / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
                fake_preflight = {
                    "status": "PASS",
                    "errors": [],
                    "checks": {"browser": {"valid": True, "name": "google-chrome", "path": "/usr/bin/google-chrome", "version": "156.0"}},
                }
                fake_cap = run_trial.CaptureProcess(
                    pid=999999,
                    pcap_path=out_dir / "capture.pcap",
                    log_file=out_dir / "tcpdump.log",
                    handle={"telemetry": {"readiness_confirmed": True, "readiness_ack_monotonic_ns": 100}},
                )
                fake_dissect = {
                    "dns": {"queries": [], "responses": []},
                    "ipv6": {"syn_count": 1, "first_syn_time": 1.0, "syn_ack_received": True, "syn_ack_time": 1.02, "rst_received": False, "connection_established": True, "http_observed": True},
                    "ipv4": {"syn_count": 0, "first_syn_time": None, "syn_ack_received": False, "syn_ack_time": None, "rst_received": False, "connection_established": False, "http_observed": False},
                    "connection_attempt_delay_ms": None,
                    "connection_setup_time_ms": 25.0,
                    "http_status_code": 200,
                    "http_response_family": "IPv6",
                    "main_http_flow": {"stream_id": "0", "family": "IPv6", "status_code": 200, "correlated": True, "tcp_handshake_completed": True},
                    "tcp_streams": {},
                    "metrics": {},
                    "primary_flow": {},
                    "dns_transactions": [],
                    "https_svcb_queries": [],
                    "dns_metrics": {},
                }
                with patch("lab.concurrency.resolve_lab_lock_file", return_value=Path(tmp) / "test.lock"), \
                     patch("lab.run_trial.validate_lab_readiness", return_value=fake_preflight), \
                     patch("lab.run_trial.get_browser_uid_gid", return_value=(1000, 1000)), \
                     patch("lab.run_trial.get_browser_env", return_value={}), \
                     patch("lab.run_trial.verify_browser_paths_writable"), \
                     patch("lab.impair.apply_scenario"), \
                     patch("lab.impair.clear_impairments"), \
                     patch("lab.impair.self_test_baseline", return_value=True), \
                     patch("lab.run_trial.start_packet_capture", return_value=fake_cap), \
                     patch("lab.run_trial.confirm_capture_ready", return_value=True), \
                     patch("lab.run_trial.run_browser", return_value={"exit_code": 0, "timed_out": False, "stdout": "ok", "stderr": "", "http_status": 200, "success": True, "winning_family": "IPv6", "duration_ms": 10.0}), \
                     patch("lab.run_trial.stop_packet_capture", return_value=True), \
                     patch("lab.run_trial.validate_pcap_file", return_value=(True, "a" * 64, 24, 10, "OK")), \
                     patch("lab.run_trial.dissect_pcap", return_value=fake_dissect):
                    res = run_trial.run_trial(
                        scenario_id="S0",
                        browser_pref="google-chrome",
                        trial_id=f"trial-n31a-{label}",
                        output_dir=out_dir,
                        is_simulation=False,
                        lock_file=Path(tmp) / "test.lock",
                    )
                rec = res["capture_telemetry"]["recorders"]["ps028-cl:ps028-cl-rt:tcpdump"]
                self.assertEqual(rec["drop_statistics"]["packets_dropped_by_interface"], exp_iface_v2)
                self.assertEqual(res["capture_telemetry"]["quality_dimensions"]["reported_capture_loss"], exp_loss_v2)

    def test_isolated_installed_helper_layout_without_capture_telemetry(self):
        """Task C: Verify installed 14-file layout runs python3 -I without lab/capture_telemetry.py."""
        import shutil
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
            self.assertFalse((root / "lab" / "capture_telemetry.py").exists())
            proc_help = subprocess.run(
                [sys.executable, "-I", str(root / "privileged_helper.py"), "--help"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            self.assertEqual(proc_help.returncode, 0, msg=proc_help.stderr)
            proc_imp = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import sys; sys.path.insert(0, '.'); import privileged_helper, lab.run_trial, lab.impair, lab.concurrency, lab.identity; print('CLOSURE_OK')",
                ],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            self.assertEqual(proc_imp.returncode, 0, msg=proc_imp.stderr)
            self.assertIn("CLOSURE_OK", proc_imp.stdout)


if __name__ == "__main__":
    unittest.main()
