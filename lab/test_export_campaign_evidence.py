#!/usr/bin/env python3
"""
Regression test suite for lab/export_campaign_evidence.py.

Verifies:
T01: Attempts Count & Reconciliation (exactly 282 rows: 280 live + 2 cleanup failures)
T02: Attempts Header & Column Schema (Metric Contract §4.1 exact 20 columns)
T03: Cleanup Failures Null Contract (Rule R3/R4 null metric preservation)
T04: Connection Attempts Row Count (exactly 765 target connection attempts)
T05: S5 Flow Dissection (Finding C4-02: exactly 95 streams across 40 S5 PCAPs)
T06: Connection Attempts 5-Tuple Schema & Outcome Enums
T07: Trial Timeline Event Provenance (Amendment A9: HARNESS, PCAP, BROWSER_TELEMETRY)
T08: Determinism & Byte Reproducibility (Amendment A13 byte-identical SHA-256)
T09: Sibling Provenance Sidecars (Amendment A13 <csv>.provenance.json)
T10: Fail-Closed on Corrupt Manifest or Schema (Rule R5)
"""

import csv
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Optional
import unittest
from unittest.mock import patch, MagicMock

import lab.export_campaign_evidence as exp_evidence
from lab.export_campaign_evidence import (
    EventSource,
    export_trial_timeline,
    validate_campaign_timeline,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CAMPAIGN_ROOT = REPO_ROOT / "lab" / "campaigns" / "ps028-a10-live-20261030-01"
DERIVED_DIR = REPO_ROOT / "lab" / "derived" / "phase-c"


class TestExportCampaignEvidence(unittest.TestCase):
    """Test suite for evidence export engine."""

    @classmethod
    def setUpClass(cls):
        """Ensure campaign evidence exports are generated before testing."""
        attempts_csv = DERIVED_DIR / "attempts.csv"
        conn_csv = DERIVED_DIR / "connection_attempts.csv"
        s5_csv = DERIVED_DIR / "s5_flow_dissection.csv"
        timeline_csv = DERIVED_DIR / "trial_timeline.csv"

        if not (attempts_csv.is_file() and conn_csv.is_file() and s5_csv.is_file() and timeline_csv.is_file()):
            cmd = [
                "python3",
                str(REPO_ROOT / "lab" / "export_campaign_evidence.py"),
                "--campaign-dir", str(CAMPAIGN_ROOT),
                "--output-dir", str(DERIVED_DIR),
            ]
            subprocess.run(cmd, check=True, cwd=str(REPO_ROOT))

    # --------------------------------------------------------------------------
    # T01: Attempts Count & Reconciliation (282 rows)
    # --------------------------------------------------------------------------
    def test_export_attempts_row_count_and_reconciliation(self):
        """C2-01: attempts.csv must contain exactly 282 rows (280 live + 2 cleanup failures)."""
        attempts_csv = DERIVED_DIR / "attempts.csv"
        self.assertTrue(attempts_csv.is_file(), f"Missing export: {attempts_csv}")

        with open(attempts_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        self.assertEqual(len(rows), 282, f"Expected exactly 282 rows in attempts.csv, got {len(rows)}")

        valid_live = [r for r in rows if r["validity_category"] == "VALID_LIVE"]
        cleanup_failures = [r for r in rows if r["validity_category"] == "CLEANUP_FAILURE"]

        self.assertEqual(len(valid_live), 280, f"Expected 280 VALID_LIVE rows, got {len(valid_live)}")
        self.assertEqual(len(cleanup_failures), 2, f"Expected 2 CLEANUP_FAILURE rows, got {len(cleanup_failures)}")

    # --------------------------------------------------------------------------
    # T02: Attempts Header & Column Schema
    # --------------------------------------------------------------------------
    def test_export_attempts_header_and_column_schema(self):
        """Metric Contract §4.1: attempts.csv must match the exact 20-column header."""
        expected_header = [
            "attempt_id", "slot_id", "slot_index", "campaign_id", "scenario_id",
            "browser", "repetition", "attempt_number", "trial_id", "status",
            "validity_category", "classification", "http_status", "t_connect_ms",
            "t_setup_total_ms", "syn_to_synack_ms", "cad_ms", "pcap_sha256",
            "start_time", "end_time"
        ]
        attempts_csv = DERIVED_DIR / "attempts.csv"
        with open(attempts_csv, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            header = next(reader)

        self.assertEqual(header, expected_header, "attempts.csv header does not match metric contract §4.1")

    # --------------------------------------------------------------------------
    # T03: Cleanup Failures Null Contract
    # --------------------------------------------------------------------------
    def test_export_attempts_cleanup_failures_null_contract(self):
        """Rule R4: Cleanup failure rows must preserve null metrics without zero-coercion."""
        attempts_csv = DERIVED_DIR / "attempts.csv"
        with open(attempts_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            failures = [r for r in reader if r["validity_category"] == "CLEANUP_FAILURE"]

        expected_failure_trials = {
            "trial-20261029205442-aba6193c",  # Firefox S0 rep01 att1
            "trial-20261029210226-944fcfaa"   # Chrome S6 rep01 att1
        }
        actual_failure_trials = {r["trial_id"] for r in failures}
        self.assertEqual(actual_failure_trials, expected_failure_trials)

        for row in failures:
            self.assertEqual(row["status"], "FAILED")
            self.assertEqual(row["validity_category"], "CLEANUP_FAILURE")
            self.assertEqual(row["http_status"], "")
            self.assertEqual(row["t_connect_ms"], "")
            self.assertEqual(row["t_setup_total_ms"], "")
            self.assertEqual(row["syn_to_synack_ms"], "")
            self.assertEqual(row["cad_ms"], "")
            self.assertEqual(row["pcap_sha256"], "")

    # --------------------------------------------------------------------------
    # T04: Connection Attempts Row Count (765 target connections)
    # --------------------------------------------------------------------------
    def test_export_connection_attempts_row_count(self):
        """Amendment A1: connection_attempts.csv must record exactly 765 target connections."""
        conn_csv = DERIVED_DIR / "connection_attempts.csv"
        self.assertTrue(conn_csv.is_file(), f"Missing export: {conn_csv}")

        with open(conn_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        self.assertEqual(len(rows), 765, f"Expected 765 connection attempts, got {len(rows)}")

    # --------------------------------------------------------------------------
    # T05: S5 Flow Dissection (95 target streams)
    # --------------------------------------------------------------------------
    def test_export_connection_attempts_s5_flow_dissection(self):
        """C4-02: Scenario S5 across 40 PCAPs must dissect to exactly 95 target streams."""
        conn_csv = DERIVED_DIR / "connection_attempts.csv"
        attempts_csv = DERIVED_DIR / "attempts.csv"
        s5_csv = DERIVED_DIR / "s5_flow_dissection.csv"

        self.assertTrue(s5_csv.is_file(), f"Missing export: {s5_csv}")

        with open(attempts_csv, "r", encoding="utf-8") as f:
            s5_trials = {r["trial_id"] for r in csv.DictReader(f) if r["scenario_id"] == "S5"}

        self.assertEqual(len(s5_trials), 40, f"Expected 40 S5 trials, found {len(s5_trials)}")

        with open(conn_csv, "r", encoding="utf-8") as f:
            s5_conn_rows = [r for r in csv.DictReader(f) if r["trial_id"] in s5_trials]

        self.assertEqual(len(s5_conn_rows), 95, f"Expected 95 S5 connection rows, got {len(s5_conn_rows)}")

        primary_rows = [r for r in s5_conn_rows if r["is_primary"] in ("True", "true", "1", "TRUE")]
        self.assertEqual(len(primary_rows), 40, f"Each of 40 S5 trials must have exactly 1 primary flow, got {len(primary_rows)}")

        # Verify s5_flow_dissection.csv breakdown
        with open(s5_csv, "r", encoding="utf-8") as f:
            s5_dissection_rows = list(csv.DictReader(f))

        self.assertEqual(len(s5_dissection_rows), 95, f"Expected 95 rows in s5_flow_dissection.csv, got {len(s5_dissection_rows)}")

        primary_count = sum(1 for r in s5_dissection_rows if r["flow_category"] == "PRIMARY")
        ancillary_count = sum(1 for r in s5_dissection_rows if r["flow_category"] == "ANCILLARY")
        speculative_count = sum(1 for r in s5_dissection_rows if r["flow_category"] == "SPECULATIVE")
        unmatched_count = sum(1 for r in s5_dissection_rows if r["flow_category"] == "UNMATCHED")

        self.assertEqual(primary_count, 40)
        self.assertEqual(ancillary_count, 12)
        self.assertEqual(speculative_count, 6)
        self.assertEqual(unmatched_count, 37)

    # --------------------------------------------------------------------------
    # T06: Connection Attempts Schema & Outcome Enums
    # --------------------------------------------------------------------------
    def test_export_connection_attempts_5tuple_and_stream_id(self):
        """Metric Contract §4.2: Enforce 5-tuple schema and allowed outcome states."""
        expected_header = [
            "trial_id", "pcap_sha256", "tcp_stream", "family", "client_ip",
            "client_port", "server_ip", "server_port", "syn_time", "synack_time",
            "final_ack_time", "rst_time", "offset_from_first_syn_ms", "outcome",
            "is_primary", "retransmitted_syn_count"
        ]
        allowed_outcomes = {
            "ESTABLISHED_PRIMARY", "ESTABLISHED_ANCILLARY", "RESET",
            "NO_SYNACK_TIMEOUT", "ABANDONED", "INDETERMINATE"
        }
        conn_csv = DERIVED_DIR / "connection_attempts.csv"
        with open(conn_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            self.assertEqual(reader.fieldnames, expected_header)
            for i, row in enumerate(reader):
                self.assertIn(row["outcome"], allowed_outcomes, f"Invalid outcome at row {i}: {row['outcome']}")
                self.assertIn(row["family"], ("IPv4", "IPv6"))
                self.assertTrue(row["tcp_stream"].isdigit(), f"tcp_stream must be integer at row {i}")

    # --------------------------------------------------------------------------
    # T07: Trial Timeline Event Provenance
    # --------------------------------------------------------------------------
    def test_export_trial_timeline_event_provenance(self):
        """
        Amendment A9 & Rule R5: trial_timeline.csv full campaign validation across all rows.
        Replaces 500-row spot check with complete campaign validation:
        1. All 280 authoritative valid trial IDs represented.
        2. No valid trial is missing from the timeline.
        3. Every valid trial has HARNESS, PCAP and BROWSER_TELEMETRY events.
        4. Every timeline row has a valid event source enum.
        5. Every timeline row has a valid numeric timestamp.
        6. No event has an invalid or unknown trial ID.
        7. Event indexes are deterministic and chronological within each trial.
        8. The valid-trial and exclusion event counts reconcile with the total.
        """
        timeline_csv = DERIVED_DIR / "trial_timeline.csv"
        self.assertTrue(timeline_csv.is_file(), f"Missing export: {timeline_csv}")

        expected_header = [
            "trial_id", "event_index", "event_timestamp_epoch", "event_source",
            "event_type", "address_family", "tcp_stream", "frame_number",
            "details", "pcap_sha256", "source_path"
        ]
        allowed_sources = {"HARNESS", "PCAP", "BROWSER_TELEMETRY"}
        with open(timeline_csv, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            self.assertEqual(reader.fieldnames, expected_header)
            rows = list(reader)

        manifest_file = CAMPAIGN_ROOT / "campaign_manifest.json"
        with open(manifest_file, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        # 1 & 2. Authoritative valid live trials from manifest
        valid_trial_ids = set()
        exclusion_trial_ids = set()
        all_manifest_trial_ids = set()

        for slot in manifest.get("matrix_slots", []):
            for att in slot.get("attempts", []):
                tid = att["trial_id"]
                all_manifest_trial_ids.add(tid)
                st = att.get("status")
                val = att.get("validity")
                if st == "COMPLETED" and val == "VALID_LIVE":
                    valid_trial_ids.add(tid)
                elif val == "CLEANUP_FAILURE":
                    exclusion_trial_ids.add(tid)

        self.assertEqual(len(valid_trial_ids), 280, f"Expected 280 valid trial IDs, got {len(valid_trial_ids)}")
        self.assertEqual(len(exclusion_trial_ids), 2, f"Expected 2 exclusion trial IDs, got {len(exclusion_trial_ids)}")

        # Group timeline rows by trial
        rows_by_trial: dict = {}
        for idx, row in enumerate(rows):
            tid = row["trial_id"]
            # 6. No event has an invalid or unknown trial ID
            self.assertIn(tid, all_manifest_trial_ids, f"Row {idx} has unknown trial_id {tid}")
            rows_by_trial.setdefault(tid, []).append(row)

            # 4. Valid event source
            self.assertIn(row["event_source"], allowed_sources, f"Invalid event_source at row {idx}: {row['event_source']}")

            # 5. Valid numeric timestamp
            try:
                ts = float(row["event_timestamp_epoch"])
                self.assertTrue(math.isfinite(ts), f"Non-finite timestamp at row {idx}")
            except (ValueError, TypeError):
                self.fail(f"Invalid timestamp at row {idx}: {row['event_timestamp_epoch']}")

            # Event type must be non-empty
            self.assertTrue(bool(row["event_type"].strip()), f"Empty event_type at row {idx}")

            # PCAP events must have valid sha256
            if row["event_source"] == "PCAP":
                self.assertTrue(bool(re.fullmatch(r"[0-9a-fA-F]{64}", row["pcap_sha256"])), f"Invalid pcap_sha256 at row {idx}")

        # 1. All 280 authoritative valid trial IDs are represented
        # 2. No valid trial is missing from the timeline
        self.assertEqual(set(rows_by_trial.keys()) & valid_trial_ids, valid_trial_ids)
        self.assertEqual(len(rows_by_trial), 282)

        # 3. Every valid trial has HARNESS, PCAP, and BROWSER_TELEMETRY events
        for tid in valid_trial_ids:
            trial_sources = {r["event_source"] for r in rows_by_trial[tid]}
            self.assertEqual(
                trial_sources,
                allowed_sources,
                f"Valid trial {tid} missing mandatory event sources: {allowed_sources - trial_sources}",
            )

        # 7. Event indexes are deterministic and chronological within each trial
        for tid, t_rows in rows_by_trial.items():
            prev_ts = -1.0
            for seq, r in enumerate(t_rows, start=1):
                self.assertEqual(int(r["event_index"]), seq, f"Trial {tid} non-consecutive event_index at {seq}")
                cur_ts = float(r["event_timestamp_epoch"])
                self.assertGreaterEqual(cur_ts, prev_ts, f"Trial {tid} chronology inversion at index {seq}")
                prev_ts = cur_ts

        # 8. Valid-trial and exclusion event counts reconcile with total
        valid_trial_events = sum(len(rows_by_trial[tid]) for tid in valid_trial_ids)
        exclusion_events = sum(len(rows_by_trial[tid]) for tid in exclusion_trial_ids)
        self.assertEqual(valid_trial_events, 28326, f"Valid trial events {valid_trial_events} != 28326")
        self.assertEqual(exclusion_events, 4, f"Exclusion events {exclusion_events} != 4")
        self.assertEqual(len(rows), 28330, f"Total timeline rows {len(rows)} != 28330")
        self.assertEqual(valid_trial_events + exclusion_events, len(rows))

    def _create_synthetic_trial(
        self,
        tmp_path: Path,
        browser: str = "google-chrome",
        status: str = "COMPLETED",
        validity: str = "VALID_LIVE",
        include_result: bool = True,
        result_content: Optional[str] = None,
        include_pcap: bool = True,
        include_telemetry: bool = True,
        include_failed_record: bool = True,
    ):
        """Helper to create minimal synthetic trial fixture without mutating historical data."""
        campaign_dir = tmp_path / "campaign"
        trials_dir = campaign_dir / "trials"
        trial_id = "trial-synth-001"
        tdir = trials_dir / trial_id
        tdir.mkdir(parents=True, exist_ok=True)

        manifest = {
            "schema_version": "1.0.0",
            "campaign_id": "ps028-synth-test",
            "matrix_slots": [
                {
                    "slot_id": "slot-001",
                    "slot_index": 1,
                    "scenario_id": "S0",
                    "browser": browser,
                    "repetition": 1,
                    "status": status,
                    "attempts": [
                        {
                            "attempt_number": 1,
                            "trial_id": trial_id,
                            "status": status,
                            "validity": validity,
                        }
                    ],
                }
            ],
        }
        manifest_file = campaign_dir / "campaign_manifest.json"
        manifest_file.write_text(json.dumps(manifest), encoding="utf-8")

        if validity == "VALID_LIVE":
            if include_result:
                rfile = tdir / "result.json"
                if result_content is not None:
                    rfile.write_text(result_content, encoding="utf-8")
                else:
                    rdata = {
                        "schema_version": "1.0.0",
                        "trial_id": trial_id,
                        "browser": {"name": browser},
                        "timestamps": {
                            "start_time": "2026-10-29T20:54:25.657889+00:00",
                            "scenario_applied_time": "2026-10-29T20:54:30.654577+00:00",
                            "capture_start_time": "2026-10-29T20:54:30.654591+00:00",
                            "browser_start_time": "2026-10-29T20:54:30.915968+00:00",
                            "browser_end_time": "2026-10-29T20:54:32.346343+00:00",
                            "capture_stop_time": "2026-10-29T20:54:33.222140+00:00",
                            "baseline_restored_time": "2026-10-29T20:54:33.398354+00:00",
                            "end_time": "2026-10-29T20:54:37.871666+00:00",
                        },
                    }
                    rfile.write_text(json.dumps(rdata), encoding="utf-8")

            if include_pcap:
                (tdir / "capture.pcap").write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16)

            if include_telemetry:
                if browser == "google-chrome":
                    netlog = {
                        "constants": {"timeTickOffset": 1793307270000, "logEventTypes": {"URL_REQUEST_START_JOB": 1}},
                        "events": [{"type": 1, "time": 100, "phase": 1}],
                    }
                    (tdir / "netlog.json").write_text(json.dumps(netlog), encoding="utf-8")
                elif browser == "firefox":
                    log_text = "2026-10-29 20:59:30.209532 UTC - nsHttpHandler::Init\n"
                    (tdir / "browser_telemetry.log").write_text(log_text, encoding="utf-8")
        elif validity == "CLEANUP_FAILURE":
            if include_failed_record:
                failed_data = {
                    "attempt_number": 1,
                    "trial_id": trial_id,
                    "status": "FAILED",
                    "validity": "CLEANUP_FAILURE",
                    "timestamps": {
                        "start_time": "2026-10-29T20:54:42.092344+00:00",
                        "end_time": "2026-10-29T20:54:46.246842+00:00",
                    },
                }
                (tdir / "failed_attempt_record.json").write_text(json.dumps(failed_data), encoding="utf-8")

        return campaign_dir, trial_id, tdir, manifest_file

    def test_timeline_fail_closed_missing_result_json(self):
        """Requirement 9: Missing valid trial result.json causes explicit failure."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(tmp, include_result=False)
            dissections_cache = {tid: {"dns_transactions": [{"query_time": 1793307271.0, "query_frame": 1, "qname": "test.he.test", "qtype": "A", "transport": "UDP"}], "tcp_streams": {}}}
            with self.assertRaises(FileNotFoundError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out", dissections_cache=dissections_cache)
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("result.json", str(ctx.exception))

    def test_timeline_fail_closed_missing_capture_pcap(self):
        """Requirement 10: Missing valid trial capture.pcap causes explicit failure."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(tmp, include_pcap=False)
            with self.assertRaises(FileNotFoundError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out")
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("capture.pcap", str(ctx.exception))

    def test_timeline_fail_closed_missing_cleanup_failure_record(self):
        """Requirement 11: Missing required cleanup-failure record causes explicit failure."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(
                tmp, status="FAILED", validity="CLEANUP_FAILURE", include_failed_record=False
            )
            with self.assertRaises(FileNotFoundError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out")
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("failed_attempt_record.json", str(ctx.exception))

    def test_timeline_fail_closed_invalid_result_json(self):
        """Requirement 12: Invalid JSON in a mandatory result file causes explicit failure."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(
                tmp, include_result=True, result_content="{bad_json_not_closed"
            )
            with self.assertRaises(ValueError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out")
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("result.json", str(ctx.exception))

    def test_timeline_fail_closed_missing_browser_telemetry(self):
        """Requirement 13: Missing browser telemetry input causes explicit failure rather than silent omission."""
        # Case A: Chrome missing netlog.json
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(
                tmp, browser="google-chrome", include_telemetry=False
            )
            dissections_cache = {tid: {"dns_transactions": [{"query_time": 1793307271.0, "query_frame": 1, "qname": "test.he.test", "qtype": "A", "transport": "UDP"}], "tcp_streams": {}}}
            with self.assertRaises(FileNotFoundError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out", dissections_cache=dissections_cache)
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("netlog.json", str(ctx.exception))

        # Case B: Firefox missing browser_telemetry.log
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(
                tmp, browser="firefox", include_telemetry=False
            )
            dissections_cache = {tid: {"dns_transactions": [{"query_time": 1793307271.0, "query_frame": 1, "qname": "test.he.test", "qtype": "A", "transport": "UDP"}], "tcp_streams": {}}}
            with self.assertRaises(FileNotFoundError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out", dissections_cache=dissections_cache)
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("browser_telemetry.log", str(ctx.exception))

    def test_timeline_fail_closed_missing_event_source_coverage(self):
        """Requirement 3 & fail-closed: Missing any required source raises explicit error."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cdir, tid, tdir, _ = self._create_synthetic_trial(tmp, browser="google-chrome", include_telemetry=True)
            # Make netlog.json valid JSON but empty events list -> no BROWSER_TELEMETRY events generated
            (tdir / "netlog.json").write_text('{"constants": {}, "events": []}', encoding="utf-8")
            dissections_cache = {tid: {"dns_transactions": [{"query_time": 1793307271.0, "query_frame": 1, "qname": "test.he.test", "qtype": "A", "transport": "UDP"}], "tcp_streams": {}}}
            with self.assertRaises(ValueError) as ctx:
                export_trial_timeline(campaign_dir=cdir, output_dir=tmp / "out", dissections_cache=dissections_cache)
            self.assertIn(tid, str(ctx.exception))
            self.assertIn("BROWSER_TELEMETRY", str(ctx.exception))

    # --------------------------------------------------------------------------
    # T08: Determinism & Byte Reproducibility
    # --------------------------------------------------------------------------
    def test_export_determinism_and_byte_reproducibility(self):
        """Amendment A13: Consecutive exports must yield byte-identical outputs."""
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1 = Path(tmp1)
            out2 = Path(tmp2)

            cmd1 = [
                "python3", "lab/export_campaign_evidence.py",
                "--output-dir", str(out1),
                "--campaign-dir", str(CAMPAIGN_ROOT),
                "--target", "attempts",
            ]
            cmd2 = [
                "python3", "lab/export_campaign_evidence.py",
                "--output-dir", str(out2),
                "--campaign-dir", str(CAMPAIGN_ROOT),
                "--target", "attempts",
            ]

            subprocess.run(cmd1, check=True, cwd=str(REPO_ROOT))
            subprocess.run(cmd2, check=True, cwd=str(REPO_ROOT))

            f1 = out1 / "attempts.csv"
            f2 = out2 / "attempts.csv"
            self.assertTrue(f1.is_file() and f2.is_file())
            d1 = hashlib.sha256(f1.read_bytes()).hexdigest()
            d2 = hashlib.sha256(f2.read_bytes()).hexdigest()
            self.assertEqual(d1, d2, f"Byte reproducibility failure on attempts.csv: {d1} != {d2}")

            # Also verify provenance file is byte-identical
            p1 = out1 / "attempts.csv.provenance.json"
            p2 = out2 / "attempts.csv.provenance.json"
            self.assertTrue(p1.is_file() and p2.is_file())
            pd1 = hashlib.sha256(p1.read_bytes()).hexdigest()
            pd2 = hashlib.sha256(p2.read_bytes()).hexdigest()
            self.assertEqual(pd1, pd2, f"Byte reproducibility failure on provenance sidecar: {pd1} != {pd2}")

    # --------------------------------------------------------------------------
    # T09: Sibling Provenance Sidecars
    # --------------------------------------------------------------------------
    def test_export_sibling_provenance_sidecars(self):
        """Amendment A13: Every CSV must have a valid *.provenance.json sibling sidecar."""
        required_provenance_keys = {
            "target_file", "sha256", "row_count", "generated_by_command",
            "git_commit", "python_version", "tshark_version", "platform", "dissector_flags"
        }
        for csv_name in ["attempts.csv", "connection_attempts.csv", "s5_flow_dissection.csv", "trial_timeline.csv"]:
            csv_path = DERIVED_DIR / csv_name
            prov_path = DERIVED_DIR / f"{csv_name}.provenance.json"
            self.assertTrue(prov_path.is_file(), f"Missing provenance sidecar: {prov_path}")

            with open(prov_path, "r", encoding="utf-8") as f:
                prov = json.load(f)

            for key in required_provenance_keys:
                self.assertIn(key, prov, f"Missing key '{key}' in {prov_path}")

            actual_sha256 = hashlib.sha256(csv_path.read_bytes()).hexdigest()
            self.assertEqual(prov["sha256"], actual_sha256, f"Checksum mismatch in {prov_path}")

    # --------------------------------------------------------------------------
    # T10: Fail-Closed on Corrupt Manifest or Schema
    # --------------------------------------------------------------------------
    def test_export_fail_closed_on_corrupt_manifest(self):
        """Rule R5: Exporter must fail closed on unknown schema or corrupted manifest."""
        with tempfile.TemporaryDirectory() as tmp_in, tempfile.TemporaryDirectory() as tmp_out:
            bad_manifest = Path(tmp_in) / "campaign_manifest.json"
            bad_manifest.write_text('{"schema_version": "99.9.9", "matrix_slots": []}', encoding="utf-8")

            cmd = [
                "python3", "lab/export_campaign_evidence.py",
                "--manifest", str(bad_manifest),
                "--output-dir", str(tmp_out)
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
            self.assertNotEqual(proc.returncode, 0, "Exporter must fail closed on unknown schema version")


class TestExportCampaignEvidenceProvenanceHardenings(unittest.TestCase):
    """
    Provenance & Security Regression Suite:
    Eliminates hardcoded stale fallbacks, detects dirty repos, fails closed on tool failure.
    """

    def test_git_info_live(self):
        """TC-PROV-01: Live get_git_info returns valid commit, branch, and status."""
        info = exp_evidence.get_git_info()
        self.assertIn("git_commit", info)
        self.assertIn("git_branch", info)
        self.assertIn("git_dirty", info)
        self.assertIn("git_status", info)
        self.assertNotEqual(info["git_commit"], "7c6ab23c2a378bbc8556fcc15f5911f626502576")
        self.assertNotEqual(info["git_branch"], "regional/ps028-phase-cd")
        self.assertIsInstance(info["git_dirty"], bool)
        self.assertEqual(info["git_status"], "VERIFIED")

    @patch("subprocess.run")
    def test_git_info_failure_fails_closed(self, mock_run):
        """TC-PROV-02: Failure in git commands returns UNKNOWN, UNAVAILABLE, and git_dirty=True."""
        mock_run.side_effect = OSError("git not found")
        info = exp_evidence.get_git_info()
        self.assertEqual(info["git_commit"], "UNKNOWN")
        self.assertEqual(info["git_branch"], "UNKNOWN")
        self.assertTrue(info["git_dirty"], "git_dirty must fail closed to True when git status cannot be determined")
        self.assertEqual(info["git_status"], "UNAVAILABLE")

    @patch("subprocess.run")
    def test_git_info_dirty_flag_detection(self, mock_run):
        """TC-PROV-03: Dirty working tree is accurately detected and diff digests computed."""
        def fake_run(cmd, *args, **kwargs):
            if cmd == ["git", "rev-parse", "HEAD"]:
                return MagicMock(returncode=0, stdout="a" * 40)
            elif cmd == ["git", "rev-parse", "--abbrev-ref", "HEAD"]:
                return MagicMock(returncode=0, stdout="feat/test\n")
            elif cmd == ["git", "status", "--porcelain"]:
                return MagicMock(returncode=0, stdout=" M lab/test.py\n")
            elif cmd == ["git", "diff", "--staged"]:
                return MagicMock(returncode=0, stdout=b"staged diff bytes")
            elif cmd == ["git", "diff"]:
                return MagicMock(returncode=0, stdout=b"unstaged diff bytes")
            return MagicMock(returncode=1, stdout="")

        mock_run.side_effect = fake_run
        info = exp_evidence.get_git_info()
        self.assertEqual(info["git_commit"], "a" * 40)
        self.assertEqual(info["git_branch"], "feat/test")
        self.assertTrue(info["git_dirty"])
        self.assertEqual(info["git_status"], "VERIFIED")
        self.assertIsNotNone(info["staged_diff_sha256"])
        self.assertIsNotNone(info["unstaged_diff_sha256"])
        self.assertIsNotNone(info["composite_source_digest"])

    def test_tshark_version_live(self):
        """TC-PROV-04: Live get_tshark_version returns a valid version or UNAVAILABLE."""
        ver = exp_evidence.get_tshark_version()
        self.assertIsInstance(ver, str)
        self.assertTrue(ver == "UNAVAILABLE" or len(ver) > 0)

    @patch("subprocess.run")
    def test_tshark_version_failure_returns_unavailable(self, mock_run):
        """TC-PROV-05: Failed tshark execution returns UNAVAILABLE, never hardcoded 4.2.2."""
        mock_run.side_effect = OSError("tshark missing")
        ver = exp_evidence.get_tshark_version()
        self.assertEqual(ver, "UNAVAILABLE")

    def test_tcpdump_version_live(self):
        """TC-PROV-06: Live get_tcpdump_version dynamically parses version from tcpdump --version."""
        ver = exp_evidence.get_tcpdump_version()
        self.assertIsInstance(ver, str)
        self.assertTrue(ver == "UNAVAILABLE" or len(ver) > 0)

    @patch("subprocess.run")
    def test_tcpdump_version_failure_returns_unavailable(self, mock_run):
        """TC-PROV-07: Failed tcpdump execution returns UNAVAILABLE, never hardcoded 4.99.4."""
        mock_run.side_effect = OSError("tcpdump missing")
        ver = exp_evidence.get_tcpdump_version()
        self.assertEqual(ver, "UNAVAILABLE")

    @patch("lab.export_campaign_evidence.get_git_info")
    def test_write_provenance_sidecar_clean_verified(self, mock_git):
        """TC-PROV-08: Sidecar for clean repo contains all fields and verifies status."""
        mock_git.return_value = {
            "git_commit": "a" * 40,
            "git_branch": "fix/clean-branch",
            "git_dirty": False,
            "git_status": "VERIFIED",
            "staged_diff_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "unstaged_diff_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "composite_source_digest": "b" * 64,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "test_attempts.csv"
            csv_path.write_text("col1,col2\nval1,val2\n", encoding="utf-8")
            manifest_path = Path(tmpdir) / "campaign_manifest.json"
            manifest_path.write_text("{}", encoding="utf-8")

            prov_path = exp_evidence.write_provenance_sidecar(
                target_csv=csv_path,
                row_count=1,
                manifest_path=manifest_path,
            )
            self.assertTrue(prov_path.is_file())
            data = json.loads(prov_path.read_text(encoding="utf-8"))

            for req in ["target_file", "sha256", "row_count", "git_commit", "git_branch",
                        "git_dirty", "git_status", "provenance_status", "source_fingerprint",
                        "tshark_version", "tcpdump_version", "python_version", "platform"]:
                self.assertIn(req, data)

            self.assertEqual(data["git_status"], "VERIFIED")
            self.assertFalse(data["git_dirty"])
            self.assertEqual(data["provenance_status"], "VERIFIED")

    @patch("lab.export_campaign_evidence.get_git_info")
    def test_write_provenance_sidecar_dirty_incomplete(self, mock_git):
        """TC-PROV-09: Sidecar for dirty repo is marked INCOMPLETE per completeness contract."""
        mock_git.return_value = {
            "git_commit": "a" * 40,
            "git_branch": "fix/dirty-branch",
            "git_dirty": True,
            "git_status": "VERIFIED",
            "staged_diff_sha256": "c" * 64,
            "unstaged_diff_sha256": "d" * 64,
            "composite_source_digest": "e" * 64,
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "test_attempts.csv"
            csv_path.write_text("col1,col2\nval1,val2\n", encoding="utf-8")
            manifest_path = Path(tmpdir) / "campaign_manifest.json"
            manifest_path.write_text("{}", encoding="utf-8")

            prov_path = exp_evidence.write_provenance_sidecar(
                target_csv=csv_path,
                row_count=1,
                manifest_path=manifest_path,
            )
            data = json.loads(prov_path.read_text(encoding="utf-8"))
            self.assertTrue(data["git_dirty"])
            self.assertEqual(data["provenance_status"], "INCOMPLETE")

    @patch("lab.export_campaign_evidence.get_tshark_version")
    def test_write_provenance_sidecar_incomplete_on_tool_failure(self, mock_tshark):
        """TC-PROV-10: Sidecar status is INCOMPLETE if tshark is UNAVAILABLE."""
        mock_tshark.return_value = "UNAVAILABLE"
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "test_attempts.csv"
            csv_path.write_text("col1,col2\nval1,val2\n", encoding="utf-8")
            manifest_path = Path(tmpdir) / "campaign_manifest.json"
            manifest_path.write_text("{}", encoding="utf-8")

            prov_path = exp_evidence.write_provenance_sidecar(
                target_csv=csv_path,
                row_count=1,
                manifest_path=manifest_path,
            )
            data = json.loads(prov_path.read_text(encoding="utf-8"))
            self.assertEqual(data["provenance_status"], "INCOMPLETE")

    def test_no_hardcoded_stale_strings(self):
        """TC-PROV-11: Ensures stale commit SHA and branch do not exist in source code."""
        source_text = Path(exp_evidence.__file__).read_text(encoding="utf-8")
        self.assertNotIn("7c6ab23c2a378bbc8556fcc15f5911f626502576", source_text)
        self.assertNotIn("regional/ps028-phase-cd", source_text)

    @patch("subprocess.run")
    def test_git_info_detached_head(self, mock_run):
        """TC-PROV-12: Detached HEAD reports branch as 'HEAD' accurately without error."""
        def fake_run(cmd, *args, **kwargs):
            if cmd == ["git", "rev-parse", "HEAD"]:
                return MagicMock(returncode=0, stdout="c" * 40)
            elif cmd == ["git", "rev-parse", "--abbrev-ref", "HEAD"]:
                return MagicMock(returncode=0, stdout="HEAD\n")
            elif cmd == ["git", "status", "--porcelain"]:
                return MagicMock(returncode=0, stdout="")
            elif cmd == ["git", "diff", "--staged"]:
                return MagicMock(returncode=0, stdout=b"")
            elif cmd == ["git", "diff"]:
                return MagicMock(returncode=0, stdout=b"")
            return MagicMock(returncode=1, stdout="")

        mock_run.side_effect = fake_run
        info = exp_evidence.get_git_info()
        self.assertEqual(info["git_commit"], "c" * 40)
        self.assertEqual(info["git_branch"], "HEAD")
        self.assertFalse(info["git_dirty"])
        self.assertEqual(info["git_status"], "VERIFIED")

    @patch("subprocess.run")
    def test_git_info_untracked_files_digest(self, mock_run):
        """TC-PROV-13: Untracked files contribute to composite source digest."""
        def fake_run(cmd, *args, **kwargs):
            if cmd == ["git", "rev-parse", "HEAD"]:
                return MagicMock(returncode=0, stdout="d" * 40)
            elif cmd == ["git", "rev-parse", "--abbrev-ref", "HEAD"]:
                return MagicMock(returncode=0, stdout="fix/untracked\n")
            elif cmd == ["git", "status", "--porcelain"]:
                return MagicMock(returncode=0, stdout="?? new_script.py\n")
            elif cmd == ["git", "diff", "--staged"]:
                return MagicMock(returncode=0, stdout=b"")
            elif cmd == ["git", "diff"]:
                return MagicMock(returncode=0, stdout=b"")
            return MagicMock(returncode=1, stdout="")

        mock_run.side_effect = fake_run
        info = exp_evidence.get_git_info()
        self.assertTrue(info["git_dirty"])
        self.assertIsNotNone(info["untracked_diff_sha256"])
        self.assertIsNotNone(info["composite_source_digest"])

    @patch("subprocess.run")
    def test_tool_version_parsing_unexpected_output(self, mock_run):
        """TC-PROV-14: Malformed or unexpected tool output fails closed to UNAVAILABLE."""
        mock_run.return_value = MagicMock(returncode=0, stdout="Unexpected tool banner without version number\n", stderr="")
        self.assertEqual(exp_evidence.get_tshark_version(), "UNAVAILABLE")
        self.assertEqual(exp_evidence.get_tcpdump_version(), "UNAVAILABLE")

def _make_280_slot_manifest(campaign_dir: Path, failed_tid: Optional[str] = None, failed_slot_idx: int = 1):
    slots = []
    trials_dir = campaign_dir / "trials"
    trials_dir.mkdir(parents=True, exist_ok=True)
    idx = 1
    for rep in range(1, 21):
        for sc in ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]:
            for br in ["google-chrome", "firefox"]:
                slot_id = f"slot-{idx:04d}-{sc}-{br}-rep{rep:02d}"
                tid = f"trial-synth-{idx:04d}-01"
                tdir = trials_dir / tid
                tdir.mkdir(parents=True, exist_ok=True)
                pcap_file = tdir / "capture.pcap"
                pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 16)
                res_file = tdir / "result.json"
                res_data = {
                    "schema_version": "1.1.0",
                    "trial_id": tid,
                    "scenario_id": sc,
                    "browser": br,
                    "execution_mode": "LIVE",
                    "is_simulation": False,
                    "timestamps": {"start_time": "2026-11-18T00:00:00Z", "end_time": "2026-11-18T00:00:01Z"},
                    "network_observations": {"classification": "DIRECT_IPV6"},
                    "cleanup_status": {"scenario_restored": True, "baseline_verified": True, "errors": []}
                }
                res_file.write_text(json.dumps(res_data), encoding="utf-8")

                if failed_tid and idx == failed_slot_idx:
                    att = {
                        "attempt_number": 1,
                        "trial_id": failed_tid,
                        "status": "FAILED",
                        "validity": "CLEANUP_FAILURE",
                        "execution_mode": "LIVE",
                        "is_simulation": False
                    }
                else:
                    att = {
                        "attempt_number": 1,
                        "trial_id": tid,
                        "status": "COMPLETED",
                        "validity": "VALID_LIVE",
                        "execution_mode": "LIVE",
                        "is_simulation": False
                    }
                slots.append({
                    "slot_id": slot_id,
                    "slot_index": idx,
                    "scenario_id": sc,
                    "browser": br,
                    "repetition": rep,
                    "status": "COMPLETED",
                    "current_trial_id": tid,
                    "attempts": [att]
                })
                idx += 1

    manifest = {
        "schema_version": "1.1.0",
        "campaign_id": "ps028-synth-clean-01",
        "status": "COMPLETED",
        "execution_mode": "LIVE",
        "is_simulation": False,
        "matrix_slots": slots
    }
    (campaign_dir / "campaign_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


class TestExportCampaignEvidenceFailureAndCleanProvenance(unittest.TestCase):
    """Verifies provenance sidecar integrity, external paths, and failure record validations."""

    @patch("lab.export_campaign_evidence.get_git_info")
    def test_export_clean_external_directories_preserves_verified_provenance(self, mock_git_info):
        """Blocker B: External campaign and derived directories preserve clean git provenance."""
        mock_git_info.return_value = {
            "git_commit": "e" * 40,
            "git_branch": "fix/clean-provenance",
            "git_dirty": False,
            "git_status": "VERIFIED",
            "staged_diff_sha256": None,
            "unstaged_diff_sha256": None,
            "untracked_diff_sha256": None,
            "dependency_lock_sha256": None,
            "composite_source_digest": "clean_digest",
        }
        with tempfile.TemporaryDirectory(prefix="ps028_ext_camp_") as ext_camp, \
             tempfile.TemporaryDirectory(prefix="ps028_ext_derived_") as ext_derived:
            camp_dir = Path(ext_camp)
            derived_dir = Path(ext_derived)
            _make_280_slot_manifest(camp_dir)

            # Run export
            exp_evidence.export_attempts_ledger(camp_dir, derived_dir)
            prov_file = derived_dir / "attempts.csv.provenance.json"
            self.assertTrue(prov_file.is_file())
            prov_data = json.loads(prov_file.read_text(encoding="utf-8"))
            self.assertEqual(prov_data["provenance_status"], "VERIFIED")
            self.assertFalse(prov_data["git_dirty"])
            self.assertEqual(prov_data["git_status"], "VERIFIED")

    def test_export_attempts_fails_when_failed_attempt_record_mismatches_manifest(self):
        """Blocker A: Export fails if failed_attempt_record.json mismatches manifest status or validity."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir = tmp / "camp"
            tid = "trial-synth-fail-mismatch"
            _make_280_slot_manifest(camp_dir, failed_tid=tid, failed_slot_idx=1)
            tdir = camp_dir / "trials" / tid
            tdir.mkdir(parents=True, exist_ok=True)

            # Record has status FAILED but validity MEASUREMENT_FAILURE
            frec_data = {
                "attempt_number": 1,
                "trial_id": tid,
                "status": "FAILED",
                "validity": "MEASUREMENT_FAILURE",
                "execution_mode": "LIVE",
                "timestamps": {"start_time": "2026-11-18T00:00:00Z", "end_time": "2026-11-18T00:00:01Z"}
            }
            (tdir / "failed_attempt_record.json").write_text(json.dumps(frec_data), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_attempts_ledger(camp_dir, tmp / "out")
            self.assertIn("validity mismatch", str(ctx.exception).lower())

    def test_export_attempts_fails_when_falsely_successful_result_json_in_failed_dir(self):
        """Blocker A: Export fails if a falsely successful result.json is planted in a failed attempt dir."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir = tmp / "camp"
            tid = "trial-synth-false-succ"
            _make_280_slot_manifest(camp_dir, failed_tid=tid, failed_slot_idx=1)
            tdir = camp_dir / "trials" / tid
            tdir.mkdir(parents=True, exist_ok=True)

            frec_data = {
                "attempt_number": 1,
                "trial_id": tid,
                "status": "FAILED",
                "validity": "CLEANUP_FAILURE",
                "execution_mode": "LIVE",
                "timestamps": {"start_time": "2026-11-18T00:00:00Z", "end_time": "2026-11-18T00:00:01Z"}
            }
            (tdir / "failed_attempt_record.json").write_text(json.dumps(frec_data), encoding="utf-8")

            false_succ_result = {
                "schema_version": "1.1.0",
                "trial_id": tid,
                "scenario_id": "S0",
                "browser": "google-chrome",
                "execution_mode": "LIVE",
                "is_simulation": False,
                "timestamps": {"start_time": "2026-11-18T00:00:00Z", "end_time": "2026-11-18T00:00:01Z"},
                "capture_metadata": {"pcap_valid": True, "packet_count": 5},
                "network_observations": {"classification": "DIRECT_IPV6"},
                "cleanup_status": {"scenario_restored": True, "baseline_verified": True, "errors": []},
                "validity": "VALID_LIVE"
            }
            (tdir / "result.json").write_text(json.dumps(false_succ_result), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_attempts_ledger(camp_dir, tmp / "out")
            self.assertIn("falsely successful result.json", str(ctx.exception).lower())


class TestCampaignAgnosticEvidenceExport(unittest.TestCase):
    """Focused deterministic unit tests for campaign-agnostic flow, cache, and historical-auth contracts."""

    def _build_synthetic_280_campaign(self, root: Path, campaign_id: str = "ps028-partner-synth-01"):
        camp_dir = root / "camp"
        _make_280_slot_manifest(camp_dir)
        manifest_file = camp_dir / "campaign_manifest.json"
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        manifest["campaign_id"] = campaign_id
        dissections_by_sha = {}
        for idx, slot in enumerate(manifest["matrix_slots"]):
            att = slot["attempts"][0]
            tid = att["trial_id"]
            att["execution_mode"] = "LIVE"
            att["is_simulation"] = False
            tdir = camp_dir / "trials" / tid
            tdir.mkdir(parents=True, exist_ok=True)
            pcap_bytes = b"\xd4\xc3\xb2\xa1" + tid.encode("utf-8")
            (tdir / "capture.pcap").write_bytes(pcap_bytes)
            pcap_sha = hashlib.sha256(pcap_bytes).hexdigest()
            pcap_size = len(pcap_bytes)
            cap_meta = {
                "pcap_path": f"/home/remote-partner/evidence/{tid}/capture.pcap",
                "pcap_sha256": pcap_sha,
                "pcap_size_bytes": pcap_size,
                "pcap_valid": True,
                "packet_count": 5,
                "capture_loss": False,
            }
            att["capture_metadata"] = cap_meta
            (tdir / "result.json").write_text(json.dumps({
                "schema_version": "1.1.0",
                "trial_id": tid,
                "scenario_id": slot["scenario_id"],
                "browser": {"name": slot["browser"], "version": "156.0"},
                "browser_name": slot["browser"],
                "execution_mode": "LIVE",
                "is_simulation": False,
                "validity_category": "VALID_LIVE",
                "timestamps": {"start_time": "2026-12-03T00:00:00Z", "end_time": "2026-12-03T00:00:01Z"},
                "capture_metadata": cap_meta,
                "http_outcome": {"status_code": 200, "success": True},
                "network_observations": {"classification": "DIRECT_IPV6", "connection_setup_time_ms": 20.0},
                "cleanup_status": {"scenario_restored": True, "baseline_verified": True, "errors": []},
            }), encoding="utf-8")

            streams = {
                "0": {
                    "family": "IPv6",
                    "client_endpoint": ["2001:db8:1::10", "40000"],
                    "server_endpoint": ["2001:db8:2::10", "80"],
                    "syn_time": 100.0,
                    "syn_ack_time": 100.01,
                    "final_ack_time": 100.02,
                    "rst_time": None,
                    "tcp_handshake_completed": True,
                    "main_get": True,
                    "syn_ack_received": True,
                    "retransmitted_syn_count": 0,
                }
            }
            if idx < 5:
                streams["1"] = {
                    "family": "IPv4",
                    "client_endpoint": ["10.0.1.10", "40001"],
                    "server_endpoint": ["10.0.2.10", "80"],
                    "syn_time": 100.2,
                    "syn_ack_time": None,
                    "final_ack_time": None,
                    "rst_time": None,
                    "tcp_handshake_completed": False,
                    "main_get": False,
                    "syn_ack_received": False,
                    "retransmitted_syn_count": 0,
                }
            if slot["scenario_id"] == "S5" and int(slot["repetition"]) == 1:
                streams["2"] = {
                    "family": "IPv6",
                    "client_endpoint": ["2001:db8:1::10", "40002"],
                    "server_endpoint": ["2001:db8:2::10", "80"],
                    "syn_time": 100.3,
                    "syn_ack_time": 100.31,
                    "final_ack_time": 100.32,
                    "rst_time": None,
                    "tcp_handshake_completed": True,
                    "main_get": False,
                    "http_requests": [],
                    "syn_ack_received": True,
                    "retransmitted_syn_count": 0,
                }
            dissections_by_sha[pcap_sha] = {"pcap_sha256": pcap_sha, "tcp_streams": streams}
        manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
        return camp_dir, dissections_by_sha

    def _mock_dissect(self, dissections_by_sha):
        def _fn(pcap_path, target_hostname="trial.he.test", pcap_sha256=None):
            sha = pcap_sha256 or hashlib.sha256(Path(pcap_path).read_bytes()).hexdigest()
            return dissections_by_sha[sha]
        return _fn

    def test_nonhistorical_280_slot_and_s5_counts_not_forced_to_765_or_95(self):
        """Nonhistorical 280-slot campaign reconciles observed counts (287 total, 42 S5) via dissect_pcap."""
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, dissections_by_sha = self._build_synthetic_280_campaign(tmp)
            out_dir = tmp / "out"
            out_dir.mkdir()
            cache = {}

            with patch("lab.export_campaign_evidence.dissect_pcap", side_effect=self._mock_dissect(dissections_by_sha)):
                conn_csv, _ = exp_evidence.export_connection_attempts(
                    camp_dir, out_dir, dissections_cache=cache
                )
                s5_csv, _ = exp_evidence.export_s5_flow_dissection(
                    camp_dir, out_dir, dissections_cache=cache
                )

            with open(conn_csv, "r", encoding="utf-8") as f:
                conn_rows = list(csv.DictReader(f))
            with open(s5_csv, "r", encoding="utf-8") as f:
                s5_rows = list(csv.DictReader(f))

            expected_total = sum(len(d["tcp_streams"]) for d in dissections_by_sha.values())
            self.assertEqual(expected_total, 287)
            self.assertEqual(len(conn_rows), 287)
            self.assertEqual(len(s5_rows), 42)

            s5_trial_ids = {r["trial_id"] for r in s5_rows}
            conn_s5_ids = {(r["trial_id"], r["tcp_stream"], r["pcap_sha256"]) for r in conn_rows if r["trial_id"] in s5_trial_ids}
            s5_ids = {(r["trial_id"], r["tcp_stream"], r["pcap_sha256"]) for r in s5_rows}
            self.assertEqual(s5_ids, conn_s5_ids)

    def test_e1_missing_result_json_fails_closed(self):
        """E1.1: Missing result.json for an eligible completed trial fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            manifest = json.loads((camp_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            first_tid = manifest["matrix_slots"][0]["attempts"][0]["trial_id"]
            (camp_dir / "trials" / first_tid / "result.json").unlink()

            with self.assertRaises(FileNotFoundError):
                exp_evidence.export_connection_attempts(camp_dir, tmp / "out")

    def test_e1_missing_capture_metadata_fails_closed(self):
        """E1.2: Missing mandatory capture integrity metadata fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            manifest = json.loads((camp_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            first_tid = manifest["matrix_slots"][0]["attempts"][0]["trial_id"]
            rpath = camp_dir / "trials" / first_tid / "result.json"
            rdata = json.loads(rpath.read_text(encoding="utf-8"))
            del rdata["capture_metadata"]
            rpath.write_text(json.dumps(rdata), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_connection_attempts(camp_dir, tmp / "out")
            self.assertIn("capture_metadata", str(ctx.exception))

    def test_e1_result_trial_id_mismatch_fails_closed(self):
        """E1.3: Result trial_id mismatch fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            manifest = json.loads((camp_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            first_tid = manifest["matrix_slots"][0]["attempts"][0]["trial_id"]
            rpath = camp_dir / "trials" / first_tid / "result.json"
            rdata = json.loads(rpath.read_text(encoding="utf-8"))
            rdata["trial_id"] = "trial-wrong-id"
            rpath.write_text(json.dumps(rdata), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_connection_attempts(camp_dir, tmp / "out")
            self.assertIn("trial_id mismatch", str(ctx.exception))

    def test_e1_manifest_result_capture_hash_disagreement_fails_closed(self):
        """E1.4: Manifest and result capture_metadata.pcap_sha256 disagreement fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            mpath = camp_dir / "campaign_manifest.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["matrix_slots"][0]["attempts"][0]["capture_metadata"]["pcap_sha256"] = "0" * 64
            mpath.write_text(json.dumps(manifest), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_connection_attempts(camp_dir, tmp / "out")
            self.assertIn("disagreement", str(ctx.exception))

    def test_e1_empty_tcp_stream_inventory_fails_closed(self):
        """E1.5: Empty TCP stream inventory from dissection fails closed."""
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, dissections_by_sha = self._build_synthetic_280_campaign(tmp)
            first_sha = next(iter(dissections_by_sha.keys()))
            dissections_by_sha[first_sha]["tcp_streams"] = {}

            with patch("lab.export_campaign_evidence.dissect_pcap", side_effect=self._mock_dissect(dissections_by_sha)):
                with self.assertRaises(ValueError) as ctx:
                    exp_evidence.export_connection_attempts(camp_dir, tmp / "out")
                self.assertIn("empty", str(ctx.exception).lower())

    def test_e1_rfc8305_assessment_rejects_mismatched_result_identity(self):
        """E1.10: RFC 8305 assessment rejects mismatched result.json identity."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            manifest = json.loads((camp_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            first_tid = manifest["matrix_slots"][0]["attempts"][0]["trial_id"]
            rpath = camp_dir / "trials" / first_tid / "result.json"
            rdata = json.loads(rpath.read_text(encoding="utf-8"))
            rdata["scenario_id"] = "S6"
            rpath.write_text(json.dumps(rdata), encoding="utf-8")

            with self.assertRaises(ValueError) as ctx:
                exp_evidence.export_rfc8305_assessment(
                    camp_dir, tmp / "out", camp_dir / "campaign_manifest.json"
                )
            self.assertIn("scenario_id mismatch", str(ctx.exception))

    def test_e2_cache_rejects_stale_hash_and_reuses_identical_evidence(self):
        """E2.6 & E2.7: Cache reuses identical (trial_id, sha, hostname) and re-dissects when PCAP bytes change."""
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            tid = "trial-cache-test"
            pcap_path = tdir / "capture.pcap"
            pcap_path.write_bytes(b"pcap-v1")
            sha1 = hashlib.sha256(b"pcap-v1").hexdigest()
            cache = {}
            calls = []

            def fake_dissect(p, target_hostname="trial.he.test", pcap_sha256=None):
                calls.append((Path(p).read_bytes(), pcap_sha256, target_hostname))
                return {"pcap_sha256": pcap_sha256, "target_hostname": target_hostname, "tcp_streams": {"0": {}}}

            with patch("lab.export_campaign_evidence.dissect_pcap", side_effect=fake_dissect):
                # First call dissects v1
                d1 = exp_evidence.get_or_dissect_pcap(tdir, tid, f"{tid}.he.test", cache, pcap_sha256=sha1)
                # Second call with identical PCAP reuses cache (still 1 call)
                d2 = exp_evidence.get_or_dissect_pcap(tdir, tid, f"{tid}.he.test", cache, pcap_sha256=sha1)
                self.assertEqual(len(calls), 1)
                self.assertIs(d1, d2)

                # Legacy trial_id-only stale entry must also be ignored
                cache[tid] = {"pcap_sha256": "f" * 64, "tcp_streams": {"99": {}}}
                # Modify PCAP bytes -> new SHA -> must re-dissect, never reuse v1 or stale entry
                pcap_path.write_bytes(b"pcap-v2")
                sha2 = hashlib.sha256(b"pcap-v2").hexdigest()
                d3 = exp_evidence.get_or_dissect_pcap(tdir, tid, f"{tid}.he.test", cache, pcap_sha256=sha2)
                self.assertEqual(len(calls), 2)
                self.assertEqual(d3["pcap_sha256"], sha2)

    def test_e3_incorrect_historical_identity_or_mismatched_manifest_rejected(self):
        """E3.8: Forged/mismatched manifest claiming historical campaign_id or contradictory path is rejected."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(
                tmp, campaign_id=exp_evidence.HISTORICAL_CAMPAIGN_ID
            )
            with self.assertRaises(ValueError) as ctx_forged:
                exp_evidence.export_attempts_ledger(camp_dir, tmp / "out")
            self.assertIn("Historical campaign_id", str(ctx_forged.exception))

            # Even with schema_version 1.0.0 and 280 slots, wrong manifest SHA-256 is rejected
            mpath = camp_dir / "campaign_manifest.json"
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            mdata["schema_version"] = "1.0.0"
            mpath.write_text(json.dumps(mdata), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_sha:
                exp_evidence.export_attempts_ledger(camp_dir, tmp / "out")
            self.assertIn("non-authentic manifest", str(ctx_sha.exception))

            # Contradictory: DEFAULT_CAMPAIGN_DIR paired with a non-historical manifest
            nonhist_manifest = tmp / "nonhist.json"
            nonhist_manifest.write_text(json.dumps({
                "schema_version": "1.1.0",
                "campaign_id": "ps028-nonhist",
                "matrix_slots": [],
            }), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_contra:
                exp_evidence._authenticate_historical_campaign(
                    exp_evidence.DEFAULT_CAMPAIGN_DIR,
                    json.loads(nonhist_manifest.read_text(encoding="utf-8")),
                    nonhist_manifest,
                )
            self.assertIn("Contradictory", str(ctx_contra.exception))

    def test_e3_relocated_historical_manifest_retains_counts_without_rederived_default(self):
        """E3.9: Authentic relocated historical manifest is recognized as historical without defaulting to canonical rederived_dir."""
        hist_manifest_path = exp_evidence.DEFAULT_CAMPAIGN_DIR / "campaign_manifest.json"
        if not hist_manifest_path.is_file():
            self.skipTest("Historical campaign manifest not present")
        with tempfile.TemporaryDirectory() as td:
            reloc_dir = Path(td) / "relocated_hist"
            reloc_dir.mkdir()
            reloc_manifest = reloc_dir / "campaign_manifest.json"
            reloc_manifest.write_bytes(hist_manifest_path.read_bytes())
            manifest = json.loads(reloc_manifest.read_text(encoding="utf-8"))

            is_hist, can_use_rederived = exp_evidence._authenticate_historical_campaign(
                reloc_dir, manifest, reloc_manifest
            )
            self.assertTrue(is_hist)
            self.assertFalse(can_use_rederived)

    def test_missing_required_capture_fails_closed(self):
        """Missing capture.pcap for a VALID_LIVE trial fails closed instead of silently skipping."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            camp_dir, _ = self._build_synthetic_280_campaign(tmp)
            manifest = json.loads((camp_dir / "campaign_manifest.json").read_text(encoding="utf-8"))
            first_tid = manifest["matrix_slots"][0]["attempts"][0]["trial_id"]
            (camp_dir / "trials" / first_tid / "capture.pcap").unlink()

            with self.assertRaises(FileNotFoundError):
                exp_evidence.export_connection_attempts(camp_dir, tmp / "out")

    def test_reconcile_rejects_duplicate_missing_and_unexpected_stream_rows(self):
        """Stream reconciliation rejects duplicate identities, omitted streams, and unexpected rows."""
        sha_a = "a" * 64
        expected_streams = {"t1": {"0", "1"}}
        expected_shas = {"t1": sha_a}

        with self.assertRaises(ValueError) as ctx_dup:
            exp_evidence._reconcile_exported_stream_rows(
                [
                    {"trial_id": "t1", "tcp_stream": "0", "pcap_sha256": sha_a},
                    {"trial_id": "t1", "tcp_stream": "0", "pcap_sha256": sha_a},
                ],
                expected_streams,
                expected_shas,
                "Test",
            )
        self.assertIn("duplicate", str(ctx_dup.exception).lower())

        with self.assertRaises(ValueError) as ctx_miss:
            exp_evidence._reconcile_exported_stream_rows(
                [{"trial_id": "t1", "tcp_stream": "0", "pcap_sha256": sha_a}],
                expected_streams,
                expected_shas,
                "Test",
            )
        self.assertIn("omitted", str(ctx_miss.exception).lower())

        with self.assertRaises(ValueError) as ctx_unexp:
            exp_evidence._reconcile_exported_stream_rows(
                [
                    {"trial_id": "t1", "tcp_stream": "0", "pcap_sha256": sha_a},
                    {"trial_id": "t1", "tcp_stream": "1", "pcap_sha256": sha_a},
                    {"trial_id": "t2", "tcp_stream": "0", "pcap_sha256": sha_a},
                ],
                expected_streams,
                expected_shas,
                "Test",
            )
        self.assertIn("unexpected", str(ctx_unexp.exception).lower())

    def test_downloadable_exporter_parity_with_authoritative_source(self) -> None:
        """N2.1: Downloadable exporter copy must remain byte-for-byte identical to lab/export_campaign_evidence.py."""
        auth_path = Path(__file__).resolve().parent / "export_campaign_evidence.py"
        dl_path = Path(__file__).resolve().parent.parent / "setup" / "webtester" / "public" / "downloads" / "export_campaign_evidence.py"
        self.assertTrue(dl_path.is_file(), f"Missing downloadable exporter at {dl_path}")
        self.assertEqual(
            auth_path.read_bytes(),
            dl_path.read_bytes(),
            "Downloadable export_campaign_evidence.py drifted from authoritative lab/export_campaign_evidence.py",
        )


if __name__ == "__main__":
    unittest.main()
