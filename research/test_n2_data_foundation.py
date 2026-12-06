#!/usr/bin/env python3
"""Regression tests for PS-028 N2.1 sanitized dual-campaign data foundation."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from research.prepare_n2_data import (
    COMPARATIVE_SCHEMA,
    REGISTRY_SCHEMA,
    _make_public_trial_id,
    _sanitize_timeline_events,
    _scan_prohibited,
    validate_n2_public_bundle,
)


class TestN2DataFoundation(unittest.TestCase):
    def _write_minimal_valid_bundle(self, root: Path) -> None:
        (root / "campaigns/october/trials").mkdir(parents=True, exist_ok=True)
        (root / "ecdf").mkdir(parents=True, exist_ok=True)

        trial_detail = {
            "schema_version": "ps028-n2-sanitized-trial-bundle-v1",
            "public_trial_id": "ps028-oct-S0-chrome-r01",
            "campaign_id": "october",
            "scenario_id": "S0",
            "browser": "google-chrome",
            "browser_version": "156.0.8078.73",
            "repetition": 1,
            "validity_category": "VALID_LIVE",
            "classification": "DIRECT_IPV6",
            "http_status_code": 200,
            "metrics": {"t_connect_ms": 20.5, "cad_ms": None},
            "null_reasons": {"cad_ms": "STRUCTURALLY_INAPPLICABLE"},
            "observation_window": {"pcap_span_ms": 500.0, "packet_count": 10, "recorder_cutoff_known": False, "limitations": ["EXACT_RECORDER_CUTOFF_UNAVAILABLE"]},
            "streams": [{"stream_id": "0", "family": "IPv6", "is_primary": True, "handshake": "VERIFIED"}],
            "timeline_events": [{"event_index": 0, "relative_ms": 0.0, "source": "PCAP", "event_type": "TCP_SYN", "family": "IPv6", "stream_id": "0", "frame_number": 1, "details": "SYN"}],
        }
        (root / "campaigns/october/trials/ps028-oct-S0-chrome-r01.json").write_text(json.dumps(trial_detail), encoding="utf-8")

        summary_bundle = {
            "schema_version": "ps028-n2-sanitized-trial-bundle-v1",
            "campaign_id": "october",
            "label": "October Campaign",
            "acquisition_period_utc": "2026-10-29 UTC",
            "valid_trials_count": 1,
            "incomplete_attempts_count": 1,
            "recorded_attempts_count": 2,
            "stream_count": 1,
            "packet_event_count": 1,
            "trials": [{
                "public_trial_id": "ps028-oct-S0-chrome-r01",
                "campaign_id": "october",
                "scenario_id": "S0",
                "browser": "google-chrome",
                "repetition": 1,
                "validity_category": "VALID_LIVE",
                "classification": "DIRECT_IPV6",
                "metrics": {"t_connect_ms": 20.5, "cad_ms": None},
                "null_reasons": {"cad_ms": "STRUCTURALLY_INAPPLICABLE"},
                "stream_count": 1,
                "event_count": 1,
                "detail_path": "trials/ps028-oct-S0-chrome-r01.json",
            }],
            "incomplete_attempts": [{
                "public_trial_id": "ps028-oct-incomplete-S0-firefox-a01",
                "campaign_id": "october",
                "scenario_id": "S0",
                "browser": "firefox",
                "validity_category": "CLEANUP_FAILURE",
                "status": "FAILED",
                "event_count": 0,
            }],
        }
        (root / "campaigns/october/summary_bundle.json").write_text(json.dumps(summary_bundle), encoding="utf-8")

        analytics = {
            "schema_version": "ps028-n2-campaign-analytics-v1",
            "campaign_id": "october",
            "label": "October Campaign",
            "valid_trials_denominator": 1,
            "r1_outcomes": [],
            "distributions": [],
            "cad_applicability": [],
            "n11_dns_summary": [],
            "n12c_stream_summary": [],
        }
        (root / "campaigns/october/analytics.json").write_text(json.dumps(analytics), encoding="utf-8")

        comp = {
            "schema_version": COMPARATIVE_SCHEMA,
            "campaigns": ["october"],
            "n13_socket_probe_validation": {"pooled_with_browser_campaigns": False, "observed_initial_syn_loss_pct": 42.5, "interface_drops": None},
        }
        (root / "comparative_research.json").write_text(json.dumps(comp), encoding="utf-8")

        reg = {
            "schema_version": REGISTRY_SCHEMA,
            "comparative_research_path": "comparative_research.json",
            "campaigns": [{
                "campaign_id": "october",
                "label": "October Campaign",
                "acquisition_period_utc": "2026-10-29 UTC",
                "evidence_class": "SANITIZED_LIVE_CAMPAIGN_DERIVATIVE",
                "schema_version": "ps028-n2-sanitized-trial-bundle-v1",
                "valid_trial_count": 1,
                "recorded_attempt_count": 2,
                "incomplete_attempt_count": 1,
                "browsers": {"google-chrome": "156.0.8078.73"},
                "scenarios": ["S0"],
                "stream_count": 1,
                "packet_event_count": 1,
                "bundle_summary_path": "campaigns/october/summary_bundle.json",
                "analytics_path": "campaigns/october/analytics.json",
                "capabilities": {"evidence_explorer": True, "scenario_analytics": True, "n11_correlated_dns": True, "n12c_stream_evidence": True, "b3_distributional": True},
                "provenance_limitations": [],
            }],
        }
        (root / "campaign_registry.json").write_text(json.dumps(reg), encoding="utf-8")

        import hashlib
        lines = []
        for fp in sorted(p for p in root.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
            lines.append(f"{hashlib.sha256(fp.read_bytes()).hexdigest()}  {fp.relative_to(root).as_posix()}")
        (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_pseudonymous_id_uniqueness_across_campaigns(self) -> None:
        id_oct = _make_public_trial_id("oct", "S4", "firefox", 1)
        id_dec = _make_public_trial_id("dec", "S4", "firefox", 1)
        self.assertNotEqual(id_oct, id_dec)
        self.assertEqual(id_oct, "ps028-oct-S4-firefox-r01")
        self.assertEqual(id_dec, "ps028-dec-S4-firefox-r01")

    def test_privacy_scanner_fails_closed_on_prohibited_fields(self) -> None:
        bad_cases = [
            {"nested": {"id": "trial-20261203075255-1d53d0e0"}},
            {"nested": {"campaign": "ps028-jarvis-fa673da-20261203T075250Z"}},
            {"nested": {"path": "/home/promotheshchatterjee/evidence"}},
            {"nested": {"ip": "10.0.1.2"}},
            {"nested": {"ip6": "2001:db8:1::2"}},
            {"nested": {"file": "capture.pcap"}},
            {"nested": {"log": "netlog.json"}},
            {"nested": {"doc": "AIORI PS-028 Problem Statement"}},
        ]
        for case in bad_cases:
            hits = _scan_prohibited(case)
            self.assertTrue(len(hits) > 0, f"Expected privacy failure for {case}")

    def test_validator_passes_clean_and_rejects_n13_pooling_or_tampered_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_minimal_valid_bundle(root)
            res = validate_n2_public_bundle(root)
            self.assertEqual(res["status"], "VALIDATED_OK")

            # Tamper comparative_research to pool N1.3 without updating SHA256SUMS -> checksum fails
            comp_p = root / "comparative_research.json"
            comp = json.loads(comp_p.read_text(encoding="utf-8"))
            comp_bad = copy.deepcopy(comp)
            comp_bad["n13_socket_probe_validation"]["pooled_with_browser_campaigns"] = True
            comp_p.write_text(json.dumps(comp_bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                validate_n2_public_bundle(root)

    def test_sanitize_timeline_events_authoritative_csv_mapping_and_decimal_timing(self) -> None:
        raw_evs = [
            {
                "event_source": "HARNESS",
                "event_timestamp_epoch": "1793307265.000100",
                "event_type": "TRIAL_START",
                "address_family": "",
                "tcp_stream": "",
                "frame_number": "",
                "details": "Harness initiates trial setup",
            },
            {
                "event_source": "PCAP",
                "event_timestamp_epoch": "1793307265.000100",
                "event_type": "TCP_SYN",
                "address_family": "IPv6",
                "tcp_stream": "0",
                "frame_number": "12",
                "details": "IPv6 SYN",
            },
            {
                "event_source": "BROWSER_TELEMETRY",
                "event_timestamp_epoch": "1793307265.505050",
                "event_type": "SOCKET_CONNECT",
                "address_family": "",
                "tcp_stream": "",
                "frame_number": "",
                "details": "Socket connect",
            },
        ]
        sanitized, time_origin = _sanitize_timeline_events(raw_evs, "ps028-oct-S0-chrome-r01")
        self.assertEqual(time_origin, "TRIAL_FIRST_EVENT")
        self.assertEqual(len(sanitized), 3)
        self.assertEqual(sanitized[0]["source"], "HARNESS")
        self.assertEqual(sanitized[0]["relative_ms"], 0.0)
        self.assertIsNone(sanitized[0]["family"])
        self.assertIsNone(sanitized[0]["stream_id"])
        # Tied timestamp & stream ID "0" preserved
        self.assertEqual(sanitized[1]["source"], "PCAP")
        self.assertEqual(sanitized[1]["relative_ms"], 0.0)
        self.assertEqual(sanitized[1]["family"], "IPv6")
        self.assertEqual(sanitized[1]["stream_id"], "0")
        self.assertEqual(sanitized[1]["frame_number"], 12)
        # Decimal precision
        self.assertEqual(sanitized[2]["source"], "BROWSER_TELEMETRY")
        self.assertEqual(sanitized[2]["relative_ms"], 504.95)

    def test_sanitize_timeline_events_rejects_conflicts_and_unsupported_sources(self) -> None:
        with self.assertRaises(ValueError):
            _sanitize_timeline_events(
                [{"event_source": "PCAP", "source": "HARNESS", "event_type": "TCP_SYN"}],
                "ps028-oct-S0-chrome-r01",
            )
        with self.assertRaises(ValueError):
            _sanitize_timeline_events(
                [{"event_source": "BOGUS_SOURCE", "event_type": "TCP_SYN"}],
                "ps028-oct-S0-chrome-r01",
            )

    def test_v12_structured_telemetry_normalization_and_adversarial_rejection(self) -> None:
        raw_evs = [
            {
                "event_timestamp_epoch": "1761771569.675128",
                "event_source": "BROWSER_TELEMETRY",
                "event_type": "STS_THREAD_INIT",
                "details": "2026-10-29 20:59:29.675128 UTC - [(null) 62335: Socket Thread]: D/nsSocketTransport STS thread init 1000 sockets",
            },
            {
                "event_timestamp_epoch": "1761771570.256191",
                "event_source": "BROWSER_TELEMETRY",
                "event_type": "nsHttpChannel::Init",
                "details": "2026-10-29 20:59:30.256191 UTC - [Parent 62335: Main Thread]: E/nsHttp nsHttpChannel::Init [this=71a55db57800]",
            },
            {
                "event_timestamp_epoch": "1761771570.300000",
                "event_source": "BROWSER_TELEMETRY",
                "event_type": "HOST_RESOLVER_MANAGER_REQUEST",
                "details": "NetLog HOST_RESOLVER_MANAGER_REQUEST (phase=2) secret-free-text=/home/promotheshchatterjee/secret",
            },
            {
                "event_timestamp_epoch": "1761771570.400000",
                "event_source": "BROWSER_TELEMETRY",
                "event_type": "UNFAMILIAR_CUSTOM_EVENT",
                "details": "2026-12-03 07:52:55.000000 UTC - [Parent 99999: Main Thread]: this=deadbeef1234 arbitrary free text",
            },
            {
                "event_timestamp_epoch": "1761771570.500000",
                "event_source": "PCAP",
                "event_type": "TCP_SYN",
                "address_family": "IPv6",
                "tcp_stream": "0",
                "frame_number": "7",
                "details": "TCP SYN on stream 0 (IPv6) [2001:db8:1::2]:52580 -> [2001:db8:2::10]:80",
            },
        ]
        sanitized, _ = _sanitize_timeline_events(raw_evs, "ps028-oct-S0-firefox-r01")
        self.assertEqual(sanitized[0]["details"], "Socket thread initialized")
        self.assertEqual(sanitized[1]["details"], "HTTP channel initialized")
        self.assertEqual(sanitized[2]["details"], "Recorded host resolver event (phase=2)")
        self.assertEqual(sanitized[3]["details"], "Recorded BROWSER_TELEMETRY event (UNFAMILIAR_CUSTOM_EVENT); raw description withheld.")
        self.assertEqual(sanitized[4]["details"], "TCP SYN observed on stream 0 (IPv6)")
        self.assertEqual(sanitized[4]["stream_id"], "0")
        self.assertEqual(sanitized[4]["frame_number"], 7)

        serialized = json.dumps(sanitized)
        self.assertNotIn("UTC", serialized)
        self.assertNotIn("62335", serialized)
        self.assertNotIn("this=", serialized)
        self.assertNotIn("arbitrary free text", serialized)
        self.assertNotIn("secret-free-text", serialized)
        self.assertEqual(_scan_prohibited(sanitized, "adversarial"), [])

        # Also verify _scan_prohibited fails closed on raw MOZ_LOG patterns
        self.assertTrue(_scan_prohibited({"details": "2026-10-29 20:59:29.675128 UTC - [Parent 62335: Main Thread]"}, "bad"))
        self.assertTrue(_scan_prohibited({"details": "nsHttpChannel::Init [this=71a55db57800]"}, "bad"))


if __name__ == "__main__":
    unittest.main()
