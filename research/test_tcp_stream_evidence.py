"""Deterministic fixtures for additive TCP stream evidence semantics."""
import unittest

from lab.tcp_stream_evidence import capture_window, interpret_stream
from research.derive_tcp_stream_evidence import verify_legacy_stream


def packet(frame, client, flags, *, seq=100, ack=0, payload=0, complete=True, ns=None, validated=None):
    return {
        "frame": frame, "ns": frame * 1_000_000 if ns is None else ns, "complete": complete,
        "client": client, "flags": flags, "seq": seq, "ack": ack, "payload": payload,
        "server_rst_valid": validated,
    }


def state(syn=1, synack=None, ack=None, anomalies=(), main=False):
    return {
        "stream_id": "5", "family": "IPv6", "main_get": main, "syn_frame": syn,
        "syn_ack_frame": synack, "syn_ack_received": synack is not None,
        "final_ack_frame": ack, "tcp_handshake_completed": ack is not None,
        "syn_ack_variants": [{"frame": synack}] if synack is not None else [],
        "anomalies": anomalies,
    }


def observe(packets, **kwargs):
    return interpret_stream(state(**kwargs), packets, packets[0]["ns"] if packets else None, "5")


class TestTCPStreamEvidence(unittest.TestCase):
    def test_verified_handshake_and_primary_or_ancillary_role(self):
        frames = [packet(1, True, 2), packet(2, False, 0x12), packet(3, True, 0x10)]
        primary = observe(frames, synack=2, ack=3, main=True)
        self.assertEqual((primary["handshake"], primary["role"]), ("VERIFIED", "PRIMARY_HTTP"))
        self.assertTrue(primary["matching_final_ack_observed"])
        self.assertEqual(primary["matching_final_ack"]["frame"], 3)
        self.assertEqual(observe(frames, synack=2, ack=3)["role"], "ANCILLARY_ESTABLISHED")

    def test_absent_synack_remains_unresolved_at_capture_boundary(self):
        evidence = observe([packet(1, True, 2)])
        self.assertFalse(evidence["matching_synack_observed"])
        self.assertFalse(evidence["matching_final_ack_observed"])
        self.assertEqual(evidence["pre_establishment_followup"], "UNRESOLVED_AT_OBSERVATION_BOUNDARY")
        self.assertEqual(evidence["stream_packet_span_ms"], 0)

    def test_synack_without_final_ack_retains_distinct_observations(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x12)], synack=2)
        self.assertTrue(evidence["matching_synack_observed"])
        self.assertFalse(evidence["matching_final_ack_observed"])
        self.assertEqual(evidence["handshake"], "NOT_OBSERVED")

    def test_late_synack_then_client_reset_keeps_sequence_link_and_direction(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x12, ack=101, ns=601_000_000),
                            packet(3, True, 4, seq=101, ns=601_040_000)], synack=2)
        event, = evidence["termination_packets"]
        self.assertEqual(event["phase"], "NO_VERIFIED_ESTABLISHMENT")
        self.assertEqual(event["direction"], "CLIENT_TO_SERVER")
        self.assertEqual(event["preceding_matched_synack_frame"], 2)
        self.assertTrue(event["client_rst_sequence_matches_synack_ack"])
        self.assertFalse(evidence["matching_final_ack_observed"])

    def test_server_rst_flags_and_sequence_validation_reported_separately(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x14, validated=False)])
        event, = evidence["termination_packets"]
        self.assertEqual(event["direction"], "SERVER_TO_CLIENT")
        self.assertFalse(event["server_rst_sequence_validated"])
        self.assertIsNone(event["client_rst_sequence_matches_synack_ack"])

    def test_fin_at_final_ack_and_directional_fin_rst_after_establishment(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x12),
                            packet(3, True, 0x11), packet(4, False, 0x11),
                            packet(5, False, 4, validated=True), packet(6, True, 4)], synack=2, ack=3)
        self.assertEqual([(e["kind"], e["direction"], e["phase"]) for e in evidence["termination_packets"]], [
            ("FIN", "CLIENT_TO_SERVER", "ON_FINAL_ACK"), ("FIN", "SERVER_TO_CLIENT", "AFTER_ESTABLISHMENT"),
            ("RST", "SERVER_TO_CLIENT", "AFTER_ESTABLISHMENT"), ("RST", "CLIENT_TO_SERVER", "AFTER_ESTABLISHMENT"),
        ])
        self.assertEqual(evidence["handshake"], "VERIFIED")

    def test_retries_use_same_sequence_including_zero_payload(self):
        evidence = observe([packet(1, True, 2, payload=16), packet(2, True, 2, payload=16), packet(3, True, 2)])
        self.assertEqual(evidence["observed_syn_retransmission_count"], 2)
        self.assertEqual([p["frame"] for p in evidence["syn_retransmission_packets"]], [2, 3])
        unresolved = observe([packet(1, True, 2), packet(2, True, 2, seq=101)], anomalies=("CONFLICTING_SYN_ISN: internal detail",))
        self.assertIsNone(unresolved["observed_syn_retransmission_count"])
        self.assertEqual(unresolved["anomaly_codes"], ["CONFLICTING_SYN_ISN"])

    def test_truncated_or_conflicting_reply_does_not_manufacture_verified_handshake(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x12, complete=False),
                            packet(3, True, 0x10)], synack=2, ack=3)
        self.assertEqual(evidence["handshake"], "INDETERMINATE")
        self.assertIsNone(evidence["matching_synack_observed"])
        self.assertIsNone(evidence["matching_final_ack_observed"])
        self.assertEqual(evidence["server_synack_packets"][0]["frame"], 2)

    def test_out_of_order_timestamp_disables_completion_and_elapsed_interval(self):
        evidence = observe([packet(1, True, 2), packet(2, False, 0x12, ns=2_500_000),
                            packet(3, True, 0x10, ns=2_000_000)], synack=2, ack=3)
        self.assertEqual(evidence["handshake"], "INDETERMINATE")
        self.assertIsNone(evidence["stream_packet_span_ms"])

    def test_capture_brackets_leave_cutoff_unknown(self):
        base = 1_000_000_000
        window = capture_window([(1, base, True), (2, base+12_000_000, True)], {
            "capture_start_time": "1970-01-01T00:00:00+00:00",
            "capture_stop_time": "1970-01-01T00:00:01.025+00:00",
        }, {"capture_loss": False}, True)
        self.assertEqual(window["pcap_span_ms"], 12)
        self.assertEqual(window["last_packet_to_harness_stop_ms"], 13)
        self.assertTrue(window["harness_markers_bracket_packets"])
        self.assertIsNone(window["recorder_cutoff_epoch_ns"])
        self.assertIsNone(window["readiness_epoch_ns"])
        self.assertEqual(window["readiness"], "MESSAGE_WITHOUT_TIMESTAMP")

    def test_missing_capture_metadata_and_nonbracketing_markers(self):
        value = capture_window([(1, 2_000_000_000, True)], {
            "capture_start_time": "1970-01-01T00:00:00+00:00",
            "capture_stop_time": "1970-01-01T00:00:01+00:00",
        })
        self.assertFalse(value["harness_markers_bracket_packets"])
        self.assertIsNone(value["capture_loss_reported"])
        self.assertIsNone(value["last_packet_to_harness_stop_ms"])
        self.assertIn("CAPTURE_LOSS_METADATA_UNAVAILABLE", value["limitations"])
        self.assertIsNone(capture_window([])["first_packet"])

    def test_missing_boundary_timestamp_does_not_substitute_another_packet(self):
        window = capture_window([(1, None, True), (2, 2_000_000, True), (3, 3_000_000, True)])
        self.assertEqual(window["first_packet"], {"frame": 1, "capture_offset_ms": None})
        self.assertEqual(window["last_packet"], {"frame": 3, "capture_offset_ms": None})
        self.assertIsNone(window["pcap_span_ms"])
        frames = [packet(1, True, 2), packet(2, True, 0x10) | {"ns": None}, packet(3, True, 4)]
        self.assertIsNone(observe(frames)["stream_packet_span_ms"])

    def test_deterministic_evidence_and_legacy_row_is_read_only(self):
        packets = [packet(1, True, 2)]
        self.assertEqual(observe(packets), observe(packets))
        decoded = state() | {"syn_time": 1.0, "retransmitted_syn_count": 0}
        row = {"family": "IPv6", "is_primary": "False", "retransmitted_syn_count": "0",
               "syn_time": "1.000000", "synack_time": "", "final_ack_time": "", "rst_time": "",
               "outcome": "NO_SYNACK_TIMEOUT"}
        original = dict(row)
        verify_legacy_stream(row, decoded)
        self.assertEqual(row, original)
        with self.assertRaises(ValueError):
            verify_legacy_stream(row | {"syn_time": ""}, decoded)
