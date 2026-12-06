"""Deterministic unit fixtures for N1.1 DNS and primary HTTP evidence."""
import unittest

from lab.dns_correlation import correlate_dns, dns_packet, epoch_ns, primary_http_events
from research.derive_correlated_dns import metrics_for_trial, summary_rows


def packet(frame, *, qtype="A", response=False, dns_id=9, client_port="51500",
           resolver="192.0.2.53", timestamp=None, protocol="UDP", stream="2", **overrides):
    client = "192.0.2.2"
    src, dst = (resolver, client) if response else (client, resolver)
    ports = ("53", client_port) if response else (client_port, "53")
    options = {
        "frame": frame, "time_ns": frame * 1_000_000 if timestamp is None else timestamp,
        "qname": "example.test", "qtype": qtype, "dns_id": dns_id, "qr": str(int(response)),
        "src": src, "dst": dst, "tcp_stream": stream,
        "udp_ports": ports if protocol == "UDP" else ("", ""),
        "tcp_ports": ports if protocol == "TCP" else ("", ""),
        "query_count": "1", "query_class": "0x0001", "truncated": "False",
        "caplen": "90", "wirelen": "90", "malformed": "",
        "rcode": "0" if response else "",
        "answer_text": ("192.0.2.10" if qtype == "A" else "2001:db8::10") if response else "",
    }
    return dns_packet(**(options | overrides))


def primary_fixture():
    stream = {
        "main_get": True, "tcp_handshake_completed": True, "syn_frame": 3, "main_request_frame": 4,
        "main_response_frame": 6, "first_payload_frame": 5, "client_isn": 100, "server_isn": 400,
        "main_response_code": 200, "server_endpoint": ("192.0.2.10", 80),
        "requests_by_frame": {4: {"response_in": 6}}, "responses_by_frame": {6: {"request_in": 4}},
    }
    rows = {
        3: (True, 100, "", None),
        4: (True, 101, "474554202f", None),
        5: (False, 401, "485454502f312e3120323030204f4b", 6),
        6: (False, 600, "3c", None),
    }
    packets = {
        frame: {"time_ns": frame * 1_000_000, "client": client, "full": True,
                "seq": sequence, "payload": payload, "reassembled_in": link}
        for frame, (client, sequence, payload, link) in rows.items()
    }
    return stream, packets


class TestDNSCorrelation(unittest.TestCase):
    def test_concurrent_queries_can_share_id_and_start_in_reverse_order(self):
        rows = correlate_dns([packet(1, qtype="AAAA"), packet(2),
                              packet(3, response=True), packet(11, qtype="AAAA", response=True)])
        data = metrics_for_trial({"transactions": rows, "application": {}, "application_reason": "NO_PRIMARY_HTTP_STREAM"})
        self.assertEqual(data["dns_a_transaction_latency_ms"], (1.0, None))
        self.assertEqual(data["dns_aaaa_transaction_latency_ms"], (10.0, None))
        self.assertEqual(data["dns_aaaa_minus_a_response_gap_ms"], (8.0, None))
        self.assertEqual(data["dns_matched_observation_window_ms"], (10.0, None))

    def test_resolver_direction_transport_and_tcp_stream_cannot_cross_pair(self):
        rows = correlate_dns([packet(1), packet(2, protocol="TCP"),
                              packet(3, response=True, resolver="192.0.2.54"),
                              packet(4, response=True, protocol="TCP", stream="3"),
                              packet(5, response=True, protocol="TCP"),
                              packet(6, response=True, udp_ports=("51500", "53"))])
        self.assertEqual([r["status"] for r in rows],
                         ["ORPHAN_RESPONSE", "ORPHAN_RESPONSE", "MATCHED",
                          "INCOMPLETE_DNS_IDENTITY", "UNANSWERED_QUERY"])
        self.assertEqual(rows[2]["query_frames"], [2])

    def test_retransmission_is_ambiguous_but_duplicate_response_keeps_first_arrival(self):
        rows = correlate_dns([packet(1), packet(2), packet(3, response=True)])
        self.assertEqual(rows[0]["status"], "AMBIGUOUS_RETRANSMISSION")
        self.assertEqual(rows[0]["query_frames"], [1, 2])
        rows = correlate_dns([packet(1), packet(2, response=True), packet(3, response=True)])
        self.assertEqual([r["status"] for r in rows], ["MATCHED", "DUPLICATE_RESPONSE"])
        self.assertEqual(rows[0]["response_frames"], [2])

    def test_reused_id_on_same_tuple_is_ambiguous_and_new_port_is_independent(self):
        rows = correlate_dns([packet(1), packet(2, response=True),
                              packet(3), packet(4, response=True),
                              packet(5, client_port="51501"), packet(6, client_port="51501", response=True)])
        self.assertEqual([r["status"] for r in rows], ["MATCHED", "AMBIGUOUS_ID_REUSE", "MATCHED"])

    def test_incomplete_or_conflicting_evidence_does_not_emit_false_latency(self):
        rows = correlate_dns([packet(1), packet(2, response=True, caplen="89"),
                              packet(3, qtype="HTTPS")])
        data = metrics_for_trial({"transactions": rows, "application": {}, "application_reason": "NO_PRIMARY_HTTP_STREAM"})
        self.assertEqual(data["dns_a_transaction_latency_ms"], (None, "INCOMPLETE_DNS_EVIDENCE"))
        self.assertIn("UNSUPPORTED_QUERY_TYPE", [r["status"] for r in rows])
        rows = correlate_dns([packet(1), packet(2, response=True),
                              packet(3, response=True, answer_text="192.0.2.11")])
        self.assertEqual(rows[0]["status"], "AMBIGUOUS_CONFLICTING_RESPONSE")

    def test_missing_or_reversed_capture_timing(self):
        rows = correlate_dns([packet(1), packet(2, response=True, timestamp=100)])
        self.assertEqual(rows[0]["status"], "INVALID_CHRONOLOGY")
        self.assertIsNone(epoch_ns("nan"))
        self.assertEqual(epoch_ns("1794691222.123456789"), 1794691222123456789)

    def test_first_byte_uses_first_contributing_segment_not_reassembly_frame(self):
        stream, packets = primary_fixture()
        events, reason = primary_http_events(stream, packets)
        self.assertIsNone(reason)
        self.assertEqual(events["response_first_byte_ns"], 5_000_000)
        rows = correlate_dns([packet(1), packet(2, response=True)])
        values = metrics_for_trial({"transactions": rows, "application": events, "application_reason": reason})
        self.assertEqual(values["dns_answer_to_primary_syn_ms"], (1.0, None))
        self.assertEqual(values["dns_answer_to_primary_request_ms"], (2.0, None))
        self.assertEqual(values["dns_answer_to_primary_response_first_byte_ms"], (3.0, None))

    def test_unrelated_or_unverified_server_payload_is_not_first_byte(self):
        stream, packets = primary_fixture()
        for key, value in (("reassembled_in", 8), ("client", True), ("seq", 402),
                           ("payload", "485454502f312e312031303020"), ("full", False)):
            with self.subTest(key=key):
                altered = packets | {5: packets[5] | {key: value}}
                events, reason = primary_http_events(stream, altered)
                self.assertNotIn("response_first_byte_ns", events)
                self.assertEqual(reason, "UNVERIFIED_PRIMARY_RESPONSE_FIRST_BYTE")

    def test_multiple_plausible_pre_syn_answers_make_application_anchor_unavailable(self):
        rows = correlate_dns([packet(1), packet(2, response=True), packet(3, dns_id=10),
                              packet(4, dns_id=10, response=True)])
        app = {"server_ip": "192.0.2.10", "syn_frame": 5, "syn_ns": 5_000_000}
        data = metrics_for_trial({"transactions": rows, "application": app, "application_reason": None})
        self.assertEqual(data["dns_answer_to_primary_syn_ms"], (None, "MULTIPLE_PRE_SYN_MATCHING_POSITIVE_ANSWERS"))
        self.assertEqual(data["dns_a_transaction_latency_ms"], (1.0, None))

    def test_summary_preserves_nulls_and_pairs_only_common_observations(self):
        identity = {"campaign": "historical", "scenario": "S6", "browser": "firefox", "metric": "latency"}
        rows = [identity | {"value_ms": 4.0, "legacy_ms": 3.0, "null_reason": None},
                identity | {"value_ms": None, "legacy_ms": 300.0, "null_reason": "MISSING"}]
        summary = list(summary_rows(rows))[0]
        self.assertEqual(summary["median_paired_delta_ms"], 1.0)
        self.assertEqual(summary["paired"], 1)
        self.assertEqual(summary["null_reasons"], '{"MISSING": 1}')
