"""Packet-level TCP handshake and stream role extraction unit tests."""

import unittest

from research.racog.tcp_extractor import extract_tcp_evidence_from_rows


def _tcp_row(
    frame: int,
    t_s: float,
    stream: str,
    family: str,
    to_server: bool,
    flags_hex: str,
    seq: int,
    ack: int,
    tcp_len: int = 0,
    sport: int = 40000,
    dport: int = 80,
    http_method: str = "",
    http_uri: str = "",
    http_code: str = "",
    resp_in: str = "",
    req_in: str = "",
):
    c_v4, s_v4 = "10.0.1.2", "10.0.2.10"
    c_v6, s_v6 = "2001:db8:1::2", "2001:db8:2::10"
    return {
        "frame.number": str(frame),
        "frame.time_epoch": f"{t_s:.6f}",
        "ip.src": (c_v4 if to_server else s_v4) if family == "IPv4" else "",
        "ip.dst": (s_v4 if to_server else c_v4) if family == "IPv4" else "",
        "ipv6.src": (c_v6 if to_server else s_v6) if family == "IPv6" else "",
        "ipv6.dst": (s_v6 if to_server else c_v6) if family == "IPv6" else "",
        "tcp.stream": stream,
        "tcp.srcport": str(sport if to_server else dport),
        "tcp.dstport": str(dport if to_server else sport),
        "tcp.flags": flags_hex,
        "tcp.seq_raw": str(seq),
        "tcp.ack_raw": str(ack),
        "tcp.len": str(tcp_len),
        "http.request.method": http_method,
        "http.request.uri": http_uri,
        "http.response.code": http_code,
        "http.response_in": resp_in,
        "http.request_in": req_in,
    }


class TestTcpExtraction(unittest.TestCase):
    def test_syn_retransmission_invariance_and_bad_final_ack(self):
        rows = [
            # Stream 0: IPv6 with SYN retransmission before SYN-ACK, then invalid final ACK seq, then valid final ACK
            _tcp_row(1, 10.000, "0", "IPv6", True, "0x002", 1000, 0),
            _tcp_row(2, 11.000, "0", "IPv6", True, "0x002", 1000, 0),  # retransmit
            _tcp_row(3, 11.010, "0", "IPv6", False, "0x012", 5000, 1001),
            _tcp_row(4, 11.011, "0", "IPv6", True, "0x010", 9999, 5001),  # mismatched seq
        ]
        ev = extract_tcp_evidence_from_rows(rows, "trial-1.he.test")
        self.assertFalse(ev.primary_handshake_completed)
        self.assertEqual(ev.streams["0"].syn_retransmissions, 1)
        self.assertIn("MISMATCHED_FINAL_ACK", ev.streams["0"].anomalies)

        # Now add valid final ACK
        rows.append(_tcp_row(5, 11.012, "0", "IPv6", True, "0x010", 1001, 5001))
        rows.append(_tcp_row(6, 11.013, "0", "IPv6", True, "0x018", 1001, 5001, tcp_len=50, http_method="GET", http_uri="/", resp_in="7"))
        rows.append(_tcp_row(7, 11.033, "0", "IPv6", False, "0x018", 5001, 1051, tcp_len=80, http_code="200", req_in="6"))
        ev2 = extract_tcp_evidence_from_rows(rows, "trial-1.he.test")
        self.assertTrue(ev2.primary_handshake_completed)
        # Initial SYN time must remain locked to frame 1 (10.000), not retransmission frame 2
        self.assertAlmostEqual(ev2.sw_s, 10.000)
        self.assertAlmostEqual(ev2.cw_s, 11.012)

    def test_ancillary_exclusion_and_same_family_uncertainty(self):
        rows = [
            # Stream 0: pre-primary ancillary IPv6 SYN that completes and serves /favicon.ico before Stream 1 GET /
            _tcp_row(1, 20.000, "0", "IPv6", True, "0x002", 100, 0, sport=41000),
            _tcp_row(2, 20.020, "0", "IPv6", False, "0x012", 200, 101, sport=41000),
            _tcp_row(3, 20.021, "0", "IPv6", True, "0x010", 101, 201, sport=41000),
            _tcp_row(4, 20.022, "0", "IPv6", True, "0x018", 101, 201, tcp_len=40, sport=41000, http_method="GET", http_uri="/favicon.ico", resp_in="5"),
            _tcp_row(5, 20.042, "0", "IPv6", False, "0x018", 201, 141, tcp_len=20, sport=41000, http_code="404", req_in="4"),
            # Stream 1: primary IPv6 GET / at 20.032 (after Stream 0's favicon GET at 20.022)
            _tcp_row(6, 20.010, "1", "IPv6", True, "0x002", 300, 0, sport=41001),
            _tcp_row(7, 20.030, "1", "IPv6", False, "0x012", 400, 301, sport=41001),
            _tcp_row(8, 20.031, "1", "IPv6", True, "0x010", 301, 401, sport=41001),
            _tcp_row(9, 20.032, "1", "IPv6", True, "0x018", 301, 401, tcp_len=40, sport=41001, http_method="GET", http_uri="/", resp_in="10"),
            _tcp_row(10, 20.052, "1", "IPv6", False, "0x018", 401, 341, tcp_len=80, sport=41001, http_code="200", req_in="9"),
        ]
        ev = extract_tcp_evidence_from_rows(rows, "trial-2.he.test")
        self.assertEqual(ev.primary_stream_id, "1")
        self.assertEqual(ev.first_completed_stream_id, "0")
        # S0 excludes ANCILLARY_PRE_PRIMARY stream 0 and picks stream 1
        self.assertAlmostEqual(ev.s0_s, 20.010)
        self.assertAlmostEqual(ev.cw_first_completed_s, 20.021)
        self.assertAlmostEqual(ev.cw_s, 20.031)

        # Now test post-GET favicon reuse (Firefox dual-socket pattern): Stream 0 SYN at 20.000, GET /favicon at 20.060 (after GET / at 20.032)
        rows_ff = [r.copy() for r in rows]
        rows_ff[3]["frame.time_epoch"] = "20.060000"
        rows_ff[4]["frame.time_epoch"] = "20.080000"
        ev_ff = extract_tcp_evidence_from_rows(rows_ff, "trial-2.he.test")
        self.assertAlmostEqual(ev_ff.s0_s, 20.000)
        self.assertTrue(ev_ff.race_membership_uncertain)
        self.assertEqual(ev_ff.race_uncertainty_reason, "EARLIEST_SYN_LATER_SERVED_FAVICON")
