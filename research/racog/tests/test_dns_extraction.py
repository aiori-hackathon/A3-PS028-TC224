"""Packet-level DNS extraction deterministic unit tests."""

import unittest

from research.racog.dns_extractor import extract_dns_readiness_from_rows
from research.racog.schema import DnsAnswerState


def _dns_row(
    frame: int,
    t_s: float,
    qname: str,
    qtype: str,
    is_resp: bool,
    dns_id: str = "0x1234",
    rcode: str = "0",
    ancount: str = "0",
    a: str = "",
    aaaa: str = "",
    ip_src: str = "10.0.1.2",
    ip_dst: str = "10.0.1.1",
    ip6_src: str = "",
    ip6_dst: str = "",
    udp_sp: str = "50000",
    udp_dp: str = "53",
    tcp_sp: str = "",
    tcp_dp: str = "",
    truncated: str = "0",
    cname: str = "",
    svcb_prio: str = "",
    svcb_target: str = "",
    svcb_v4hint: str = "",
    svcb_keys: str = "",
):
    return {
        "frame.number": str(frame),
        "frame.time_epoch": f"{t_s:.6f}",
        "ip.src": ip_src,
        "ip.dst": ip_dst,
        "ipv6.src": ip6_src,
        "ipv6.dst": ip6_dst,
        "udp.srcport": udp_sp,
        "udp.dstport": udp_dp,
        "tcp.srcport": tcp_sp,
        "tcp.dstport": tcp_dp,
        "tcp.stream": "",
        "dns.id": dns_id,
        "dns.flags.response": "1" if is_resp else "0",
        "dns.flags.rcode": rcode,
        "dns.flags.truncated": truncated,
        "dns.qry.name": qname,
        "dns.qry.type": qtype,
        "dns.resp.name": qname if is_resp else "",
        "dns.resp.type": qtype if is_resp else "",
        "dns.a": a,
        "dns.aaaa": aaaa,
        "dns.cname": cname,
        "dns.count.answers": ancount,
        "dns.svcb.svcpriority": svcb_prio,
        "dns.svcb.targetname": svcb_target,
        "dns.svcb.svcparam.key": svcb_keys,
        "dns.svcb.svcparam.ipv4hint.ip": svcb_v4hint,
        "dns.svcb.svcparam.ipv6hint.ip": "",
        "dns.svcb.svcparam.port": "",
        "dns.svcb.svcparam.alpn": "",
    }


class TestDnsExtraction(unittest.TestCase):
    def test_answer_family_vs_transport_family_and_unrelated_filtered(self):
        # A record carried over IPv6 DNS transport; AAAA record over IPv4 transport
        rows = [
            _dns_row(1, 100.000, "unrelated.google.com", "1", False, dns_id="0x0001"),
            _dns_row(2, 100.001, "trial-1.he.test", "65", False, dns_id="0x0010"),
            _dns_row(3, 100.002, "trial-1.he.test", "1", False, dns_id="0x0011", ip_src="", ip_dst="", ip6_src="2001:db8:1::2", ip6_dst="2001:db8:1::1"),
            _dns_row(4, 100.003, "trial-1.he.test", "28", False, dns_id="0x0012"),
            _dns_row(5, 100.005, "trial-1.he.test", "65", True, dns_id="0x0010", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
            _dns_row(6, 100.006, "trial-1.he.test", "1", True, dns_id="0x0011", ancount="1", a="10.0.2.10", ip_src="", ip_dst="", ip6_src="2001:db8:1::1", ip6_dst="2001:db8:1::2", udp_sp="53", udp_dp="50000"),
            _dns_row(7, 100.008, "trial-1.he.test", "28", True, dns_id="0x0012", ancount="1", aaaa="2001:db8:2::10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
        ]
        summary = extract_dns_readiness_from_rows(rows, "trial-1", "deadbeef", "trial-1.he.test")
        self.assertEqual(summary.a4_state, DnsAnswerState.POSITIVE)
        self.assertEqual(summary.a6_state, DnsAnswerState.POSITIVE)
        self.assertEqual(summary.service_state, DnsAnswerState.NEGATIVE)
        self.assertAlmostEqual(summary.a4_s, 100.006)
        self.assertAlmostEqual(summary.a6_s, 100.008)
        self.assertAlmostEqual(summary.bh_s, 100.005)
        self.assertEqual(len(summary.transactions), 3)

    def test_duplicate_response_and_reused_tid_and_truncated_udp(self):
        rows = [
            # Truncated UDP response should not count as definitive NODATA; TCP retry resolves it
            _dns_row(1, 10.000, "trial-2.he.test", "28", False, dns_id="0x0022"),
            _dns_row(2, 10.002, "trial-2.he.test", "28", True, dns_id="0x0022", truncated="1", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
            _dns_row(3, 10.004, "trial-2.he.test", "28", False, dns_id="0x0023", udp_sp="", udp_dp="", tcp_sp="50001", tcp_dp="53"),
            _dns_row(4, 10.009, "trial-2.he.test", "28", True, dns_id="0x0023", ancount="1", aaaa="2001:db8:2::10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="", udp_dp="", tcp_sp="53", tcp_dp="50001"),
            # Duplicate response for 0x0023 at later timestamp must not overwrite a6_s
            _dns_row(5, 10.050, "trial-2.he.test", "28", True, dns_id="0x0023", ancount="1", aaaa="2001:db8:2::10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="", udp_dp="", tcp_sp="53", tcp_dp="50001"),
            # Reused TID while query still pending
            _dns_row(6, 10.001, "trial-2.he.test", "1", False, dns_id="0x0099"),
            _dns_row(7, 10.002, "trial-2.he.test", "1", False, dns_id="0x0099"),
            _dns_row(8, 10.007, "trial-2.he.test", "1", True, dns_id="0x0099", ancount="1", a="10.0.2.10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
        ]
        summary = extract_dns_readiness_from_rows(rows, "trial-2", "deadbeef", "trial-2.he.test")
        self.assertAlmostEqual(summary.a6_s, 10.009)
        self.assertTrue(any("REUSED_OR_CONCURRENT_TID" in r for r in summary.ambiguity_reasons))
        self.assertTrue(any(tx.duplicate_response for tx in summary.transactions))

    def test_unsupported_https_svcb_and_missing_response(self):
        rows = [
            _dns_row(1, 10.000, "trial-3.he.test", "65", False, dns_id="0x0001"),
            _dns_row(2, 10.001, "trial-3.he.test", "1", False, dns_id="0x0002"),
            _dns_row(3, 10.002, "trial-3.he.test", "28", False, dns_id="0x0003"),
            _dns_row(4, 10.004, "trial-3.he.test", "1", True, dns_id="0x0002", ancount="1", a="10.0.2.10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
            _dns_row(5, 10.005, "trial-3.he.test", "65", True, dns_id="0x0001", ancount="1", svcb_prio="1", svcb_target=".", svcb_v4hint="10.0.2.10", ip_src="10.0.1.1", ip_dst="10.0.1.2", udp_sp="53", udp_dp="50000"),
        ]
        summary = extract_dns_readiness_from_rows(rows, "trial-3", "deadbeef", "trial-3.he.test")
        self.assertTrue(summary.has_unsupported_service_params)
        self.assertEqual(summary.service_state, DnsAnswerState.UNSUPPORTED_SERVICE_INFO)
        self.assertIn("SVCB_IP_HINTS_PRESENT", summary.unsupported_service_reasons)
        self.assertEqual(summary.a6_state, DnsAnswerState.UNOBSERVED_RESPONSE)
