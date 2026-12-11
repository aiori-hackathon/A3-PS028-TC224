"""Deterministic unit tests for confined experimental E5 DNS responder."""

import asyncio
import json
import socket
import struct
import tempfile
import time
import unittest
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from research.racog.experimental_dns_responder import (
    ExperimentalDnsConfigError,
    ExperimentalE5DnsResponder,
    validate_bind_endpoint,
    validate_experimental_dns_config,
)


def _base_cfg() -> dict:
    return {
        "zone": "he.test.",
        "default_ttl": 60,
        "behavior": {"unknown_domain_rcode": "NXDOMAIN", "unsupported_type_rcode": "NOERROR"},
        "rules": {
            "A": {"address": "127.0.0.1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
            "AAAA": {"address": "::1", "delay_ms": 0, "rcode": "NOERROR", "action": "positive"},
            "HTTPS": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
            "SVCB": {"delay_ms": 0, "rcode": "NOERROR", "action": "nodata"},
        },
    }


class TestExperimentalE5DnsResponder(unittest.TestCase):
    def test_confinement_and_schema_rejections(self):
        # Production rejects loopback without allow_loopback_fixture, wildcards, non-lab IPs, and non-53 ports
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("0.0.0.0", 53, allow_loopback_fixture=False, expected_netns=None)
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("127.0.0.1", 5353, allow_loopback_fixture=False, expected_netns=None)
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("10.0.1.1", 5353, allow_loopback_fixture=False, expected_netns=None)
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("192.168.1.1", 53, allow_loopback_fixture=True, expected_netns=None)
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_bind_endpoint("10.0.1.1", 53, allow_loopback_fixture=False, expected_netns="arbitrary-ns")

        # Reject forbidden SVCB params, out-of-range/bool delays, non-lab answers, and HTTPS positive injection
        bad_svcb = _base_cfg()
        bad_svcb["rules"]["HTTPS"]["ipv4hint"] = "1.2.3.4"
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bad_svcb, allow_loopback_fixture=True)

        bad_delay = _base_cfg()
        bad_delay["rules"]["HTTPS"]["delay_ms"] = 6000
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bad_delay, allow_loopback_fixture=True)

        bool_delay = _base_cfg()
        bool_delay["rules"]["A"]["delay_ms"] = True
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bool_delay, allow_loopback_fixture=True)

        bad_ip = _base_cfg()
        bad_ip["rules"]["A"]["address"] = "8.8.8.8"
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bad_ip, allow_loopback_fixture=True)

        bad_https_act = _base_cfg()
        bad_https_act["rules"]["HTTPS"]["action"] = "positive"
        with self.assertRaises(ExperimentalDnsConfigError):
            validate_experimental_dns_config(bad_https_act, allow_loopback_fixture=True)

    def test_udp_tcp_transactions_delays_drop_and_malformed_queries(self):
        async def _run():
            with tempfile.TemporaryDirectory() as tmp:
                tmp_p = Path(tmp)
                cfg_p = tmp_p / "e5_dns.json"
                log_p = tmp_p / "e5_dns.log"
                pid_p = tmp_p / "e5_dns.pid"

                cfg = _base_cfg()
                cfg["rules"]["HTTPS"] = {"delay_ms": 40, "rcode": "NOERROR", "action": "nodata"}
                cfg["rules"]["SVCB"] = {"delay_ms": 0, "rcode": "NOERROR", "action": "drop"}
                cfg_p.write_text(json.dumps(cfg), encoding="utf-8")

                srv = ExperimentalE5DnsResponder(
                    bind_ip="127.0.0.1",
                    port=0,
                    config_path=cfg_p,
                    log_file=log_p,
                    pid_file=pid_p,
                    allow_loopback_fixture=True,
                    expected_netns=None,
                )
                await srv.start_background()
                self.assertTrue(pid_p.is_file())
                port = srv.bound_port

                loop = asyncio.get_running_loop()

                def _udp_exchange(wire_req: bytes, timeout_s: float = 2.0):
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.settimeout(timeout_s)
                    try:
                        t_s = time.monotonic()
                        s.sendto(wire_req, ("127.0.0.1", port))
                        ans, _ = s.recvfrom(4096)
                        return ans, (time.monotonic() - t_s) * 1000.0
                    finally:
                        s.close()

                try:
                    # 1. Valid A and AAAA positive answers with exact TID preservation and AA=1, RA=0
                    for qt, exp_ans in ((dns.rdatatype.A, "127.0.0.1"), (dns.rdatatype.AAAA, "::1")):
                        q = dns.message.make_query("trial-e5-01.he.test.", qt)
                        q.id = 0x4142 + int(qt)
                        wire, _ = await loop.run_in_executor(None, _udp_exchange, q.to_wire(), 2.0)
                        resp = dns.message.from_wire(wire)
                        self.assertEqual(resp.id, q.id)
                        self.assertEqual(resp.rcode(), dns.rcode.NOERROR)
                        self.assertTrue(bool(resp.flags & dns.flags.AA))
                        self.assertFalse(bool(resp.flags & dns.flags.RA))
                        self.assertEqual([rr.to_text() for rrset in resp.answer for rr in rrset], [exp_ans])

                    # 2. HTTPS RR 65 delayed >= 30 ms returning NOERROR/NODATA
                    qh = dns.message.make_query("trial-e5-01.he.test.", dns.rdatatype.HTTPS)
                    qh.id = 0x55AA
                    wire_h, elapsed_ms = await loop.run_in_executor(None, _udp_exchange, qh.to_wire(), 2.0)
                    resp_h = dns.message.from_wire(wire_h)
                    self.assertEqual(resp_h.id, 0x55AA)
                    self.assertEqual(resp_h.rcode(), dns.rcode.NOERROR)
                    self.assertEqual(len(resp_h.answer), 0)
                    self.assertGreaterEqual(elapsed_ms, 30.0)

                    # 3. SVCB RR 64 configured action=drop suppresses response without crash
                    qs = dns.message.make_query("trial-e5-01.he.test.", dns.rdatatype.SVCB)
                    with self.assertRaises((socket.timeout, TimeoutError)):
                        await loop.run_in_executor(None, _udp_exchange, qs.to_wire(), 0.15)
                    self.assertGreaterEqual(srv.dropped_count, 1)

                    # 4. Unknown domain -> NXDOMAIN; unsupported RR (MX) -> NODATA; malformed wire ignored safely
                    def _udp_send_only(wire_req: bytes) -> None:
                        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        try:
                            s.sendto(wire_req, ("127.0.0.1", port))
                        finally:
                            s.close()

                    await loop.run_in_executor(None, _udp_send_only, b"\x00\x01badwire")
                    qunk = dns.message.make_query("outside.example.", dns.rdatatype.A)
                    r_unk_w, _ = await loop.run_in_executor(None, _udp_exchange, qunk.to_wire(), 2.0)
                    r_unk = dns.message.from_wire(r_unk_w)
                    self.assertEqual(r_unk.rcode(), dns.rcode.NXDOMAIN)

                    qmx = dns.message.make_query("he.test.", dns.rdatatype.MX)
                    r_mx_w, _ = await loop.run_in_executor(None, _udp_exchange, qmx.to_wire(), 2.0)
                    r_mx = dns.message.from_wire(r_mx_w)
                    self.assertEqual(r_mx.rcode(), dns.rcode.NOERROR)
                    self.assertEqual(len(r_mx.answer), 0)

                    # 5. Zero-question packet returns FORMERR cleanly over TCP
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    empty_q = struct.pack("!HHHHHH", 0x7788, 0x0100, 0, 0, 0, 0)
                    writer.write(len(empty_q).to_bytes(2, "big") + empty_q)
                    await writer.drain()
                    rlen = int.from_bytes(await reader.readexactly(2), "big")
                    r_tcp = dns.message.from_wire(await reader.readexactly(rlen))
                    self.assertEqual(r_tcp.id, 0x7788)
                    self.assertEqual(r_tcp.rcode(), dns.rcode.FORMERR)
                    writer.close()
                    await writer.wait_closed()
                finally:
                    await srv.stop()
                    self.assertFalse(pid_p.exists())

        asyncio.run(_run())
