"""Provenance, safety, error-rejection, and RVC independence tests."""

import asyncio
import csv
import tempfile
import unittest
from pathlib import Path

from research.racog.compute_racog import evaluate_trial_racog
from research.racog.event_reconciliation import load_attempts_ledger
from research.racog.reference_client.variants import RVC_VARIANTS, RvcVariantConfig
from research.racog.reference_policy import POLICY_FT_SERVICE_AWARE, build_nominal_handshake_reference
from research.racog.schema import DnsAnswerState, DnsReadinessSummary, EligibilityStatus, TcpEvidenceSummary


class TestProvenanceAndSafety(unittest.TestCase):
    def test_missing_and_duplicate_ledger_rejection(self):
        with self.assertRaises(FileNotFoundError):
            load_attempts_ledger(Path("/nonexistent/does/not/exist/attempts.csv"))

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "dup.csv"
            with open(p, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["trial_id", "scenario_id"])
                w.writerow(["t-1", "S0"])
                w.writerow(["t-1", "S0"])
            with self.assertRaises(ValueError):
                load_attempts_ledger(p)

    def test_invalid_chronology_and_capture_incomplete(self):
        dns = DnsReadinessSummary(
            target_hostname="trial.he.test",
            q_earliest_s=10.000, q4_s=10.000, q6_s=10.000, qh_s=10.000,
            a4_s=10.010, a6_s=10.010, ah_s=10.005, b6_s=10.010, bh_s=10.005, a0_s=10.010,
            a4_state=DnsAnswerState.POSITIVE, a6_state=DnsAnswerState.POSITIVE, service_state=DnsAnswerState.NEGATIVE,
            has_unsupported_service_params=False,
        )
        # S0 precedes A0 -> INVALID_EVENT_CHRONOLOGY
        tcp_bad = TcpEvidenceSummary(
            target_ips=("10.0.2.10", "2001:db8:2::10"),
            s0_s=10.002, s0_family="IPv6", s0_stream_id="0", s0_frame=1,
            sw_s=10.002, cw_s=10.022, w_family="IPv6",
            primary_stream_id="0", primary_http_status=200,
            primary_handshake_completed=True, primary_flow_correlated=True,
            sw_first_completed_s=10.002, cw_first_completed_s=10.022,
            w_first_completed_family="IPv6", first_completed_stream_id="0",
            first_syn_ipv4_s=None, first_syn_ipv6_s=10.002,
            first_server_rst_ipv6_s=None, first_server_rst_ipv4_s=None,
            race_membership_uncertain=False, race_uncertainty_reason=None,
        )
        href = build_nominal_handshake_reference("S0")
        res_chrono = evaluate_trial_racog(dns, tcp_bad, POLICY_FT_SERVICE_AWARE, href)
        self.assertEqual(res_chrono.racog_p_eligibility, EligibilityStatus.INVALID_EVENT_CHRONOLOGY)

        res_cap = evaluate_trial_racog(dns, tcp_bad, POLICY_FT_SERVICE_AWARE, href, capture_incomplete=True)
        self.assertEqual(res_cap.racog_p_eligibility, EligibilityStatus.CAPTURE_INCOMPLETE)

    def test_rvc_independence_and_no_negative_timers(self):
        import ast

        client_src = Path(__file__).resolve().parent.parent / "reference_client" / "client.py"
        variants_src = Path(__file__).resolve().parent.parent / "reference_client" / "variants.py"
        forbidden = ("reference_simulator", "reference_policy", "compute_racog")
        for src_path in (client_src, variants_src):
            tree = ast.parse(src_path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for bad in forbidden:
                            self.assertNotIn(bad, alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    for bad in forbidden:
                        self.assertNotIn(bad, node.module)

        with self.assertRaises(ValueError):
            RvcVariantConfig("BAD", rd_ms=-1.0, cad_ms=250.0)
        self.assertIn("RVC-BASE", RVC_VARIANTS)

    def test_no_private_maintainer_paths_in_racog_source(self):
        racog_dir = Path(__file__).resolve().parent.parent
        for py in racog_dir.rglob("*.py"):
            if py.name == "test_provenance.py":
                continue
            txt = py.read_text(encoding="utf-8")
            self.assertNotIn("/home/" + "indrani", txt)
            self.assertNotIn("/Users/", txt)

    def test_rvc_loopback_software_execution(self):
        import socket
        import struct
        from research.racog.reference_client.client import run_rvc_trial

        async def _run():
            # Ephemeral localhost UDP DNS responder returning A=127.0.0.1, AAAA=::1 (or NODATA), HTTPS=NODATA
            class LoopbackDns(asyncio.DatagramProtocol):
                def connection_made(self, transport):
                    self.transport = transport

                def datagram_received(self, data, addr):
                    tx_id, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", data[:12])
                    off = 12
                    while off < len(data) and data[off] != 0:
                        off += 1 + data[off]
                    q_end = off + 1 + 4
                    question = data[12:q_end]
                    qtype, _ = struct.unpack("!HH", data[off + 1 : q_end])
                    if qtype == 1:
                        hdr = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
                        ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 1, 4) + socket.inet_aton("127.0.0.1")
                        self.transport.sendto(hdr + question + ans, addr)
                    else:
                        hdr = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 0, 0, 0)
                        self.transport.sendto(hdr + question, addr)

            loop = asyncio.get_running_loop()
            dns_transport, _ = await loop.create_datagram_endpoint(LoopbackDns, local_addr=("127.0.0.1", 0))
            dns_port = dns_transport.get_extra_info("sockname")[1]

            async def _http_handler(reader, writer):
                await reader.read(1024)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await writer.drain()
                writer.close()

            srv = await asyncio.start_server(_http_handler, "127.0.0.1", 0)
            http_port = srv.sockets[0].getsockname()[1]
            try:
                res = await run_rvc_trial(
                    variant=RVC_VARIANTS["RVC-BASE"],
                    hostname="loopback.he.test",
                    dns_server="127.0.0.1",
                    dns_port=dns_port,
                    http_port=http_port,
                    timeout_s=3.0,
                    seed=1,
                )
                self.assertEqual(res["status"], "OK")
                self.assertEqual(res["winning_family"], "IPv4")
                self.assertEqual(res["http_status"], 200)
                ev_names = [e["event"] for e in res["events"]]
                self.assertIn("DNS_QUERY_SENT", ev_names)
                self.assertIn("SOCKET_CONNECT_START", ev_names)
                self.assertIn("HTTP_RESPONSE_RECEIVED", ev_names)
            finally:
                srv.close()
                await srv.wait_closed()
                dns_transport.close()

        asyncio.run(_run())

    def test_historical_sample_pcap_dissection_smoke(self):
        import shutil
        from research.racog.dns_extractor import extract_dns_readiness
        from research.racog.tcp_extractor import extract_tcp_evidence

        if not shutil.which("tshark"):
            self.skipTest("tshark not available")
        repo_root = Path(__file__).resolve().parent.parent.parent.parent
        pcap = repo_root / "lab" / "campaigns" / "ps028-a10-live-20261030-01" / "trials" / "trial-20261029205425-6cb90a54" / "capture.pcap"
        if not pcap.is_file():
            self.skipTest("Historical sample PCAP missing")
        dns_s = extract_dns_readiness(pcap, "trial-20261029205425-6cb90a54", "69fd", "trial-20261029205425-6cb90a54.he.test")
        tcp_s = extract_tcp_evidence(pcap, "trial-20261029205425-6cb90a54.he.test")
        href = build_nominal_handshake_reference("S0")
        res = evaluate_trial_racog(dns_s, tcp_s, POLICY_FT_SERVICE_AWARE, href)
        self.assertEqual(res.racog_p_eligibility, EligibilityStatus.ELIGIBLE)
        self.assertAlmostEqual(res.decomposition_residual_ms, 0.0, places=9)

