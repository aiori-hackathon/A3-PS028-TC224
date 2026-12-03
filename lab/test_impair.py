#!/usr/bin/env python3
"""
PS-028 Happy Eyeballs Measurement Lab: Automated Tests for Impairment Controller
Work Package A4: Test Suite for lab/impair.py and lab/scenarios.yaml

Executes comprehensive unprivileged unit tests:
- Scenarios YAML structure, types, delays, and exact rule schemas (S0 - S6)
- Project-owned nftables rule generation and anti-flush safety
- tc netem qdisc command generation and baseline delay preservation
- DNS lock coordination, atomic config updates, and A3 backup safety
- Controller lifecycle (apply, clear, rollback, state tracking, self-test)
- CLI argument parsing and dry-run execution
"""

import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import yaml

from lab.test_concurrency import provision_fixture_lock
import lab.impair as impair

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
SCENARIOS_YAML = SCRIPT_DIR / "scenarios.yaml"


class TestScenariosYAML(unittest.TestCase):
    """Validate scenarios.yaml syntax, completeness, and Study Guide specifications."""

    def setUp(self):
        self.assertTrue(SCENARIOS_YAML.is_file(), "scenarios.yaml must exist in lab directory")
        with open(SCENARIOS_YAML, "r", encoding="utf-8") as f:
            self.data = yaml.safe_load(f)

    def test_root_structure(self):
        """Configuration must define lab topology metadata and all 7 scenarios."""
        self.assertIn("version", self.data)
        self.assertIn("lab", self.data)
        self.assertIn("scenarios", self.data)

        lab_cfg = self.data["lab"]
        self.assertEqual(lab_cfg["namespaces"]["router"], "ps028-rt")
        self.assertEqual(lab_cfg["namespaces"]["client"], "ps028-cl")
        self.assertEqual(lab_cfg["namespaces"]["server"], "ps028-sv")
        self.assertEqual(lab_cfg["nftables"]["table"], "ps028_impair")
        self.assertEqual(lab_cfg["nftables"]["family"], "inet")

    def test_all_seven_scenarios_exist(self):
        """All seven Study Guide scenarios S0 through S6 must be defined."""
        scenarios = self.data["scenarios"]
        expected = {"S0", "S1", "S2", "S3", "S4", "S5", "S6"}
        self.assertEqual(set(scenarios.keys()), expected)

    def test_s0_healthy_baseline(self):
        """S0 must represent healthy baseline: ~20ms RTT, 0ms DNS delays, no nft rules."""
        s0 = self.data["scenarios"]["S0"]
        self.assertEqual(s0["name"], "healthy_baseline")
        self.assertEqual(s0["type"], "baseline")
        self.assertEqual(s0["dns"]["A_delay_ms"], 0)
        self.assertEqual(s0["dns"]["AAAA_delay_ms"], 0)
        self.assertEqual(s0["nftables"], [])

        delays = s0["network"]["delays"]
        for iface in ("ps028-rt-sv4", "ps028-sv-rt4", "ps028-rt-sv6", "ps028-sv-rt6"):
            self.assertEqual(delays[iface], "10ms")

    def test_s1_ipv6_syn_blackhole(self):
        """S1 must silently drop IPv6 TCP SYN packets client-to-server."""
        s1 = self.data["scenarios"]["S1"]
        self.assertEqual(s1["name"], "ipv6_syn_blackhole")
        self.assertEqual(s1["type"], "nftables")
        self.assertEqual(len(s1["nftables"]), 1)
        rule = s1["nftables"][0]
        self.assertIn("tcp flags syn / syn,ack drop", rule)
        self.assertIn("oifname \"ps028-rt-sv6\"", rule)
        self.assertIn("2001:db8:2::10", rule)

    def test_s2_ipv6_tcp_rst(self):
        """S2 must actively reject IPv6 TCP SYN packets with TCP RST."""
        s2 = self.data["scenarios"]["S2"]
        self.assertEqual(s2["name"], "ipv6_tcp_rst")
        self.assertEqual(s2["type"], "nftables")
        self.assertEqual(len(s2["nftables"]), 1)
        rule = s2["nftables"][0]
        self.assertIn("tcp flags syn / syn,ack reject with tcp reset", rule)
        self.assertIn("oifname \"ps028-rt-sv6\"", rule)
        self.assertIn("2001:db8:2::10", rule)

    def test_s3_ipv6_rtt_150ms(self):
        """S3 must specify 150ms total IPv6 RTT (75ms symmetric delay on each end)."""
        s3 = self.data["scenarios"]["S3"]
        self.assertEqual(s3["name"], "ipv6_rtt_150ms")
        self.assertEqual(s3["type"], "netem")
        self.assertEqual(s3["network"]["ipv6_rtt_ms"], 150)
        delays = s3["network"]["delays"]
        self.assertEqual(delays["ps028-rt-sv6"], "75ms")
        self.assertEqual(delays["ps028-sv-rt6"], "75ms")
        self.assertEqual(delays["ps028-rt-sv4"], "10ms")
        self.assertEqual(delays["ps028-sv-rt4"], "10ms")

    def test_s4_ipv6_rtt_600ms(self):
        """S4 must specify 600ms total IPv6 RTT (300ms symmetric delay on each end)."""
        s4 = self.data["scenarios"]["S4"]
        self.assertEqual(s4["name"], "ipv6_rtt_600ms")
        self.assertEqual(s4["type"], "netem")
        self.assertEqual(s4["network"]["ipv6_rtt_ms"], 600)
        delays = s4["network"]["delays"]
        self.assertEqual(delays["ps028-rt-sv6"], "300ms")
        self.assertEqual(delays["ps028-sv-rt6"], "300ms")
        self.assertEqual(delays["ps028-rt-sv4"], "10ms")
        self.assertEqual(delays["ps028-sv-rt4"], "10ms")

    def test_s5_ipv6_syn_loss_50pct(self):
        """S5 must drop ~50% IPv6 TCP SYN packets in client-to-server direction only."""
        s5 = self.data["scenarios"]["S5"]
        self.assertEqual(s5["name"], "ipv6_syn_loss_50pct")
        self.assertEqual(s5["type"], "nftables")
        self.assertEqual(len(s5["nftables"]), 1)
        rule = s5["nftables"][0]
        self.assertIn("oifname \"ps028-rt-sv6\"", rule)
        self.assertIn("tcp flags syn / syn,ack", rule)
        self.assertIn("numgen random mod 100 < 50 drop", rule)

    def test_s6_delay_aaaa_500ms(self):
        """S6 must delay AAAA responses by 500ms while A remains immediate (0ms)."""
        s6 = self.data["scenarios"]["S6"]
        self.assertEqual(s6["name"], "delay_aaaa_500ms")
        self.assertEqual(s6["type"], "dns")
        self.assertEqual(s6["dns"]["A_delay_ms"], 0)
        self.assertEqual(s6["dns"]["AAAA_delay_ms"], 500)


class TestNFTablesManagement(unittest.TestCase):
    """Test nftables script generation and anti-flush safety guarantees."""

    @patch("lab.impair.execute_netns_cmd")
    def test_apply_nftables_rules_generation(self, mock_cmd):
        mock_cmd.return_value = (0, "", "")
        rules = ['oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop']

        with patch("lab.impair.is_root", return_value=True):
            impair.apply_nftables_rules(rules, dry_run=False)

        # Ensure delete table was called first, then add table script
        self.assertEqual(mock_cmd.call_count, 2)
        first_call = mock_cmd.call_args_list[0]
        second_call = mock_cmd.call_args_list[1]

        self.assertEqual(first_call[0][0], "ps028-rt")
        self.assertEqual(first_call[0][1], ["nft", "delete", "table", "inet", "ps028_impair"])

        self.assertEqual(second_call[0][0], "ps028-rt")
        self.assertEqual(second_call[0][1], ["nft", "-f", "-"])
        script_sent = second_call[1]["stdin_data"]

        # Check script structure
        self.assertIn("add table inet ps028_impair", script_sent)
        self.assertIn("add chain inet ps028_impair forward { type filter hook forward priority 0; policy accept; }", script_sent)
        self.assertIn(rules[0], script_sent)

        # STRICT SAFETY: Ensure 'flush ruleset' is NEVER sent
        self.assertNotIn("flush ruleset", script_sent)
        self.assertNotIn("flush table", script_sent)

    @patch("lab.impair.execute_netns_cmd")
    def test_clear_nftables_only_deletes_project_table(self, mock_cmd):
        mock_cmd.return_value = (0, "", "")
        with patch("lab.impair.is_root", return_value=True):
            impair.clear_nftables_rules(dry_run=False)

        mock_cmd.assert_called_once_with(
            "ps028-rt",
            ["nft", "delete", "table", "inet", "ps028_impair"],
            dry_run=False,
            check=False
        )

    def test_validate_allowed_s1_s2_s5_rule_structures(self):
        """Valid S1, S2, and S5 rule structures must pass validation."""
        s1_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop'
        s2_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack reject with tcp reset'
        s5_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 100 < 50 drop'

        self.assertEqual(impair.validate_nftables_rule(s1_rule, scenario_id="S1"), s1_rule)
        self.assertEqual(impair.validate_nftables_rule(s2_rule, scenario_id="S2"), s2_rule)
        self.assertEqual(impair.validate_nftables_rule(s5_rule, scenario_id="S5"), s5_rule)

    def test_negative_rejects_empty_or_non_string(self):
        """Rule must reject empty, non-string, or whitespace inputs."""
        for bad in ("", "   ", None, 123, []):
            with self.assertRaises(impair.ImpairmentError):
                impair.validate_nftables_rule(bad)

    def test_negative_rejects_injection_and_forbidden_keywords(self):
        """Reject semicolons, newlines, and dangerous commands."""
        forbidden_cases = [
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop; echo injection',
            'oifname "ps028-rt-sv6"\nip6 daddr 2001:db8:2::10 drop',
            'flush ruleset',
            'flush table inet ps028_impair',
            'delete table inet filter',
            'add table inet evil_table',
        ]
        for case in forbidden_cases:
            with self.subTest(case=case):
                with self.assertRaises(impair.ImpairmentError):
                    impair.validate_nftables_rule(case)

    def test_negative_rejects_unauthorized_interfaces(self):
        """Reject rules targeting host interfaces (eth0, lo, docker0)."""
        unauthorized_ifaces = ["eth0", "lo", "docker0", "ps028-cl-rt", "wlan0"]
        for iface in unauthorized_ifaces:
            with self.subTest(iface=iface):
                rule = f'oifname "{iface}" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop'
                with self.assertRaises(impair.ImpairmentError) as ctx:
                    impair.validate_nftables_rule(rule)
                self.assertIn("unauthorized interface", str(ctx.exception).lower())

    def test_negative_rejects_invalid_or_unauthorized_ips(self):
        """Reject invalid IP syntax or unauthorized destination IPs."""
        bad_ips = [
            ("999.999.999.999", "invalid"),
            ("invalid::ipv6", "invalid"),
            ("2001:4860:4860::8888", "unauthorized destination"),
            ("1.1.1.1", "unauthorized destination"),
        ]
        for ip_str, desc in bad_ips:
            with self.subTest(ip=ip_str, desc=desc):
                rule = f'oifname "ps028-rt-sv6" ip6 daddr {ip_str} tcp flags syn / syn,ack drop'
                with self.assertRaises(impair.ImpairmentError):
                    impair.validate_nftables_rule(rule)

    def test_negative_rejects_missing_tcp_syn_flags(self):
        """Reject rules that omit or specify wrong TCP flags."""
        bad_flag_rules = [
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 drop',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags ack drop',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 udp dport 80 drop',
        ]
        for rule in bad_flag_rules:
            with self.subTest(rule=rule):
                with self.assertRaises(impair.ImpairmentError) as ctx:
                    impair.validate_nftables_rule(rule)
                self.assertIn("tcp syn flags", str(ctx.exception).lower())

    def test_negative_rejects_unsupported_actions(self):
        """Reject unsupported actions (e.g. accept, masquerade, redirect)."""
        bad_actions = [
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack accept',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack masquerade',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack redirect',
        ]
        for rule in bad_actions:
            with self.subTest(rule=rule):
                with self.assertRaises(impair.ImpairmentError) as ctx:
                    impair.validate_nftables_rule(rule)
                self.assertIn("does not match any allowed", str(ctx.exception).lower())

    def test_negative_rejects_invalid_s5_loss_parameters(self):
        """Reject malformed numgen random mod parameters in S5 loss rules."""
        invalid_numgen_rules = [
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 0 < 50 drop',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 100 < 0 drop',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 100 < 100 drop',
            'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 100 < 150 drop',
        ]
        for rule in invalid_numgen_rules:
            with self.subTest(rule=rule):
                with self.assertRaises(impair.ImpairmentError) as ctx:
                    impair.validate_nftables_rule(rule)
                self.assertIn("numgen loss parameters", str(ctx.exception).lower())

    def test_s5_stochastic_policy_metadata_and_rejection_of_false_seed_claims(self):
        """Verifies S5 stochastic policy metadata and ensures no false deterministic seed claims."""
        from lab.replication_contract import S5_RANDOMNESS_POLICY
        self.assertEqual(S5_RANDOMNESS_POLICY["policy_type"], "PROBABILISTIC_KERNEL_NUMGEN")
        self.assertFalse(S5_RANDOMNESS_POLICY["kernel_seedable"])
        self.assertEqual(S5_RANDOMNESS_POLICY["nominal_drop_rate"], 0.50)
        self.assertIn("kernel CSPRNG entropy", S5_RANDOMNESS_POLICY["scientific_rationale"])
        self.assertIn("not seedable from userland", S5_RANDOMNESS_POLICY["scientific_rationale"])

    def test_negative_rejects_cross_scenario_rule_mismatch(self):
        """Reject rules that don't match the designated scenario structure."""
        s1_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop'
        s2_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack reject with tcp reset'
        s5_rule = 'oifname "ps028-rt-sv6" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack numgen random mod 100 < 50 drop'

        # S1 rule in S2 or S5 must fail
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s1_rule, scenario_id="S2")
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s1_rule, scenario_id="S5")

        # S2 rule in S1 or S5 must fail
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s2_rule, scenario_id="S1")
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s2_rule, scenario_id="S5")

        # S5 rule in S1 or S2 must fail
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s5_rule, scenario_id="S1")
        with self.assertRaises(impair.ImpairmentError):
            impair.validate_nftables_rule(s5_rule, scenario_id="S2")

        # S0, S3, S4, S6 must not allow any nftables rules
        for sc in ("S0", "S3", "S4", "S6"):
            with self.assertRaises(impair.ImpairmentError):
                impair.validate_nftables_rule(s1_rule, scenario_id=sc)

    @patch("lab.impair.execute_netns_cmd")
    def test_apply_nftables_rules_rejects_malformed_before_command_execution(self, mock_cmd):
        """apply_nftables_rules must validate rules and abort BEFORE calling execute_netns_cmd."""
        malformed_rule = 'oifname "eth0" ip6 daddr 2001:db8:2::10 tcp flags syn / syn,ack drop'
        with self.assertRaises(impair.ImpairmentError):
            impair.apply_nftables_rules([malformed_rule], dry_run=False)

        # Strictly verify no netns commands were executed
        mock_cmd.assert_not_called()


class TestNetemManagement(unittest.TestCase):
    """Test tc netem command generation and baseline delay preservation."""

    @patch("lab.impair.execute_netns_cmd")
    def test_apply_netem_delays(self, mock_cmd):
        mock_cmd.return_value = (0, "", "")
        delays = {
            "ps028-rt-sv4": "10ms",
            "ps028-sv-rt4": "10ms",
            "ps028-rt-sv6": "75ms",
            "ps028-sv-rt6": "75ms",
        }

        with patch("lab.impair.is_root", return_value=True):
            impair.apply_netem_delays(delays, dry_run=False)

        self.assertEqual(mock_cmd.call_count, 4)
        calls = {call[0][1][4]: (call[0][0], call[0][1][8]) for call in mock_cmd.call_args_list}
        self.assertEqual(calls["ps028-rt-sv4"], ("ps028-rt", "10ms"))
        self.assertEqual(calls["ps028-sv-rt4"], ("ps028-sv", "10ms"))
        self.assertEqual(calls["ps028-rt-sv6"], ("ps028-rt", "75ms"))
        self.assertEqual(calls["ps028-sv-rt6"], ("ps028-sv", "75ms"))

        # STRICT SAFETY: Verify 'replace' is used, never 'del'
        for call in mock_cmd.call_args_list:
            cmd = call[0][1]
            self.assertEqual(cmd[2], "replace")
            self.assertNotIn("del", cmd)

    @patch("lab.impair.execute_netns_cmd")
    def test_restore_baseline_delays(self, mock_cmd):
        mock_cmd.return_value = (0, "", "")
        with patch("lab.impair.is_root", return_value=True):
            impair.restore_baseline_delays(dry_run=False)

        self.assertEqual(mock_cmd.call_count, 4)
        for call in mock_cmd.call_args_list:
            cmd = call[0][1]
            self.assertEqual(cmd[8], "10ms")


class TestDNSCoordinationAndSafety(unittest.TestCase):
    """Test .verify_dns.lock coordination, safe backups, and A3 non-interference."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ps028_dns_test_")
        self.test_dir = Path(self.temp_dir)

        self.lock_file = self.test_dir / ".verify_dns.lock"
        self.dns_config = self.test_dir / "dns_config.json"
        self.dns_bak_a3 = self.test_dir / "dns_config.json.bak"
        self.dns_bak_a4 = self.test_dir / "dns_config.json.impair_bak"
        self.dns_pid = self.test_dir / "dns.pid"

        self.baseline_content = {
            "zone": "he.test.",
            "default_ttl": 1,
            "rules": {
                "A": {"address": "10.0.2.10", "delay_ms": 0, "rcode": "NOERROR"},
                "AAAA": {"address": "2001:db8:2::10", "delay_ms": 0, "rcode": "NOERROR"}
            },
            "behavior": {
                "unknown_domain_rcode": "NXDOMAIN",
                "unsupported_type_rcode": "NOERROR"
            }
        }
        with open(self.dns_config, "w", encoding="utf-8") as f:
            json.dump(self.baseline_content, f, indent=2)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_lock_acquisition_success(self):
        """Uncontended lock must be acquired and released cleanly."""
        with impair.acquire_dns_lock(timeout=1.0, lock_path=self.lock_file):
            self.assertTrue(self.lock_file.exists())

    def test_lock_contention_failure_without_bypass(self):
        """When lock is held by another process, acquisition must fail without bypassing."""
        # Hold lock exclusively in external fd
        fd = os.open(str(self.lock_file), os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

        try:
            with self.assertRaises(impair.LockAcquisitionError):
                with impair.acquire_dns_lock(timeout=0.2, lock_path=self.lock_file):
                    pass
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def test_refuse_if_a3_backup_exists(self):
        """Applying S6 DNS delays must refuse to run if A3's dns_config.json.bak exists."""
        self.dns_bak_a3.write_text("dummy A3 backup content", encoding="utf-8")

        with patch("lab.impair.is_root", return_value=True):
            with self.assertRaises(impair.ImpairmentError) as ctx:
                impair.apply_dns_delays(
                    a_delay_ms=0,
                    aaaa_delay_ms=500,
                    dry_run=False,
                    config_file=self.dns_config,
                    backup_file_a3=self.dns_bak_a3,
                    backup_file_a4=self.dns_bak_a4,
                    lock_file=self.lock_file
                )

            self.assertIn("Existing A3 backup detected", str(ctx.exception))
            # Verify A3 backup was NOT overwritten
            self.assertEqual(self.dns_bak_a3.read_text(encoding="utf-8"), "dummy A3 backup content")

    def test_s6_backup_creation_and_restoration(self):
        """Applying S6 must preserve clean baseline in impair_bak and restore cleanly."""
        with patch("lab.impair.is_root", return_value=True), \
             patch("lab.impair.reload_dns_server") as mock_reload:

            # 1. Apply S6 delays (0ms A, 500ms AAAA)
            impair.apply_dns_delays(
                a_delay_ms=0,
                aaaa_delay_ms=500,
                dry_run=False,
                config_file=self.dns_config,
                backup_file_a3=self.dns_bak_a3,
                backup_file_a4=self.dns_bak_a4,
                lock_file=self.lock_file
            )

            # A4 backup must exist
            self.assertTrue(self.dns_bak_a4.exists())
            with open(self.dns_bak_a4, "r", encoding="utf-8") as f:
                bak_data = json.load(f)
            self.assertEqual(bak_data["rules"]["AAAA"]["delay_ms"], 0)

            # Active config must be updated
            with open(self.dns_config, "r", encoding="utf-8") as f:
                curr_data = json.load(f)
            self.assertEqual(curr_data["rules"]["AAAA"]["delay_ms"], 500)
            self.assertEqual(curr_data["rules"]["A"]["delay_ms"], 0)
            mock_reload.assert_called_once()

            # 2. Restore baseline
            mock_reload.reset_mock()
            impair.restore_dns_baseline(
                dry_run=False,
                config_file=self.dns_config,
                backup_file_a4=self.dns_bak_a4,
                lock_file=self.lock_file
            )

            # Active config must be back to 0ms
            with open(self.dns_config, "r", encoding="utf-8") as f:
                restored_data = json.load(f)
            self.assertEqual(restored_data["rules"]["AAAA"]["delay_ms"], 0)
            self.assertEqual(restored_data["rules"]["A"]["delay_ms"], 0)

            # A4 backup must be removed
            self.assertFalse(self.dns_bak_a4.exists())
            mock_reload.assert_called_once()


class TestControllerLifecycle(unittest.TestCase):
    """Test full controller lifecycle: apply, clear, state recording, rollback."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ps028_ctrl_test_")
        self.state_file = Path(self.temp_dir) / ".impair_state.json"
        self.dns_config = Path(self.temp_dir) / "dns_config.json"
        self.dns_bak_a3 = Path(self.temp_dir) / "dns_config.json.bak"
        self.dns_bak_a4 = Path(self.temp_dir) / "dns_config.json.impair_bak"
        self.lock_file = Path(self.temp_dir) / ".lab.lock"
        shutil.copy2(impair.DNS_CONFIG_FILE, self.dns_config)
        provision_fixture_lock(self, self.lock_file)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    @patch("lab.impair.apply_netem_delays")
    @patch("lab.impair.apply_nftables_rules")
    @patch("lab.impair.clear_nftables_rules")
    @patch("lab.impair.restore_baseline_delays")
    @patch("lab.impair.restore_dns_baseline")
    def test_apply_s1_and_clear(
        self, mock_dns_res, mock_del_res, mock_nft_clr, mock_nft_app, mock_netem_app
    ):
        with patch.object(impair, "STATE_FILE", self.state_file), \
             patch("lab.impair.is_root", return_value=True):

            # Apply S1
            impair.apply_scenario("S1", scenarios_path=SCENARIOS_YAML, dry_run=False, lock_file=self.lock_file)

            # Verify nftables rule applied
            mock_nft_app.assert_called_once()
            rule_arg = mock_nft_app.call_args[0][0][0]
            self.assertIn("tcp flags syn / syn,ack drop", rule_arg)

            # Verify state recorded
            self.assertTrue(self.state_file.exists())
            with open(self.state_file, "r") as f:
                st = json.load(f)
            self.assertEqual(st["active_scenario"], "S1")

            # Clear
            impair.clear_impairments(dry_run=False, lock_file=self.lock_file)
            mock_nft_clr.assert_called()
            mock_del_res.assert_called()
            mock_dns_res.assert_called()
            self.assertFalse(self.state_file.exists())

    @patch("lab.impair.apply_netem_delays")
    @patch("lab.impair.apply_nftables_rules")
    @patch("lab.impair.clear_nftables_rules")
    @patch("lab.impair.restore_baseline_delays")
    @patch("lab.impair.restore_dns_baseline")
    def test_apply_failure_triggers_automatic_rollback(
        self, mock_dns_res, mock_del_res, mock_nft_clr, mock_nft_app, mock_netem_app
    ):
        mock_nft_app.side_effect = RuntimeError("Simulated nftables kernel failure")

        with patch.object(impair, "STATE_FILE", self.state_file), \
             patch("lab.impair.is_root", return_value=True):

            with self.assertRaises(RuntimeError):
                impair.apply_scenario("S1", scenarios_path=SCENARIOS_YAML, dry_run=False, lock_file=self.lock_file)

            # Clear impairments must have been called during rollback
            self.assertTrue(mock_del_res.called)
            self.assertTrue(mock_nft_clr.called)
            self.assertFalse(self.state_file.exists())

    @patch("lab.impair.apply_netem_delays")
    @patch("lab.impair.reload_dns_server")
    def test_apply_s6_root(self, mock_reload, mock_netem):
        """Applying S6 as root sets netem delays and applies DNS delays (A=0, AAAA=500)."""
        with patch.object(impair, "STATE_FILE", self.state_file), \
             patch.object(impair, "DNS_CONFIG_FILE", self.dns_config), \
             patch.object(impair, "DNS_BACKUP_A4", self.dns_bak_a4), \
             patch.object(impair, "DNS_BACKUP_A3", self.dns_bak_a3), \
             patch("lab.impair.is_root", return_value=True):

            impair.apply_scenario("S6", scenarios_path=SCENARIOS_YAML, dry_run=False, lock_file=self.lock_file)

            mock_netem.assert_called()
            with open(self.dns_config, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            self.assertEqual(cfg["rules"]["A"]["delay_ms"], 0)
            self.assertEqual(cfg["rules"]["AAAA"]["delay_ms"], 500)
            self.assertTrue(self.dns_bak_a4.exists())
            self.assertTrue(self.state_file.exists())

    @patch("lab.privileged_helper.run_helper_action")
    def test_apply_s6_unprivileged_delegates_to_helper(self, mock_helper):
        """Unprivileged caller applying S6 routes through privileged helper and succeeds."""
        mock_helper.return_value = {"status": "OK", "scenario_id": "S6"}
        with patch.object(impair, "STATE_FILE", self.state_file), \
             patch("lab.impair.is_root", return_value=False):

            impair.apply_scenario("S6", scenarios_path=SCENARIOS_YAML, dry_run=False, lock_file=self.lock_file)

            self.assertEqual(mock_helper.call_count, 2)
            self.assertEqual(mock_helper.call_args_list[0][0][0], "restore-baseline")
            self.assertEqual(mock_helper.call_args_list[1][0][0], "apply-scenario")
            extra = mock_helper.call_args_list[1][1]["extra_args"]
            self.assertIn("--scenario", extra)
            self.assertIn("S6", extra)
            self.assertTrue(self.state_file.exists())

    @patch("lab.privileged_helper.run_helper_action")
    def test_apply_dns_delays_unprivileged_delegates_to_helper(self, mock_helper):
        """Unprivileged caller calling apply_dns_delays routes through apply-dns helper action."""
        mock_helper.return_value = {"status": "OK", "a_delay_ms": 0, "aaaa_delay_ms": 500}
        with patch("lab.impair.is_root", return_value=False):
            impair.apply_dns_delays(
                a_delay_ms=0,
                aaaa_delay_ms=500,
                dry_run=False,
                lock_file=self.lock_file
            )
            mock_helper.assert_called_once()
            args, kwargs = mock_helper.call_args
            self.assertEqual(args[0], "apply-dns")
            self.assertIn("--a-delay", kwargs["extra_args"])
            self.assertIn("--aaaa-delay", kwargs["extra_args"])

    def test_save_state_cross_device_atomic_portability(self):
        """save_state creates temp file in STATE_FILE.parent and replaces atomically across distinct paths."""
        from pathlib import Path
        isolated_dir = Path(self.temp_dir) / "isolated_cross_device"
        isolated_dir.mkdir()
        isolated_state = isolated_dir / ".impair_state.json"
        with patch.object(impair, "STATE_FILE", isolated_state):
            impair.save_state("S1", {"name": "test_s1", "type": "blackhole"}, dry_run=False)
            self.assertTrue(isolated_state.is_file())
            leftover_temp = list(isolated_dir.glob(".impair_state.json.tmp.*"))
            self.assertEqual(len(leftover_temp), 0)
            with open(isolated_state, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(data["active_scenario"], "S1")
            self.assertEqual(data["metadata"]["name"], "test_s1")


class TestSelfTestBaseline(unittest.TestCase):
    """Test self-test-baseline validation logic."""

    def test_self_test_baseline_unprivileged(self):
        """Unprivileged self-test-baseline validates files and reports status."""
        result = impair.self_test_baseline(dry_run=True)
        self.assertTrue(result)


class TestCLIOptions(unittest.TestCase):
    """Test CLI argument parsing and dry-run execution."""

    def test_parser_subcommands(self):
        parser = impair.build_parser()

        args1 = parser.parse_args(["apply", "S3"])
        self.assertEqual(args1.command, "apply")
        self.assertEqual(args1.scenario, "S3")

        args2 = parser.parse_args(["clear"])
        self.assertEqual(args2.command, "clear")

        args3 = parser.parse_args(["self-test-baseline"])
        self.assertEqual(args3.command, "self-test-baseline")

        args4 = parser.parse_args(["status"])
        self.assertEqual(args4.command, "status")

        args5 = parser.parse_args(["list"])
        self.assertEqual(args5.command, "list")

        args6 = parser.parse_args(["test-scenarios", "--scenario", "S1", "--dry-run"])
        self.assertEqual(args6.command, "test-scenarios")
        self.assertEqual(args6.scenario, "S1")
        self.assertTrue(args6.dry_run)

        args7 = parser.parse_args(["self-test-scenarios", "--scenarios", "S0,S2", "--json"])
        self.assertEqual(args7.command, "self-test-scenarios")
        self.assertEqual(args7.scenarios, "S0,S2")
        self.assertTrue(args7.json)

    def test_dry_run_flag_positions(self):
        parser = impair.build_parser()

        # Flag after subcommand
        args_after = parser.parse_args(["apply", "S2", "--dry-run"])
        self.assertTrue(args_after.dry_run)

        # Flag before subcommand
        args_before = parser.parse_args(["--dry-run", "apply", "S2"])
        self.assertTrue(args_before.dry_run)


class TestFailClosedDNSReload(unittest.TestCase):
    """
    Comprehensive Unit & Regression Tests for Fail-Closed DNS Reload Protocol.
    Verifies Finding C5-04 and Finding A12-CRIT-02 resolution (TC-DNS-01 through TC-DNS-20).
    """

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_dns_reload_test_"))
        self.pid_file = self.temp_dir / "dns.pid"
        self.log_file = self.temp_dir / "dns.log"
        self.config_file = self.temp_dir / "dns_config.json"

        # Baseline config
        with open(impair.DNS_CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        with open(self.config_file, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_reload_fails_closed_missing_pid_file(self):
        """TC-DNS-01: dns.pid does not exist -> raises DNSPIDError."""
        self.assertFalse(self.pid_file.exists())
        with self.assertRaises(impair.DNSPIDError) as ctx:
            impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
        self.assertIn("does not exist", str(ctx.exception))

    def test_reload_fails_closed_invalid_pid_string(self):
        """TC-DNS-02: dns.pid contains invalid string -> raises DNSPIDError."""
        self.pid_file.write_text("invalid_pid\n", encoding="utf-8")
        with self.assertRaises(impair.DNSPIDError) as ctx:
            impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
        self.assertIn("Invalid DNS PID", str(ctx.exception))

    def test_reload_fails_closed_illegal_pid_value(self):
        """TC-DNS-03: dns.pid contains illegal PID <= 1 -> raises DNSPIDError."""
        for bad_pid in ["0", "-1", "1"]:
            self.pid_file.write_text(f"{bad_pid}\n", encoding="utf-8")
            with self.assertRaises(impair.DNSPIDError) as ctx:
                impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
            self.assertIn("must be a user process > 1", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_stale_pid_process_dead(self, mock_kill):
        """TC-DNS-04: Process is dead -> raises DNSPIDError."""
        mock_kill.side_effect = ProcessLookupError("No such process")
        self.pid_file.write_text("99999\n", encoding="utf-8")
        with self.assertRaises(impair.DNSPIDError) as ctx:
            impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
        self.assertIn("not running", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_cmdline_mismatch(self, mock_kill):
        """TC-DNS-05: Process running but cmdline does not match dns_server.py -> raises DNSPIDError."""
        mock_kill.return_value = None
        self.pid_file.write_text("12345\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.read.return_value = b"/bin/bash\x00-i\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSPIDError) as ctx:
                impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
            self.assertIn("does not match dns_server.py", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_proc_cmdline_permission_error(self, mock_kill):
        """TC-DNS-06: Permission denied reading /proc/{pid}/cmdline -> raises DNSPIDError."""
        mock_kill.return_value = None
        self.pid_file.write_text("12345\n", encoding="utf-8")

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                raise PermissionError("Permission denied: /proc/12345/cmdline")
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSPIDError) as ctx:
                impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
            self.assertIn("Permission denied", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_process_dies_before_sighup(self, mock_kill):
        """TC-DNS-07: Process dies between identity verification and SIGHUP -> raises DNSSignalError."""
        def kill_side_effect(pid, sig):
            if sig == 0:
                return None
            if sig == signal.SIGHUP:
                raise ProcessLookupError("Process terminated")
            return None
        mock_kill.side_effect = kill_side_effect
        self.pid_file.write_text("12345\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSSignalError) as ctx:
                impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
            self.assertIn("died before SIGHUP delivery", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_sighup_permission_denied(self, mock_kill):
        """TC-DNS-08: Permission denied sending SIGHUP -> raises DNSSignalError."""
        def kill_side_effect(pid, sig):
            if sig == 0:
                return None
            if sig == signal.SIGHUP:
                raise PermissionError("Operation not permitted")
            return None
        mock_kill.side_effect = kill_side_effect
        self.pid_file.write_text("12345\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSSignalError) as ctx:
                impair.reload_dns_server(pid_file=self.pid_file, log_file=self.log_file, config_file=self.config_file)
            self.assertIn("Permission denied", str(ctx.exception))

    @patch("os.kill")
    def test_reload_success_when_log_confirms(self, mock_kill):
        """TC-DNS-09: SIGHUP confirmed in log -> returns status OK."""
        def kill_side_effect(pid, sig):
            if sig == signal.SIGHUP:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write("[2026-11-12T06:00:00.000Z] [INFO] SIGHUP config reload applied successfully: rules={}\n")
            return None
        mock_kill.side_effect = kill_side_effect
        self.pid_file.write_text("12345\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            res = impair.reload_dns_server(
                pid_file=self.pid_file,
                log_file=self.log_file,
                config_file=self.config_file,
                verify_active_delays=False
            )
            self.assertEqual(res["status"], "OK")
            self.assertEqual(res["pid"], 12345)

    @patch("os.kill")
    def test_reload_fails_closed_when_server_rejects_config(self, mock_kill):
        """TC-DNS-10: SIGHUP config reload rejected in log -> raises DNSConfigurationRejectedError."""
        def kill_side_effect(pid, sig):
            if sig == signal.SIGHUP:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write("[2026-11-12T06:00:00.000Z] [ERROR] SIGHUP config reload rejected: Schema violation.\n")
            return None
        mock_kill.side_effect = kill_side_effect
        self.pid_file.write_text("12345\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSConfigurationRejectedError) as ctx:
                impair.reload_dns_server(
                    pid_file=self.pid_file,
                    log_file=self.log_file,
                    config_file=self.config_file,
                    verify_active_delays=False
                )
            self.assertIn("Schema violation", str(ctx.exception))

    @patch("os.kill")
    def test_reload_fails_closed_on_log_timeout(self, mock_kill):
        """TC-DNS-11: SIGHUP confirmation timeout -> raises DNSConfirmationTimeoutError."""
        mock_kill.return_value = None
        self.pid_file.write_text("12345\n", encoding="utf-8")
        self.log_file.write_text("[2026-11-12T05:59:00.000Z] Server started\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSConfirmationTimeoutError) as ctx:
                impair.reload_dns_server(
                    pid_file=self.pid_file,
                    log_file=self.log_file,
                    config_file=self.config_file,
                    timeout=0.05,
                    verify_active_delays=False
                )
            self.assertIn("Timed out", str(ctx.exception))

    @patch("os.kill")
    def test_reload_tracks_log_offset_to_prevent_stale_confirmation(self, mock_kill):
        """TC-DNS-12: Pre-existing reload line in log does not cause false positive -> raises timeout."""
        mock_kill.return_value = None
        self.pid_file.write_text("12345\n", encoding="utf-8")
        # Write an old success line
        self.log_file.write_text("[2026-11-12T05:50:00.000Z] [INFO] SIGHUP config reload applied successfully: rules={}\n", encoding="utf-8")

        mock_cmd = MagicMock()
        mock_cmd.__enter__.return_value = mock_cmd
        mock_cmd.read.return_value = b"python3\x00lab/dns_server.py\x00"

        real_open = open
        def custom_open(path, *args, **kwargs):
            if str(path).startswith("/proc/"):
                return mock_cmd
            return real_open(path, *args, **kwargs)

        with patch("builtins.open", side_effect=custom_open):
            with self.assertRaises(impair.DNSConfirmationTimeoutError):
                impair.reload_dns_server(
                    pid_file=self.pid_file,
                    log_file=self.log_file,
                    config_file=self.config_file,
                    timeout=0.05,
                    verify_active_delays=False
                )

    @patch("dns.query.udp")
    @patch("time.time")
    def test_active_query_delay_verification_success(self, mock_time, mock_query):
        """TC-DNS-13: Active query delay verified within tolerance."""
        mock_time.side_effect = [100.0, 100.504]  # 504ms elapsed
        resp = MagicMock()
        import dns.rcode
        resp.rcode.return_value = dns.rcode.NOERROR
        rr = MagicMock()
        rr.address = "2001:db8:2::10"
        resp.answer = [[rr]]
        mock_query.return_value = resp

        delay = impair.verify_active_dns_delay(
            expected_delay_ms=500,
            qtype="AAAA",
            expected_addr="2001:db8:2::10",
            tolerance_ms=25.0
        )
        self.assertAlmostEqual(delay, 504.0, delta=0.5)

    @patch("dns.query.udp")
    @patch("time.time")
    def test_active_query_delay_fails_when_outside_tolerance_low(self, mock_time, mock_query):
        """TC-DNS-14: Active query delay outside tolerance (low) -> raises DNSDelayVerificationError."""
        mock_time.side_effect = [100.0, 100.450]  # 450ms elapsed (< 475ms)
        resp = MagicMock()
        import dns.rcode
        resp.rcode.return_value = dns.rcode.NOERROR
        rr = MagicMock()
        rr.address = "2001:db8:2::10"
        resp.answer = [[rr]]
        mock_query.return_value = resp

        with self.assertRaises(impair.DNSDelayVerificationError) as ctx:
            impair.verify_active_dns_delay(
                expected_delay_ms=500,
                qtype="AAAA",
                expected_addr="2001:db8:2::10",
                tolerance_ms=25.0
            )
        self.assertIn("outside expected", str(ctx.exception))

    @patch("dns.query.udp")
    @patch("time.time")
    def test_active_query_delay_fails_when_outside_tolerance_high(self, mock_time, mock_query):
        """TC-DNS-15: Active query delay outside tolerance (high) -> raises DNSDelayVerificationError."""
        mock_time.side_effect = [100.0, 100.540]  # 540ms elapsed (> 525ms)
        resp = MagicMock()
        import dns.rcode
        resp.rcode.return_value = dns.rcode.NOERROR
        rr = MagicMock()
        rr.address = "2001:db8:2::10"
        resp.answer = [[rr]]
        mock_query.return_value = resp

        with self.assertRaises(impair.DNSDelayVerificationError) as ctx:
            impair.verify_active_dns_delay(
                expected_delay_ms=500,
                qtype="AAAA",
                expected_addr="2001:db8:2::10",
                tolerance_ms=25.0
            )
        self.assertIn("outside expected", str(ctx.exception))

    @patch("dns.query.udp")
    @patch("time.time")
    def test_active_query_fails_on_rcode_error(self, mock_time, mock_query):
        """TC-DNS-16: Active query returns SERVFAIL -> raises DNSDelayVerificationError."""
        mock_time.side_effect = [100.0, 100.050]
        resp = MagicMock()
        import dns.rcode
        resp.rcode.return_value = dns.rcode.SERVFAIL
        mock_query.return_value = resp

        with self.assertRaises(impair.DNSDelayVerificationError) as ctx:
            impair.verify_active_dns_delay(
                expected_delay_ms=0,
                qtype="A",
                expected_addr="10.0.2.10",
                tolerance_ms=25.0
            )
        self.assertIn("SERVFAIL", str(ctx.exception))

    @patch("dns.query.udp")
    @patch("time.time")
    def test_active_query_fails_on_address_mismatch(self, mock_time, mock_query):
        """TC-DNS-17: Active query returns wrong address -> raises DNSDelayVerificationError."""
        mock_time.side_effect = [100.0, 100.010]
        resp = MagicMock()
        import dns.rcode
        resp.rcode.return_value = dns.rcode.NOERROR
        rr = MagicMock()
        rr.address = "10.0.99.99"
        resp.answer = [[rr]]
        mock_query.return_value = resp

        with self.assertRaises(impair.DNSDelayVerificationError) as ctx:
            impair.verify_active_dns_delay(
                expected_delay_ms=0,
                qtype="A",
                expected_addr="10.0.2.10",
                tolerance_ms=25.0
            )
        self.assertIn("expected address 10.0.2.10", str(ctx.exception))

    @patch("lab.impair.reload_dns_server", side_effect=impair.DNSPIDError("Stale PID"))
    def test_apply_dns_delays_fails_closed_if_reload_fails(self, mock_reload):
        """TC-DNS-18: apply_dns_delays propagates DNSReloadError."""
        with patch.object(impair, "DNS_CONFIG_FILE", self.config_file), \
             patch.object(impair, "DNS_BACKUP_A4", self.temp_dir / "a4.bak"), \
             patch.object(impair, "DNS_BACKUP_A3", self.temp_dir / "a3.bak"), \
             patch("lab.impair.is_root", return_value=True):
            with self.assertRaises(impair.DNSPIDError):
                impair.apply_dns_delays(a_delay_ms=0, aaaa_delay_ms=500, dry_run=False)

    @patch("lab.impair.reload_dns_server", side_effect=impair.DNSSignalError("Signal failed"))
    def test_restore_dns_baseline_fails_closed_if_reload_fails(self, mock_reload):
        """TC-DNS-19: restore_dns_baseline propagates DNSReloadError and retains backup."""
        bak_file = self.temp_dir / "dns_backup_a4.json"
        with open(impair.DNS_CONFIG_FILE, "r", encoding="utf-8") as f:
            valid_cfg = f.read()
        bak_file.write_text(valid_cfg, encoding="utf-8")
        with patch.object(impair, "DNS_CONFIG_FILE", self.config_file), \
             patch.object(impair, "DNS_BACKUP_A4", bak_file), \
             patch.object(impair, "DNS_BACKUP_A3", self.temp_dir / "a3.bak"), \
             patch("lab.impair.is_root", return_value=True):
            with self.assertRaises(impair.DNSSignalError):
                impair.restore_dns_baseline(
                    dry_run=False,
                    config_file=self.config_file,
                    backup_file_a4=bak_file,
                    lock_file=self.temp_dir / ".dns.lock"
                )
            self.assertTrue(bak_file.exists(), "Backup must be retained on failure")

    def test_self_test_baseline_fails_when_dns_pid_missing(self):
        """TC-DNS-20: self_test_baseline fails closed (returns False) when DNS PID file is missing in live mode."""
        missing_pid = self.temp_dir / "nonexistent.pid"
        with patch.object(impair, "DNS_PID_FILE", missing_pid):
            passed = impair.self_test_baseline(dry_run=False)
            self.assertFalse(passed, "self_test_baseline must return False when DNS PID file is missing")


class TestS6DnsLifecycleAndRecovery(unittest.TestCase):
    """Regression coverage for R8 (ps028-cl active DNS verification, config forwarding, and A4 backup retention)."""

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix="ps028_s6_dns_"))
        self.config_file = self.temp_dir / "dns_config.json"
        self.bak_a3 = self.temp_dir / "dns_config.json.bak"
        self.bak_a4 = self.temp_dir / "dns_config.json.impair_bak"
        self.lock_file = self.temp_dir / ".dns.lock"
        self.baseline_cfg = json.loads(impair.DNS_CONFIG_FILE.read_text(encoding="utf-8"))
        self.baseline_cfg["rules"]["A"]["delay_ms"] = 0
        self.baseline_cfg["rules"]["AAAA"]["delay_ms"] = 0
        self.config_file.write_text(json.dumps(self.baseline_cfg), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_apply_and_restore_pass_client_netns_and_config_path(self):
        with patch("lab.impair.is_root", return_value=True), \
             patch("lab.impair.reload_dns_server") as mock_reload:
            impair.apply_dns_delays(
                a_delay_ms=0,
                aaaa_delay_ms=500,
                dry_run=False,
                config_file=self.config_file,
                backup_file_a3=self.bak_a3,
                backup_file_a4=self.bak_a4,
                lock_file=self.lock_file,
            )
            mock_reload.assert_called_once_with(
                dry_run=False, config_file=self.config_file, netns=impair.CLIENT_NETNS
            )
            self.assertTrue(self.bak_a4.exists())

            mock_reload.reset_mock()
            impair.restore_dns_baseline(
                dry_run=False,
                config_file=self.config_file,
                backup_file_a4=self.bak_a4,
                lock_file=self.lock_file,
            )
            mock_reload.assert_called_once_with(
                dry_run=False, config_file=self.config_file, netns=impair.CLIENT_NETNS
            )
            self.assertFalse(self.bak_a4.exists())

    def test_restore_without_backup_still_reloads_and_verifies_when_disk_is_zero(self):
        with patch("lab.impair.is_root", return_value=True), \
             patch("lab.impair.reload_dns_server") as mock_reload:
            impair.restore_dns_baseline(
                dry_run=False,
                config_file=self.config_file,
                backup_file_a4=self.bak_a4,
                lock_file=self.lock_file,
            )
            mock_reload.assert_called_once_with(
                dry_run=False, config_file=self.config_file, netns=impair.CLIENT_NETNS
            )

    def test_restore_retains_a4_backup_on_active_verification_or_corrupt_backup_failure(self):
        self.bak_a4.write_text(json.dumps(self.baseline_cfg), encoding="utf-8")
        with patch("lab.impair.is_root", return_value=True), \
             patch("lab.impair.reload_dns_server", side_effect=impair.DNSDelayVerificationError("active check failed")):
            with self.assertRaises(impair.DNSDelayVerificationError):
                impair.restore_dns_baseline(
                    dry_run=False,
                    config_file=self.config_file,
                    backup_file_a4=self.bak_a4,
                    lock_file=self.lock_file,
                )
        self.assertTrue(self.bak_a4.exists(), "A4 backup must remain when active verification fails")

        # Corrupt backup must also be rejected and retained (never retired via fallback)
        self.bak_a4.write_text("{corrupt-json", encoding="utf-8")
        with patch("lab.impair.is_root", return_value=True):
            with self.assertRaises(impair.ImpairmentError):
                impair.restore_dns_baseline(
                    dry_run=False,
                    config_file=self.config_file,
                    backup_file_a4=self.bak_a4,
                    lock_file=self.lock_file,
                )
        self.assertTrue(self.bak_a4.exists(), "Corrupt A4 backup must not be silently unlinked")

    def test_safe_recovery_from_existing_a4_backup_when_on_disk_already_zero(self):
        # Matches JARVIS state: on-disk A/AAAA delays are 0, A4 backup exists
        self.bak_a4.write_text(json.dumps(self.baseline_cfg), encoding="utf-8")
        with patch("lab.impair.is_root", return_value=True), \
             patch("lab.impair.reload_dns_server") as mock_reload:
            impair.restore_dns_baseline(
                dry_run=False,
                config_file=self.config_file,
                backup_file_a4=self.bak_a4,
                lock_file=self.lock_file,
            )
            mock_reload.assert_called_once_with(
                dry_run=False, config_file=self.config_file, netns=impair.CLIENT_NETNS
            )
        self.assertFalse(self.bak_a4.exists())

    def test_production_host_namespace_fallback_rejected(self):
        pid_file = self.temp_dir / "dns.pid"
        log_file = self.temp_dir / "dns.log"
        pid_file.write_text("12345\n", encoding="utf-8")
        log_file.write_text("", encoding="utf-8")

        def fake_kill(pid, sig):
            if sig == signal.SIGHUP:
                with open(log_file, "a", encoding="utf-8") as f:
                    f.write("[2026-12-03T04:00:00Z] [INFO] SIGHUP config reload applied successfully: rules={}\n")

        with patch("lab.privileged_helper.safe_signal_process", return_value=(True, "OK")) as mock_sig, \
             patch("lab.impair.verify_dns_process_identity", return_value=12345):
            # Trigger SIGHUP log confirmation via side effect
            def sig_side_effect(*args, **kwargs):
                fake_kill(12345, signal.SIGHUP)
                return True, "OK"
            mock_sig.side_effect = sig_side_effect
            with self.assertRaises(impair.DNSDelayVerificationError) as ctx:
                impair.reload_dns_server(
                    dry_run=False,
                    pid_file=pid_file,
                    log_file=log_file,
                    config_file=self.config_file,
                    verify_active_delays=True,
                    dns_server_ip=impair.DNS_SERVER_IP,
                    netns=None,
                )
        self.assertIn("host-namespace fallback is prohibited", str(ctx.exception))

    def test_netns_active_dns_delay_parses_transaction_time_and_rejects_bad_rcode_or_answer(self):
        qname = impair.VERIFY_QUERY_DOMAIN
        good_dig = (
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234\n"
            ";; ANSWER SECTION:\n"
            f"{qname}\t\t1\tIN\tAAAA\t2001:db8:2::10\n"
            ";; Query time: 503 msec\n"
        )
        with patch("lab.impair.execute_netns_cmd", return_value=(0, good_dig, "")) as mock_exec:
            elapsed = impair.verify_active_dns_delay(
                expected_delay_ms=500,
                qtype="AAAA",
                expected_addr="2001:db8:2::10",
                netns="ps028-cl",
            )
        self.assertEqual(elapsed, 503.0)
        cmd = mock_exec.call_args.args[1]
        self.assertIn("-r", cmd)

        for bad_out in (
            ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n;; Query time: 500 msec\n",
            f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n{qname} 1 IN AAAA 2001:db8:2::99\n;; Query time: 500 msec\n",
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\nwrong.domain. 1 IN AAAA 2001:db8:2::10\n;; Query time: 500 msec\n",
            f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n{qname} 1 IN AAAA 2001:db8:2::10\n",
        ):
            with self.subTest(bad_out=bad_out[:45]), \
                 patch("lab.impair.execute_netns_cmd", return_value=(0, bad_out, "")):
                with self.assertRaises(impair.DNSDelayVerificationError):
                    impair.verify_active_dns_delay(
                        expected_delay_ms=500,
                        qtype="AAAA",
                        expected_addr="2001:db8:2::10",
                        netns="ps028-cl",
                    )


if __name__ == "__main__":
    unittest.main()
