#!/usr/bin/env python3
"""
PS-028 Happy Eyeballs Measurement Lab: Scenario Self-Test Harness
Work Package A5: Automated Self-Test and Validation Suite for Scenarios S0 - S6

Executes repeatable, verifiable end-to-end self-tests for each Study Guide scenario:
  - S0: Dual-stack HTTP, DNS (A & AAAA), and baseline latency (~20ms RTT)
  - S1: IPv4 HTTP succeeds; IPv6 TCP SYN times out (blackhole drop)
  - S2: IPv4 HTTP succeeds and stays at baseline; IPv6 TCP SYN actively rejected with TCP RST
  - S3: IPv6 RTT near 150ms; IPv4 RTT stays near baseline (~20ms); HTTP succeeds
  - S4: IPv6 RTT near 600ms; IPv4 RTT stays near baseline (~20ms); HTTP succeeds
  - S5: Measure SYN packet count, dropped packets, and observed loss % (~50% with random variation)
  - S6: A resolves immediately (<100ms); AAAA is delayed approximately 500ms (450-750ms)

LIFECYCLE GUARANTEE:
  Always clears impairments and runs `sudo python3 lab/impair.py self-test-baseline`
  after each live scenario to prevent cross-scenario contamination and maintain baseline invariants.
"""

import argparse
import concurrent.futures
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import stat
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
import uuid

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_SCENARIOS_PATH = SCRIPT_DIR / "scenarios.yaml"
DEFAULT_EVIDENCE_DIR = REPO_ROOT / "lab" / "derived" / "phase-c" / "self_tests"

# Safe imports supporting both module and direct script execution
try:
    import lab.impair as impair
except ImportError:
    import impair

try:
    import lab.concurrency as concurrency
except ImportError:
    import concurrency

lab_concurrency = concurrency

try:
    import lab.identity as identity
except ImportError:
    import identity

CLIENT_NETNS = "ps028-cl"
ROUTER_NETNS = "ps028-rt"
SERVER_NETNS = "ps028-sv"

DNS_SERVER_IP = "10.0.1.1"
DNS_DOMAIN = "he.test"
SERVER_IPV4 = "10.0.2.10"
SERVER_IPV6 = "2001:db8:2::10"

# Baseline RTT tolerances in milliseconds (nominal ~20ms)
BASELINE_RTT_MIN = 15.0
BASELINE_RTT_MAX = 27.0

# S3 IPv6 RTT tolerance in milliseconds (nominal 150ms: 75ms + 75ms)
S3_IPV6_RTT_MIN = 135.0
S3_IPV6_RTT_MAX = 175.0

# S4 IPv6 RTT tolerance in milliseconds (nominal 600ms: 300ms + 300ms)
S4_IPV6_RTT_MIN = 550.0
S4_IPV6_RTT_MAX = 660.0

# S6 DNS delay tolerances in milliseconds
S6_A_MAX_DELAY_MS = 100.0
S6_AAAA_MIN_DELAY_MS = 450.0
S6_AAAA_MAX_DELAY_MS = 750.0

# S5 SYN loss tolerance percentage bounds (nominal 50%, random variation allowed)
S5_LOSS_MIN_PCT = 20.0
S5_LOSS_MAX_PCT = 80.0

REQUIRED_S5_COUNTERS = ("syn_total", "syn_dropped", "syn_not_dropped")


def validate_probe_count(probe_count: Any) -> int:
    """
    Validate that probe count is a positive integer (> 0).
    Rejects probe_count <= 0 before applying any scenario or executing measurement.
    """
    if isinstance(probe_count, bool) or not isinstance(probe_count, int):
        raise impair.ImpairmentError(
            f"Invalid probe count: {probe_count!r}. Probe count must be a positive integer (> 0)."
        )
    if probe_count <= 0:
        raise impair.ImpairmentError(
            f"Invalid probe count: {probe_count}. Probe count must be greater than zero (> 0)."
        )
    return probe_count


# ==============================================================================
# Network Measurement Probes (Executed in Client Namespace)
# ==============================================================================

def measure_ping_rtt(
    target_ip: str,
    is_ipv6: bool = False,
    count: int = 4,
    timeout: float = 2.0,
    interval: float = 0.2,
    netns: str = CLIENT_NETNS,
    dry_run: bool = False,
    simulated_rtt: Optional[float] = None,
    lock_file: Optional[Path] = None,
) -> float:
    """
    Measure average ping round-trip time (ms) to target_ip inside netns.
    Parses and calculates RTT once, in milliseconds, directly from ping output.
    Ping measures round-trip time; the returned value is never doubled or scaled.
    """
    if dry_run:
        val = simulated_rtt if simulated_rtt is not None else 20.0
        impair.log_info(f"[DRY-RUN] Ping {target_ip} in {netns} (simulated mean RTT: {val:.2f}ms)")
        return val

    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        extra = [
            "--target-ip", str(target_ip),
            "--count", str(count),
            "--timeout", str(timeout),
            "--interval", str(interval),
            "--netns", str(netns),
        ]
        if is_ipv6 or ":" in str(target_ip):
            extra.append("--ipv6")
        try:
            res = priv_helper.run_helper_action(
                "probe-ping",
                extra_args=extra,
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock,
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(res, dict) or res.get("status") != "OK":
            raise impair.ImpairmentError(f"Ping probe returned unexpected helper status: {res!r}")
        rtt_val = res.get("mean_rtt_ms")
        if isinstance(rtt_val, bool) or not isinstance(rtt_val, (int, float)) or not math.isfinite(float(rtt_val)):
            raise impair.ImpairmentError(f"Ping probe returned invalid mean_rtt_ms: {rtt_val!r}")
        return float(rtt_val)

    ping_bin = "ping"
    cmd = [ping_bin]
    if is_ipv6 or ":" in target_ip:
        cmd.append("-6")
    cmd.extend(["-c", str(count), "-i", str(interval), "-W", str(int(timeout)), target_ip])

    rc, stdout, stderr = impair.execute_netns_cmd(netns, cmd, check=False)
    if rc != 0:
        raise impair.ImpairmentError(
            f"Ping to {target_ip} in {netns} failed (exit code {rc}): {stderr.strip() or stdout.strip()}"
        )

    # Robustly parse the ping statistics summary line:
    # Linux iputils format: rtt min/avg/max/mdev = 150.112/150.309/150.512/0.145 ms
    # BSD/macOS format: round-trip min/avg/max/stddev = ...
    match = re.search(
        r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)",
        stdout,
    )
    if not match:
        match = re.search(r"(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)", stdout)
    if not match:
        raise impair.ImpairmentError(f"Could not parse ping summary from stdout: {stdout.strip()}")

    # Extract average RTT once directly in milliseconds from group 2 (avg).
    # RTT is the complete round-trip duration measured by ping; do not double or recalculate.
    mean_rtt = float(match.group(2))
    return mean_rtt


def query_dns_with_timing(
    qtype: str,
    domain: str = DNS_DOMAIN,
    server_ip: str = DNS_SERVER_IP,
    netns: str = CLIENT_NETNS,
    timeout: float = 2.0,
    dry_run: bool = False,
    simulated_delay_ms: Optional[float] = None,
    lock_file: Optional[Path] = None,
) -> Tuple[str, float]:
    """
    Execute a DNS query using dig from netns, measuring elapsed resolution time.
    Returns (resolved_address, elapsed_ms).
    """
    if dry_run:
        expected_addr = SERVER_IPV4 if qtype == "A" else SERVER_IPV6
        delay = simulated_delay_ms if simulated_delay_ms is not None else 5.0
        impair.log_info(f"[DRY-RUN] DNS query {qtype} {domain} via {server_ip} -> {expected_addr} ({delay:.1f}ms)")
        return expected_addr, delay

    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        try:
            res = priv_helper.run_helper_action(
                "probe-dns",
                extra_args=[
                    "--qtype", str(qtype),
                    "--domain", str(domain),
                    "--server-ip", str(server_ip),
                    "--port", "53",
                    "--timeout", str(timeout),
                    "--netns", str(netns),
                ],
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock,
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(res, dict) or res.get("status") != "OK":
            raise impair.ImpairmentError(f"DNS probe returned unexpected helper status: {res!r}")
        addr = res.get("address")
        elapsed_ms = res.get("elapsed_ms")
        if not isinstance(addr, str) or not addr.strip():
            raise impair.ImpairmentError(f"DNS probe returned invalid address: {addr!r}")
        if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, (int, float)) or not math.isfinite(float(elapsed_ms)):
            raise impair.ImpairmentError(f"DNS probe returned invalid elapsed_ms: {elapsed_ms!r}")
        return addr, float(elapsed_ms)

    dig_cmd = [
        "dig",
        "-r",
        f"@{server_ip}",
        "-p", "53",
        domain,
        qtype,
        f"+time={max(1, math.ceil(timeout))}",
        "+tries=1",
        "+stats"
    ]

    rc, stdout, stderr = impair.execute_netns_cmd(netns, dig_cmd, check=False)

    if rc != 0:
        raise impair.ImpairmentError(f"DNS query {qtype} failed (rc={rc}): {stderr.strip()}")

    # Parse address from answer section
    address = None
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 5 and parts[3] == qtype:
            address = parts[4]
            break

    if not address:
        raise impair.ImpairmentError(f"No {qtype} record found in DNS response:\n{stdout}")

    # Parse DNS transaction duration from dig stdout's ';; Query time: N msec' line
    time_match = re.search(r";;\s*Query time:(.*)$", stdout, re.IGNORECASE | re.MULTILINE)
    if not time_match:
        raise impair.ImpairmentError(f"Missing query time in dig output:\n{stdout}")

    val_str = time_match.group(1).strip()
    msec_match = re.match(r"^(\d+(?:\.\d+)?)\s*msec$", val_str, re.IGNORECASE)
    if not msec_match:
        raise impair.ImpairmentError(f"Malformed query time '{val_str}' in dig output:\n{stdout}")

    elapsed_ms = float(msec_match.group(1))

    return address, elapsed_ms


def probe_http(
    url: str,
    timeout: float = 3.0,
    netns: str = CLIENT_NETNS,
    dry_run: bool = False,
    lock_file: Optional[Path] = None,
) -> Tuple[int, float]:
    """
    Execute HTTP GET request via curl inside netns.
    Returns (http_status_code, elapsed_ms).
    """
    if dry_run:
        impair.log_info(f"[DRY-RUN] HTTP GET {url} in {netns} -> 200 OK (20.0ms)")
        return 200, 20.0

    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        try:
            res = priv_helper.run_helper_action(
                "probe-http",
                extra_args=[
                    "--url", str(url),
                    "--timeout", str(timeout),
                    "--netns", str(netns),
                ],
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock,
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(res, dict) or res.get("status") != "OK":
            raise impair.ImpairmentError(f"HTTP probe returned unexpected helper status: {res!r}")
        code = res.get("status_code")
        elapsed_ms = res.get("elapsed_ms")
        if isinstance(code, bool) or not isinstance(code, int):
            raise impair.ImpairmentError(f"HTTP probe returned invalid status_code: {code!r}")
        if isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, (int, float)) or not math.isfinite(float(elapsed_ms)):
            raise impair.ImpairmentError(f"HTTP probe returned invalid elapsed_ms: {elapsed_ms!r}")
        return int(code), float(elapsed_ms)

    curl_cmd = [
        "curl",
        "-q",
        "--noproxy", "*",
        "--max-redirs", "0",
        "--proto", "=http",
        "--globoff",
        "-s",
        "-S",
        "-o", "/dev/null",
        "-w", "%{http_code}",
        "--connect-timeout", str(timeout),
        "-m", str(timeout + 2.0),
        "--",
        url
    ]

    t_start = time.perf_counter()
    rc, stdout, stderr = impair.execute_netns_cmd(netns, curl_cmd, check=False)
    elapsed_ms = (time.perf_counter() - t_start) * 1000.0

    if rc != 0:
        raise impair.ImpairmentError(f"HTTP GET {url} failed (curl rc={rc}): {stderr.strip()}")

    status_str = stdout.strip()
    try:
        status_code = int(status_str)
    except ValueError:
        raise impair.ImpairmentError(f"Invalid HTTP status code returned: '{status_str}'")

    return status_code, elapsed_ms


def probe_tcp_connect(
    target_ip: str,
    port: int = 80,
    timeout: float = 2.0,
    netns: str = CLIENT_NETNS,
    dry_run: bool = False,
    simulated_outcome: Optional[str] = None,
    lock_file: Optional[Path] = None,
) -> Tuple[str, float]:
    """
    Attempt TCP connection from netns to target_ip:port.
    Returns (outcome, elapsed_sec) where outcome is one of:
      - 'connected': 3-way handshake succeeded
      - 'timeout': connection timed out waiting for SYN-ACK
      - 'refused': connection actively rejected with TCP RST
      - 'error': other connection failure
    """
    if dry_run:
        outcome = simulated_outcome or "connected"
        el = 2.0 if outcome == "timeout" else 0.02
        impair.log_info(f"[DRY-RUN] TCP connect to [{target_ip}]:{port} -> {outcome} ({el*1000:.1f}ms)")
        return outcome, el

    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        try:
            res = priv_helper.run_helper_action(
                "probe-tcp-connect",
                extra_args=[
                    "--target-ip", str(target_ip),
                    "--port", str(port),
                    "--timeout", str(timeout),
                    "--netns", str(netns),
                ],
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock,
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(res, dict) or res.get("status") != "OK":
            raise impair.ImpairmentError(f"TCP probe returned unexpected helper status: {res!r}")
        outcome = res.get("outcome")
        elapsed_sec = res.get("elapsed_sec")
        if not isinstance(outcome, str) or not outcome.strip():
            raise impair.ImpairmentError(f"TCP probe returned invalid outcome: {outcome!r}")
        if isinstance(elapsed_sec, bool) or not isinstance(elapsed_sec, (int, float)) or not math.isfinite(float(elapsed_sec)):
            raise impair.ImpairmentError(f"TCP probe returned invalid elapsed_sec: {elapsed_sec!r}")
        return outcome, float(elapsed_sec)

    py_script = (
        "import socket, sys, time\n"
        "ip = sys.argv[1]\n"
        "port = int(sys.argv[2])\n"
        "timeout = float(sys.argv[3])\n"
        "af = socket.AF_INET6 if ':' in ip else socket.AF_INET\n"
        "s = socket.socket(af, socket.SOCK_STREAM)\n"
        "s.settimeout(timeout)\n"
        "t0 = time.perf_counter()\n"
        "try:\n"
        "    s.connect((ip, port))\n"
        "    s.close()\n"
        "    print(f'connected,{time.perf_counter() - t0:.4f}')\n"
        "except (socket.timeout, TimeoutError):\n"
        "    print(f'timeout,{time.perf_counter() - t0:.4f}')\n"
        "except ConnectionRefusedError:\n"
        "    print(f'refused,{time.perf_counter() - t0:.4f}')\n"
        "except Exception as e:\n"
        "    print(f'error:{e},{time.perf_counter() - t0:.4f}')\n"
    )

    cmd = ["python3", "-c", py_script, target_ip, str(port), str(timeout)]
    rc, stdout, stderr = impair.execute_netns_cmd(netns, cmd, check=False)
    if rc != 0:
        raise impair.ImpairmentError(f"TCP probe execution failed: {stderr.strip()}")

    parts = stdout.strip().split(",")
    outcome = parts[0]
    elapsed = float(parts[1]) if len(parts) > 1 else 0.0
    return outcome, elapsed


def setup_s5_nftables_counters(
    port: int = 80,
    target_ip: str = SERVER_IPV6,
    client_ip: str = "2001:db8:1::2",
    oifname: str = "ps028-rt-sv6",
    dry_run: bool = False,
    lock_file: Optional[Path] = None,
) -> None:
    """
    Configure project-scoped nftables counters inside router namespace (ps028-rt).
    Preserves the S5 50% random-drop rule while tracking:
      - syn_total: Total SYN packets arriving from client destined for target_ip:port
      - syn_dropped: Packets dropped by the 50% random-drop rule
      - syn_not_dropped: Packets accepted and forwarded
    Applies consistent client IP, server IP, destination port, SYN flags,
    and outgoing-interface filters across all three counters.
    """
    if dry_run:
        impair.log_info(f"[DRY-RUN] Would configure project-scoped nftables counters in {impair.NFT_NAMESPACE}")
        return

    # Unprivileged path: route via privileged_helper
    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
        priv_helper.run_helper_action(
            "setup-s5-counters",
            extra_args=[
                "--port", str(port),
                "--target-ip", str(target_ip),
                "--client-ip", str(client_ip),
                "--oifname", str(oifname),
            ],
            caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
            lock_file=target_lock
        )
        impair.log_ok(f"Configured project-scoped nftables counters via helper in {impair.NFT_NAMESPACE}.")
        return

    # Privileged in-process path (when running as root in helper or test fixture)
    ip_prefix = "ip6" if ":" in target_ip or ":" in client_ip else "ip"
    common_filter = (
        f'oifname "{oifname}" {ip_prefix} saddr {client_ip} {ip_prefix} daddr {target_ip} '
        f'tcp dport {port} tcp flags syn / syn,ack'
    )
    nft_script = (
        f"add table {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME}\n"
        f"add chain {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {{ type filter hook forward priority 0; policy accept; }}\n"
        f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_total\n"
        f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_dropped\n"
        f"add counter {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} syn_not_dropped\n"
        f"flush chain {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward\n"
        f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} "
        f'counter name "syn_total"\n'
        f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} "
        f'numgen random mod 100 < 50 counter name "syn_dropped" drop\n'
        f"add rule {impair.NFT_FAMILY} {impair.NFT_TABLE_NAME} forward {common_filter} "
        f'counter name "syn_not_dropped"\n'
    )
    impair.execute_netns_cmd(
        impair.NFT_NAMESPACE,
        ["nft", "-f", "-"],
        dry_run=dry_run,
        check=True,
        stdin_data=nft_script
    )
    impair.log_ok(f"Configured project-scoped nftables counters in {impair.NFT_NAMESPACE} -> {impair.NFT_TABLE_NAME}.")


def read_s5_nftables_counters(dry_run: bool = False, lock_file: Optional[Path] = None) -> Dict[str, int]:
    """
    Read named counters from inet ps028_impair in ps028-rt.
    Returns dict with keys: 'syn_total', 'syn_dropped', 'syn_not_dropped'.
    Supports both JSON format and standard text output fallback.
    Raises ImpairmentError if any required named counter is missing, malformed,
    or cannot be read through either supported output format.
    Delegates to privileged_helper when running unprivileged.
    """
    if dry_run:
        return {"syn_total": 0, "syn_dropped": 0, "syn_not_dropped": 0}

    # Unprivileged path: route via privileged_helper
    if not impair.is_root():
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
        res = priv_helper.run_helper_action(
            "read-s5-counters",
            caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
            lock_file=target_lock
        )
        return {
            "syn_total": int(res["syn_total"]),
            "syn_dropped": int(res["syn_dropped"]),
            "syn_not_dropped": int(res["syn_not_dropped"])
        }

    json_err: Optional[str] = None
    # 1. Attempt JSON query first
    rc_json, stdout_json, stderr_json = impair.execute_netns_cmd(
        impair.NFT_NAMESPACE,
        ["nft", "-j", "list", "counters", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
        dry_run=dry_run,
        check=False
    )
    if rc_json == 0 and stdout_json.strip():
        try:
            data = json.loads(stdout_json)
            json_counters: Dict[str, int] = {}
            for item in data.get("nftables", []):
                ctr = item.get("counter")
                if ctr and isinstance(ctr, dict) and "name" in ctr and "packets" in ctr:
                    name = ctr["name"]
                    if name in REQUIRED_S5_COUNTERS:
                        val = ctr["packets"]
                        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                            raise ValueError(f"Malformed non-integer or negative packet count for '{name}': {val!r}")
                        json_counters[name] = val
            missing_json = set(REQUIRED_S5_COUNTERS) - json_counters.keys()
            if not missing_json:
                return json_counters
            json_err = f"Missing required counter(s) in JSON output: {sorted(missing_json)}"
        except Exception as e:
            json_err = f"Malformed JSON output: {e}"
    else:
        json_err = f"Command failed with rc={rc_json}: {stderr_json.strip() or stdout_json.strip() or 'empty stdout'}"

    # 2. Fallback to standard text output
    text_err: Optional[str] = None
    rc_txt, stdout_txt, stderr_txt = impair.execute_netns_cmd(
        impair.NFT_NAMESPACE,
        ["nft", "list", "counters", "table", impair.NFT_FAMILY, impair.NFT_TABLE_NAME],
        dry_run=dry_run,
        check=False
    )
    if rc_txt == 0 and stdout_txt.strip():
        try:
            text_counters: Dict[str, int] = {}
            for block_match in re.finditer(r"counter\s+(\w+)\s*(?:\{([^}]*)\}|packets\s+(\S+))", stdout_txt):
                cname = block_match.group(1)
                body = block_match.group(2)
                direct_pkt = block_match.group(3)
                if cname in REQUIRED_S5_COUNTERS:
                    if direct_pkt is not None:
                        pkts_str = direct_pkt
                    elif body is not None:
                        pkt_match = re.search(r"\bpackets\s+(\S+)", body)
                        if not pkt_match:
                            raise ValueError(f"Counter '{cname}' missing 'packets' field in text output")
                        pkts_str = pkt_match.group(1)
                    else:
                        raise ValueError(f"Counter '{cname}' has no body or packets field")

                    val = int(pkts_str)
                    if val < 0:
                        raise ValueError(f"Negative packet count for counter '{cname}': {val}")
                    text_counters[cname] = val

            missing_txt = set(REQUIRED_S5_COUNTERS) - text_counters.keys()
            if not missing_txt:
                return text_counters
            text_err = f"Missing required counter(s) in text output: {sorted(missing_txt)}"
        except Exception as e:
            text_err = f"Malformed text output: {e}"
    else:
        text_err = f"Command failed with rc={rc_txt}: {stderr_txt.strip() or stdout_txt.strip() or 'empty stdout'}"

    raise impair.ImpairmentError(
        f"Unable to read required S5 nftables counters {list(REQUIRED_S5_COUNTERS)} in {impair.NFT_NAMESPACE} "
        f"table {impair.NFT_TABLE_NAME} through either JSON or text output format. "
        f"JSON error: {json_err}. Text error: {text_err}."
    )


def build_s5_probe_script() -> str:
    """
    Construct the embedded Python probe script executed inside client namespace (ps028-cl).
    Generates a multi-threaded TCP SYN probe runner that reliably connects and
    closes sockets in a try/finally structure even if connect() times out or raises an OSError.
    """
    return (
        "import concurrent.futures, socket, sys, time\n"
        "ip = sys.argv[1]\n"
        "port = int(sys.argv[2])\n"
        "total = int(sys.argv[3])\n"
        "timeout = float(sys.argv[4])\n"
        "concurrency = int(sys.argv[5])\n"
        "af = socket.AF_INET6 if ':' in ip else socket.AF_INET\n"
        "def probe_one(idx):\n"
        "    s = socket.socket(af, socket.SOCK_STREAM)\n"
        "    try:\n"
        "        s.settimeout(timeout)\n"
        "        s.connect((ip, port))\n"
        "    except (socket.timeout, TimeoutError, OSError):\n"
        "        pass\n"
        "    except Exception:\n"
        "        pass\n"
        "    finally:\n"
        "        try:\n"
        "            s.close()\n"
        "        except Exception:\n"
        "            pass\n"
        "with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:\n"
        "    list(ex.map(probe_one, range(total)))\n"
        "print('PROBES_DONE')\n"
    )


def calculate_clopper_pearson_ci(k: int, n: int, confidence: float = 0.99) -> Tuple[float, float]:
    """
    Calculate exact Clopper-Pearson confidence interval for a binomial proportion.
    Pure Python implementation using regularized incomplete beta inversion via bisection.
    Returns (lower_bound_pct, upper_bound_pct) in percentage [0.0, 100.0].
    """
    if n <= 0:
        return 0.0, 100.0
    if k < 0:
        k = 0
    if k > n:
        k = n

    alpha = 1.0 - confidence

    def binom_cdf(x_val: int, n_val: int, p_val: float) -> float:
        if x_val < 0:
            return 0.0
        if x_val >= n_val:
            return 1.0
        total = 0.0
        for j in range(x_val + 1):
            log_comb = math.lgamma(n_val + 1) - math.lgamma(j + 1) - math.lgamma(n_val - j + 1)
            term = (
                math.exp(log_comb + j * math.log(p_val) + (n_val - j) * math.log(1.0 - p_val))
                if 0.0 < p_val < 1.0
                else (1.0 if (j == 0 and p_val == 0.0) or (j == n_val and p_val == 1.0) else 0.0)
            )
            total += term
        return total

    # Lower bound: P(X >= k) = alpha / 2  => 1 - binom_cdf(k - 1, n, p) = alpha / 2
    if k == 0:
        lower = 0.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(50):
            mid = (lo + hi) / 2.0
            if (1.0 - binom_cdf(k - 1, n, mid)) > alpha / 2.0:
                hi = mid
            else:
                lo = mid
        lower = (lo + hi) / 2.0

    # Upper bound: P(X <= k) = alpha / 2  => binom_cdf(k, n, p) = alpha / 2
    if k == n:
        upper = 1.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(50):
            mid = (lo + hi) / 2.0
            if binom_cdf(k, n, mid) < alpha / 2.0:
                hi = mid
            else:
                lo = mid
        upper = (lo + hi) / 2.0

    return round(lower * 100.0, 4), round(upper * 100.0, 4)


def _publish_new_evidence_file(
    dest_path: Path,
    content: str,
    *,
    _before_link_hook: Optional[Callable[[Path], None]] = None,
) -> None:
    """
    Atomically publish a new operator-owned evidence file without overwriting any existing
    regular file, symlink, or dangling symlink (same-directory O_CREAT|O_EXCL temp + fsync + os.link).
    """
    dest = Path(dest_path)
    parent = dest.parent
    if os.path.islink(str(dest)) or os.path.lexists(str(dest)):
        raise impair.ImpairmentError(f"Refusing to overwrite existing evidence path or symlink: {dest}")

    parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(str(parent)):
        raise impair.ImpairmentError(f"Refusing to publish evidence into symlink directory: {parent}")
    try:
        st_parent = os.lstat(str(parent))
    except OSError as exc:
        raise impair.ImpairmentError(f"Cannot stat evidence parent directory {parent}: {exc}") from exc
    if not stat.S_ISDIR(st_parent.st_mode):
        raise impair.ImpairmentError(f"Evidence parent path is not a directory: {parent}")
    if (st_parent.st_mode & 0o002) and not (st_parent.st_mode & 0o1000):
        raise impair.ImpairmentError(f"Refusing to publish evidence into world-writable directory: {parent}")

    tmp_p = parent / f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_p), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if _before_link_hook is not None:
            _before_link_hook(dest)
        try:
            os.link(str(tmp_p), str(dest))
        except FileExistsError as exc:
            raise impair.ImpairmentError(
                f"Atomic evidence publication aborted: destination created concurrently: {dest}"
            ) from exc
        except OSError as exc:
            raise impair.ImpairmentError(f"Atomic evidence publication failed for {dest}: {exc}") from exc
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        try:
            tmp_p.unlink(missing_ok=True)
        except OSError:
            pass


def measure_syn_loss(
    target_ip: str = SERVER_IPV6,
    port: int = 80,
    total_probes: int = 50,
    timeout: float = 0.4,
    concurrency: int = 10,
    netns: str = CLIENT_NETNS,
    dry_run: bool = False,
    simulated_loss_pct: Optional[float] = None,
    jsonl_output_path: Optional[Path] = None,
    lock_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Measure SYN packet count, dropped packets, and observed loss percentage
    using evidence-based project-scoped nftables counters.
    Fully unprivileged: delegates privileged counter setup and in-namespace
    probes to privileged_helper without requiring ambient root.
    """
    validate_probe_count(total_probes)

    if dry_run:
        sim_pct = simulated_loss_pct if simulated_loss_pct is not None else 50.0
        dropped = int(round(total_probes * (sim_pct / 100.0)))
        accepted = total_probes - dropped
        loss_pct = (dropped / total_probes * 100.0) if total_probes > 0 else 0.0
        ci_lower, ci_upper = calculate_clopper_pearson_ci(dropped, total_probes, confidence=0.99)
        impair.log_info(
            f"[DRY-RUN] S5 SYN Loss (simulated counts): simulated_total={total_probes}, "
            f"simulated_dropped={dropped}, simulated_accepted={accepted}, "
            f"simulated_not_dropped={accepted}, simulated_loss={loss_pct:.1f}%, 99% CI=[{ci_lower:.1f}%, {ci_upper:.1f}%]"
        )
        return {
            "total_syn_count": total_probes,
            "dropped_packets": dropped,
            "accepted_packets": accepted,
            "not_dropped_packets": accepted,
            "extra_syn_packets": 0,
            "initial_probes": total_probes,
            "observed_loss_pct": loss_pct,
            "clopper_pearson_99_ci": [ci_lower, ci_upper],
            "measurement_method": "dry_run_simulation",
            "evidence": {
                "source": "simulation",
                "table": impair.NFT_TABLE_NAME,
                "chain": "forward",
                "counters": {
                    "syn_total": total_probes,
                    "syn_dropped": dropped,
                    "syn_not_dropped": accepted
                }
            }
        }

    # 1. Setup project-scoped nftables counters in ps028-rt
    target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
    setup_s5_nftables_counters(port=port, target_ip=target_ip, dry_run=dry_run, lock_file=target_lock)
    initial_counters = read_s5_nftables_counters(dry_run=dry_run, lock_file=target_lock)

    # 2. Transmit probes from client namespace (initiates TCP SYNs on wire)
    # Harness owns the research evidence destination; never pass --output-jsonl to root helper.
    if jsonl_output_path is not None:
        out_p = Path(jsonl_output_path)
        if os.path.islink(str(out_p)) or os.path.lexists(str(out_p)):
            raise impair.ImpairmentError(f"Refusing to overwrite existing S5 evidence path or symlink: {out_p}")

    import lab.privileged_helper as priv_helper
    try:
        deadlines = priv_helper.compute_s5_deadlines(total_probes, concurrency, float(timeout))
    except priv_helper.PrivilegedHelperError as exc:
        raise impair.ImpairmentError(str(exc)) from exc

    if not impair.is_root():
        helper_args = [
            "--target-ip", target_ip,
            "--port", str(port),
            "--probe-count", str(total_probes),
            "--timeout", str(timeout),
            "--concurrency", str(concurrency),
            "--netns", netns
        ]
        try:
            probe_res = priv_helper.run_helper_action(
                "measure-s5",
                extra_args=helper_args,
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock,
                timeout=deadlines["outer_helper_timeout_s"],
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(probe_res, dict) or probe_res.get("status") != "OK":
            raise impair.ImpairmentError(f"SYN probe execution failed via helper: {probe_res!r}")
    else:
        try:
            probe_res = priv_helper.measure_s5_privileged(
                target_ip=target_ip,
                port=port,
                probe_count=total_probes,
                timeout=timeout,
                concurrency=concurrency,
                netns=netns,
                output_jsonl=None,
                caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock
            )
        except priv_helper.PrivilegedHelperError as exc:
            raise impair.ImpairmentError(str(exc)) from exc
        if not isinstance(probe_res, dict) or probe_res.get("status") != "OK":
            raise impair.ImpairmentError(f"SYN probe execution failed: {probe_res!r}")

    if jsonl_output_path is not None:
        records = probe_res.get("records")
        if not isinstance(records, list) or len(records) != total_probes:
            raise impair.ImpairmentError(
                f"S5 helper did not return complete validated per-socket records "
                f"(expected {total_probes}, got {len(records) if isinstance(records, list) else type(records).__name__})"
            )
        seen_ids: set[int] = set()
        validated_records: List[Dict[str, Any]] = []
        for rec in records:
            try:
                v_rec = priv_helper.validate_s5_probe_record(
                    rec,
                    expected_target_ip=str(target_ip),
                    expected_port=port,
                    probe_count=total_probes,
                )
            except priv_helper.PrivilegedHelperError as exc:
                raise impair.ImpairmentError(f"S5 evidence validation failed in harness: {exc}") from exc
            pid_val = v_rec["probe_id"]
            if pid_val in seen_ids:
                raise impair.ImpairmentError(f"S5 evidence validation failed: duplicate probe_id={pid_val}")
            seen_ids.add(pid_val)
            validated_records.append(v_rec)
        validated_records.sort(key=lambda r: r["probe_id"])
        content = "".join(json.dumps(rec) + "\n" for rec in validated_records)
        _publish_new_evidence_file(Path(jsonl_output_path), content)

    # Allow tiny grace period for in-flight packets or extra SYN probes to reach router
    time.sleep(0.05)

    # 3. Read final counter evidence from router nftables table
    final_counters = read_s5_nftables_counters(dry_run=dry_run, lock_file=target_lock)

    total_syn_count = final_counters["syn_total"] - initial_counters["syn_total"]
    dropped_packets = final_counters["syn_dropped"] - initial_counters["syn_dropped"]
    not_dropped_packets = final_counters["syn_not_dropped"] - initial_counters["syn_not_dropped"]

    if total_syn_count == 0:
        raise impair.ImpairmentError(
            f"No SYN packets recorded by nftables counters in {impair.NFT_NAMESPACE} table {impair.NFT_TABLE_NAME}"
        )

    # Validate counter consistency: total must equal dropped + not_dropped.
    if total_syn_count != (dropped_packets + not_dropped_packets):
        raise impair.ImpairmentError(
            f"S5 Counter accounting mismatch: total_syn_count ({total_syn_count}) != "
            f"dropped_packets ({dropped_packets}) + not_dropped_packets ({not_dropped_packets})"
        )

    loss_pct = (dropped_packets / total_syn_count * 100.0) if total_syn_count > 0 else 0.0
    extra_syn_packets = max(0, total_syn_count - total_probes)
    ci_lower, ci_upper = calculate_clopper_pearson_ci(dropped_packets, total_syn_count, confidence=0.99)

    impair.log_info(
        f"S5 Evidence [nftables counters]: total={total_syn_count} (probes={total_probes}, "
        f"inferred_extra_syn={extra_syn_packets}), dropped={dropped_packets}, "
        f"not_dropped={not_dropped_packets}, loss={loss_pct:.1f}%, 99% CI=[{ci_lower:.1f}%, {ci_upper:.1f}%]"
    )

    return {
        "total_syn_count": total_syn_count,
        "dropped_packets": dropped_packets,
        "accepted_packets": not_dropped_packets,
        "not_dropped_packets": not_dropped_packets,
        "extra_syn_packets": extra_syn_packets,
        "initial_probes": total_probes,
        "observed_loss_pct": loss_pct,
        "clopper_pearson_99_ci": [ci_lower, ci_upper],
        "measurement_method": "nftables_counters",
        "evidence": {
            "source": "nftables",
            "table": impair.NFT_TABLE_NAME,
            "chain": "forward",
            "counters": {
                "syn_total": total_syn_count,
                "syn_dropped": dropped_packets,
                "syn_not_dropped": not_dropped_packets
            }
        }
    }


# ==============================================================================
# Scenario Verifiers (S0 - S6)
# ==============================================================================

def verify_s0(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S0: Healthy Baseline
    - Dual-stack HTTP (IPv4, IPv6, and he.test domain)
    - DNS resolution (immediate A and AAAA records)
    - Baseline latency (~20ms RTT for IPv4 and IPv6)
    """
    impair.log_info("--- Verifying Scenario S0 (Healthy Baseline) ---")

    # 1. DNS Verification
    a_addr, a_delay = query_dns_with_timing("A", dry_run=dry_run)
    if a_addr != SERVER_IPV4:
        raise impair.ImpairmentError(f"S0 DNS A returned '{a_addr}', expected '{SERVER_IPV4}'")
    if not dry_run and a_delay > S6_A_MAX_DELAY_MS:
        raise impair.ImpairmentError(f"S0 DNS A resolution delayed: {a_delay:.1f}ms > {S6_A_MAX_DELAY_MS}ms")

    aaaa_addr, aaaa_delay = query_dns_with_timing("AAAA", dry_run=dry_run)
    if aaaa_addr != SERVER_IPV6:
        raise impair.ImpairmentError(f"S0 DNS AAAA returned '{aaaa_addr}', expected '{SERVER_IPV6}'")
    if not dry_run and aaaa_delay > S6_A_MAX_DELAY_MS:
        raise impair.ImpairmentError(f"S0 DNS AAAA resolution delayed: {aaaa_delay:.1f}ms > {S6_A_MAX_DELAY_MS}ms")
    impair.log_ok(f"S0 Check 1 PASSED: DNS A={a_addr} ({a_delay:.1f}ms), AAAA={aaaa_addr} ({aaaa_delay:.1f}ms)")

    # 2. Latency Verification
    v4_rtt = measure_ping_rtt(SERVER_IPV4, is_ipv6=False, dry_run=dry_run, simulated_rtt=20.1)
    if not dry_run and not (BASELINE_RTT_MIN <= v4_rtt <= BASELINE_RTT_MAX):
        raise impair.ImpairmentError(
            f"S0 IPv4 RTT out of baseline range ({BASELINE_RTT_MIN}-{BASELINE_RTT_MAX}ms): got {v4_rtt:.2f}ms"
        )

    v6_rtt = measure_ping_rtt(SERVER_IPV6, is_ipv6=True, dry_run=dry_run, simulated_rtt=20.2)
    if not dry_run and not (BASELINE_RTT_MIN <= v6_rtt <= BASELINE_RTT_MAX):
        raise impair.ImpairmentError(
            f"S0 IPv6 RTT out of baseline range ({BASELINE_RTT_MIN}-{BASELINE_RTT_MAX}ms): got {v6_rtt:.2f}ms"
        )
    impair.log_ok(f"S0 Check 2 PASSED: Baseline Latency IPv4 RTT={v4_rtt:.2f}ms, IPv6 RTT={v6_rtt:.2f}ms")

    # 3. Dual-Stack HTTP Verification
    http4_status, http4_ms = probe_http(f"http://{SERVER_IPV4}/", dry_run=dry_run)
    if http4_status != 200:
        raise impair.ImpairmentError(f"S0 IPv4 HTTP failed: status {http4_status}")

    http6_status, http6_ms = probe_http(f"http://[{SERVER_IPV6}]/", dry_run=dry_run)
    if http6_status != 200:
        raise impair.ImpairmentError(f"S0 IPv6 HTTP failed: status {http6_status}")

    http_domain_status, http_domain_ms = probe_http(f"http://{DNS_DOMAIN}/", dry_run=dry_run)
    if http_domain_status != 200:
        raise impair.ImpairmentError(f"S0 Domain HTTP ({DNS_DOMAIN}) failed: status {http_domain_status}")
    impair.log_ok(f"S0 Check 3 PASSED: Dual-Stack HTTP 200 OK on IPv4, IPv6, and {DNS_DOMAIN}")

    return {
        "dns_a": a_addr, "dns_a_ms": a_delay,
        "dns_aaaa": aaaa_addr, "dns_aaaa_ms": aaaa_delay,
        "ipv4_rtt_ms": v4_rtt, "ipv6_rtt_ms": v6_rtt,
        "http_ipv4_status": http4_status, "http_ipv6_status": http6_status,
        "http_domain_status": http_domain_status
    }


def verify_s1(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S1: IPv6 SYN Blackhole
    - IPv4 HTTP succeeds
    - IPv6 TCP SYN times out (blackhole drop)
    """
    impair.log_info("--- Verifying Scenario S1 (IPv6 SYN Blackhole) ---")

    # 1. IPv4 must succeed
    http4_status, http4_ms = probe_http(f"http://{SERVER_IPV4}/", timeout=2.0, dry_run=dry_run)
    if http4_status != 200:
        raise impair.ImpairmentError(f"S1 IPv4 HTTP check failed: status {http4_status}")
    impair.log_ok(f"S1 Check 1 PASSED: IPv4 HTTP succeeded (200 OK, {http4_ms:.1f}ms)")

    # 2. IPv6 TCP SYN must time out
    outcome, elapsed = probe_tcp_connect(
        SERVER_IPV6, port=80, timeout=1.5, dry_run=dry_run, simulated_outcome="timeout"
    )
    if not dry_run and outcome != "timeout":
        raise impair.ImpairmentError(f"S1 IPv6 TCP SYN did not time out as expected: got '{outcome}' in {elapsed:.2f}s")
    impair.log_ok(f"S1 Check 2 PASSED: IPv6 TCP SYN timed out after {elapsed:.2f}s (silent blackhole drop verified)")

    return {"ipv4_http_status": http4_status, "ipv6_tcp_outcome": outcome, "ipv6_timeout_sec": elapsed}


def verify_s2(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S2: IPv6 TCP RST Rejection
    - IPv4 HTTP succeeds and IPv4 latency stays near baseline (~20ms)
    - IPv6 TCP SYN is actively rejected with TCP RST (immediate connection refusal, <100ms)
    """
    impair.log_info("--- Verifying Scenario S2 (IPv6 TCP RST Rejection) ---")

    # 1. IPv4 must succeed and remain at baseline
    http4_status, http4_ms = probe_http(f"http://{SERVER_IPV4}/", timeout=2.0, dry_run=dry_run)
    if http4_status != 200:
        raise impair.ImpairmentError(f"S2 IPv4 HTTP check failed: status {http4_status}")

    v4_rtt = measure_ping_rtt(SERVER_IPV4, is_ipv6=False, dry_run=dry_run, simulated_rtt=20.1)
    if not dry_run and not (BASELINE_RTT_MIN <= v4_rtt <= BASELINE_RTT_MAX):
        raise impair.ImpairmentError(
            f"S2 IPv4 RTT deviated from baseline ({BASELINE_RTT_MIN}-{BASELINE_RTT_MAX}ms): got {v4_rtt:.2f}ms"
        )
    impair.log_ok(f"S2 Check 1 PASSED: IPv4 HTTP succeeded (200 OK) with baseline RTT {v4_rtt:.2f}ms")

    # 2. IPv6 TCP SYN must be actively rejected with TCP reset
    outcome, elapsed = probe_tcp_connect(
        SERVER_IPV6, port=80, timeout=2.0, dry_run=dry_run, simulated_outcome="refused"
    )
    if not dry_run and outcome != "refused":
        raise impair.ImpairmentError(f"S2 IPv6 TCP SYN did not receive TCP RST: got '{outcome}' in {elapsed:.2f}s")
    if not dry_run and elapsed > 0.15:
        raise impair.ImpairmentError(f"S2 IPv6 TCP RST took too long ({elapsed:.3f}s), expected immediate rejection")
    impair.log_ok(f"S2 Check 2 PASSED: IPv6 TCP SYN actively rejected with TCP RST in {elapsed*1000:.1f}ms")

    return {"ipv4_http_status": http4_status, "ipv4_rtt_ms": v4_rtt, "ipv6_tcp_outcome": outcome, "rst_elapsed_sec": elapsed}


def verify_s3(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S3: IPv6 RTT 150ms
    - IPv6 RTT near 150ms (75ms + 75ms symmetric delay)
    - IPv4 RTT stays near baseline (~20ms)
    - Dual-stack HTTP succeeds
    """
    impair.log_info("--- Verifying Scenario S3 (IPv6 RTT 150ms) ---")

    # 1. Latency Verification (measured once in ms from ping summary, no scaling)
    v4_rtt = measure_ping_rtt(SERVER_IPV4, is_ipv6=False, count=4, timeout=2.0, interval=0.2, dry_run=dry_run, simulated_rtt=20.2)
    if not dry_run and not (BASELINE_RTT_MIN <= v4_rtt <= BASELINE_RTT_MAX):
        raise impair.ImpairmentError(
            f"S3 IPv4 RTT deviated from baseline ({BASELINE_RTT_MIN}-{BASELINE_RTT_MAX}ms): got {v4_rtt:.2f}ms"
        )

    v6_rtt = measure_ping_rtt(SERVER_IPV6, is_ipv6=True, count=4, timeout=3.0, interval=0.2, dry_run=dry_run, simulated_rtt=150.3)
    if not dry_run and not (S3_IPV6_RTT_MIN <= v6_rtt <= S3_IPV6_RTT_MAX):
        raise impair.ImpairmentError(
            f"S3 IPv6 RTT out of 150ms target range ({S3_IPV6_RTT_MIN}-{S3_IPV6_RTT_MAX}ms): got {v6_rtt:.2f}ms"
        )
    impair.log_ok(f"S3 Check 1 PASSED: Latency verified (IPv6 RTT={v6_rtt:.2f}ms ~150ms, IPv4 RTT={v4_rtt:.2f}ms ~baseline)")

    # 2. Dual-Stack HTTP Verification
    http4_status, _ = probe_http(f"http://{SERVER_IPV4}/", timeout=3.0, dry_run=dry_run)
    http6_status, _ = probe_http(f"http://[{SERVER_IPV6}]/", timeout=3.0, dry_run=dry_run)
    if http4_status != 200 or http6_status != 200:
        raise impair.ImpairmentError(f"S3 HTTP failed: IPv4={http4_status}, IPv6={http6_status}")
    impair.log_ok("S3 Check 2 PASSED: Dual-stack HTTP 200 OK on both IPv4 and IPv6")

    return {"ipv4_rtt_ms": v4_rtt, "ipv6_rtt_ms": v6_rtt, "http_ipv4_status": http4_status, "http_ipv6_status": http6_status}


def verify_s4(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S4: IPv6 RTT 600ms
    - IPv6 RTT near 600ms (300ms + 300ms symmetric delay)
    - IPv4 RTT stays near baseline (~20ms)
    - Dual-stack HTTP succeeds
    """
    impair.log_info("--- Verifying Scenario S4 (IPv6 RTT 600ms) ---")

    # 1. Latency Verification (measured once in ms from ping summary, no scaling)
    v4_rtt = measure_ping_rtt(SERVER_IPV4, is_ipv6=False, count=4, timeout=2.0, interval=0.2, dry_run=dry_run, simulated_rtt=20.2)
    if not dry_run and not (BASELINE_RTT_MIN <= v4_rtt <= BASELINE_RTT_MAX):
        raise impair.ImpairmentError(
            f"S4 IPv4 RTT deviated from baseline ({BASELINE_RTT_MIN}-{BASELINE_RTT_MAX}ms): got {v4_rtt:.2f}ms"
        )

    v6_rtt = measure_ping_rtt(SERVER_IPV6, is_ipv6=True, count=3, timeout=4.0, interval=0.5, dry_run=dry_run, simulated_rtt=600.4)
    if not dry_run and not (S4_IPV6_RTT_MIN <= v6_rtt <= S4_IPV6_RTT_MAX):
        raise impair.ImpairmentError(
            f"S4 IPv6 RTT out of 600ms target range ({S4_IPV6_RTT_MIN}-{S4_IPV6_RTT_MAX}ms): got {v6_rtt:.2f}ms"
        )
    impair.log_ok(f"S4 Check 1 PASSED: Latency verified (IPv6 RTT={v6_rtt:.2f}ms ~600ms, IPv4 RTT={v4_rtt:.2f}ms ~baseline)")

    # 2. Dual-Stack HTTP Verification
    http4_status, _ = probe_http(f"http://{SERVER_IPV4}/", timeout=3.0, dry_run=dry_run)
    http6_status, _ = probe_http(f"http://[{SERVER_IPV6}]/", timeout=4.0, dry_run=dry_run)
    if http4_status != 200 or http6_status != 200:
        raise impair.ImpairmentError(f"S4 HTTP failed: IPv4={http4_status}, IPv6={http6_status}")
    impair.log_ok("S4 Check 2 PASSED: Dual-stack HTTP 200 OK on both IPv4 and IPv6")

    return {"ipv4_rtt_ms": v4_rtt, "ipv6_rtt_ms": v6_rtt, "http_ipv4_status": http4_status, "http_ipv6_status": http6_status}


def verify_s5(
    probe_count: int = 50,
    dry_run: bool = False,
    jsonl_output_path: Optional[Path] = None,
    lock_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Verify S5: IPv6 SYN Loss 50%
    - Measure SYN packet count, dropped packets, and observed loss percentage
    - Validate probe_count > 0 before applying scenario or measurement
    - Track extra SYN packets (inferred from total SYN count - probe count; not directly measured)
    - Clearly define total, dropped, and not-dropped packets
    - Allow random variation around the 50% target (acceptable window: 20% - 80%)
    """
    validate_probe_count(probe_count)
    impair.log_info(f"--- Verifying Scenario S5 (IPv6 SYN Loss 50%, {probe_count} probes) ---")

    data = measure_syn_loss(
        target_ip=SERVER_IPV6,
        port=80,
        total_probes=probe_count,
        timeout=0.4,
        concurrency=10,
        dry_run=dry_run,
        simulated_loss_pct=48.0,
        jsonl_output_path=jsonl_output_path,
        lock_file=lock_file,
    )

    total = data["total_syn_count"]
    dropped = data["dropped_packets"]
    accepted = data["accepted_packets"]
    loss_pct = data["observed_loss_pct"]

    if dry_run and total != probe_count:
        raise impair.ImpairmentError(f"S5 Probe count mismatch: expected {probe_count}, recorded {total}")

    if not dry_run and total < probe_count:
        raise impair.ImpairmentError(f"S5 Recorded SYN packets ({total}) less than requested probes ({probe_count})")

    if total != dropped + accepted:
        raise impair.ImpairmentError(f"S5 Accounting error: total ({total}) != dropped ({dropped}) + accepted ({accepted})")

    expected_loss_pct = (dropped / total * 100.0) if total > 0 else 0.0
    if abs(loss_pct - expected_loss_pct) > 1e-4:
        raise impair.ImpairmentError(
            f"S5 Accounting error: observed_loss_pct ({loss_pct:.1f}%) inconsistent with "
            f"dropped ({dropped}) / total ({total}) * 100 ({expected_loss_pct:.1f}%)"
        )

    if not dry_run and not (S5_LOSS_MIN_PCT <= loss_pct <= S5_LOSS_MAX_PCT):
        raise impair.ImpairmentError(
            f"S5 observed loss {loss_pct:.1f}% outside acceptable random variation ({S5_LOSS_MIN_PCT}% - {S5_LOSS_MAX_PCT}%)"
        )

    extra_syn = data.get("extra_syn_packets", 0)
    if dry_run:
        impair.log_ok(
            f"[DRY-RUN] S5 PASSED (simulated counts): simulated SYN packet count={total} "
            f"(initial probes={probe_count}, extra SYN packets={extra_syn}), "
            f"simulated dropped packets={dropped}, simulated not-dropped packets={accepted}, "
            f"simulated loss percentage={loss_pct:.1f}% (target ~50% random loss)"
        )
    else:
        impair.log_ok(
            f"S5 PASSED: SYN packet count={total} (initial probes={probe_count}, extra SYN packets={extra_syn}), "
            f"dropped packets={dropped}, not-dropped packets={accepted}, "
            f"observed loss percentage={loss_pct:.1f}% (target ~50% random loss)"
        )
    return data


def verify_s6(dry_run: bool = False) -> Dict[str, Any]:
    """
    Verify S6: Delay AAAA DNS Responses by 500ms
    - Query A: resolves immediately (<100ms) with 10.0.2.10
    - Query AAAA: delayed approximately 500ms (450ms - 750ms) with 2001:db8:2::10
    """
    impair.log_info("--- Verifying Scenario S6 (AAAA Delayed ~500ms, A Immediate) ---")

    # 1. Query A Record
    a_addr, a_delay_ms = query_dns_with_timing("A", dry_run=dry_run, simulated_delay_ms=3.5)
    if a_addr != SERVER_IPV4:
        raise impair.ImpairmentError(f"S6 A record mismatch: got '{a_addr}', expected '{SERVER_IPV4}'")
    if not dry_run and a_delay_ms > S6_A_MAX_DELAY_MS:
        raise impair.ImpairmentError(f"S6 A record resolution delayed: {a_delay_ms:.1f}ms > {S6_A_MAX_DELAY_MS}ms")
    impair.log_ok(f"S6 Check 1 PASSED: A record resolved immediately ({a_delay_ms:.1f}ms < {S6_A_MAX_DELAY_MS}ms -> {a_addr})")

    # 2. Query AAAA Record
    aaaa_addr, aaaa_delay_ms = query_dns_with_timing("AAAA", dry_run=dry_run, simulated_delay_ms=508.0)
    if aaaa_addr != SERVER_IPV6:
        raise impair.ImpairmentError(f"S6 AAAA record mismatch: got '{aaaa_addr}', expected '{SERVER_IPV6}'")
    if not dry_run and not (S6_AAAA_MIN_DELAY_MS <= aaaa_delay_ms <= S6_AAAA_MAX_DELAY_MS):
        raise impair.ImpairmentError(
            f"S6 AAAA resolution delay {aaaa_delay_ms:.1f}ms outside expected ~500ms window "
            f"({S6_AAAA_MIN_DELAY_MS}ms - {S6_AAAA_MAX_DELAY_MS}ms)"
        )
    impair.log_ok(
        f"S6 Check 2 PASSED: AAAA record delayed approximately 500ms "
        f"({aaaa_delay_ms:.1f}ms -> {aaaa_addr}, delta={aaaa_delay_ms - a_delay_ms:.1f}ms)"
    )

    return {
        "a_address": a_addr, "a_delay_ms": a_delay_ms,
        "aaaa_address": aaaa_addr, "aaaa_delay_ms": aaaa_delay_ms,
        "observed_delay_delta_ms": aaaa_delay_ms - a_delay_ms
    }


# ==============================================================================
# Self-Test Orchestrator with Mandatory Lifecycle Cleanup and Baseline Testing
# ==============================================================================

SCENARIO_VERIFIERS: Dict[str, Callable[..., Dict[str, Any]]] = {
    "S0": verify_s0,
    "S1": verify_s1,
    "S2": verify_s2,
    "S3": verify_s3,
    "S4": verify_s4,
    "S5": verify_s5,
    "S6": verify_s6,
}


def run_scenario_self_test(
    scenario_id: str,
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH,
    dry_run: bool = False,
    probe_count: int = 50,
    output_jsonl: Optional[Path] = None,
    lock_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Execute repeatable self-test harness for a single scenario with lifecycle guarantees:
      1. Reject invalid probe count (<= 0) BEFORE applying any scenario
      2. Apply scenario
      3. Run scenario-specific verification
      4. ALWAYS attempt cleanup impairments
      5. ALWAYS attempt baseline verification
      6. Do not suppress cleanup exceptions when baseline check passes
      7. Handle baseline-verification exceptions too
      8. Preserve original verification error plus cleanup and baseline errors
    """
    validate_probe_count(probe_count)

    sc_key = scenario_id.upper()
    verifier_name = f"verify_{sc_key.lower()}"
    verifier = getattr(sys.modules[__name__], verifier_name, None)
    if verifier is None:
        raise impair.ImpairmentError(
            f"Unknown scenario '{scenario_id}'. Supported: {sorted(SCENARIO_VERIFIERS.keys())}"
        )
    impair.log_info(f"============================================================")
    impair.log_info(f"Starting Self-Test Harness for Scenario {sc_key}")
    impair.log_info(f"============================================================")

    result_details: Dict[str, Any] = {}
    test_passed = False
    scenario_error: Optional[Exception] = None
    cleanup_error: Optional[Exception] = None
    baseline_error: Optional[Exception] = None

    scenario_applied = False
    measurement_attempted = False
    measurement_completed = False
    measurement_outcome = "NOT_ATTEMPTED"
    cleanup_attempted = False
    cleanup_completed = False
    baseline_attempted = False
    baseline_verified: Optional[bool] = None

    target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
    with lab_concurrency.acquire_lab_lock(lock_path=target_lock):
        try:
            # Step 1: Apply scenario
            impair.apply_scenario(sc_key, scenarios_path=scenarios_path, dry_run=dry_run, lock_file=target_lock)
            scenario_applied = True

            # Step 2: Run verification
            measurement_attempted = True
            if sc_key == "S5":
                result_details = verifier(
                    probe_count=probe_count,
                    dry_run=dry_run,
                    jsonl_output_path=output_jsonl,
                    lock_file=target_lock,
                )
            else:
                result_details = verifier(dry_run=dry_run)

            measurement_completed = True
            measurement_outcome = "PASS"
            test_passed = True
            impair.log_ok(f"Scenario {sc_key} self-test verification SUCCEEDED.")
        except Exception as e:
            scenario_error = e
            if measurement_attempted:
                measurement_outcome = "FAIL"
            impair.log_error(f"Scenario {sc_key} self-test verification FAILED: {scenario_error}")
        finally:
            # Step 3: MANDATORY CLEANUP (Always attempted)
            impair.log_info(f"Post-scenario {sc_key} lifecycle: clearing impairments and restoring baseline...")
            cleanup_attempted = True
            try:
                impair.clear_impairments(dry_run=dry_run, lock_file=target_lock)
                cleanup_completed = True
            except Exception as clr_err:
                cleanup_error = clr_err
                impair.log_error(f"Post-scenario {sc_key} cleanup failed: {clr_err}")

            # Step 4: MANDATORY BASELINE VERIFICATION (Always attempted, even if cleanup raised)
            impair.log_info(f"Running self-test-baseline after scenario {sc_key}...")
            baseline_attempted = True
            try:
                baseline_passed = impair.self_test_baseline(dry_run=dry_run, lock_file=target_lock)
                if not baseline_passed:
                    baseline_verified = False
                    baseline_error = impair.ImpairmentError(
                        f"CRITICAL: Baseline self-test failed following scenario {sc_key} execution!"
                    )
                    impair.log_error(str(baseline_error))
                else:
                    baseline_verified = True
                    impair.log_ok(f"Post-scenario {sc_key} baseline verified pristine.")
            except Exception as base_err:
                baseline_verified = False
                baseline_error = base_err
                impair.log_error(f"Post-scenario {sc_key} baseline check exception: {base_err}")

        lifecycle_state = {
            "scenario_applied": scenario_applied,
            "measurement_attempted": measurement_attempted,
            "measurement_completed": measurement_completed,
            "measurement_outcome": measurement_outcome,
            "cleanup_attempted": cleanup_attempted,
            "cleanup_completed": cleanup_completed,
            "baseline_attempted": baseline_attempted,
            "baseline_verified": baseline_verified,
            "scenario_error": str(scenario_error) if scenario_error else None,
            "cleanup_error": str(cleanup_error) if cleanup_error else None,
            "baseline_error": str(baseline_error) if baseline_error else None,
        }

        # Step 5: Composite error handling preserving all errors
        errors: List[str] = []
        if scenario_error:
            errors.append(f"Scenario verification error: {scenario_error}")
        if cleanup_error:
            errors.append(f"Cleanup error: {cleanup_error}")
        if baseline_error:
            errors.append(f"Baseline error: {baseline_error}")

        if errors:
            if len(errors) == 1:
                err_msg = errors[0]
            else:
                err_msg = (
                    f"Scenario {sc_key} lifecycle failed with multiple errors:\n"
                    + "\n".join(f"  [{i+1}] {e}" for i, e in enumerate(errors))
                )
            exc = impair.ImpairmentError(err_msg)
            exc.scenario_error = scenario_error
            exc.cleanup_error = cleanup_error
            exc.baseline_error = baseline_error
            exc.lifecycle_state = lifecycle_state
            exc.partial_details = result_details
            raise exc

        return {
            "scenario": sc_key,
            "passed": test_passed,
            "details": result_details,
            "post_baseline_verified": bool(baseline_verified),
            "lifecycle": lifecycle_state,
        }


def run_all_self_tests(
    scenarios: Optional[List[str]] = None,
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH,
    dry_run: bool = False,
    probe_count: int = 50
) -> List[Dict[str, Any]]:
    """
    Run the self-test harness across all requested scenarios (defaults to S0 - S6).
    Rejects invalid probe counts before applying any scenario.
    Guarantees baseline verification between every scenario and at the conclusion.
    """
    validate_probe_count(probe_count)
    target_scenarios = [s.upper() for s in scenarios] if scenarios else ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
    impair.log_info(f"Executing self-test harness for scenarios: {', '.join(target_scenarios)}")

    results = []
    overall_start = time.perf_counter()

    for sc_id in target_scenarios:
        t_sc_start = time.perf_counter()
        res = run_scenario_self_test(sc_id, scenarios_path=scenarios_path, dry_run=dry_run, probe_count=probe_count)
        res["elapsed_sec"] = time.perf_counter() - t_sc_start
        results.append(res)

    overall_elapsed = time.perf_counter() - overall_start
    impair.log_info(f"============================================================")
    impair.log_ok(f"ALL {len(target_scenarios)} SCENARIO SELF-TESTS COMPLETED SUCCESSFULLY in {overall_elapsed:.2f}s")
    impair.log_info(f"============================================================")
    return results


# ==============================================================================
# Machine-Readable Self-Test Evidence Bundle Generation (Amendment A13 / Finding C5-05)
# ==============================================================================

def generate_run_id() -> str:
    """Generate canonical unique self-test run ID: st-YYYYMMDDTHHMMSSZ-xxxxxxxx."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    short_uuid = uuid.uuid4().hex[:8]
    return f"st-{timestamp}-{short_uuid}"


def get_git_info() -> Dict[str, Any]:
    """Retrieve git provenance info (commit SHA, branch, dirty status)."""
    commit = "unknown"
    branch = "unknown"
    dirty = False
    try:
        res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=2.0)
        if res.returncode == 0:
            commit = res.stdout.strip()
    except Exception:
        pass
    try:
        res = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=2.0)
        if res.returncode == 0:
            branch = res.stdout.strip()
    except Exception:
        pass
    try:
        res = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=2.0)
        if res.returncode == 0:
            dirty = bool(res.stdout.strip())
    except Exception:
        pass
    return {"git_commit": commit, "git_branch": branch, "git_dirty": dirty}


def file_sha256(path: Union[str, Path]) -> str:
    """Calculate SHA-256 digest of a file; returns empty string if unreadable or absent."""
    p = Path(path)
    if not p.is_file():
        return ""
    try:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


def format_csv_val(val: Any) -> str:
    """Format CSV values with fixed 3-decimal float precision and clean string representations."""
    if val is None:
        return ""
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        return f"{val:.3f}"
    return str(val)


def extract_scenario_metrics(sc_id: str, details: Dict[str, Any]) -> Tuple[str, Any, str, Any]:
    """Extract canonical primary and secondary metrics per scenario ID."""
    sc_upper = sc_id.upper()
    if sc_upper == "S0":
        return ("ipv4_rtt_ms", details.get("ipv4_rtt_ms"), "ipv6_rtt_ms", details.get("ipv6_rtt_ms"))
    elif sc_upper == "S1":
        return ("ipv6_tcp_outcome", details.get("ipv6_tcp_outcome"), "ipv6_timeout_sec", details.get("ipv6_timeout_sec"))
    elif sc_upper == "S2":
        return ("ipv6_tcp_outcome", details.get("ipv6_tcp_outcome"), "rst_elapsed_sec", details.get("rst_elapsed_sec"))
    elif sc_upper == "S3":
        return ("ipv6_rtt_ms", details.get("ipv6_rtt_ms"), "ipv4_rtt_ms", details.get("ipv4_rtt_ms"))
    elif sc_upper == "S4":
        return ("ipv6_rtt_ms", details.get("ipv6_rtt_ms"), "ipv4_rtt_ms", details.get("ipv4_rtt_ms"))
    elif sc_upper == "S5":
        return ("observed_loss_pct", details.get("observed_loss_pct"), "total_syn_count", details.get("total_syn_count"))
    elif sc_upper == "S6":
        return ("aaaa_delay_ms", details.get("aaaa_delay_ms"), "observed_delay_delta_ms", details.get("observed_delay_delta_ms"))
    return ("none", None, "none", None)


def check_pre_baseline(
    dry_run: bool = False,
    lock_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Audit pre-test environment to ensure clean baseline state."""
    errors: List[str] = []
    dns_active = False
    dns_pid: Optional[int] = None
    dns_verification_status = "NOT_ATTEMPTED"
    dns_config_valid = False
    a_ms: Optional[int] = None
    aaaa_ms: Optional[int] = None

    if dry_run:
        dns_active = True
        dns_verification_status = "DRY_RUN_SKIPPED"
        if impair.DNS_CONFIG_FILE.exists():
            try:
                cfg = impair.load_dns_config(path=impair.DNS_CONFIG_FILE)
                a_ms = int(cfg["rules"]["A"]["delay_ms"])
                aaaa_ms = int(cfg["rules"]["AAAA"]["delay_ms"])
                dns_config_valid = True
            except Exception as exc:
                errors.append(f"Malformed DNS configuration {impair.DNS_CONFIG_FILE}: {exc}")
        else:
            a_ms = 0
            aaaa_ms = 0
            dns_config_valid = True
    else:
        import lab.privileged_helper as priv_helper
        target_lock = lab_concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        status_res: Optional[Dict[str, Any]] = None
        if not impair.is_root():
            try:
                status_res = priv_helper.run_helper_action(
                    "status-dns",
                    caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                    lock_file=target_lock,
                )
            except priv_helper.PrivilegedHelperError as exc:
                dns_verification_status = "PERMISSION_INSUFFICIENT"
                errors.append(f"Authoritative DNS status check failed: {exc}")
        else:
            try:
                status_res = priv_helper.status_dns_privileged(
                    pid_file=impair.resolve_dns_pid_file(),
                    caller_holds_lock=lab_concurrency.is_lock_held_by_current_thread(target_lock),
                    lock_file=target_lock,
                    is_test_fixture=False,
                )
            except priv_helper.PrivilegedHelperError as exc:
                dns_verification_status = "VERIFICATION_ERROR"
                errors.append(f"Authoritative DNS status check failed: {exc}")

        if isinstance(status_res, dict):
            pid_state = str(status_res.get("pid_state") or "UNKNOWN").upper()
            dns_pid = status_res.get("pid")
            if status_res.get("running") and pid_state == "VALID":
                dns_active = True
                dns_verification_status = "VERIFIED_ACTIVE"
            elif pid_state in ("MISSING", "STALE"):
                dns_verification_status = "ABSENT"
                errors.append(status_res.get("message") or f"DNS server is not active ({pid_state})")
            elif pid_state == "MISMATCHED":
                dns_verification_status = "IDENTITY_MISMATCH"
                errors.append(status_res.get("message") or f"DNS server PID {dns_pid} identity mismatch")
            elif pid_state == "MALFORMED":
                dns_verification_status = "MALFORMED_PID"
                errors.append(status_res.get("message") or "DNS PID file is malformed")
            else:
                dns_verification_status = pid_state
                errors.append(status_res.get("message") or f"DNS status check failed ({pid_state})")

            if "config_valid" in status_res:
                dns_config_valid = bool(status_res.get("config_valid"))
                cfg_delays = status_res.get("config_delays")
                if dns_config_valid and isinstance(cfg_delays, dict):
                    a_raw = cfg_delays.get("A_ms")
                    aaaa_raw = cfg_delays.get("AAAA_ms")
                    if isinstance(a_raw, int) and not isinstance(a_raw, bool) and isinstance(aaaa_raw, int) and not isinstance(aaaa_raw, bool):
                        a_ms = a_raw
                        aaaa_ms = aaaa_raw
                        if a_ms != 0 or aaaa_ms != 0:
                            errors.append(f"Non-zero baseline DNS delays in installed config: A={a_ms}ms, AAAA={aaaa_ms}ms")
                    else:
                        dns_config_valid = False
                        errors.append(f"Invalid delay values in installed DNS config: {cfg_delays!r}")
                else:
                    errors.append(f"Installed DNS config validation failed: {status_res.get('config_error') or 'unknown error'}")

        if "config_valid" not in (status_res or {}):
            if impair.DNS_CONFIG_FILE.exists():
                try:
                    cfg = impair.load_dns_config(path=impair.DNS_CONFIG_FILE)
                    a_ms = int(cfg["rules"]["A"]["delay_ms"])
                    aaaa_ms = int(cfg["rules"]["AAAA"]["delay_ms"])
                    dns_config_valid = True
                    if a_ms != 0 or aaaa_ms != 0:
                        errors.append(f"Non-zero baseline DNS delays in {impair.DNS_CONFIG_FILE}: A={a_ms}ms, AAAA={aaaa_ms}ms")
                except Exception as exc:
                    errors.append(f"Malformed DNS configuration {impair.DNS_CONFIG_FILE}: {exc}")
            else:
                errors.append(f"DNS configuration file not found: {impair.DNS_CONFIG_FILE}")

    state_clean = True
    if impair.STATE_FILE.exists():
        try:
            with open(impair.STATE_FILE, "r", encoding="utf-8") as f:
                state_data = json.load(f)
                if state_data.get("scenario") is not None:
                    state_clean = False
                    errors.append(f"Impairment state file indicates active scenario: {state_data.get('scenario')}")
        except Exception as e:
            state_clean = False
            errors.append(f"Failed to read impairment state file: {e}")

    baseline_verified = False
    try:
        baseline_verified = impair.self_test_baseline(dry_run=dry_run, lock_file=lock_file)
        if not baseline_verified:
            errors.append("self_test_baseline reported failure")
    except Exception as e:
        errors.append(f"self_test_baseline exception: {e}")

    return {
        "verified": baseline_verified and dns_active and dns_config_valid and state_clean and len(errors) == 0,
        "state_file_clean": state_clean,
        "dns_config_valid": dns_config_valid,
        "dns_config_delays": {"A_ms": a_ms, "AAAA_ms": aaaa_ms},
        "dns_pid_active": dns_active,
        "dns_pid": dns_pid,
        "dns_verification_status": dns_verification_status,
        "errors": errors,
    }


def assemble_evidence_bundle(
    run_id: str,
    execution_mode: str,
    overall_status: str,
    start_time: datetime,
    end_time: datetime,
    scenarios: List[Dict[str, Any]],
    pre_baseline: Dict[str, Any],
    post_baseline: Dict[str, Any],
    lifecycle_guarantees: Dict[str, Any],
    artifacts: Dict[str, Any],
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH
) -> Dict[str, Any]:
    """Assemble complete machine-readable self-test evidence bundle conforming to v1.0.0 schema."""
    git_info = get_git_info()
    scenarios_yaml_hash = file_sha256(scenarios_path)
    dns_config_hash = file_sha256(impair.DNS_CONFIG_FILE)

    invoking_user = os.environ.get("USER", os.environ.get("LOGNAME", "unknown"))
    invoking_uid = os.getuid() if hasattr(os, "getuid") else -1
    overall_elapsed = max(0.0, (end_time - start_time).total_seconds())

    return {
        "bundle_version": "1.0.0",
        "run_id": run_id,
        "execution_mode": execution_mode,
        "overall_status": overall_status,
        "overall_elapsed_sec": round(overall_elapsed, 3),
        "start_time_utc": start_time.isoformat(),
        "end_time_utc": end_time.isoformat(),
        "provenance": {
            "git_commit": git_info["git_commit"],
            "git_branch": git_info["git_branch"],
            "git_dirty": git_info["git_dirty"],
            "scenarios_yaml_sha256": scenarios_yaml_hash,
            "dns_config_sha256": dns_config_hash,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "invoking_user": invoking_user,
            "invoking_uid": invoking_uid,
            "is_root": impair.is_root(),
            "command_argv": list(sys.argv)
        },
        "pre_baseline": pre_baseline,
        "scenarios": scenarios,
        "post_baseline": post_baseline,
        "lifecycle_guarantees": lifecycle_guarantees,
        "artifacts": artifacts
    }


def write_evidence_bundle(bundle: Dict[str, Any], output_dir: Path) -> Dict[str, Path]:
    """
    Write machine-readable evidence bundle to disk:
      - self_test_bundle.json: Full structured evaluation JSON
      - self_test_summary.csv: Tabular summary without volatile timestamps (Amendment A13)
      - self_test_summary.csv.provenance.json: Metadata sidecar with SHA-256 and git provenance
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = output_dir / "self_test_bundle.json"
    csv_path = output_dir / "self_test_summary.csv"
    prov_path = output_dir / "self_test_summary.csv.provenance.json"

    # 1. Write self_test_bundle.json atomically without clobbering
    _publish_new_evidence_file(bundle_path, json.dumps(bundle, indent=2) + "\n")

    # 2. Write self_test_summary.csv (Amendment A13 invariant: pure data, stable sorting, no timestamps)
    sorted_scenarios = sorted(
        bundle.get("scenarios", []),
        key=lambda s: int(s.get("scenario_id", "S0")[1:]) if s.get("scenario_id", "").startswith("S") and s.get("scenario_id", "")[1:].isdigit() else 999
    )

    csv_header = [
        "scenario_id", "execution_mode", "status", "elapsed_sec",
        "pre_baseline_ok", "post_baseline_ok",
        "key_metric_name", "key_metric_value",
        "secondary_metric_name", "secondary_metric_value", "error"
    ]

    import io
    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf, lineterminator="\n")
    writer.writerow(csv_header)
    for sc in sorted_scenarios:
        k_name, k_val, s_name, s_val = extract_scenario_metrics(
            sc.get("scenario_id", ""),
            sc.get("details", {})
        )
        err_val = sc.get("error")
        row = [
            sc.get("scenario_id", ""),
            bundle.get("execution_mode", "LIVE"),
            sc.get("status", "FAIL"),
            f"{sc.get('elapsed_sec', 0.0):.3f}",
            str(bundle.get("pre_baseline", {}).get("verified", False)),
            str(sc.get("post_baseline_verified", False)),
            k_name,
            format_csv_val(k_val),
            s_name,
            format_csv_val(s_val),
            "" if err_val is None else str(err_val).replace("\n", " ")
        ]
        writer.writerow(row)
    _publish_new_evidence_file(csv_path, csv_buf.getvalue())

    # 3. Write self_test_summary.csv.provenance.json
    csv_hash = file_sha256(csv_path)
    prov_data = {
        "target_file": "self_test_summary.csv",
        "sha256": csv_hash,
        "row_count": len(sorted_scenarios),
        "generated_by_command": " ".join(sys.argv),
        "git_commit": bundle.get("provenance", {}).get("git_commit", "unknown"),
        "git_branch": bundle.get("provenance", {}).get("git_branch", "unknown"),
        "python_version": bundle.get("provenance", {}).get("python_version", platform.python_version()),
        "platform": bundle.get("provenance", {}).get("platform", platform.platform()),
        "run_id": bundle.get("run_id", "unknown"),
        "execution_mode": bundle.get("execution_mode", "LIVE")
    }
    _publish_new_evidence_file(prov_path, json.dumps(prov_data, indent=2) + "\n")

    # 4. Create latest symlink only if absent
    latest_symlink = output_dir / "latest"
    try:
        if not os.path.lexists(str(latest_symlink)):
            latest_symlink.symlink_to("self_test_bundle.json")
    except Exception:
        pass

    return {
        "bundle_json": bundle_path,
        "summary_csv": csv_path,
        "summary_csv_provenance": prov_path
    }


def run_all_self_tests_with_bundle(
    scenarios: Optional[List[str]] = None,
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH,
    dry_run: bool = False,
    probe_count: int = 50,
    output_dir: Path = DEFAULT_EVIDENCE_DIR
) -> Dict[str, Any]:
    """
    Run self-test suite and write full machine-readable evidence bundle.
    LIFECYCLE GUARANTEE: Wrapped in try ... finally so that bundle JSON and summary CSV
    are written to disk even if any scenario fails or raises an exception.
    """
    validate_probe_count(probe_count)
    target_scenarios = [s.upper() for s in scenarios] if scenarios else ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
    run_id = generate_run_id()
    start_time = datetime.now(timezone.utc)
    mode_str = "SIMULATION" if dry_run else "LIVE"

    output_dir.mkdir(parents=True, exist_ok=True)
    for existing_name in (
        "self_test_bundle.json",
        "self_test_summary.csv",
        "self_test_summary.csv.provenance.json",
        "s5_probes.jsonl",
    ):
        existing_p = output_dir / existing_name
        if os.path.islink(str(existing_p)) or os.path.lexists(str(existing_p)):
            raise impair.ImpairmentError(
                f"Refusing to overwrite existing evidence artifact in {output_dir}: {existing_p}"
            )
    s5_jsonl_path = output_dir / "s5_probes.jsonl" if "S5" in target_scenarios else None
    target_lock = lab_concurrency.resolve_lab_lock_file(None, is_live=not dry_run)

    pre_baseline: Dict[str, Any] = {
        "verified": False,
        "state_file_clean": False,
        "dns_config_valid": False,
        "dns_config_delays": {"A_ms": None, "AAAA_ms": None},
        "dns_pid_active": False,
        "dns_pid": None,
        "dns_verification_status": "NOT_ATTEMPTED",
        "errors": [],
    }
    scenarios_results: List[Dict[str, Any]] = []
    overall_status = "PASS"
    captured_exception: Optional[Exception] = None

    cleanups_attempted = 0
    cleanups_succeeded = 0
    baselines_attempted = 0
    baselines_verified = 0
    baseline_failures = 0
    cleanup_exceptions: List[str] = []
    baseline_exceptions: List[str] = []

    try:
        with lab_concurrency.acquire_lab_lock(lock_path=target_lock):
            # Pre-baseline check coordinated under canonical lock
            pre_baseline = check_pre_baseline(dry_run=dry_run, lock_file=target_lock)
            if not pre_baseline.get("verified", False):
                overall_status = "FAIL"
                err_msg = "; ".join(pre_baseline.get("errors") or ["Pre-baseline verification failed"])
                captured_exception = impair.ImpairmentError(f"Pre-baseline verification failed: {err_msg}")
            else:
                for sc_id in target_scenarios:
                    t_sc_start = time.perf_counter()
                    try:
                        res = run_scenario_self_test(
                            sc_id,
                            scenarios_path=scenarios_path,
                            dry_run=dry_run,
                            probe_count=probe_count,
                            output_jsonl=s5_jsonl_path if sc_id == "S5" else None,
                            lock_file=target_lock,
                        )
                        sc_elapsed = time.perf_counter() - t_sc_start
                        lc = res.get("lifecycle") or {}
                        c_att = lc.get("cleanup_attempted", True)
                        c_ok = lc.get("cleanup_completed", True)
                        b_att = lc.get("baseline_attempted", True)
                        b_ok = res.get("post_baseline_verified", False)
                        if c_att:
                            cleanups_attempted += 1
                            if c_ok:
                                cleanups_succeeded += 1
                        if b_att:
                            baselines_attempted += 1
                            if b_ok is True:
                                baselines_verified += 1
                            elif b_ok is False:
                                baseline_failures += 1
                        scenarios_results.append({
                            "scenario_id": sc_id,
                            "scenario_name": f"Scenario {sc_id}",
                            "status": "PASS",
                            "elapsed_sec": round(sc_elapsed, 3),
                            "details": res.get("details", {}),
                            "post_baseline_verified": b_ok,
                            "lifecycle": lc if lc else None,
                            "error": None
                        })
                    except Exception as e:
                        sc_elapsed = time.perf_counter() - t_sc_start
                        overall_status = "FAIL"
                        lc = getattr(e, "lifecycle_state", None)
                        if isinstance(lc, dict):
                            if lc.get("cleanup_attempted"):
                                cleanups_attempted += 1
                                if lc.get("cleanup_completed"):
                                    cleanups_succeeded += 1
                                elif lc.get("cleanup_error"):
                                    cleanup_exceptions.append(str(lc["cleanup_error"]))
                            if lc.get("baseline_attempted"):
                                baselines_attempted += 1
                                b_ver = lc.get("baseline_verified")
                                if b_ver is True:
                                    baselines_verified += 1
                                elif b_ver is False:
                                    baseline_failures += 1
                                    if lc.get("baseline_error"):
                                        baseline_exceptions.append(str(lc["baseline_error"]))
                            else:
                                b_ver = None
                        else:
                            # Lifecycle unknown (e.g. failure before scenario execution or mocked runner):
                            # never infer cleanup or baseline success from missing attributes.
                            b_ver = None
                            if getattr(e, "cleanup_error", None):
                                cleanups_attempted += 1
                                cleanup_exceptions.append(str(e.cleanup_error))
                            if getattr(e, "baseline_error", None):
                                baselines_attempted += 1
                                baseline_failures += 1
                                baseline_exceptions.append(str(e.baseline_error))
                                b_ver = False

                        scenarios_results.append({
                            "scenario_id": sc_id,
                            "scenario_name": f"Scenario {sc_id}",
                            "status": "FAIL",
                            "elapsed_sec": round(sc_elapsed, 3),
                            "details": getattr(e, "partial_details", {}) or {},
                            "post_baseline_verified": b_ver,
                            "lifecycle": lc,
                            "error": str(e)
                        })
                        captured_exception = e
                        break
    except Exception as outer_exc:
        if captured_exception is None:
            overall_status = "FAIL"
            captured_exception = outer_exc
    finally:
        end_time = datetime.now(timezone.utc)
        post_baseline_errors = list(baseline_exceptions)
        post_baseline = {
            "verified": (
                len(scenarios_results) > 0
                and baselines_attempted == len(scenarios_results)
                and baseline_failures == 0
                and baselines_verified == len(scenarios_results)
                and len(post_baseline_errors) == 0
            ),
            "errors": post_baseline_errors
        }
        lifecycle_guarantees = {
            "all_cleanups_attempted": len(scenarios_results) > 0 and cleanups_attempted == len(scenarios_results),
            "all_baselines_verified": (
                len(scenarios_results) > 0
                and baselines_attempted == len(scenarios_results)
                and baseline_failures == 0
                and baselines_verified == len(scenarios_results)
            ),
            "cleanups_attempted": cleanups_attempted,
            "cleanups_succeeded": cleanups_succeeded,
            "baselines_attempted": baselines_attempted,
            "baselines_verified": baselines_verified,
            "baseline_failures": baseline_failures,
            "cleanup_exceptions": cleanup_exceptions,
            "baseline_exceptions": baseline_exceptions
        }
        artifacts = {
            "bundle_json": str(output_dir / "self_test_bundle.json"),
            "summary_csv": str(output_dir / "self_test_summary.csv"),
            "summary_csv_provenance": str(output_dir / "self_test_summary.csv.provenance.json"),
            "s5_probes_jsonl": str(s5_jsonl_path) if s5_jsonl_path and s5_jsonl_path.exists() else None
        }
        bundle = assemble_evidence_bundle(
            run_id=run_id,
            execution_mode=mode_str,
            overall_status=overall_status,
            start_time=start_time,
            end_time=end_time,
            scenarios=scenarios_results,
            pre_baseline=pre_baseline,
            post_baseline=post_baseline,
            lifecycle_guarantees=lifecycle_guarantees,
            artifacts=artifacts,
            scenarios_path=scenarios_path
        )
        write_evidence_bundle(bundle, output_dir=output_dir)

    if captured_exception:
        raise captured_exception

    return bundle


# ==============================================================================
# Standalone CLI Entry Point
# ==============================================================================

def positive_int(val: str) -> int:
    """Validate positive integer for CLI arguments."""
    try:
        ival = int(val)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid integer value: '{val}'")
    if ival <= 0:
        raise argparse.ArgumentTypeError(f"Probe count must be a positive integer (> 0), got {ival}")
    return ival


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PS-028 Repeatable Self-Test Harness for S0-S6 Scenarios (Work Package A5)"
    )
    parser.add_argument(
        "--scenarios-file",
        type=Path,
        default=DEFAULT_SCENARIOS_PATH,
        help="Path to scenarios.yaml configuration file"
    )
    parser.add_argument(
        "--scenario",
        type=str,
        default=None,
        help="Single scenario to test (S0, S1, S2, S3, S4, S5, S6)"
    )
    parser.add_argument(
        "--scenarios",
        type=str,
        default=None,
        help="Comma-separated list of scenarios to test (e.g. S0,S1,S2)"
    )
    parser.add_argument(
        "--probes",
        type=positive_int,
        default=50,
        help="Number of SYN probes for scenario S5 (default: 50, must be > 0)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Simulate operations without executing live network/system modifications"
    )
    parser.add_argument(
        "--bundle",
        action="store_true",
        default=False,
        help="Generate machine-readable evidence bundle under output directory"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_EVIDENCE_DIR,
        help=f"Directory to save evidence bundle (default: {DEFAULT_EVIDENCE_DIR})"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output structured test results in JSON format"
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if not isinstance(args.probes, int) or isinstance(args.probes, bool) or args.probes <= 0:
        impair.log_error(f"Invalid probe count: {args.probes}. Must be greater than zero (> 0).")
        return 1

    selected_scenarios: Optional[List[str]] = None
    if args.scenario:
        selected_scenarios = [args.scenario]
    elif args.scenarios:
        selected_scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]

    try:
        if args.bundle:
            bundle = run_all_self_tests_with_bundle(
                scenarios=selected_scenarios,
                scenarios_path=args.scenarios_file,
                dry_run=args.dry_run,
                probe_count=args.probes,
                output_dir=args.output_dir
            )
            if args.json:
                print(json.dumps(bundle, indent=2))
            return 0 if bundle.get("overall_status") == "PASS" else 1
        else:
            results = run_all_self_tests(
                scenarios=selected_scenarios,
                scenarios_path=args.scenarios_file,
                dry_run=args.dry_run,
                probe_count=args.probes
            )
            if args.json:
                print(json.dumps({"status": "PASS", "results": results}, indent=2))
            return 0
    except impair.ImpairmentError as e:
        impair.log_error(str(e))
        if args.json:
            print(json.dumps({"status": "FAIL", "error": str(e)}, indent=2))
        return 1
    except KeyboardInterrupt:
        impair.log_warn("Self-test harness interrupted by user. Performing emergency cleanup...")
        impair.clear_impairments(dry_run=args.dry_run)
        return 130


if __name__ == "__main__":
    sys.exit(main())
