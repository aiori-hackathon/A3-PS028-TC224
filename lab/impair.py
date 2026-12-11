#!/usr/bin/env python3
"""
PS-028 Happy Eyeballs Measurement Lab: Scenario Controller & Self-Test Suite
Work Packages A4 & A5: Network Impairment Controller and Repeatable S0-S6 Self-Test Harness

Provides apply, clear, self-test-baseline, and test-scenarios operations for the seven
Study Guide scenarios (S0 - S6). Ensures strict isolation, preserves A1-A3
invariance, uses only project-owned nftables tables and tc qdiscs, and coordinates
safely with the DNS lock and backups.
"""

import argparse
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_SCENARIOS_PATH = SCRIPT_DIR / "scenarios.yaml"
STATE_FILE = SCRIPT_DIR / ".impair_state.json"
LOCK_FILE = SCRIPT_DIR / ".verify_dns.lock"
DNS_CONFIG_FILE = SCRIPT_DIR / "dns_config.json"
DNS_BACKUP_A3 = SCRIPT_DIR / "dns_config.json.bak"
DNS_BACKUP_A4 = SCRIPT_DIR / "dns_config.json.impair_bak"

DEFAULT_DNS_PID_FILE = Path("/run/ps028/dns.pid")
DNS_PID_FILE = DEFAULT_DNS_PID_FILE

DEFAULT_DNS_LOG_FILE = Path("/var/log/ps028/dns.log")
DNS_LOG_FILE = DEFAULT_DNS_LOG_FILE

DNS_SERVER_SCRIPT = SCRIPT_DIR / "dns_server.py"

def resolve_dns_pid_file(preferred: Optional[Path] = None) -> Path:
    if preferred is not None:
        return preferred
    return DEFAULT_DNS_PID_FILE


def resolve_dns_log_file(preferred: Optional[Path] = None) -> Path:
    if preferred is not None:
        return preferred
    return DEFAULT_DNS_LOG_FILE

NFT_TABLE_NAME = "ps028_impair"
NFT_FAMILY = "inet"
NFT_NAMESPACE = "ps028-rt"

INTERFACE_MAPPING = {
    "ps028-rt-sv4": "ps028-rt",
    "ps028-sv-rt4": "ps028-sv",
    "ps028-rt-sv6": "ps028-rt",
    "ps028-sv-rt6": "ps028-sv",
}

BASELINE_DELAYS = {
    "ps028-rt-sv4": "10ms",
    "ps028-sv-rt4": "10ms",
    "ps028-rt-sv6": "10ms",
    "ps028-sv-rt6": "10ms",
}

BASELINE_ZONE = "he.test."
BASELINE_A_ADDR = "10.0.2.10"
BASELINE_AAAA_ADDR = "2001:db8:2::10"
CLIENT_IPV6_ADDR = "2001:db8:1::2"
DNS_SERVER_IP = "10.0.1.1"
CLIENT_NETNS = "ps028-cl"

import lab.concurrency as concurrency
from lab.concurrency import acquire_lab_lock, LabLockError, DEFAULT_LAB_LOCK_FILE
LAB_LOCK_FILE = DEFAULT_LAB_LOCK_FILE


class ImpairmentError(Exception):
    """Base exception for impairment controller failures."""
    pass


class LockAcquisitionError(LabLockError, ImpairmentError):
    """Raised when lab or DNS lock cannot be acquired."""
    pass


class DNSReloadError(ImpairmentError):
    """Base exception for DNS server reload and configuration verification failures."""
    pass


class DNSPIDError(DNSReloadError):
    """Raised when DNS PID file is missing, corrupt, stale, or process cmdline mismatches."""
    pass


class DNSSignalError(DNSReloadError):
    """Raised when delivering SIGHUP signal to verified DNS server process fails."""
    pass


class DNSConfirmationTimeoutError(DNSReloadError):
    """Raised when SIGHUP confirmation string is not observed in dns.log within timeout."""
    pass


class DNSConfigurationRejectedError(DNSReloadError):
    """Raised when dns_server.py rejects configuration reload and retains old rules."""
    pass


class DNSDelayVerificationError(DNSReloadError):
    """Raised when active query response delay falls outside pre-declared tolerance or query fails."""
    pass


DNS_LOG_FILE = SCRIPT_DIR / "dns.log"
DNS_RELOAD_TIMEOUT_S = 2.0
DNS_DELAY_TOLERANCE_MS = 25.0
VERIFY_QUERY_DOMAIN = "trial-verify.he.test."


ALLOWED_NFT_INTERFACES = {"ps028-rt-sv6", "ps028-rt-sv4"}
ALLOWED_SERVER_IPS = {"2001:db8:2::10", "10.0.2.10"}


def validate_nftables_rule(rule: str, scenario_id: Optional[str] = None) -> str:
    """
    Validate that an nftables rule conforms strictly to allowed PS-028 impairment structures.
    Allowed structures:
      - S1: oifname "<iface>" ip6 daddr <server_ip> tcp flags syn / syn,ack drop
      - S2: oifname "<iface>" ip6 daddr <server_ip> tcp flags syn / syn,ack reject with tcp reset
      - S5: oifname "<iface>" ip6 daddr <server_ip> tcp flags syn / syn,ack numgen random mod <mod> < <pct> drop
    Rejects malformed, unsupported, or dangerous configurations.
    """
    if not isinstance(rule, str):
        raise ImpairmentError(f"nftables rule must be a string, got {type(rule).__name__}")

    rule_clean = rule.strip()
    if not rule_clean:
        raise ImpairmentError("nftables rule cannot be empty")

    # Anti-injection: reject semicolons, newlines, and control characters
    if any(c in rule_clean for c in (";", "\n", "\r")):
        raise ImpairmentError(f"nftables rule contains illegal control characters: '{rule_clean}'")

    # Disallow global/subsystem commands and dangerous directives
    lowered = rule_clean.lower()
    for forbidden in ("flush", "table ", "chain ", "delete ", "include ", "add table"):
        if forbidden in lowered:
            raise ImpairmentError(f"nftables rule contains forbidden keyword '{forbidden.strip()}': '{rule_clean}'")

    # Match interface clause
    if_match = re.search(r'\boifname\s+"?([^"\s]+)"?', rule_clean)
    if not if_match:
        raise ImpairmentError(f"nftables rule missing required 'oifname' clause: '{rule_clean}'")
    iface = if_match.group(1)
    if iface not in ALLOWED_NFT_INTERFACES:
        raise ImpairmentError(
            f"nftables rule specifies unauthorized interface '{iface}'. "
            f"Allowed project interfaces: {sorted(ALLOWED_NFT_INTERFACES)}"
        )

    # Match destination address clause
    daddr_match = re.search(r'\b(?:ip6|ip)\s+daddr\s+([a-fA-F0-9:.]+)', rule_clean)
    if not daddr_match:
        raise ImpairmentError(f"nftables rule missing required 'daddr' clause: '{rule_clean}'")
    daddr = daddr_match.group(1)
    try:
        ipaddress.ip_address(daddr)
    except ValueError:
        raise ImpairmentError(f"nftables rule has invalid destination IP address '{daddr}': '{rule_clean}'")
    if daddr not in ALLOWED_SERVER_IPS:
        raise ImpairmentError(
            f"nftables rule specifies unauthorized destination IP '{daddr}'. "
            f"Must target project server endpoint {sorted(ALLOWED_SERVER_IPS)}"
        )

    # Match TCP flags
    if "tcp flags" not in rule_clean or "syn" not in rule_clean:
        raise ImpairmentError(f"nftables rule must match TCP SYN flags ('tcp flags syn / syn,ack'): '{rule_clean}'")

    # Determine rule action structure
    is_s1_drop = bool(re.search(r'\bdrop\b', rule_clean) and "numgen" not in rule_clean and "reject" not in rule_clean)
    is_s2_rst = bool(re.search(r'\breject\s+with\s+tcp\s+reset\b', rule_clean))
    is_s5_loss = bool("numgen random mod" in rule_clean and re.search(r'\bdrop\b', rule_clean))

    if is_s5_loss:
        # Validate numgen parameters
        numgen_match = re.search(r'\bnumgen\s+random\s+mod\s+(\d+)\s*<\s*(\d+)', rule_clean)
        if not numgen_match:
            raise ImpairmentError(f"Malformed numgen loss expression in rule: '{rule_clean}'")
        mod_val = int(numgen_match.group(1))
        thresh_val = int(numgen_match.group(2))
        if mod_val <= 0 or not (0 < thresh_val < mod_val):
            raise ImpairmentError(
                f"Invalid numgen loss parameters (mod {mod_val} < {thresh_val}). "
                f"Threshold must be strictly between 0 and modulus: '{rule_clean}'"
            )

    matched_structures = []
    if is_s1_drop:
        matched_structures.append("S1")
    if is_s2_rst:
        matched_structures.append("S2")
    if is_s5_loss:
        matched_structures.append("S5")

    if not matched_structures:
        raise ImpairmentError(
            f"nftables rule does not match any allowed S1, S2, or S5 structure: '{rule_clean}'"
        )

    if scenario_id:
        sc_clean = scenario_id.upper()
        if sc_clean in ("S1", "S2", "S5"):
            if sc_clean not in matched_structures:
                raise ImpairmentError(
                    f"nftables rule action structure mismatch for scenario {sc_clean}: "
                    f"rule has structure {matched_structures}, expected {sc_clean}"
                )
        else:
            raise ImpairmentError(
                f"Scenario {sc_clean} does not permit nftables rules; found: '{rule_clean}'"
            )

    return rule_clean


def log_info(msg: str) -> None:
    print(f"\033[1;34m[INFO]\033[0m {msg}")


def log_ok(msg: str) -> None:
    print(f"\033[1;32m[OK]\033[0m {msg}")


def log_warn(msg: str) -> None:
    print(f"\033[1;33m[WARN]\033[0m {msg}", file=sys.stderr)


def log_error(msg: str) -> None:
    print(f"\033[1;31m[ERROR]\033[0m {msg}", file=sys.stderr)


def is_root() -> bool:
    """Check if the current process has root privileges."""
    return os.geteuid() == 0


def require_root(dry_run: bool = False) -> None:
    """Ensure root privileges are present for live modifications."""
    if not dry_run and not is_root():
        raise ImpairmentError("This operation requires root privileges. Please run with sudo or pass --dry-run.")


# ==============================================================================
# Command Execution Helpers
# ==============================================================================

def execute_cmd(
    cmd: List[str],
    dry_run: bool = False,
    check: bool = True,
    stdin_data: Optional[str] = None
) -> Tuple[int, str, str]:
    """
    Execute a system command, supporting dry-run logging.
    Returns (returncode, stdout, stderr).
    """
    cmd_str = " ".join(cmd)
    if dry_run:
        if stdin_data:
            log_info(f"[DRY-RUN] Would execute: {cmd_str} with input:\n{stdin_data.strip()}")
        else:
            log_info(f"[DRY-RUN] Would execute: {cmd_str}")
        return 0, "", ""

    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            text=True,
            capture_output=True,
            check=False
        )
        if check and proc.returncode != 0:
            err_msg = f"Command failed ({proc.returncode}): {cmd_str}\nStderr: {proc.stderr.strip()}"
            raise ImpairmentError(err_msg)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as e:
        raise ImpairmentError(f"Required binary not found while executing '{cmd[0]}': {e}")


def execute_netns_cmd(
    netns: str,
    cmd: List[str],
    dry_run: bool = False,
    check: bool = True,
    stdin_data: Optional[str] = None
) -> Tuple[int, str, str]:
    """Execute command inside a specific network namespace."""
    full_cmd = ["ip", "netns", "exec", netns] + cmd
    return execute_cmd(full_cmd, dry_run=dry_run, check=check, stdin_data=stdin_data)


# ==============================================================================
# Lock Coordination (.verify_dns.lock)
# ==============================================================================

@contextlib.contextmanager
def acquire_dns_lock(timeout: float = 5.0, lock_path: Path = LOCK_FILE):
    """
    Acquire non-blocking flock on .verify_dns.lock with timeout.
    Guarantees no bypass of A3 locking protocols and clean release on exit.
    """
    if not lock_path.parent.exists():
        lock_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    except PermissionError:
        fd = os.open(str(lock_path), os.O_RDONLY)

    start_time = time.time()
    acquired = False
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except (BlockingIOError, OSError):
                if time.time() - start_time >= timeout:
                    raise LockAcquisitionError(
                        f"Cannot acquire lock on {lock_path}: held by another test or recovery process. "
                        "Refusing to bypass active lock."
                    )
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


# ==============================================================================
# Scenario Loader and Validator
# ==============================================================================

def load_scenarios_config(path: Path = DEFAULT_SCENARIOS_PATH) -> Dict[str, Any]:
    """Load and validate scenarios.yaml configuration file."""
    if not path.is_file():
        raise ImpairmentError(f"Scenario configuration file not found: {path}")

    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        raise ImpairmentError(f"Failed to parse YAML file {path}: {e}")

    if not isinstance(data, dict):
        raise ImpairmentError(f"Invalid scenarios configuration format in {path}")

    if "scenarios" not in data or not isinstance(data["scenarios"], dict):
        raise ImpairmentError("Missing 'scenarios' root section in configuration")

    scenarios = data["scenarios"]
    required_scenarios = {"S0", "S1", "S2", "S3", "S4", "S5", "S6"}
    missing = required_scenarios - set(scenarios.keys())
    if missing:
        raise ImpairmentError(f"Configuration is missing required Study Guide scenarios: {sorted(missing)}")

    for sc_id, sc in scenarios.items():
        validate_scenario_definition(sc_id, sc)

    return data


def validate_scenario_definition(sc_id: str, sc: Dict[str, Any]) -> None:
    """Validate structure and parameters of a single scenario definition."""
    required_keys = {"id", "name", "description", "type", "network", "dns"}
    if not required_keys.issubset(sc.keys()):
        missing = required_keys - set(sc.keys())
        raise ImpairmentError(f"Scenario {sc_id} missing required keys: {missing}")

    if sc["id"] != sc_id:
        raise ImpairmentError(f"Scenario ID mismatch: key '{sc_id}' vs id '{sc['id']}'")

    valid_types = {"baseline", "nftables", "netem", "dns"}
    if sc["type"] not in valid_types:
        raise ImpairmentError(f"Scenario {sc_id} has invalid type '{sc['type']}', must be one of {valid_types}")

    network = sc.get("network", {})
    if not isinstance(network, dict) or "delays" not in network:
        raise ImpairmentError(f"Scenario {sc_id} network config missing 'delays'")

    delays = network["delays"]
    for iface in INTERFACE_MAPPING:
        if iface not in delays:
            raise ImpairmentError(f"Scenario {sc_id} missing delay definition for interface '{iface}'")
        delay_val = delays[iface]
        if not isinstance(delay_val, str) or not re.match(r"^\d+(?:ms|s)$", delay_val):
            raise ImpairmentError(f"Scenario {sc_id} invalid delay '{delay_val}' on {iface}")

    dns_cfg = sc.get("dns", {})
    if not isinstance(dns_cfg, dict) or "A_delay_ms" not in dns_cfg or "AAAA_delay_ms" not in dns_cfg:
        raise ImpairmentError(f"Scenario {sc_id} missing A_delay_ms or AAAA_delay_ms in dns block")

    for k in ("A_delay_ms", "AAAA_delay_ms"):
        val = dns_cfg[k]
        if type(val) is not int or type(val) is bool or val < 0:
            raise ImpairmentError(f"Scenario {sc_id} dns.{k} must be non-negative integer, got {val}")

    nft_rules = sc.get("nftables", [])
    if sc["type"] == "nftables":
        if not isinstance(nft_rules, list) or len(nft_rules) == 0:
            raise ImpairmentError(f"Scenario {sc_id} of type nftables must contain non-empty 'nftables' rule list")
        for r in nft_rules:
            validate_nftables_rule(r, scenario_id=sc_id)
    else:
        if nft_rules:
            raise ImpairmentError(f"Scenario {sc_id} of type '{sc['type']}' must not specify nftables rules")


# ==============================================================================
# DNS Configuration Management (A3 Safe Coordination)
# ==============================================================================

def validate_dns_dict(data: Dict[str, Any]) -> None:
    """Strict validation of dns_config.json dictionary schema."""
    if not isinstance(data, dict):
        raise ImpairmentError("DNS config root must be an object")

    expected_keys = {"zone", "default_ttl", "rules", "behavior"}
    if set(data.keys()) != expected_keys:
        raise ImpairmentError(f"DNS config root keys mismatch: {set(data.keys())}")

    if data["zone"] != BASELINE_ZONE:
        raise ImpairmentError(f"DNS zone mismatch: expected '{BASELINE_ZONE}', got '{data['zone']}'")

    rules = data.get("rules", {})
    if not isinstance(rules, dict) or set(rules.keys()) != {"A", "AAAA"}:
        raise ImpairmentError("DNS config rules must contain exactly 'A' and 'AAAA'")

    for qtype, expected_addr in [("A", BASELINE_A_ADDR), ("AAAA", BASELINE_AAAA_ADDR)]:
        rule = rules[qtype]
        if not isinstance(rule, dict) or set(rule.keys()) != {"address", "delay_ms", "rcode"}:
            raise ImpairmentError(f"DNS rule {qtype} keys mismatch")
        if rule["address"] != expected_addr:
            raise ImpairmentError(f"DNS rule {qtype} address mismatch: {rule['address']} != {expected_addr}")
        if type(rule["delay_ms"]) is not int or type(rule["delay_ms"]) is bool or rule["delay_ms"] < 0:
            raise ImpairmentError(f"DNS rule {qtype} delay_ms must be non-negative integer")
        if rule["rcode"] != "NOERROR":
            raise ImpairmentError(f"DNS rule {qtype} rcode must be 'NOERROR'")


def load_dns_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Read and validate DNS configuration."""
    target = path or DNS_CONFIG_FILE
    if not target.is_file():
        raise ImpairmentError(f"DNS configuration file not found: {target}")
    with open(target, "r", encoding="utf-8") as f:
        data = json.load(f)
    validate_dns_dict(data)
    return data


def save_dns_config_atomically(config: Dict[str, Any], path: Optional[Path] = None, dry_run: bool = False) -> None:
    """Atomically write and fsync DNS configuration."""
    target = path or DNS_CONFIG_FILE
    validate_dns_dict(config)
    if dry_run:
        log_info(f"[DRY-RUN] Would atomically write DNS config to {target}:\n{json.dumps(config, indent=2)}")
        return

    tmp_path = target.parent / f"{target.name}.tmp.{os.getpid()}_{int(time.time() * 1000)}"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def verify_dns_process_identity(
    pid_file: Optional[Path] = None
) -> int:
    """
    Stage 1: Verify DNS server process liveness and cmdline identity.
    Fails closed with DNSPIDError on any discrepancy.
    """
    target_pid_file = resolve_dns_pid_file(pid_file)
    if not target_pid_file.is_file():
        raise DNSPIDError(f"DNS PID file {target_pid_file} does not exist: DNS server is not running")

    try:
        pid_str = target_pid_file.read_text(encoding="utf-8").strip()
        pid = int(pid_str)
    except Exception as e:
        raise DNSPIDError(f"Invalid DNS PID file {target_pid_file}: {e}")

    if pid <= 1:
        raise DNSPIDError(f"Invalid DNS PID {pid} in {target_pid_file}: must be a user process > 1")

    # Liveness check
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        raise DNSPIDError(f"DNS server process PID {pid} is not running (stale PID file)")
    except PermissionError:
        pass

    # Authenticate process cmdline
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        cmdline = [a.decode("utf-8", errors="replace") for a in raw.split(b"\x00") if a]
        if not any("dns_server.py" in arg for arg in cmdline):
            raise DNSPIDError(
                f"PID {pid} in {target_pid_file} does not match dns_server.py (cmdline: {cmdline})"
            )
    except (FileNotFoundError, ProcessLookupError):
        raise DNSPIDError(f"DNS server process {pid} terminated unexpectedly during verification")
    except PermissionError as e:
        raise DNSPIDError(f"Permission denied verifying cmdline for PID {pid}: {e}")

    return pid


def read_dns_log_confirmation(
    log_file: Path,
    initial_offset: int,
    timeout: float = DNS_RELOAD_TIMEOUT_S,
    poll_interval: float = 0.02
) -> str:
    """
    Stage 4: Read back SIGHUP confirmation from dns.log starting at initial_offset.
    Fails closed on timeout or server rejection.
    """
    t_start = time.time()
    success_needle = "SIGHUP config reload applied successfully"
    rejection_needle = "SIGHUP config reload rejected:"

    while time.time() - t_start < timeout:
        if log_file.is_file() and log_file.stat().st_size > initial_offset:
            with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                f.seek(initial_offset)
                new_data = f.read()

            if success_needle in new_data:
                return success_needle

            if rejection_needle in new_data:
                for line in new_data.splitlines():
                    if rejection_needle in line:
                        raise DNSConfigurationRejectedError(
                            f"Controlled DNS Server rejected reload: {line.strip()}"
                        )
                raise DNSConfigurationRejectedError("Controlled DNS Server rejected configuration reload")

        time.sleep(poll_interval)

    raise DNSConfirmationTimeoutError(
        f"Timed out ({timeout}s) waiting for SIGHUP reload confirmation in {log_file} (offset {initial_offset})"
    )


def verify_active_dns_delay(
    expected_delay_ms: int,
    qtype: str = "A",
    expected_addr: str = BASELINE_A_ADDR,
    server_ip: str = DNS_SERVER_IP,
    server_port: int = 53,
    tolerance_ms: float = DNS_DELAY_TOLERANCE_MS,
    timeout: float = 3.0,
    netns: Optional[str] = None,
    require_netns: bool = False,
) -> float:
    """
    Stage 5: Send active DNS query probe and confirm response delay matches expected delay ±25ms.
    Fails closed with DNSDelayVerificationError on timeout, error rcode, address mismatch,
    or delay outside tolerance.
    """
    import ipaddress
    import math
    import dns.message
    import dns.query
    import dns.rcode

    qtype_u = str(qtype).upper()
    if qtype_u not in ("A", "AAAA"):
        raise DNSDelayVerificationError(f"Unsupported DNS query type '{qtype}': must be A or AAAA")
    try:
        ipaddress.ip_address(str(server_ip))
    except ValueError as exc:
        raise DNSDelayVerificationError(f"Invalid DNS server IP '{server_ip}': {exc}") from exc
    if isinstance(server_port, bool) or not isinstance(server_port, int) or not (1 <= server_port <= 65535):
        raise DNSDelayVerificationError(f"Invalid DNS server port {server_port!r}")

    if netns is None and require_netns:
        raise DNSDelayVerificationError(
            f"Active DNS verification against {server_ip} requires explicit client namespace '{CLIENT_NETNS}'; "
            "host-namespace fallback is prohibited."
        )

    q = dns.message.make_query(VERIFY_QUERY_DOMAIN, qtype_u)

    try:
        if netns:
            if netns != CLIENT_NETNS:
                raise DNSDelayVerificationError(
                    f"Unauthorized DNS verification namespace '{netns}': expected '{CLIENT_NETNS}'"
                )
            dig_timeout_s = max(1, math.ceil(float(timeout)))
            dig_bin = "/usr/bin/dig" if is_root() else "dig"
            cmd = [
                dig_bin,
                "-r",
                f"@{server_ip}",
                "-p", str(server_port),
                VERIFY_QUERY_DOMAIN,
                qtype_u,
                f"+time={dig_timeout_s}",
                "+tries=1",
                "+stats",
            ]
            rc, stdout, stderr = execute_netns_cmd(netns, cmd, check=False)
            if rc != 0:
                raise DNSDelayVerificationError(
                    f"Active query failed in {netns} (rc={rc}): {stderr.strip() or stdout.strip()}"
                )
            hdr_match = re.search(r";;\s*->>HEADER<<-.*?status:\s*([A-Z0-9_]+)", stdout)
            if not hdr_match:
                raise DNSDelayVerificationError(f"Missing DNS response header in dig output:\n{stdout}")
            rcode_txt = hdr_match.group(1).upper()
            if rcode_txt != "NOERROR":
                raise DNSDelayVerificationError(f"Active DNS query returned error rcode: {rcode_txt}")

            expected_qname = VERIFY_QUERY_DOMAIN.rstrip(".").lower()
            matched_addrs: List[str] = []
            for line in stdout.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(";") or stripped.startswith("#"):
                    continue
                parts = stripped.split()
                if len(parts) >= 5:
                    rec_name = parts[0].rstrip(".").lower()
                    rec_type = parts[3].upper()
                    if rec_name == expected_qname and rec_type == qtype_u:
                        matched_addrs.append(parts[4])

            if not matched_addrs or expected_addr not in matched_addrs or any(a != expected_addr for a in matched_addrs):
                raise DNSDelayVerificationError(
                    f"Active DNS query in {netns} did not return expected {qtype_u} address "
                    f"{expected_addr} for {VERIFY_QUERY_DOMAIN}: got {matched_addrs!r}"
                )

            time_match = re.search(r";;\s*Query time:(.*)$", stdout, re.IGNORECASE | re.MULTILINE)
            if not time_match:
                raise DNSDelayVerificationError(f"Missing query time in dig output:\n{stdout}")
            val_str = time_match.group(1).strip()
            msec_match = re.match(r"^(\d+(?:\.\d+)?)\s*msec$", val_str, re.IGNORECASE)
            if not msec_match:
                raise DNSDelayVerificationError(f"Malformed query time '{val_str}' in dig output:\n{stdout}")
            elapsed_ms = float(msec_match.group(1))
        else:
            t0 = time.time()
            resp = dns.query.udp(q, server_ip, port=server_port, timeout=timeout)
            t1 = time.time()
            elapsed_ms = (t1 - t0) * 1000.0

            if resp.rcode() != dns.rcode.NOERROR:
                raise DNSDelayVerificationError(
                    f"Active DNS query returned error rcode: {dns.rcode.to_text(resp.rcode())}"
                )

            found_addr = False
            for rrset in resp.answer:
                for item in rrset:
                    if hasattr(item, "address") and item.address == expected_addr:
                        found_addr = True
                        break
            if not found_addr:
                raise DNSDelayVerificationError(
                    f"Active DNS query did not return expected address {expected_addr} in answer"
                )
    except Exception as e:
        if isinstance(e, DNSDelayVerificationError):
            raise
        raise DNSDelayVerificationError(f"Active DNS query failed: {e}")

    min_bound = max(0.0, float(expected_delay_ms) - tolerance_ms)
    max_bound = float(expected_delay_ms) + tolerance_ms

    if not (min_bound <= elapsed_ms <= max_bound):
        raise DNSDelayVerificationError(
            f"Observed DNS {qtype_u} resolution delay {elapsed_ms:.1f}ms outside expected "
            f"{expected_delay_ms}ms ± {tolerance_ms}ms (bounds: [{min_bound:.1f}ms, {max_bound:.1f}ms])"
        )

    return elapsed_ms


def reload_dns_server(
    dry_run: bool = False,
    pid_file: Optional[Path] = None,
    log_file: Optional[Path] = None,
    config_file: Optional[Path] = None,
    timeout: float = DNS_RELOAD_TIMEOUT_S,
    verify_active_delays: bool = True,
    tolerance_ms: float = DNS_DELAY_TOLERANCE_MS,
    dns_server_ip: str = DNS_SERVER_IP,
    dns_port: int = 53,
    netns: Optional[str] = CLIENT_NETNS
) -> Dict[str, Any]:
    """
    Deliver verified SIGHUP to the running Controlled DNS Server and verify reload.
    Strictly fails closed at every step.
    """
    if dry_run:
        log_info("[DRY-RUN] Would deliver verified SIGHUP to DNS server process")
        return {"status": "DRY_RUN"}

    target_pid_file = resolve_dns_pid_file(pid_file)
    target_log_file = resolve_dns_log_file(log_file)
    target_config = config_file or DNS_CONFIG_FILE

    # Stage 1: Verified PID Resolution & cmdline check
    pid = verify_dns_process_identity(pid_file=target_pid_file)

    # Stage 2: Capture pre-signal log offset
    initial_offset = target_log_file.stat().st_size if target_log_file.is_file() else 0

    # Stage 3: SIGHUP Signal Delivery
    if SCRIPT_DIR == Path("/usr/local/libexec/ps028/lab"):
        from privileged_helper import safe_signal_process
    else:
        from lab.privileged_helper import safe_signal_process
    success, reason = safe_signal_process(
        pid,
        signal.SIGHUP,
        expected_cmd_substring="dns_server.py",
        expected_netns="ps028-rt"
    )
    if not success:
        if "terminated before" in reason or "already terminated" in reason:
            raise DNSSignalError(f"DNS server process PID {pid} died before SIGHUP delivery: {reason}")
        if "permission" in reason.lower() or "not permitted" in reason.lower():
            raise DNSSignalError(f"Permission denied sending SIGHUP to DNS server PID {pid}: {reason}")
        raise DNSSignalError(f"Failed to signal DNS server PID {pid}: {reason}")
    log_ok(f"SIGHUP delivered to verified DNS server (PID {pid}).")

    # Stage 4: SIGHUP Confirmation Readback from dns.log
    read_dns_log_confirmation(
        log_file=target_log_file,
        initial_offset=initial_offset,
        timeout=timeout
    )
    log_ok(f"SIGHUP config reload confirmed in {target_log_file.name}.")

    # Stage 5: Active Query Delay Verification
    measured_delays = {}
    if verify_active_delays:
        import ipaddress
        try:
            require_ns = not ipaddress.ip_address(str(dns_server_ip)).is_loopback
        except ValueError:
            require_ns = True
        cfg = load_dns_config(path=target_config)
        exp_a = cfg.get("rules", {}).get("A", {}).get("delay_ms", 0)
        exp_aaaa = cfg.get("rules", {}).get("AAAA", {}).get("delay_ms", 0)

        # Verify A query
        del_a = verify_active_dns_delay(
            expected_delay_ms=exp_a,
            qtype="A",
            expected_addr=BASELINE_A_ADDR,
            server_ip=dns_server_ip,
            server_port=dns_port,
            tolerance_ms=tolerance_ms,
            netns=netns,
            require_netns=require_ns,
        )
        measured_delays["A_ms"] = del_a

        # Verify AAAA query
        del_aaaa = verify_active_dns_delay(
            expected_delay_ms=exp_aaaa,
            qtype="AAAA",
            expected_addr=BASELINE_AAAA_ADDR,
            server_ip=dns_server_ip,
            server_port=dns_port,
            tolerance_ms=tolerance_ms,
            netns=netns,
            require_netns=require_ns,
        )
        measured_delays["AAAA_ms"] = del_aaaa
        log_ok(f"Active DNS query delays verified: A={del_a:.1f}ms (exp {exp_a}ms), AAAA={del_aaaa:.1f}ms (exp {exp_aaaa}ms).")

    return {
        "status": "OK",
        "pid": pid,
        "measured_delays": measured_delays
    }


def apply_dns_delays(
    a_delay_ms: int = 0,
    aaaa_delay_ms: int = 0,
    dry_run: bool = False,
    config_file: Optional[Path] = None,
    backup_file_a3: Optional[Path] = None,
    backup_file_a4: Optional[Path] = None,
    lock_file: Optional[Path] = None
) -> None:
    """
    Safely modify DNS delay rules with exclusive lock coordination.
    Guarantees no overwrite of A3's dns_config.json.bak.
    """
    cfg_path = config_file or DNS_CONFIG_FILE
    bak_a3_path = backup_file_a3 or DNS_BACKUP_A3
    bak_a4_path = backup_file_a4 or DNS_BACKUP_A4
    lock_path = lock_file or LOCK_FILE

    if dry_run:
        log_info(f"[DRY-RUN] Would acquire DNS lock, save backup, and set delays A={a_delay_ms}ms, AAAA={aaaa_delay_ms}ms")
        return

    if not is_root():
        import lab.privileged_helper as priv_helper
        helper_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        extra = [
            "--a-delay", str(a_delay_ms),
            "--aaaa-delay", str(aaaa_delay_ms)
        ]
        if config_file:
            extra.extend(["--config-file", str(config_file)])
        if backup_file_a3:
            extra.extend(["--backup-file-a3", str(backup_file_a3)])
        if backup_file_a4:
            extra.extend(["--backup-file-a4", str(backup_file_a4)])
        priv_helper.run_helper_action(
            "apply-dns",
            extra_args=extra,
            caller_holds_lock=concurrency.is_lock_held_by_current_thread(helper_lock),
            lock_file=helper_lock
        )
        return

    with acquire_dns_lock(lock_path=lock_path):
        if bak_a3_path.exists():
            raise ImpairmentError(
                f"Existing A3 backup detected at {bak_a3_path}! "
                "Refusing to apply impairment while an active A3 recovery/test backup is present. "
                "Run 'sudo ./lab/manage_dns.sh recover-config' first."
            )

        current_config = load_dns_config(path=cfg_path)

        # If S6 backup does not exist yet, preserve clean baseline to S6-owned backup
        if not bak_a4_path.exists():
            tmp_bak = bak_a4_path.parent / f"{bak_a4_path.name}.tmp.{os.getpid()}"
            with open(tmp_bak, "w", encoding="utf-8") as f:
                json.dump(current_config, f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_bak, bak_a4_path)
            log_ok(f"Preserved original DNS baseline to {bak_a4_path.name}.")

        modified_config = json.loads(json.dumps(current_config))
        modified_config["rules"]["A"]["delay_ms"] = a_delay_ms
        modified_config["rules"]["AAAA"]["delay_ms"] = aaaa_delay_ms

        save_dns_config_atomically(modified_config, path=cfg_path, dry_run=dry_run)
        reload_dns_server(dry_run=dry_run, config_file=cfg_path, netns=CLIENT_NETNS)
        log_ok(f"DNS delays applied: A={a_delay_ms}ms, AAAA={aaaa_delay_ms}ms")


def restore_dns_baseline(
    dry_run: bool = False,
    config_file: Optional[Path] = None,
    backup_file_a4: Optional[Path] = None,
    lock_file: Optional[Path] = None
) -> None:
    """
    Safely restore baseline DNS delays (0ms for A and AAAA) with lock coordination.
    """
    cfg_path = config_file or DNS_CONFIG_FILE
    bak_a4_path = backup_file_a4 or DNS_BACKUP_A4
    lock_path = lock_file or LOCK_FILE

    if dry_run:
        log_info("[DRY-RUN] Would acquire DNS lock and restore DNS baseline (0ms for A and AAAA)")
        return

    if not is_root():
        import lab.privileged_helper as priv_helper
        helper_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=True)
        extra = []
        if config_file:
            extra.extend(["--config-file", str(config_file)])
        if backup_file_a4:
            extra.extend(["--backup-file-a4", str(backup_file_a4)])
        priv_helper.run_helper_action(
            "restore-dns",
            extra_args=extra if extra else None,
            caller_holds_lock=concurrency.is_lock_held_by_current_thread(helper_lock),
            lock_file=helper_lock
        )
        return

    with acquire_dns_lock(lock_path=lock_path):
        if bak_a4_path.exists():
            try:
                with open(bak_a4_path, "r", encoding="utf-8") as f:
                    bak_config = json.load(f)
                validate_dns_dict(bak_config)
                if (
                    bak_config.get("rules", {}).get("A", {}).get("delay_ms") != 0
                    or bak_config.get("rules", {}).get("AAAA", {}).get("delay_ms") != 0
                ):
                    raise ImpairmentError(
                        f"Refusing to retire {bak_a4_path.name}: backup delays are non-zero"
                    )
                save_dns_config_atomically(bak_config, path=cfg_path, dry_run=False)
                reload_dns_server(dry_run=False, config_file=cfg_path, netns=CLIENT_NETNS)
                bak_a4_path.unlink(missing_ok=True)
                log_ok(f"Restored DNS baseline from {bak_a4_path.name}.")
                return
            except DNSReloadError:
                raise
            except ImpairmentError:
                raise
            except Exception as e:
                raise ImpairmentError(
                    f"Failed to restore DNS baseline from {bak_a4_path.name} (backup retained): {e}"
                ) from e

        if cfg_path.exists():
            try:
                cfg = load_dns_config(path=cfg_path)
                if cfg["rules"]["A"]["delay_ms"] != 0 or cfg["rules"]["AAAA"]["delay_ms"] != 0:
                    cfg["rules"]["A"]["delay_ms"] = 0
                    cfg["rules"]["AAAA"]["delay_ms"] = 0
                    save_dns_config_atomically(cfg, path=cfg_path, dry_run=False)
                reload_dns_server(dry_run=False, config_file=cfg_path, netns=CLIENT_NETNS)
                log_ok("Restored DNS baseline rules: A=0ms, AAAA=0ms.")
            except DNSReloadError:
                raise
            except Exception as e:
                log_error(f"Error resetting DNS config: {e}")
                raise ImpairmentError(f"Failed to reset DNS config: {e}")
        else:
            raise ImpairmentError(f"DNS configuration file {cfg_path} not found")


# ==============================================================================
# nftables Impairment Management (Project Table Invariance)
# ==============================================================================

def apply_nftables_rules(
    rules: List[str],
    dry_run: bool = False,
    scenario_id: Optional[str] = None,
    lock_file: Optional[Path] = None,
) -> None:
    """
    Apply nftables rules within dedicated project-owned table 'inet ps028_impair'.
    STRICT SAFETY: Validates rule structures before execution, never flushes entire ruleset,
    and never modifies unrelated tables.
    """
    if not isinstance(rules, list):
        raise ImpairmentError(f"nftables rules must be a list, got {type(rules).__name__}")
    for r in rules:
        validate_nftables_rule(r, scenario_id=scenario_id)

    if dry_run:
        log_info(f"[DRY-RUN] Would apply {len(rules)} nftables rules in {NFT_NAMESPACE} -> {NFT_TABLE_NAME}")
        return

    # Unprivileged path
    if not is_root():
        if scenario_id and scenario_id in ALLOWED_SCENARIOS:
            import lab.privileged_helper as priv_helper
            target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=True)
            priv_helper.run_helper_action(
                "apply-scenario",
                extra_args=["--scenario", scenario_id],
                caller_holds_lock=concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock
            )
            return
        raise ImpairmentError(
            "Direct application of unvalidated nftables rules cannot be performed unprivileged. "
            "Please apply impairments via apply_scenario() using an allowlisted scenario ID."
        )

    # Privileged in-process path
    clear_nftables_rules(dry_run=dry_run)
    if not rules:
        return

    lines = [
        f"add table {NFT_FAMILY} {NFT_TABLE_NAME}",
        f"add chain {NFT_FAMILY} {NFT_TABLE_NAME} forward {{ type filter hook forward priority 0; policy accept; }}",
    ]
    for r in rules:
        lines.append(f"add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {r}")

    nft_script = "\n".join(lines) + "\n"
    execute_netns_cmd(
        NFT_NAMESPACE,
        ["nft", "-f", "-"],
        dry_run=dry_run,
        check=True,
        stdin_data=nft_script
    )
    log_ok(f"Applied {len(rules)} nftables impairment rule(s) in {NFT_NAMESPACE} -> {NFT_TABLE_NAME}.")


def clear_nftables_rules(dry_run: bool = False) -> None:
    """
    Delete ONLY project-owned table 'inet ps028_impair' inside ps028-rt.
    Safe and idempotent.
    """
    if not is_root() and not dry_run:
        log_warn("Clearing nftables rules requires root; skipping live command.")
        return

    cmd = ["nft", "delete", "table", NFT_FAMILY, NFT_TABLE_NAME]
    rc, _, stderr = execute_netns_cmd(NFT_NAMESPACE, cmd, dry_run=dry_run, check=False)
    if rc == 0:
        log_ok(f"Deleted project nftables table {NFT_TABLE_NAME} in {NFT_NAMESPACE}.")
    elif "No such file or directory" in stderr or "does not exist" in stderr:
        pass
    elif not dry_run:
        log_warn(f"Notice while clearing table {NFT_TABLE_NAME}: {stderr.strip()}")


# ==============================================================================
# Traffic Control / Netem Delay Management
# ==============================================================================

def apply_netem_delays(delays: Dict[str, str], dry_run: bool = False, lock_file: Optional[Path] = None) -> None:
    """
    Configure tc netem delay on specified interfaces using 'replace'.
    STRICT SAFETY: Never runs 'tc qdisc del dev <iface> root' to prevent removing baseline delays.
    """
    if dry_run:
        for iface, delay_str in delays.items():
            netns = INTERFACE_MAPPING.get(iface, "unknown")
            log_info(f"[DRY-RUN] Would configure tc netem delay {delay_str} on {netns}/{iface}")
        return

    # Unprivileged path
    if not is_root():
        if delays == BASELINE_DELAYS:
            import lab.privileged_helper as priv_helper
            target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=True)
            priv_helper.run_helper_action(
                "restore-baseline",
                caller_holds_lock=concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock
            )
            return
        raise ImpairmentError(
            "Direct configuration of netem delays cannot be performed unprivileged. "
            "Please configure delays via apply_scenario() using an allowlisted scenario ID."
        )

    # Privileged in-process path
    for iface, delay_str in delays.items():
        if iface not in INTERFACE_MAPPING:
            raise ImpairmentError(f"Unknown interface '{iface}' in delay configuration")
        netns = INTERFACE_MAPPING[iface]
        cmd = ["tc", "qdisc", "replace", "dev", iface, "root", "netem", "delay", delay_str]
        execute_netns_cmd(netns, cmd, dry_run=dry_run, check=True)
        log_ok(f"Configured tc netem delay {delay_str} on {netns}/{iface}.")


def restore_baseline_delays(dry_run: bool = False) -> None:
    """
    Restore A1's 10ms baseline delay on all four server-facing interfaces.
    Uses 'replace' to ensure delays are never deleted.
    """
    if not is_root() and not dry_run:
        log_warn("Restoring baseline delays requires root; skipping live command.")
        return

    apply_netem_delays(BASELINE_DELAYS, dry_run=dry_run)
    log_ok("A1 baseline delays (10ms on all server-facing links) verified and restored.")


# ==============================================================================
# State Tracking
# ==============================================================================

def save_state(scenario_id: str, metadata: Dict[str, Any], dry_run: bool = False) -> None:
    """Record active impairment state."""
    state = {
        "active_scenario": scenario_id,
        "timestamp": time.time(),
        "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "metadata": metadata
    }
    if dry_run:
        log_info(f"[DRY-RUN] Would record active scenario '{scenario_id}' in {STATE_FILE.name}")
        return

    target_dir = STATE_FILE.parent
    tmp_file = target_dir / f".impair_state.json.tmp.{os.getpid()}"
    try:
        with open(tmp_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_file, STATE_FILE)
    finally:
        if tmp_file.is_file():
            tmp_file.unlink(missing_ok=True)


def get_current_state() -> Optional[Dict[str, Any]]:
    """Retrieve recorded active scenario state."""
    if not STATE_FILE.is_file():
        return None
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def clear_state(dry_run: bool = False) -> None:
    """Clear recorded scenario state."""
    if dry_run:
        log_info(f"[DRY-RUN] Would remove state file {STATE_FILE.name}")
        return
    STATE_FILE.unlink(missing_ok=True)


# ==============================================================================
# Controller Operations: apply, clear, self-test-baseline
# ==============================================================================

def apply_scenario(
    scenario_id: str,
    scenarios_path: Path = DEFAULT_SCENARIOS_PATH,
    dry_run: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0
) -> None:
    """
    Apply a designated scenario (S0 - S6) under exclusive lab lock.
    Cleans any existing impairment first, applies configuration atomically,
    and rolls back cleanly on any unexpected failure.
    """
    target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
    with acquire_lab_lock(timeout=lock_timeout, lock_path=target_lock):
        scenarios_data = load_scenarios_config(scenarios_path)
        scenarios = scenarios_data["scenarios"]

        scenario_key = scenario_id.upper()
        if scenario_key not in scenarios:
            raise ImpairmentError(f"Scenario '{scenario_id}' not recognized. Available scenarios: {sorted(scenarios.keys())}")

        scenario = scenarios[scenario_key]
        log_info(f"Applying Scenario {scenario_key}: {scenario['name']} — {scenario['description']}")

        # Clean existing impairment state first
        try:
            clear_impairments(dry_run=dry_run, lock_file=target_lock, lock_timeout=lock_timeout)
        except Exception as exc:
            exc.cleanup_errors = [f"Initial restoration failed: {exc}"]
            raise

        try:
            dns_cfg = scenario.get("dns", {})
            a_delay = dns_cfg.get("A_delay_ms", 0)
            aaaa_delay = dns_cfg.get("AAAA_delay_ms", 0)

            if dry_run:
                # 1. Apply netem delays
                delays = scenario.get("network", {}).get("delays", BASELINE_DELAYS)
                apply_netem_delays(delays, dry_run=True)
                # 2. Apply nftables rules
                nft_rules = scenario.get("nftables", [])
                if nft_rules:
                    apply_nftables_rules(nft_rules, dry_run=True, scenario_id=scenario_key)
                # 3. Apply DNS delays if required (S6)
                if a_delay > 0 or aaaa_delay > 0:
                    apply_dns_delays(a_delay_ms=a_delay, aaaa_delay_ms=aaaa_delay, dry_run=True)
            elif is_root():
                delays = scenario.get("network", {}).get("delays", BASELINE_DELAYS)
                apply_netem_delays(delays, dry_run=False)
                nft_rules = scenario.get("nftables", [])
                if nft_rules:
                    apply_nftables_rules(nft_rules, dry_run=False, scenario_id=scenario_key)
                if a_delay > 0 or aaaa_delay > 0:
                    apply_dns_delays(a_delay_ms=a_delay, aaaa_delay_ms=aaaa_delay, dry_run=False)
            else:
                import lab.privileged_helper as priv_helper
                priv_helper.run_helper_action(
                    "apply-scenario",
                    extra_args=["--scenario", scenario_key],
                    caller_holds_lock=True,
                    lock_file=target_lock
                )

            save_state(scenario_key, {"name": scenario["name"], "type": scenario["type"]}, dry_run=dry_run)
            log_ok(f"Scenario {scenario_key} successfully applied.")
        except Exception as e:
            log_error(f"Failed to apply scenario {scenario_key}: {e}. Rolling back to baseline...")
            try:
                clear_impairments(dry_run=dry_run, lock_file=target_lock, lock_timeout=lock_timeout)
            except Exception as rb_err:
                e.cleanup_errors = [*getattr(e, "cleanup_errors", []), f"Scenario rollback failed: {rb_err}"]
                log_error(e.cleanup_errors[-1])
            raise


def clear_impairments(dry_run: bool = False, lock_file: Optional[Path] = None, lock_timeout: float = 5.0) -> None:
    """
    Restore system to healthy baseline (S0) under exclusive lab lock:
    - Delete project-owned nftables table
    - Restore 10ms baseline netem delays on all server interfaces
    - Restore DNS delays to 0ms and reload DNS server
    - Remove scenario state file
    """
    target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
    with acquire_lab_lock(timeout=lock_timeout, lock_path=target_lock):
        log_info("Clearing impairments and restoring clean baseline...")
        if dry_run:
            clear_nftables_rules(dry_run=True)
            restore_baseline_delays(dry_run=True)
            restore_dns_baseline(dry_run=True)
            clear_state(dry_run=True)
        elif is_root():
            clear_nftables_rules(dry_run=False)
            restore_baseline_delays(dry_run=False)
            restore_dns_baseline(dry_run=False)
            clear_state(dry_run=False)
        else:
            import lab.privileged_helper as priv_helper
            priv_helper.run_helper_action(
                "restore-baseline",
                caller_holds_lock=True,
                lock_file=target_lock
            )
            clear_state(dry_run=False)

        log_ok("System restored to baseline.")


# ==============================================================================
# N3.1-B Parameterized Multidimensional Impairment Contract (ps028-n3-impairment-v1.0)
# ==============================================================================

N3_IMPAIRMENT_SCHEMA_VERSION = "ps028-n3-impairment-v1.0"
N3_BASELINE_RTT_MS = 20

N3_PARAMETER_BOUNDS: Dict[str, Tuple[int, int]] = {
    "ipv4_rtt_ms": (20, 200),
    "ipv6_rtt_ms": (20, 1000),
    "dns_a_delay_ms": (0, 2000),
    "dns_aaaa_delay_ms": (0, 2000),
    "ipv6_syn_packet_loss_pct": (0, 100),
}
N3_REQUIRED_PARAMETER_KEYS = frozenset(N3_PARAMETER_BOUNDS.keys())


def validate_n3_parameters(params: Any) -> Dict[str, int]:
    """
    Strictly validate N3.1-B multidimensional impairment parameters.
    Rejects booleans, floats (including NaN/inf), strings, unknown keys,
    missing required keys, and out-of-range values.
    """
    if type(params) is not dict:
        raise ImpairmentError(
            f"N3 impairment parameters must be a dict, got {type(params).__name__}"
        )

    actual_keys = set(params.keys())
    missing = sorted(N3_REQUIRED_PARAMETER_KEYS - actual_keys)
    if missing:
        raise ImpairmentError(f"Missing required N3 parameter(s): {missing}")

    unknown = sorted(actual_keys - N3_REQUIRED_PARAMETER_KEYS)
    if unknown:
        raise ImpairmentError(f"Unknown N3 parameter(s) rejected: {unknown}")

    validated: Dict[str, int] = {}
    for key in sorted(N3_REQUIRED_PARAMETER_KEYS):
        raw_val = params[key]
        if type(raw_val) is not int:
            raise ImpairmentError(
                f"N3 parameter '{key}' must be an exact integer (not {type(raw_val).__name__}): {raw_val!r}"
            )
        lo, hi = N3_PARAMETER_BOUNDS[key]
        if not (lo <= raw_val <= hi):
            raise ImpairmentError(
                f"N3 parameter '{key}'={raw_val} out of bounds [{lo}, {hi}]"
            )
        validated[key] = raw_val

    return validated


def canonical_n3_condition_id(params: Dict[str, Any]) -> Tuple[str, str, str]:
    """
    Compute deterministic canonical JSON, condition ID, and SHA-256 digest.
    Returns (condition_id, canonical_json, condition_sha256).
    Separate from historical S0-S6 scenario identifiers.
    """
    v = validate_n3_parameters(params)
    canonical_json = json.dumps(v, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    condition_id = (
        f"N3-v1-v4rtt{v['ipv4_rtt_ms']}-v6rtt{v['ipv6_rtt_ms']}"
        f"-da{v['dns_a_delay_ms']}-daaaa{v['dns_aaaa_delay_ms']}"
        f"-synloss{v['ipv6_syn_packet_loss_pct']}"
    )
    return condition_id, canonical_json, digest


def compute_n3_directional_delays(ipv4_rtt_ms: int, ipv6_rtt_ms: int) -> Dict[str, Any]:
    """
    Divide configured total RTT symmetrically across forward and reverse qdiscs.
    Odd integer RTTs place the extra 1 ms on the reverse (sv->rt) link so
    forward_ms + reverse_ms == configured_rtt_ms with zero rounding drift.
    Never adds the 20 ms baseline a second time.
    """
    v4_fwd = ipv4_rtt_ms // 2
    v4_rev = ipv4_rtt_ms - v4_fwd
    v6_fwd = ipv6_rtt_ms // 2
    v6_rev = ipv6_rtt_ms - v6_fwd
    return {
        "delays": {
            "ps028-rt-sv4": f"{v4_fwd}ms",
            "ps028-sv-rt4": f"{v4_rev}ms",
            "ps028-rt-sv6": f"{v6_fwd}ms",
            "ps028-sv-rt6": f"{v6_rev}ms",
        },
        "directional_ms": {
            "ipv4_forward_ms": v4_fwd,
            "ipv4_reverse_ms": v4_rev,
            "ipv6_forward_ms": v6_fwd,
            "ipv6_reverse_ms": v6_rev,
        },
        "configured_total_rtt_ms": {
            "ipv4": v4_fwd + v4_rev,
            "ipv6": v6_fwd + v6_rev,
        },
        "additional_delay_vs_baseline_ms": {
            "ipv4": ipv4_rtt_ms - N3_BASELINE_RTT_MS,
            "ipv6": ipv6_rtt_ms - N3_BASELINE_RTT_MS,
        },
    }


def build_n3_nftables_script(
    ipv6_syn_packet_loss_pct: int,
    include_counters: bool = True,
) -> Dict[str, Any]:
    """
    Construct deterministic nftables script for IPv6 SYN packet loss in
    table inet ps028_impair (ps028-rt forward hook).

    Matches ONLY:
      oifname "ps028-rt-sv6" ip6 saddr 2001:db8:1::2 ip6 daddr 2001:db8:2::10
      tcp dport 80 tcp flags syn / syn,ack
    (All eligible client->server IPv6 SYNs including retransmissions; excludes
     SYN-ACK, established traffic, IPv4, DNS, and host traffic.)
    """
    if type(ipv6_syn_packet_loss_pct) is not int or not (0 <= ipv6_syn_packet_loss_pct <= 100):
        raise ImpairmentError(
            f"ipv6_syn_packet_loss_pct must be integer 0..100, got {ipv6_syn_packet_loss_pct!r}"
        )

    match_expr = (
        f'oifname "ps028-rt-sv6" ip6 saddr {CLIENT_IPV6_ADDR} ip6 daddr {BASELINE_AAAA_ADDR} '
        f"tcp dport 80 tcp flags syn / syn,ack"
    )
    if ipv6_syn_packet_loss_pct == 0 and not include_counters:
        return {
            "script": "",
            "table": f"{NFT_FAMILY} {NFT_TABLE_NAME}",
            "chain": "forward",
            "match_expression": match_expr,
            "counters": [],
            "loss_mode": "NONE_ZERO_PCT",
        }

    lines = [
        f"add table {NFT_FAMILY} {NFT_TABLE_NAME}",
        f"add chain {NFT_FAMILY} {NFT_TABLE_NAME} forward {{ type filter hook forward priority 0; policy accept; }}",
    ]
    counters: List[str] = []
    if include_counters:
        counters = ["syn_total", "syn_dropped", "syn_not_dropped"]
        for cname in counters:
            lines.append(f"add counter {NFT_FAMILY} {NFT_TABLE_NAME} {cname}")
    lines.append(f"flush chain {NFT_FAMILY} {NFT_TABLE_NAME} forward")

    if include_counters:
        lines.append(
            f'add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {match_expr} counter name "syn_total"'
        )

    if ipv6_syn_packet_loss_pct == 0:
        loss_mode = "ZERO_PCT_NO_DROP"
        if include_counters:
            lines.append(
                f'add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {match_expr} counter name "syn_not_dropped"'
            )
    elif ipv6_syn_packet_loss_pct == 100:
        loss_mode = "UNCONDITIONAL_100_PCT_DROP"
        drop_ctr = 'counter name "syn_dropped" ' if include_counters else ""
        lines.append(
            f"add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {match_expr} {drop_ctr}drop"
        )
    else:
        loss_mode = f"RANDOM_MOD_100_LT_{ipv6_syn_packet_loss_pct}"
        drop_ctr = 'counter name "syn_dropped" ' if include_counters else ""
        lines.append(
            f"add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {match_expr} "
            f"numgen random mod 100 < {ipv6_syn_packet_loss_pct} {drop_ctr}drop"
        )
        if include_counters:
            lines.append(
                f'add rule {NFT_FAMILY} {NFT_TABLE_NAME} forward {match_expr} counter name "syn_not_dropped"'
            )

    return {
        "script": "\n".join(lines) + "\n",
        "table": f"{NFT_FAMILY} {NFT_TABLE_NAME}",
        "chain": "forward",
        "match_expression": match_expr,
        "counters": counters,
        "loss_mode": loss_mode,
    }


def _normalize_tcp_flags_token(val: Any) -> Optional[frozenset]:
    """Normalize libnftables-json TCP flag representations (str, list, or int bitmask)."""
    flag_bits = {
        0x01: "fin", 0x02: "syn", 0x04: "rst", 0x08: "psh",
        0x10: "ack", 0x20: "urg", 0x40: "ece", 0x80: "cwr",
    }
    if isinstance(val, int) and not isinstance(val, bool):
        return frozenset(name for bit, name in flag_bits.items() if val & bit)
    if isinstance(val, str):
        parts = [p.strip().lower() for p in val.split(",") if p.strip()]
        return frozenset(parts) if parts else None
    if isinstance(val, list):
        parts = [str(p).strip().lower() for p in val if str(p).strip()]
        return frozenset(parts) if parts else None
    return None


def _normalize_n3_rule_expr(expr: Any) -> Tuple[Tuple[Any, ...], Tuple[Any, ...]]:
    """
    Validate the 5-part N3 IPv6 SYN selection predicate at the head of a rule's expr
    and return (normalized_predicate_tuple, normalized_action_tuple).
    Raises ImpairmentError on any mismatch or unexpected expression.
    """
    if not isinstance(expr, list) or len(expr) < 5:
        raise ImpairmentError(f"N3 nftables rule expr malformed or missing predicates: {expr!r}")

    p0, p1, p2, p3, p4 = expr[:5]
    # 1. oifname "ps028-rt-sv6"
    if not (
        isinstance(p0, dict)
        and isinstance(p0.get("match"), dict)
        and p0["match"].get("op") == "=="
        and p0["match"].get("left") == {"meta": {"key": "oifname"}}
        and p0["match"].get("right") == "ps028-rt-sv6"
    ):
        raise ImpairmentError(f"N3 rule missing/mismatched oifname predicate: {p0!r}")

    # 2. ip6 saddr 2001:db8:1::2
    if not (
        isinstance(p1, dict)
        and isinstance(p1.get("match"), dict)
        and p1["match"].get("op") == "=="
        and p1["match"].get("left") == {"payload": {"protocol": "ip6", "field": "saddr"}}
    ):
        raise ImpairmentError(f"N3 rule missing/mismatched ip6 saddr predicate: {p1!r}")
    try:
        if ipaddress.IPv6Address(str(p1["match"].get("right"))) != ipaddress.IPv6Address(CLIENT_IPV6_ADDR):
            raise ValueError("address mismatch")
    except ValueError as exc:
        raise ImpairmentError(f"N3 rule ip6 saddr mismatch: {p1!r}") from exc

    # 3. ip6 daddr 2001:db8:2::10
    if not (
        isinstance(p2, dict)
        and isinstance(p2.get("match"), dict)
        and p2["match"].get("op") == "=="
        and p2["match"].get("left") == {"payload": {"protocol": "ip6", "field": "daddr"}}
    ):
        raise ImpairmentError(f"N3 rule missing/mismatched ip6 daddr predicate: {p2!r}")
    try:
        if ipaddress.IPv6Address(str(p2["match"].get("right"))) != ipaddress.IPv6Address(BASELINE_AAAA_ADDR):
            raise ValueError("address mismatch")
    except ValueError as exc:
        raise ImpairmentError(f"N3 rule ip6 daddr mismatch: {p2!r}") from exc

    # 4. tcp dport 80
    if not (
        isinstance(p3, dict)
        and isinstance(p3.get("match"), dict)
        and p3["match"].get("op") == "=="
        and p3["match"].get("left") == {"payload": {"protocol": "tcp", "field": "dport"}}
        and p3["match"].get("right") == 80
    ):
        raise ImpairmentError(f"N3 rule missing/mismatched tcp dport 80 predicate: {p3!r}")

    # 5. tcp flags syn / syn,ack
    if not (
        isinstance(p4, dict)
        and isinstance(p4.get("match"), dict)
        and p4["match"].get("op") == "=="
        and isinstance(p4["match"].get("left"), dict)
        and isinstance(p4["match"]["left"].get("&"), list)
        and len(p4["match"]["left"]["&"]) == 2
        and p4["match"]["left"]["&"][0] == {"payload": {"protocol": "tcp", "field": "flags"}}
        and _normalize_tcp_flags_token(p4["match"]["left"]["&"][1]) == frozenset({"syn", "ack"})
        and _normalize_tcp_flags_token(p4["match"].get("right")) == frozenset({"syn"})
    ):
        raise ImpairmentError(f"N3 rule missing/mismatched tcp flags syn/syn,ack predicate: {p4!r}")

    actions: List[Any] = []
    for item in expr[5:]:
        if not isinstance(item, dict):
            raise ImpairmentError(f"Unexpected non-dict nftables action: {item!r}")
        if "counter" in item:
            ctr_val = item["counter"]
            cname = ctr_val.get("name") if isinstance(ctr_val, dict) else ctr_val
            if not isinstance(cname, str) or not cname:
                raise ImpairmentError(f"Malformed counter reference in rule: {item!r}")
            actions.append(("counter", cname))
        elif "drop" in item and item["drop"] is None:
            actions.append(("drop",))
        elif "match" in item and isinstance(item["match"], dict):
            m = item["match"]
            left = m.get("left")
            if not (isinstance(left, dict) and isinstance(left.get("numgen"), dict)):
                raise ImpairmentError(f"Unexpected match expression in N3 rule actions: {item!r}")
            ng = left["numgen"]
            actions.append((
                "numgen",
                m.get("op"),
                ng.get("mode"),
                ng.get("mod"),
                ng.get("offset", 0),
                m.get("right"),
            ))
        else:
            raise ImpairmentError(f"Unexpected nftables rule action: {item!r}")

    return ("SYN_PREDICATE_OK",), tuple(actions)


def verify_n3_nftables_readback(
    raw_json_output: str,
    ipv6_syn_packet_loss_pct: int,
    include_counters: bool = True,
) -> Dict[str, Any]:
    """
    Strictly validate `nft -j list table inet ps028_impair` JSON output against
    the canonical intended N3.1-B configuration for all 6 (loss_pct, include_counters) classes.
    Ignores mutable counter packet/byte counts and kernel handles.
    """
    if not isinstance(raw_json_output, str) or not raw_json_output.strip():
        raise ImpairmentError("Empty or unavailable nftables JSON readback")
    try:
        parsed = json.loads(raw_json_output)
    except json.JSONDecodeError as exc:
        raise ImpairmentError(f"Malformed nftables JSON readback: {exc}") from exc

    entries = parsed.get("nftables") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        raise ImpairmentError("nftables JSON readback missing 'nftables' list")

    tables = []
    chains = []
    counters = []
    rules = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if "table" in entry:
            tables.append(entry["table"])
        elif "chain" in entry:
            chains.append(entry["chain"])
        elif "counter" in entry:
            counters.append(entry["counter"])
        elif "rule" in entry:
            rules.append(entry["rule"])

    if len(tables) != 1 or tables[0].get("family") != NFT_FAMILY or tables[0].get("name") != NFT_TABLE_NAME:
        raise ImpairmentError(f"nftables readback table mismatch: {tables!r}")

    if len(chains) != 1:
        raise ImpairmentError(f"nftables readback expected exactly 1 chain, found {len(chains)}")
    ch = chains[0]
    if (
        ch.get("family") != NFT_FAMILY
        or ch.get("table") != NFT_TABLE_NAME
        or ch.get("name") != "forward"
        or ch.get("type") != "filter"
        or ch.get("hook") != "forward"
        or ch.get("prio") != 0
        or ch.get("policy") != "accept"
    ):
        raise ImpairmentError(f"nftables readback chain specification mismatch: {ch!r}")

    counter_names = [c.get("name") for c in counters if isinstance(c, dict)]
    if len(counter_names) != len(counters):
        raise ImpairmentError(f"Malformed counter object in nftables readback: {counters!r}")
    expected_counters = {"syn_total", "syn_dropped", "syn_not_dropped"} if include_counters else set()
    if set(counter_names) != expected_counters or len(counter_names) != len(expected_counters):
        raise ImpairmentError(
            f"nftables readback counter mismatch: expected {sorted(expected_counters)}, got {sorted(counter_names)}"
        )

    observed_actions: List[Tuple[Any, ...]] = []
    for r in rules:
        if not isinstance(r, dict) or r.get("chain") != "forward" or r.get("table") != NFT_TABLE_NAME:
            raise ImpairmentError(f"nftables readback unexpected rule target: {r!r}")
        _, act = _normalize_n3_rule_expr(r.get("expr"))
        observed_actions.append(act)

    if ipv6_syn_packet_loss_pct == 0:
        expected_actions = (
            [(("counter", "syn_total"),), (("counter", "syn_not_dropped"),)]
            if include_counters
            else []
        )
    elif ipv6_syn_packet_loss_pct == 100:
        expected_actions = (
            [(("counter", "syn_total"),), (("counter", "syn_dropped"), ("drop",))]
            if include_counters
            else [(("drop",),)]
        )
    else:
        numgen_act = ("numgen", "<", "random", 100, 0, ipv6_syn_packet_loss_pct)
        expected_actions = (
            [
                (("counter", "syn_total"),),
                (numgen_act, ("counter", "syn_dropped"), ("drop",)),
                (("counter", "syn_not_dropped"),),
            ]
            if include_counters
            else [(numgen_act, ("drop",))]
        )

    if observed_actions != expected_actions:
        raise ImpairmentError(
            f"nftables readback rule/ordering mismatch for loss={ipv6_syn_packet_loss_pct}% "
            f"(counters={include_counters}): expected {expected_actions!r}, got {observed_actions!r}"
        )

    return {
        "verified": True,
        "table": f"{NFT_FAMILY} {NFT_TABLE_NAME}",
        "chain": "forward",
        "counters": sorted(counter_names),
        "rule_count": len(observed_actions),
        "loss_pct": ipv6_syn_packet_loss_pct,
        "include_counters": include_counters,
    }


def verify_n3_nftables_absent(raw_json_output: str) -> Dict[str, Any]:
    """
    Verify absence of project table `inet ps028_impair` from `nft -j list tables`
    JSON output. Distinguishes confirmed absence from command/permission/parse
    failures and unexpected table presence (fail-closed).
    """
    if not isinstance(raw_json_output, str) or not raw_json_output.strip():
        raise ImpairmentError("Empty or unavailable nftables table-inventory JSON readback")
    try:
        parsed = json.loads(raw_json_output)
    except json.JSONDecodeError as exc:
        raise ImpairmentError(f"Malformed nftables table-inventory JSON readback: {exc}") from exc

    entries = parsed.get("nftables") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        raise ImpairmentError("nftables table-inventory JSON readback missing 'nftables' list")

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        tbl = entry.get("table")
        if isinstance(tbl, dict) and tbl.get("family") == NFT_FAMILY and tbl.get("name") == NFT_TABLE_NAME:
            raise ImpairmentError(
                f"nftables readback mismatch: unexpected table {NFT_FAMILY} {NFT_TABLE_NAME} present"
            )

    return {
        "verified": True,
        "table_absent": True,
        "method": "nft_j_list_tables",
    }


def build_n3_impairment_evidence(
    *,
    params: Dict[str, int],
    condition_id: str,
    condition_sha256: str,
    rtt_plan: Dict[str, Any],
    stage_outcomes: Dict[str, Any],
    readback: Dict[str, Any],
    nft_spec: Dict[str, Any],
    dns_identity: Dict[str, Any],
    verification_status: str,
    rollback_status: Dict[str, Any],
    is_dry_run: bool = False,
) -> Dict[str, Any]:
    """Build machine-readable ps028-n3-impairment-v1.0 evidence contract."""
    return {
        "schema_version": N3_IMPAIRMENT_SCHEMA_VERSION,
        "condition_id": condition_id,
        "condition_sha256": condition_sha256,
        "is_dry_run": is_dry_run,
        "requested_parameters": dict(params),
        "planned_directional_delays": rtt_plan,
        "stage_outcomes": stage_outcomes,
        "observed_readback": readback,
        "router_rule_and_counters": {
            "namespace": NFT_NAMESPACE,
            "table": nft_spec.get("table"),
            "chain": nft_spec.get("chain"),
            "match_expression": nft_spec.get("match_expression"),
            "counters": nft_spec.get("counters"),
            "loss_mode": nft_spec.get("loss_mode"),
            "configured_probability_pct": params["ipv6_syn_packet_loss_pct"],
            "note": (
                "Configured probability is not equal to eligible SYN count, "
                "observed rule drops, or browser-level fallback probability."
            ),
        },
        "dns_configuration_identity": dns_identity,
        "verification_status": verification_status,
        "rollback_and_cleanup": rollback_status,
        "measured_calibration": {
            "measured_ipv4_rtt_ms": None,
            "measured_ipv6_rtt_ms": None,
            "measured_dns_a_delay_ms": None,
            "measured_dns_aaaa_delay_ms": None,
            "status": (
                "SYNTHETIC_DRY_RUN_NOT_LIVE_CALIBRATION"
                if is_dry_run
                else "DEFERRED_TO_LIVE_CALIBRATION_N3_2A"
            ),
        },
    }


def apply_n3_impairment(
    params: Dict[str, Any],
    dry_run: bool = False,
    lock_file: Optional[Path] = None,
    lock_timeout: float = 5.0,
    include_counters: bool = True,
) -> Dict[str, Any]:
    """
    Validate and apply a parameterized N3.1-B multidimensional impairment under .lab.lock.
    Delegates to privileged_helper when unprivileged.
    """
    v = validate_n3_parameters(params)
    condition_id, _, cond_sha = canonical_n3_condition_id(v)
    rtt_plan = compute_n3_directional_delays(v["ipv4_rtt_ms"], v["ipv6_rtt_ms"])
    nft_spec = build_n3_nftables_script(v["ipv6_syn_packet_loss_pct"], include_counters=include_counters)

    target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=not dry_run)
    with acquire_lab_lock(timeout=lock_timeout, lock_path=target_lock):
        if dry_run:
            apply_netem_delays(rtt_plan["delays"], dry_run=True)
            if nft_spec["script"]:
                log_info(f"[DRY-RUN] Would apply N3 nftables script ({nft_spec['loss_mode']}) in {NFT_NAMESPACE}")
            apply_dns_delays(
                a_delay_ms=v["dns_a_delay_ms"],
                aaaa_delay_ms=v["dns_aaaa_delay_ms"],
                dry_run=True,
            )
            return build_n3_impairment_evidence(
                params=v,
                condition_id=condition_id,
                condition_sha256=cond_sha,
                rtt_plan=rtt_plan,
                stage_outcomes={"tc_netem": "DRY_RUN", "nftables": "DRY_RUN", "dns": "DRY_RUN"},
                readback={"tc_qdisc": None, "nftables": None, "dns_config": None},
                nft_spec=nft_spec,
                dns_identity={"config_path": str(DNS_CONFIG_FILE), "A_delay_ms": v["dns_a_delay_ms"], "AAAA_delay_ms": v["dns_aaaa_delay_ms"]},
                verification_status="DRY_RUN_NOT_APPLIED",
                rollback_status={"rollback_attempted": False, "baseline_restored": None},
                is_dry_run=True,
            )

        if is_root():
            if SCRIPT_DIR == Path("/usr/local/libexec/ps028/lab"):
                import privileged_helper as priv_helper
            else:
                import lab.privileged_helper as priv_helper
            return priv_helper.apply_n3_impairment_privileged(
                ipv4_rtt_ms=v["ipv4_rtt_ms"],
                ipv6_rtt_ms=v["ipv6_rtt_ms"],
                dns_a_delay_ms=v["dns_a_delay_ms"],
                dns_aaaa_delay_ms=v["dns_aaaa_delay_ms"],
                ipv6_syn_packet_loss_pct=v["ipv6_syn_packet_loss_pct"],
                include_counters=include_counters,
                caller_holds_lock=True,
                lock_file=target_lock,
                lock_timeout=lock_timeout,
            )

        import lab.privileged_helper as priv_helper
        extra = [
            "--ipv4-rtt-ms", str(v["ipv4_rtt_ms"]),
            "--ipv6-rtt-ms", str(v["ipv6_rtt_ms"]),
            "--dns-a-delay-ms", str(v["dns_a_delay_ms"]),
            "--dns-aaaa-delay-ms", str(v["dns_aaaa_delay_ms"]),
            "--ipv6-syn-loss-pct", str(v["ipv6_syn_packet_loss_pct"]),
        ]
        if not include_counters:
            extra.append("--no-counters")
        return priv_helper.run_helper_action(
            "apply-n3-impairment",
            extra_args=extra,
            caller_holds_lock=True,
            lock_file=target_lock,
        )


def self_test_baseline(
    dry_run: bool = False,
    dns_pid_file: Optional[Path] = None,
    lock_file: Optional[Path] = None,
) -> bool:
    """
    Verify that the environment is in the pristine healthy baseline state:
    - No project nftables rules exist
    - All 4 server interfaces have 10ms netem delay
    - DNS config has 0ms delay for A and AAAA
    - DNS server process is running
    - Live ping and DNS tests (if root)
    """
    log_info("Executing self-test-baseline verification...")
    all_passed = True

    # 1. Check State File
    st = get_current_state()
    if st is not None:
        log_error(f"Baseline Check FAILED: Active scenario state found ({st.get('active_scenario')}).")
        all_passed = False
    else:
        log_ok("Check 1 PASSED: No active scenario recorded in state file.")

    # 2. Check DNS Configuration File
    if not DNS_CONFIG_FILE.is_file():
        log_error("Baseline Check FAILED: DNS config file missing.")
        all_passed = False
    else:
        try:
            cfg = load_dns_config()
            a_d = cfg["rules"]["A"]["delay_ms"]
            aaaa_d = cfg["rules"]["AAAA"]["delay_ms"]
            if a_d == 0 and aaaa_d == 0:
                log_ok("Check 2 PASSED: DNS configuration has baseline 0ms delays for A and AAAA.")
            else:
                log_error(f"Baseline Check FAILED: Non-zero DNS delays (A={a_d}ms, AAAA={aaaa_d}ms).")
                all_passed = False
        except Exception as e:
            log_error(f"Baseline Check FAILED: DNS config validation error: {e}")
            all_passed = False

    # 3. Check for leftover A4 backup file
    if DNS_BACKUP_A4.exists():
        log_error(f"Baseline Check FAILED: Leftover impairment backup {DNS_BACKUP_A4.name} exists.")
        all_passed = False
    else:
        log_ok("Check 3 PASSED: No leftover impairment DNS backups found.")

    # 4. Check DNS Server Process (Fail Closed)
    active_dns_pid_file = resolve_dns_pid_file(dns_pid_file)
    if not dry_run:
        if not active_dns_pid_file.is_file():
            log_error(f"Baseline Check FAILED: DNS PID file missing at {active_dns_pid_file}; DNS server is not running.")
            all_passed = False
        else:
            try:
                pid = verify_dns_process_identity(active_dns_pid_file)
                log_ok(f"Check 4 PASSED: DNS server process (PID {pid}) verified active running dns_server.py.")
            except DNSPIDError as e:
                log_error(f"Baseline Check FAILED: {e}")
                all_passed = False
    else:
        if active_dns_pid_file.is_file():
            try:
                pid = verify_dns_process_identity(active_dns_pid_file)
                log_ok(f"Check 4 PASSED: DNS server process (PID {pid}) verified active running dns_server.py.")
            except DNSPIDError as e:
                log_error(f"Baseline Check FAILED: {e}")
                all_passed = False
        else:
            log_info("[DRY-RUN] DNS PID file missing; skipping process check in dry-run mode.")

    # 5. Privileged Checks (Netns tc, nftables, and live connectivity)
    if dry_run:
        return all_passed

    if not is_root():
        # Truthful live verification: must perform full live netns checks via privileged helper!
        try:
            import lab.privileged_helper as priv_helper
            target_lock = concurrency.resolve_lab_lock_file(lock_file, is_live=True)
            res = priv_helper.run_helper_action(
                "verify-baseline",
                caller_holds_lock=concurrency.is_lock_held_by_current_thread(target_lock),
                lock_file=target_lock
            )
            if not res.get("all_passed", False):
                all_passed = False
                for err in res.get("errors", []):
                    log_error(f"Baseline Check FAILED: {err}")
            else:
                log_ok("Check 5 PASSED: Impairment nftables table does not exist.")
                log_ok("Check 6 PASSED: All 4 server interfaces have verified 10ms netem delay.")
                log_ok("Check 7 PASSED: IPv4 & IPv6 live pings succeeded.")
                log_ok("Check 8 PASSED: DNS A & AAAA queries verified.")
        except Exception as exc:
            log_error(f"Baseline Check FAILED: Live baseline verification error: {exc}")
            all_passed = False

        if all_passed:
            log_ok("ALL BASELINE SELF-TEST CHECKS PASSED.")
        else:
            log_error("ONE OR MORE BASELINE SELF-TEST CHECKS FAILED.")
        return all_passed

    # 5a. Check nftables table absence in router namespace
    rc, stdout, _ = execute_netns_cmd(
        NFT_NAMESPACE,
        ["nft", "list", "table", NFT_FAMILY, NFT_TABLE_NAME],
        check=False
    )
    if rc == 0:
        log_error(f"Baseline Check FAILED: Impairment table {NFT_TABLE_NAME} still exists in {NFT_NAMESPACE}!")
        all_passed = False
    else:
        log_ok(f"Check 5 PASSED: Impairment nftables table {NFT_TABLE_NAME} does not exist.")

    # 5b. Check tc qdiscs on all four interfaces
    for iface, netns in INTERFACE_MAPPING.items():
        rc, stdout, stderr = execute_netns_cmd(
            netns,
            ["tc", "qdisc", "show", "dev", iface],
            check=False
        )
        if rc != 0 or "netem" not in stdout or ("delay 10ms" not in stdout and "delay 10.0ms" not in stdout):
            log_error(f"Baseline Check FAILED: Interface {netns}/{iface} tc qdisc mismatch: {stdout.strip()}")
            all_passed = False
        else:
            log_ok(f"Check 6 PASSED: Interface {netns}/{iface} has verified 10ms netem delay.")

    # 5c. Live Ping Verification (Client -> Server IPv4 & IPv6 ~20ms RTT)
    for proto, target in [("IPv4", BASELINE_A_ADDR), ("IPv6", BASELINE_AAAA_ADDR)]:
        ping_cmd = ["ping"] + (["-6"] if proto == "IPv6" else []) + ["-c", "3", "-W", "2", target]
        rc, stdout, _ = execute_netns_cmd("ps028-cl", ping_cmd, check=False)
        if rc != 0:
            log_error(f"Baseline Check FAILED: {proto} ping to {target} failed.")
            all_passed = False
        else:
            m = re.search(r"(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)", stdout)
            avg_rtt = m.group(2) if m else "unknown"
            log_ok(f"Check 7 PASSED: {proto} ping to {target} succeeded (mean RTT: {avg_rtt}ms).")

    # 5d. Live DNS Query Verification
    for qtype, expected in [("A", BASELINE_A_ADDR), ("AAAA", BASELINE_AAAA_ADDR)]:
        dig_cmd = ["dig", f"@{DNS_SERVER_IP}", "-p", "53", "he.test", qtype, "+time=1", "+tries=1", "+short"]
        rc, stdout, _ = execute_netns_cmd("ps028-cl", dig_cmd, check=False)
        out_ans = stdout.strip()
        if rc == 0 and out_ans == expected:
            log_ok(f"Check 8 PASSED: DNS query for {qtype} returned {out_ans} immediately.")
        else:
            log_error(f"Baseline Check FAILED: DNS query for {qtype} expected '{expected}', got '{out_ans}' (rc={rc})")
            all_passed = False

    if all_passed:
        log_ok("ALL BASELINE SELF-TEST CHECKS PASSED.")
    else:
        log_error("ONE OR MORE BASELINE SELF-TEST CHECKS FAILED.")

    return all_passed


# ==============================================================================
# Status and Listing
# ==============================================================================

def print_status(scenarios_path: Path = DEFAULT_SCENARIOS_PATH) -> None:
    """Print current scenario and impairment status."""
    st = get_current_state()
    active_sc = st.get("active_scenario", "S0 (baseline)") if st else "S0 (baseline)"
    print(f"Active Scenario: {active_sc}")

    if st:
        print(f"Applied At:      {st.get('timestamp_iso')}")
        print(f"Metadata:        {st.get('metadata')}")

    if DNS_CONFIG_FILE.is_file():
        try:
            cfg = load_dns_config()
            a_d = cfg["rules"]["A"]["delay_ms"]
            aaaa_d = cfg["rules"]["AAAA"]["delay_ms"]
            print(f"DNS Delays:      A={a_d}ms, AAAA={aaaa_d}ms")
        except Exception:
            print("DNS Delays:      [Unreadable config]")


def list_scenarios(scenarios_path: Path = DEFAULT_SCENARIOS_PATH) -> None:
    """List available scenarios and descriptions."""
    scenarios_data = load_scenarios_config(scenarios_path)
    print("Available Scenarios:")
    for sc_id in sorted(scenarios_data["scenarios"].keys()):
        sc = scenarios_data["scenarios"][sc_id]
        print(f"  {sc['id']}: {sc['name']}")
        print(f"      {sc['description']}")


# ==============================================================================
# CLI Entry Point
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
        description="PS-028 Scenario Impairment Controller (Work Package A4)"
    )
    parser.add_argument(
        "--scenarios-file",
        type=Path,
        default=DEFAULT_SCENARIOS_PATH,
        help="Path to scenarios.yaml configuration file"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Display operations without executing live system/network modifications"
    )

    sub_common = argparse.ArgumentParser(add_help=False)
    sub_common.add_argument(
        "--scenarios-file",
        type=Path,
        default=argparse.SUPPRESS,
        help="Path to scenarios.yaml configuration file"
    )
    sub_common.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Display operations without executing live system/network modifications"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    apply_p = subparsers.add_parser("apply", parents=[sub_common], help="Apply a controlled impairment scenario")
    apply_p.add_argument("scenario", type=str, help="Scenario identifier (S0, S1, S2, S3, S4, S5, S6)")

    subparsers.add_parser("clear", parents=[sub_common], help="Clear all impairments and restore clean baseline")

    subparsers.add_parser("self-test-baseline", parents=[sub_common], help="Validate that the environment is in the clean baseline state")

    subparsers.add_parser("status", parents=[sub_common], help="Show current active scenario and impairment state")

    subparsers.add_parser("list", parents=[sub_common], help="List all available scenarios and descriptions")

    pref_p = subparsers.add_parser("preflight", parents=[sub_common], help="Run non-destructive dependency preflight check")
    pref_p.add_argument("--json", action="store_true", default=False, help="Output structured preflight results in JSON format")

    test_p = subparsers.add_parser("test-scenarios", parents=[sub_common], help="Run repeatable self-test harness for S0-S6 (Work Package A5)")
    test_p.add_argument("--scenario", type=str, default=None, help="Single scenario to test (S0, S1, S2, S3, S4, S5, S6)")
    test_p.add_argument("--scenarios", type=str, default=None, help="Comma-separated list of scenarios to test")
    test_p.add_argument("--probes", type=positive_int, default=50, help="Number of SYN probes for scenario S5 (default: 50, must be > 0)")
    test_p.add_argument("--json", action="store_true", default=False, help="Output structured test results in JSON format")

    subparsers.add_parser("self-test-scenarios", parents=[test_p], conflict_handler="resolve", help="Alias for test-scenarios")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if "--dry-run" in sys.argv:
        args.dry_run = True

    try:
        if args.command == "apply":
            apply_scenario(args.scenario, scenarios_path=args.scenarios_file, dry_run=args.dry_run)
            return 0
        elif args.command == "clear":
            clear_impairments(dry_run=args.dry_run)
            return 0
        elif args.command == "self-test-baseline":
            success = self_test_baseline(dry_run=args.dry_run)
            return 0 if success else 1
        elif args.command == "status":
            print_status(scenarios_path=args.scenarios_file)
            return 0
        elif args.command == "list":
            list_scenarios(scenarios_path=args.scenarios_file)
            return 0
        elif args.command == "preflight":
            import lab.preflight as preflight
            rep = preflight.run_preflight()
            if getattr(args, "json", False):
                print(json.dumps(rep, indent=2))
            else:
                return preflight.main()
            return 0 if rep["status"] == "PASS" else 1
        elif args.command in ("test-scenarios", "self-test-scenarios"):
            probes = getattr(args, "probes", 50)
            if not isinstance(probes, int) or isinstance(probes, bool) or probes <= 0:
                log_error(f"Invalid probe count: {probes}. Must be greater than zero (> 0).")
                return 1

            try:
                import lab.self_test_scenarios as sts
            except ImportError:
                import self_test_scenarios as sts

            selected = None
            if getattr(args, "scenario", None):
                selected = [args.scenario]
            elif getattr(args, "scenarios", None):
                selected = [s.strip() for s in args.scenarios.split(",") if s.strip()]

            results = sts.run_all_self_tests(
                scenarios=selected,
                scenarios_path=args.scenarios_file,
                dry_run=args.dry_run,
                probe_count=getattr(args, "probes", 50)
            )
            if getattr(args, "json", False):
                print(json.dumps({"status": "PASS", "results": results}, indent=2))
            return 0
        else:
            parser.print_help()
            return 1
    except ImpairmentError as e:
        log_error(str(e))
        return 1
    except KeyboardInterrupt:
        log_warn("Operation interrupted by user.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
