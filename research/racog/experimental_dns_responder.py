#!/usr/bin/env python3
"""
Confined Experimental E5 DNS Responder for RACOG v0.3 (`research/racog`).

Separately versioned from production `lab/dns_server.py` (which stays unmodified
and confined to A/AAAA impairment rules). Supports bounded delays and explicit
NOERROR/NODATA, NXDOMAIN, and response-suppression (`drop`) rules across A, AAAA,
HTTPS (RR 65), and SVCB (RR 64) within controlled `he.test.` zones only.

Safety & Confinement:
- Strictly authoritative only (`AA=1`, `RA=0`); zero upstream recursion/forwarding.
- Production bind locked to `10.0.1.1:53` inside `ps028-rt` (verified via netns inode).
- Loopback (`127.0.0.1` / `::1`) permitted only when `allow_loopback_fixture=True`.
- Prohibits `AliasMode`, `ipv4hint`, `ipv6hint`, `ech`, and out-of-range delays.
- Never modifies `/etc/resolv.conf` or host DNS configuration.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import re
import signal
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import dns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

MAX_EXPERIMENTAL_DELAY_MS = 5000
ALLOWED_ZONE = "he.test."
ALLOWED_PRODUCTION_BIND_IPS = frozenset({"10.0.1.1"})
ALLOWED_LOOPBACK_BIND_IPS = frozenset({"127.0.0.1", "::1"})
ALLOWED_EXPERIMENTAL_NETNS = frozenset({"ps028-rt"})
ALLOWED_ACTIONS = frozenset({"positive", "nodata", "nxdomain", "drop"})
ALLOWED_SERVICE_ACTIONS = frozenset({"nodata", "nxdomain", "drop"})
FORBIDDEN_SVCB_PARAMS = frozenset({"aliasmode", "ipv4hint", "ipv6hint", "ech", "port", "targetname"})


class ExperimentalDnsConfigError(ValueError):
    """Raised when an E5 experimental DNS configuration violates safety bounds."""


def _require_non_bool_int(val: Any, name: str) -> int:
    if type(val) is not int:
        raise ExperimentalDnsConfigError(f"{name} must be int (not {type(val).__name__})")
    return val


def validate_experimental_dns_config(
    data: Dict[str, Any],
    *,
    allow_loopback_fixture: bool = False,
) -> Dict[str, Any]:
    """Validates bounded E5 experimental DNS configuration strictly fail-closed."""
    if type(data) is not dict:
        raise ExperimentalDnsConfigError("Configuration root must be a JSON object")

    req_keys = {"zone", "default_ttl", "rules", "behavior"}
    extra_keys = set(data.keys()) - req_keys
    missing_keys = req_keys - set(data.keys())
    if missing_keys or extra_keys:
        raise ExperimentalDnsConfigError(
            f"Root keys mismatch: missing={sorted(missing_keys)}, extra={sorted(extra_keys)}"
        )

    zone = data["zone"]
    if type(zone) is not str or zone.lower() != ALLOWED_ZONE:
        raise ExperimentalDnsConfigError(f"zone must equal '{ALLOWED_ZONE}', got {zone!r}")

    ttl = _require_non_bool_int(data["default_ttl"], "default_ttl")
    if not (0 <= ttl <= 86400):
        raise ExperimentalDnsConfigError(f"default_ttl out of bounds [0, 86400]: {ttl}")

    behavior = data["behavior"]
    if type(behavior) is not dict or set(behavior.keys()) != {"unknown_domain_rcode", "unsupported_type_rcode"}:
        raise ExperimentalDnsConfigError("behavior keys mismatch")
    for bk in ("unknown_domain_rcode", "unsupported_type_rcode"):
        rv = behavior[bk]
        if type(rv) is not str:
            raise ExperimentalDnsConfigError(f"behavior.{bk} must be string")
        try:
            dns.rcode.from_text(rv)
        except Exception as exc:
            raise ExperimentalDnsConfigError(f"Invalid RCODE in behavior.{bk}: {rv!r}") from exc

    rules = data["rules"]
    if type(rules) is not dict:
        raise ExperimentalDnsConfigError("rules must be JSON object")
    allowed_rtypes = {"A", "AAAA", "HTTPS", "SVCB"}
    unknown_rtypes = set(rules.keys()) - allowed_rtypes
    if unknown_rtypes:
        raise ExperimentalDnsConfigError(f"Unsupported record keys in rules: {sorted(unknown_rtypes)}")
    if "A" not in rules or "AAAA" not in rules:
        raise ExperimentalDnsConfigError("rules must include both 'A' and 'AAAA'")

    for qtype, rule in rules.items():
        if type(rule) is not dict:
            raise ExperimentalDnsConfigError(f"rules.{qtype} must be an object")
        for k_chk in rule.keys():
            if str(k_chk).lower() in FORBIDDEN_SVCB_PARAMS:
                raise ExperimentalDnsConfigError(
                    f"Forbidden SVCB/HTTPS parameter '{k_chk}' in rules.{qtype} (unsupported by RACOG v0.3)"
                )

        delay_ms = _require_non_bool_int(rule.get("delay_ms"), f"rules.{qtype}.delay_ms")
        if not (0 <= delay_ms <= MAX_EXPERIMENTAL_DELAY_MS):
            raise ExperimentalDnsConfigError(
                f"rules.{qtype}.delay_ms out of bounds [0, {MAX_EXPERIMENTAL_DELAY_MS}]: {delay_ms}"
            )

        rcode_str = rule.get("rcode")
        if type(rcode_str) is not str:
            raise ExperimentalDnsConfigError(f"rules.{qtype}.rcode must be string")
        try:
            dns.rcode.from_text(rcode_str)
        except Exception as exc:
            raise ExperimentalDnsConfigError(f"Invalid RCODE in rules.{qtype}: {rcode_str!r}") from exc

        action = rule.get("action", "positive" if qtype in ("A", "AAAA") else "nodata")
        if qtype in ("A", "AAAA"):
            if action not in ALLOWED_ACTIONS:
                raise ExperimentalDnsConfigError(f"Invalid action for {qtype}: {action!r}")
            addr = rule.get("address")
            if type(addr) is not str:
                raise ExperimentalDnsConfigError(f"rules.{qtype}.address must be string")
            if qtype == "A":
                ip_obj = ipaddress.IPv4Address(addr)
                permitted_v4 = {"10.0.2.10"} | ({"127.0.0.1"} if allow_loopback_fixture else set())
                if str(ip_obj) not in permitted_v4:
                    raise ExperimentalDnsConfigError(f"Disallowed IPv4 target answer {addr!r}")
            else:
                ip_obj = ipaddress.IPv6Address(addr)
                permitted_v6 = {"2001:db8:2::10"} | ({"::1"} if allow_loopback_fixture else set())
                if ip_obj.compressed not in permitted_v6:
                    raise ExperimentalDnsConfigError(f"Disallowed IPv6 target answer {addr!r}")
        else:
            # HTTPS / SVCB strictly restricted to NODATA, NXDOMAIN, or silent DROP (no positive service params)
            if action not in ALLOWED_SERVICE_ACTIONS:
                raise ExperimentalDnsConfigError(
                    f"rules.{qtype}.action must be in {sorted(ALLOWED_SERVICE_ACTIONS)}, got {action!r}"
                )
            if set(rule.keys()) - {"delay_ms", "rcode", "action"}:
                raise ExperimentalDnsConfigError(
                    f"Extra keys disallowed in {qtype} rule: {sorted(set(rule.keys()) - {'delay_ms', 'rcode', 'action'})}"
                )

    return data


def validate_bind_endpoint(
    bind_ip: str,
    port: int,
    *,
    allow_loopback_fixture: bool = False,
    expected_netns: Optional[str] = "ps028-rt",
) -> Tuple[str, int]:
    """Confines bind endpoint and verifies netns inode when `expected_netns` is specified."""
    if type(port) is not int:
        raise ExperimentalDnsConfigError(f"port must be integer, got {type(port).__name__}")
    try:
        ip_obj = ipaddress.ip_address(bind_ip)
    except ValueError as exc:
        raise ExperimentalDnsConfigError(f"Invalid bind IP {bind_ip!r}") from exc

    if ip_obj.is_unspecified:
        raise ExperimentalDnsConfigError(f"Wildcard unspecified bind {bind_ip!r} is prohibited")

    norm_ip = ip_obj.compressed
    allowed_ips = set(ALLOWED_PRODUCTION_BIND_IPS)
    if allow_loopback_fixture:
        allowed_ips |= set(ALLOWED_LOOPBACK_BIND_IPS)
    if norm_ip not in allowed_ips:
        raise ExperimentalDnsConfigError(
            f"Unauthorized bind IP {bind_ip!r}; allowed={sorted(allowed_ips)}"
        )

    if not allow_loopback_fixture:
        if port != 53:
            raise ExperimentalDnsConfigError(f"Production bind port must be 53, got {port}")
    else:
        if not (0 <= port <= 65535):
            raise ExperimentalDnsConfigError(f"Port out of range [0, 65535]: {port}")

    if expected_netns is not None:
        if expected_netns not in ALLOWED_EXPERIMENTAL_NETNS:
            raise ExperimentalDnsConfigError(f"Unauthorized network namespace {expected_netns!r}")
        ns_path = Path(f"/run/netns/{expected_netns}")
        self_ns = Path("/proc/self/ns/net")
        if not ns_path.exists():
            raise ExperimentalDnsConfigError(f"Expected network namespace '{expected_netns}' missing at {ns_path}")
        if ns_path.stat()[:2] != self_ns.stat()[:2]:
            raise ExperimentalDnsConfigError(
                f"Responder is not running inside expected namespace '{expected_netns}'"
            )

    return norm_ip, port


def is_supported_hostname(qname_str: str, zone: str = ALLOWED_ZONE) -> bool:
    qname = qname_str.lower().strip()
    zone_norm = zone.lower().strip()
    if not qname.endswith("."):
        qname += "."
    if not zone_norm.endswith("."):
        zone_norm += "."
    if qname == zone_norm:
        return True
    suffix = "." + zone_norm
    if qname.endswith(suffix):
        sublabel = qname[: -len(suffix)]
        if "." not in sublabel and re.fullmatch(r"trial-[a-zA-Z0-9_-]+", sublabel):
            return True
    return False


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, responder: "ExperimentalE5DnsResponder") -> None:
        self.responder = responder
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self.transport is not None:
            asyncio.create_task(self.responder.handle_udp_query(data, addr, self.transport))


class ExperimentalE5DnsResponder:
    """Bounded, non-recursive authoritative DNS responder for RACOG E5 testing."""

    def __init__(
        self,
        bind_ip: str,
        port: int,
        config_path: Path,
        log_file: Path,
        pid_file: Optional[Path] = None,
        *,
        allow_loopback_fixture: bool = False,
        expected_netns: Optional[str] = "ps028-rt",
    ) -> None:
        self.allow_loopback_fixture = allow_loopback_fixture
        self.expected_netns = expected_netns
        self.bind_ip, self.port = validate_bind_endpoint(
            bind_ip,
            port,
            allow_loopback_fixture=allow_loopback_fixture,
            expected_netns=expected_netns,
        )
        self.config_path = Path(config_path).resolve()
        self.log_file = Path(log_file).resolve()
        self.pid_file = Path(pid_file).resolve() if pid_file else None
        self.config: Dict[str, Any] = {}
        self.log_fp = None
        self.udp_transport: Optional[asyncio.DatagramTransport] = None
        self.tcp_server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = self.port
        self.is_running: bool = False
        self.dropped_count: int = 0
        self.load_configuration()

    def load_configuration(self) -> None:
        raw = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.config = validate_experimental_dns_config(
            raw, allow_loopback_fixture=self.allow_loopback_fixture
        )

    def handle_sighup(self) -> None:
        try:
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            self.config = validate_experimental_dns_config(
                raw, allow_loopback_fixture=self.allow_loopback_fixture
            )
            self._log("[INFO] Reloaded E5 experimental DNS config safely via SIGHUP.")
        except Exception as exc:
            self._log(f"[ERROR] Rejected invalid SIGHUP config reload: {exc}")

    def _log(self, msg: str) -> None:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        if self.log_fp and not self.log_fp.closed:
            self.log_fp.write(f"[{ts}] {msg}\n")
            self.log_fp.flush()

    def build_response(self, request_msg: dns.message.Message) -> Tuple[Optional[bytes], str, str, str, float, str]:
        """Returns `(wire_bytes_or_none_if_dropped, qname, qtype, rcode_or_drop, delay_s, action)`."""
        if not request_msg.question:
            resp = dns.message.make_response(request_msg)
            resp.set_rcode(dns.rcode.FORMERR)
            resp.flags |= dns.flags.AA
            resp.flags &= ~dns.flags.RA
            return resp.to_wire(), "none", "none", "FORMERR", 0.0, "formerr"

        q = request_msg.question[0]
        req_qname = q.name.to_text()
        if not req_qname.endswith("."):
            req_qname += "."
        qtype_str = dns.rdatatype.to_text(q.rdtype)

        resp = dns.message.make_response(request_msg)
        resp.flags |= dns.flags.AA
        resp.flags &= ~dns.flags.RA

        zone = self.config["zone"].lower()
        default_ttl = self.config["default_ttl"]
        behavior = self.config["behavior"]
        rules = self.config["rules"]

        if not is_supported_hostname(req_qname.lower(), zone):
            resp.set_rcode(dns.rcode.from_text(behavior["unknown_domain_rcode"]))
            return resp.to_wire(), req_qname, qtype_str, dns.rcode.to_text(resp.rcode()), 0.0, "nxdomain"

        if qtype_str in rules:
            rule = rules[qtype_str]
            delay_s = float(rule["delay_ms"]) / 1000.0
            action = rule.get("action", "positive" if qtype_str in ("A", "AAAA") else "nodata")
            if action == "drop":
                return None, req_qname, qtype_str, "DROPPED", delay_s, "drop"
            if action == "nxdomain":
                resp.set_rcode(dns.rcode.NXDOMAIN)
                return resp.to_wire(), req_qname, qtype_str, "NXDOMAIN", delay_s, "nxdomain"
            rcode = dns.rcode.from_text(rule["rcode"])
            resp.set_rcode(rcode)
            if action == "positive" and rcode == dns.rcode.NOERROR and qtype_str in ("A", "AAAA"):
                rr = dns.rrset.from_text(req_qname, default_ttl, "IN", qtype_str, rule["address"])
                resp.answer.append(rr)
            return resp.to_wire(), req_qname, qtype_str, dns.rcode.to_text(resp.rcode()), delay_s, action

        # Supported domain, unsupported record type -> NOERROR/NODATA
        resp.set_rcode(dns.rcode.from_text(behavior["unsupported_type_rcode"]))
        return resp.to_wire(), req_qname, qtype_str, dns.rcode.to_text(resp.rcode()), 0.0, "nodata"

    async def handle_udp_query(
        self,
        data: bytes,
        addr: Tuple[str, int],
        transport: asyncio.DatagramTransport,
    ) -> None:
        try:
            req = dns.message.from_wire(data)
        except Exception as exc:
            self._log(f"[WARN] Malformed UDP DNS wire packet from {addr[0]}:{addr[1]}: {exc}")
            return

        wire, qname, qtype, outcome, delay_s, action = self.build_response(req)
        if delay_s > 0.0:
            await asyncio.sleep(delay_s)

        if wire is None:
            self.dropped_count += 1
            self._log(f"proto=UDP client={addr[0]}:{addr[1]} qname={qname} qtype={qtype} action=DROP delay_ms={delay_s*1000:.1f}")
            return

        transport.sendto(wire, addr)
        self._log(
            f"proto=UDP client={addr[0]}:{addr[1]} id={req.id} qname={qname} qtype={qtype} "
            f"rcode={outcome} action={action} delay_ms={delay_s*1000:.1f}"
        )

    async def handle_tcp_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_str = f"{peer[0]}:{peer[1]}" if peer else "unknown"
        try:
            while self.is_running:
                try:
                    len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionResetError):
                    break
                msg_len = int.from_bytes(len_bytes, "big")
                if msg_len == 0 or msg_len > 65535:
                    break
                try:
                    data = await asyncio.wait_for(reader.readexactly(msg_len), timeout=5.0)
                    req = dns.message.from_wire(data)
                except Exception as exc:
                    self._log(f"[WARN] Malformed TCP DNS query from {peer_str}: {exc}")
                    break

                wire, qname, qtype, outcome, delay_s, action = self.build_response(req)
                if delay_s > 0.0:
                    await asyncio.sleep(delay_s)
                if wire is None:
                    self.dropped_count += 1
                    self._log(f"proto=TCP client={peer_str} qname={qname} qtype={qtype} action=DROP delay_ms={delay_s*1000:.1f}")
                    break
                writer.write(len(wire).to_bytes(2, "big") + wire)
                await writer.drain()
                self._log(
                    f"proto=TCP client={peer_str} id={req.id} qname={qname} qtype={qtype} "
                    f"rcode={outcome} action={action} delay_ms={delay_s*1000:.1f}"
                )
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start_background(self) -> None:
        """Starts UDP and TCP listeners on the running asyncio loop without blocking."""
        self.load_configuration()
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        self.log_fp = open(self.log_file, "a", encoding="utf-8", buffering=1)
        loop = asyncio.get_running_loop()

        self.udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpProtocol(self),
            local_addr=(self.bind_ip, self.port),
        )
        sock = self.udp_transport.get_extra_info("socket")
        actual_port = sock.getsockname()[1] if sock is not None else self.port
        self.tcp_server = await asyncio.start_server(
            self.handle_tcp_client,
            host=self.bind_ip,
            port=actual_port,
        )
        self.bound_port = actual_port
        self.is_running = True
        if self.pid_file is not None:
            self.pid_file.parent.mkdir(parents=True, exist_ok=True)
            self.pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")
        self._log(f"[OK] Experimental E5 DNS responder active at {self.bind_ip}:{self.bound_port}")

    async def serve(self) -> None:
        loop = asyncio.get_running_loop()
        stop_ev = asyncio.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, stop_ev.set)
            except (ValueError, RuntimeError):
                pass
        try:
            loop.add_signal_handler(signal.SIGHUP, self.handle_sighup)
        except (ValueError, RuntimeError):
            pass

        await self.start_background()
        try:
            await stop_ev.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        self.is_running = False
        if self.tcp_server is not None:
            self.tcp_server.close()
            await self.tcp_server.wait_closed()
            self.tcp_server = None
        if self.udp_transport is not None:
            self.udp_transport.close()
            self.udp_transport = None
        if self.pid_file is not None and self.pid_file.is_file():
            try:
                if self.pid_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
                    self.pid_file.unlink(missing_ok=True)
            except OSError:
                pass
        self._log("[OK] Experimental E5 DNS responder stopped cleanly.")
        if self.log_fp and not self.log_fp.closed:
            self.log_fp.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="RACOG v0.3 Confined Experimental E5 DNS Responder")
    parser.add_argument("--bind", default="10.0.1.1")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--log-file", type=Path, required=True)
    parser.add_argument("--pid-file", type=Path, default=None)
    parser.add_argument("--allow-loopback-fixture", action="store_true")
    parser.add_argument("--expected-netns", default="ps028-rt")
    args = parser.parse_args()

    exp_ns = None if (args.allow_loopback_fixture and args.expected_netns == "none") else args.expected_netns
    responder = ExperimentalE5DnsResponder(
        bind_ip=args.bind,
        port=args.port,
        config_path=args.config,
        log_file=args.log_file,
        pid_file=args.pid_file,
        allow_loopback_fixture=args.allow_loopback_fixture,
        expected_netns=exp_ns,
    )
    asyncio.run(responder.serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
