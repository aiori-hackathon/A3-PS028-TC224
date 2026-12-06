#!/usr/bin/env python3
"""
RACOG v0.3 Operator-Supervised Reproducible Live Acquisition Runner.

Supports distinct segregated phases:
- `--mode pilot`        : Gate D Pilot (270 trials: 240 probes + 18 RVC-BASE + 12 RVC-DISPATCH50)
- `--mode calibration`  : Gate D Calibration (1,120 forced-family probes: 1,000 viable + 20 S1:IPv6 + 100 S2:IPv6)
- `--mode confirmatory` : Gate E Confirmatory (960 RVC trials across E1-E8 including E5 responder & E7 parity)
- `--mode exploratory`  : Gate E Exploratory (360 E9 browser trials; never ground truth)

Design guarantees:
- Strictly enforces fresh/empty non-overlapping output directory before touching files.
- Deterministically generates and records a seeded per-block randomized execution schedule.
- Wraps every single execution inside `privileged_helper.py` `start-capture`/`stop-capture` on `ps028-cl`.
- Executes probes and RVC inside `ps028-cl` via `setpriv` least-privilege drop (`--no-new-privs --inh-caps=-all`).
- Restores baseline and verifies baseline health on scenario switches; HALTS immediately if baseline/cleanup fails.
- Preserves failed attempts as explicit manifest records (`capture_status` / `client_exit_code`) rather than deleting failures.
- Writes atomic manifests compatible with `authenticate_pool_manifest()` (`pcap_sha256`, `rvc_sha256`, `responder_log_sha256`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime
import grp
import json
import math
import os
from pathlib import Path
import pwd
import random
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple

from research.racog.experimental_dns_responder import (
    ExperimentalDnsConfigError,
    validate_experimental_dns_config,
)
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    REPO_ROOT,
    atomic_write_json,
    atomic_write_text,
    authenticate_frozen_contract,
    compute_sha256,
    expand_planned_inventory,
    git_cmd_out,
    inspect_pcap_capture_metadata,
    validate_safe_output_dir,
)

DEFAULT_HELPER_PATH = Path("/usr/local/libexec/ps028/privileged_helper.py")
DEFAULT_PYTHON_PATH = Path("/usr/bin/python3")
DEFAULT_CURL_PATH = Path("/usr/bin/curl")
DEFAULT_DIG_PATH = Path("/usr/bin/dig")
DEFAULT_SETPRIV_PATH = Path("/usr/bin/setpriv")
DEFAULT_ENV_PATH = Path("/usr/bin/env")
CLIENT_NETNS = "ps028-cl"
ROUTER_NETNS = "ps028-rt"
CAPTURE_IFACE = "ps028-cl-rt"
DNS_SERVER_IP = "10.0.1.1"
TARGET_IPV4 = "10.0.2.10"
TARGET_IPV6 = "2001:db8:2::10"


class AcquisitionCleanupError(RuntimeError):
    """Raised immediately when baseline verification, scenario reset, or responder restoration fails."""


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    def __call__(self, cmd: Sequence[str], timeout_s: Optional[float] = None) -> CommandResult:
        ...


class BackgroundProcessHandle(Protocol):
    pid: int

    def poll(self) -> Optional[int]:
        ...

    def send_signal(self, sig: int) -> None:
        ...

    def terminate(self) -> None:
        ...

    def kill(self) -> None:
        ...

    def wait(self, timeout: Optional[float] = None) -> int:
        ...


class ProcessSpawner(Protocol):
    def __call__(self, cmd: Sequence[str]) -> BackgroundProcessHandle:
        ...


def _default_runner(cmd: Sequence[str], timeout_s: Optional[float] = None) -> CommandResult:
    proc = subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _default_spawner(
    cmd: Sequence[str],
    stdout_path: Optional[Path] = None,
    stderr_path: Optional[Path] = None,
) -> BackgroundProcessHandle:
    if stdout_path is not None and stderr_path is not None:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        out_fp = stdout_path.open("w", encoding="utf-8", buffering=1)
        err_fp = stderr_path.open("w", encoding="utf-8", buffering=1)
        try:
            return subprocess.Popen(list(cmd), stdout=out_fp, stderr=err_fp, text=True)
        finally:
            out_fp.close()
            err_fp.close()
    return subprocess.Popen(
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def build_e5_e7_responder_config(
    item: Dict[str, Any],
    *,
    allow_loopback_fixture: bool = False,
) -> Dict[str, Any]:
    """
    Builds and strictly validates a bounded authoritative he.test. configuration JSON
    for E5 or E7 trials against `validate_experimental_dns_config()`.
    """
    v4_addr = "127.0.0.1" if allow_loopback_fixture else TARGET_IPV4
    v6_addr = "::1" if allow_loopback_fixture else TARGET_IPV6
    exp = item.get("experiment_id")
    if exp == "E5":
        rule = str(item.get("dns_rule", ""))
        https_rule: Dict[str, Any] = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 0}
        svcb_rule: Dict[str, Any] = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 0}
        if rule == "https_0ms_nodata":
            https_rule = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 0}
        elif rule == "https_25ms_nodata":
            https_rule = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 25}
        elif rule == "https_50ms_nodata":
            https_rule = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 50}
        elif rule == "https_100ms_nodata":
            https_rule = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 100}
        elif rule == "https_drop_controlled":
            https_rule = {"action": "drop", "rcode": "NOERROR", "delay_ms": 0}
        elif rule == "svcb_0ms_nodata":
            svcb_rule = {"action": "nodata", "rcode": "NOERROR", "delay_ms": 0}
        elif rule == "https_nxdomain":
            https_rule = {"action": "nxdomain", "rcode": "NXDOMAIN", "delay_ms": 0}
        else:
            raise ValueError(f"Unsupported E5 dns_rule: {rule!r}")
        rules = {
            "A": {"action": "positive", "rcode": "NOERROR", "address": v4_addr, "delay_ms": 0},
            "AAAA": {"action": "positive", "rcode": "NOERROR", "address": v6_addr, "delay_ms": 0},
            "HTTPS": https_rule,
            "SVCB": svcb_rule,
        }
    elif exp == "E7":
        dms = int(item.get("common_mode_delay_ms", 0))
        rules = {
            "A": {"action": "positive", "rcode": "NOERROR", "address": v4_addr, "delay_ms": dms},
            "AAAA": {"action": "positive", "rcode": "NOERROR", "address": v6_addr, "delay_ms": dms},
            "HTTPS": {"action": "nodata", "rcode": "NOERROR", "delay_ms": dms},
            "SVCB": {"action": "nodata", "rcode": "NOERROR", "delay_ms": dms},
        }
    else:
        raise ValueError(f"Responder config requested for non-E5/E7 trial: {exp!r}")

    cfg = {
        "zone": "he.test.",
        "default_ttl": 60,
        "rules": rules,
        "behavior": {
            "unknown_domain_rcode": "NXDOMAIN",
            "unsupported_type_rcode": "NOERROR",
        },
    }
    return validate_experimental_dns_config(cfg, allow_loopback_fixture=allow_loopback_fixture)


def _parse_tcpdump_kernel_drops(log_path: Path) -> Optional[int]:
    if not log_path.is_file():
        return None
    text = log_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"(\d+)\s+packets?\s+dropped\s+by\s+kernel", text)
    if m:
        return int(m.group(1))
    return None


def _build_setpriv_prefix(uid: int, gid: int, *, netns: str = CLIENT_NETNS, net_bind: bool = False) -> List[str]:
    if net_bind:
        return [
            "sudo",
            "-n",
            "ip",
            "netns",
            "exec",
            netns,
            str(DEFAULT_SETPRIV_PATH),
            f"--reuid={uid}",
            f"--regid={gid}",
            "--init-groups",
            "--no-new-privs",
            "--inh-caps=-all,+net_bind_service",
            "--ambient-caps=+net_bind_service",
            "--bounding-set=-all,+net_bind_service",
        ]
    return [
        "sudo",
        "-n",
        "ip",
        "netns",
        "exec",
        netns,
        str(DEFAULT_SETPRIV_PATH),
        f"--reuid={uid}",
        f"--regid={gid}",
        "--init-groups",
        "--no-new-privs",
        "--inh-caps=-all",
    ]


def build_execution_schedule(
    mode: str,
    inventory: Dict[str, Any],
    *,
    seed: int = 20261205,
    experiments: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Expands planned inventory cells for the selected pool and builds a deterministic
    seeded randomized block schedule with unique IDs, repetition indices, and hostnames.
    """
    expanded = expand_planned_inventory(inventory)
    phases_by_id = {p["phase_id"]: p for p in inventory.get("phases", [])}
    rng = random.Random(seed)
    items: List[Dict[str, Any]] = []
    seq = 0

    def _next_host(tag: str) -> str:
        clean = re.sub(r"[^a-z0-9-]", "-", tag.lower()).strip("-")
        if not clean.startswith("trial-"):
            clean = f"trial-{clean}"
        return f"{clean}.he.test"

    if mode == "pilot":
        by_sc: Dict[str, List[Dict[str, Any]]] = {}
        for cell in expanded["pilot_cells"]:
            sc = cell["scenario_id"]
            for rep in range(cell["planned_count"]):
                if cell["pilot_kind"] == "probe":
                    tid = f"PILOT-PRB-{sc}-{cell['family']}-R{rep:03d}"
                    rec = {
                        "trial_id": tid,
                        "probe_id": tid,
                        "pool_id": "pilot",
                        "pilot_kind": "probe",
                        "client_kind": "curl",
                        "scenario_id": sc,
                        "family": cell["family"],
                        "repetition_index": rep,
                        "hostname": _next_host(tid),
                        "timeout_s": cell["per_trial_timeout_s"],
                    }
                else:
                    vid = cell["variant_id"]
                    tid = f"PILOT-RVC-{vid}-{sc}-R{rep:03d}"
                    rec = {
                        "trial_id": tid,
                        "pool_id": "pilot",
                        "pilot_kind": "rvc",
                        "client_kind": "rvc",
                        "variant_id": vid,
                        "scenario_id": sc,
                        "repetition_index": rep,
                        "hostname": _next_host(tid),
                        "timeout_s": cell["per_trial_timeout_s"],
                        "expected_ref_rd_wait_ms": 0.0,
                        "expected_ref_progression_ms": 0.0,
                        "post_completion_dns_wait_ms": 0.0,
                        "query_svcb": False,
                    }
                by_sc.setdefault(sc, []).append(rec)

        scenarios = sorted(by_sc.keys())
        rng.shuffle(scenarios)
        for sc in scenarios:
            block = by_sc[sc]
            rng.shuffle(block)
            for rec in block:
                seq += 1
                rec["schedule_index"] = seq
                items.append(rec)

    elif mode == "calibration":
        by_sc: Dict[str, List[Dict[str, Any]]] = {}
        for cell in expanded["calibration_cells"]:
            sc = cell["scenario_id"]
            fam = cell["family"]
            for rep in range(cell["planned_count"]):
                tid = f"CAL-{sc}-{fam}-R{rep:03d}"
                rec = {
                    "trial_id": tid,
                    "probe_id": tid,
                    "pool_id": "calibration",
                    "client_kind": "curl",
                    "scenario_id": sc,
                    "family": fam,
                    "calibration_kind": cell["kind"],
                    "repetition_index": rep,
                    "hostname": _next_host(tid),
                    "timeout_s": 3.0 if not cell["expects_viable"] else 5.0,
                }
                by_sc.setdefault(sc, []).append(rec)
        scenarios = sorted(by_sc.keys())
        rng.shuffle(scenarios)
        for sc in scenarios:
            block = by_sc[sc]
            rng.shuffle(block)
            for rec in block:
                seq += 1
                rec["schedule_index"] = seq
                items.append(rec)

    elif mode == "confirmatory":
        conf_phase = {c["cell_id"]: c for c in phases_by_id.get("Gate_E_Confirmatory_RVC", {}).get("cells", [])}
        wanted = set(experiments) if experiments else {f"E{i}" for i in range(1, 9)}
        by_group: Dict[str, List[Dict[str, Any]]] = {}

        for cell in expanded["confirmatory_cells"]:
            eid = cell["experiment_id"]
            if eid not in wanted:
                continue
            sc = cell["scenario_id"]
            vid = cell["variant_id"]
            spec = conf_phase.get(eid, {})
            timeout_s = float(spec.get("per_trial_timeout_s", 10.0))
            if cell.get("is_svcb_control") or (eid == "E5" and cell.get("dns_rule") == "https_drop_controlled" and vid == "RVC-WAITALL"):
                timeout_s = min(timeout_s, float(spec.get("waitall_drop_timeout_s", 1.0))) if (eid == "E5" and cell.get("dns_rule") == "https_drop_controlled" and vid == "RVC-WAITALL") else timeout_s

            for rep in range(cell["planned_count"]):
                parts = [eid, vid, sc]
                if "dns_rule" in cell:
                    parts.append(str(cell["dns_rule"]))
                if cell.get("is_svcb_control"):
                    parts.append("SVCB")
                if "common_mode_delay_ms" in cell:
                    parts.append(f"CM{cell['common_mode_delay_ms']}")
                if "aaaa_delay_ms" in cell:
                    parts.append(f"AAAA{cell['aaaa_delay_ms']}")
                tid = "CONF-" + "-".join(parts) + f"-R{rep:03d}"

                rec: Dict[str, Any] = {
                    "trial_id": tid,
                    "pool_id": "confirmatory",
                    "client_kind": "rvc",
                    "experiment_id": eid,
                    "variant_id": vid,
                    "scenario_id": sc,
                    "repetition_index": rep,
                    "hostname": _next_host(tid),
                    "timeout_s": timeout_s,
                    "expected_ref_rd_wait_ms": float(spec.get("expected_ref_rd_wait_ms", 0.0)),
                    "expected_ref_progression_ms": float(spec.get("expected_ref_progression_ms", 0.0)),
                    "post_completion_dns_wait_ms": float(spec.get("post_completion_dns_wait_ms", 0.0)),
                    "query_svcb": bool(cell.get("is_svcb_control", False)),
                }
                if "dns_rule" in cell:
                    rec["dns_rule"] = cell["dns_rule"]
                if "common_mode_delay_ms" in cell:
                    rec["common_mode_delay_ms"] = cell["common_mode_delay_ms"]
                    rec["shifted_qtypes"] = list(spec.get("shifted_qtypes", ["A", "AAAA", "HTTPS"]))
                if "aaaa_delay_ms" in cell:
                    rec["aaaa_delay_ms"] = cell["aaaa_delay_ms"]
                if cell.get("is_svcb_control"):
                    rec["is_svcb_control"] = True
                if eid == "E6":
                    rec["expected_policy_profiles"] = ["FT", "FR-D10", "FR-D100"]

                # Group E5/E7 last or together per scenario/dns setting to minimize responder/scenario churn while keeping within-block randomization
                gkey = f"{sc}:E8_{rec.get('aaaa_delay_ms')}" if eid == "E8" else (
                    f"{sc}:RESP_{eid}_{rec.get('dns_rule', rec.get('common_mode_delay_ms', ''))}" if eid in ("E5", "E7") else f"{sc}:{eid}"
                )
                by_group.setdefault(gkey, []).append(rec)

        gkeys = sorted(by_group.keys())
        rng.shuffle(gkeys)
        for gk in gkeys:
            block = by_group[gk]
            rng.shuffle(block)
            for rec in block:
                seq += 1
                rec["schedule_index"] = seq
                items.append(rec)

    elif mode == "exploratory":
        e9_cells = phases_by_id.get("Gate_E_Exploratory_Real_Browsers", {}).get("cells", [])
        by_sc: Dict[str, List[Dict[str, Any]]] = {}
        for cell in e9_cells:
            n = int(cell["trials_per_cell"])
            for sc in cell["scenarios"]:
                for client in cell["clients"]:
                    for rep in range(n):
                        tid = f"EXP-E9-{client}-{sc}-R{rep:03d}"
                        rec = {
                            "trial_id": tid,
                            "pool_id": "exploratory",
                            "client_kind": "browser",
                            "experiment_id": "E9",
                            "client_name": client,
                            "scenario_id": sc,
                            "repetition_index": rep,
                            "hostname": _next_host(tid),
                            "timeout_s": float(cell.get("per_trial_timeout_s", 15.0)),
                        }
                        by_sc.setdefault(sc, []).append(rec)
        scenarios = sorted(by_sc.keys())
        rng.shuffle(scenarios)
        for sc in scenarios:
            block = by_sc[sc]
            rng.shuffle(block)
            for rec in block:
                seq += 1
                rec["schedule_index"] = seq
                items.append(rec)
    elif mode == "smoke":
        # Separately labelled operational smoke session (never pooled into pilot or confirmatory)
        smoke_defs = [
            {"trial_id": "SMOKE-S0-IPV4-000", "probe_id": "SMOKE-S0-IPV4-000", "pool_id": "smoke", "client_kind": "curl", "scenario_id": "S0", "family": "IPv4", "repetition_index": 0, "timeout_s": 5.0},
            {"trial_id": "SMOKE-S0-IPV6-000", "probe_id": "SMOKE-S0-IPV6-000", "pool_id": "smoke", "client_kind": "curl", "scenario_id": "S0", "family": "IPv6", "repetition_index": 0, "timeout_s": 5.0},
            {"trial_id": "SMOKE-S0-RVC-BASE-000", "probe_id": "SMOKE-S0-RVC-BASE-000", "pool_id": "smoke", "client_kind": "rvc", "variant_id": "RVC-BASE", "scenario_id": "S0", "repetition_index": 0, "timeout_s": 5.0, "expected_ref_rd_wait_ms": 0.0, "expected_ref_progression_ms": 0.0, "post_completion_dns_wait_ms": 0.0},
            {"trial_id": "SMOKE-S1-RVC-BASE-000", "probe_id": "SMOKE-S1-RVC-BASE-000", "pool_id": "smoke", "client_kind": "rvc", "variant_id": "RVC-BASE", "scenario_id": "S1", "repetition_index": 0, "timeout_s": 8.0, "expected_ref_rd_wait_ms": 0.0, "expected_ref_progression_ms": 250.0, "post_completion_dns_wait_ms": 0.0},
            {"trial_id": "SMOKE-S2-RVC-BASE-000", "probe_id": "SMOKE-S2-RVC-BASE-000", "pool_id": "smoke", "client_kind": "rvc", "variant_id": "RVC-BASE", "scenario_id": "S2", "repetition_index": 0, "timeout_s": 5.0, "expected_ref_rd_wait_ms": 0.0, "expected_ref_progression_ms": 250.0, "post_completion_dns_wait_ms": 0.0},
            {"trial_id": "SMOKE-S6-RVC-BASE-000", "probe_id": "SMOKE-S6-RVC-BASE-000", "pool_id": "smoke", "client_kind": "rvc", "variant_id": "RVC-BASE", "scenario_id": "S6", "repetition_index": 0, "timeout_s": 10.0, "expected_ref_rd_wait_ms": 50.0, "expected_ref_progression_ms": 0.0, "post_completion_dns_wait_ms": 650.0},
            {"trial_id": "SMOKE-E5-HTTPS50-000", "probe_id": "SMOKE-E5-HTTPS50-000", "pool_id": "smoke", "client_kind": "rvc", "experiment_id": "E5", "dns_rule": "https_50ms_nodata", "variant_id": "RVC-BASE", "scenario_id": "S0", "repetition_index": 0, "timeout_s": 8.0, "expected_ref_rd_wait_ms": 50.0, "expected_ref_progression_ms": 0.0, "post_completion_dns_wait_ms": 0.0},
            {"trial_id": "SMOKE-E7-CM100-000", "probe_id": "SMOKE-E7-CM100-000", "pool_id": "smoke", "client_kind": "rvc", "experiment_id": "E7", "common_mode_delay_ms": 100, "shifted_qtypes": ["A", "AAAA", "HTTPS"], "variant_id": "RVC-BASE", "scenario_id": "S0", "repetition_index": 0, "timeout_s": 8.0, "expected_ref_rd_wait_ms": 0.0, "expected_ref_progression_ms": 0.0, "post_completion_dns_wait_ms": 0.0},
        ]
        for idx, rec in enumerate(smoke_defs, start=1):
            rec["hostname"] = _next_host(rec["trial_id"])
            rec["schedule_index"] = idx
            items.append(rec)
    else:
        raise ValueError(f"Unsupported acquisition mode: {mode!r}")

    return items


def _detect_tool_identity(bin_name: str) -> str:
    path = shutil.which(bin_name)
    if not path:
        return f"{bin_name}: unavailable"
    try:
        res = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5, check=False)
        out = (res.stdout or res.stderr or "").splitlines()
        return out[0].strip() if out else path
    except Exception:
        return path


def _resolve_unprivileged_owner(
    uid: Optional[int],
    gid: Optional[int],
    username: Optional[str],
    groupname: Optional[str],
) -> Tuple[int, int, str, str]:
    resolved_uid = os.getuid() if uid is None else int(uid)
    resolved_gid = os.getgid() if gid is None else int(gid)
    if resolved_uid <= 0:
        raise ValueError(f"Unprivileged uid > 0 required for acquisition (got {resolved_uid})")
    if resolved_gid <= 0:
        raise ValueError(f"Unprivileged gid > 0 required for acquisition (got {resolved_gid})")

    if username is None:
        resolved_user = pwd.getpwuid(resolved_uid).pw_name
    else:
        resolved_user = str(username).strip()
    if groupname is None:
        resolved_group = grp.getgrgid(resolved_gid).gr_name
    else:
        resolved_group = str(groupname).strip()

    if not resolved_user or resolved_user == "root" or resolved_user.isdigit():
        raise ValueError(f"Invalid capture owner username {resolved_user!r}; helper requires non-numeric username")
    if not resolved_group or resolved_group in ("root", "wheel", "sudo", "0"):
        raise ValueError(f"Invalid capture owner group {resolved_group!r}")
    return resolved_uid, resolved_gid, resolved_user, resolved_group


class LiveAcquisitionRunner:
    """Reproducible, fail-closed acquisition orchestrator with injectable command & process runners."""

    def __init__(
        self,
        *,
        mode: str,
        output_dir: Path,
        inventory_path: Path = DEFAULT_INVENTORY_PATH,
        helper_path: Path = DEFAULT_HELPER_PATH,
        repo_root: Path = REPO_ROOT,
        seed: int = 20261205,
        experiments: Optional[Sequence[str]] = None,
        uid: Optional[int] = None,
        gid: Optional[int] = None,
        username: Optional[str] = None,
        groupname: Optional[str] = None,
        frozen_contract_path: Optional[Path] = None,
        pilot_dir: Optional[Path] = None,
        allow_synthetic_contract_in_test: bool = False,
        config_builder: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        readiness_timeout_s: float = 3.0,
        dry_run: bool = False,
        runner: CommandRunner = _default_runner,
        spawner: ProcessSpawner = _default_spawner,
        sleep_fn: Callable[[float], None] = time.sleep,
        execution_id: Optional[str] = None,
        reanalysis_authorization_path: Optional[Path] = None,
    ) -> None:
        if reanalysis_authorization_path is not None:
            raise ValueError("Post-confirmatory reanalysis authorization cannot authorize live acquisition")
        if frozen_contract_path is not None and Path(frozen_contract_path).is_file():
            try:
                fc_probe = json.loads(Path(frozen_contract_path).read_text(encoding="utf-8"))
                if isinstance(fc_probe, dict) and (
                    fc_probe.get("evidence_class") == "POST_CONFIRMATORY_REANALYSIS"
                    or str(fc_probe.get("schema_version") or "").startswith("racog-post-confirmatory-reanalysis-auth")
                    or fc_probe.get("live_acquisition_permitted") is False
                ):
                    raise ValueError("Post-confirmatory reanalysis authorization cannot authorize live acquisition")
            except ValueError:
                raise
            except Exception:
                pass
        self.mode = mode
        self.inventory_path = inventory_path.resolve()
        self.helper_path = helper_path
        self.repo_root = repo_root.resolve()
        self.seed = int(seed)
        self.experiments = list(experiments) if experiments else None
        self.uid, self.gid, self.username, self.groupname = _resolve_unprivileged_owner(
            uid, gid, username, groupname
        )
        self.frozen_contract_path = frozen_contract_path.resolve() if frozen_contract_path else None
        self.pilot_dir = pilot_dir.resolve() if pilot_dir else None
        self.allow_synthetic_contract_in_test = bool(allow_synthetic_contract_in_test)
        self.config_builder = config_builder or build_e5_e7_responder_config
        self.readiness_timeout_s = float(readiness_timeout_s)
        self.dry_run = bool(dry_run)
        self.runner = runner
        self.spawner = spawner
        self.sleep_fn = sleep_fn
        self.output_dir = validate_safe_output_dir(
            output_dir,
            [self.inventory_path, self.repo_root, self.frozen_contract_path, self.pilot_dir],
        ) if output_dir.resolve() != self.repo_root else output_dir.resolve()
        if self.output_dir == self.repo_root:
            raise ValueError(f"Output directory cannot equal repository root: {self.output_dir}")
        self.execution_id = execution_id or f"ACQ-{mode.upper()}-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        self.git_commit = git_cmd_out(["rev-parse", "HEAD"], cwd=self.repo_root) or "UNKNOWN"
        self.inventory = json.loads(self.inventory_path.read_text(encoding="utf-8"))
        self.tool_identity = {
            "tcpdump": _detect_tool_identity("tcpdump"),
            "capinfos": _detect_tool_identity("capinfos"),
            "helper_path": str(self.helper_path),
            "installed_helper_release_sha": self.inventory.get("installed_helper_release_sha"),
        }

        self.frozen_contract: Optional[Dict[str, Any]] = None
        self.frozen_contract_sha256: Optional[str] = None
        if self.mode in ("calibration", "confirmatory"):
            contract, c_errs = authenticate_frozen_contract(
                self.frozen_contract_path,
                self.pilot_dir,
                self.inventory_path,
                synthetic_fixture_mode=self.allow_synthetic_contract_in_test,
            )
            if contract is None or c_errs:
                raise ValueError(
                    f"Cannot initialize {self.mode} acquisition without an authenticated frozen pilot contract: {'; '.join(c_errs)}"
                )
            assert self.frozen_contract_path is not None
            self.frozen_contract = contract
            self.frozen_contract_sha256 = compute_sha256(self.frozen_contract_path)

        self._active_scenario: Optional[str] = None
        self._active_aaaa_delay: Optional[int] = None
        self._standard_dns_paused: bool = False

    def _helper_cmd(self, action: str, *args: str) -> List[str]:
        return ["sudo", "-n", str(DEFAULT_PYTHON_PATH), "-I", str(self.helper_path), action, *args]

    def _run_helper_raw(self, action: str, *args: str, timeout_s: float = 15.0) -> Tuple[CommandResult, Dict[str, Any]]:
        res = self.runner(self._helper_cmd(action, *args), timeout_s)
        txt = res.stdout.strip()
        parsed: Dict[str, Any] = {}
        if txt:
            try:
                obj = json.loads(txt.splitlines()[-1])
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                parsed = {"raw_stdout": txt}
        return res, parsed

    def _run_helper(self, action: str, *args: str, timeout_s: float = 15.0) -> Dict[str, Any]:
        res, parsed = self._run_helper_raw(action, *args, timeout_s=timeout_s)
        if res.returncode != 0:
            raise AcquisitionCleanupError(
                f"Helper action '{action}' failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        if action == "verify-baseline" and parsed and parsed.get("all_passed") is False:
            raise AcquisitionCleanupError(f"Helper verify-baseline reported failure: {parsed}")
        return parsed or {"status": "OK"}

    def _ensure_standard_dns_restored(self) -> None:
        if not self._standard_dns_paused:
            return
        self._run_helper("start-dns")
        st = self._run_helper("status-dns")
        if str(st.get("status", "OK")).upper() not in ("OK", "RUNNING", "ACTIVE"):
            raise AcquisitionCleanupError(f"Standard DNS status check failed after restart: {st}")
        self._standard_dns_paused = False

    def _verify_active_scenario_state(
        self,
        sc: str,
        req_aaaa: Optional[int],
        *,
        needs_responder: bool,
    ) -> None:
        """
        Verifies active impaired scenario state using dedicated helper probe subcommands.
        Never calls `verify-baseline` when an impairment or custom DNS delay is active.
        """
        if sc == "S0" and req_aaaa is None:
            return
        if sc == "S1":
            p4 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV4, "--port", "80", "--timeout", "2.0")
            if p4.get("outcome") not in (None, "connected"):
                raise AcquisitionCleanupError(f"S1 IPv4 probe unexpected outcome: {p4}")
            p6 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV6, "--port", "80", "--timeout", "0.5")
            if p6.get("outcome") not in (None, "timeout"):
                raise AcquisitionCleanupError(f"S1 IPv6 blackhole probe did not time out: {p6}")
        elif sc == "S2":
            p4 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV4, "--port", "80", "--timeout", "2.0")
            if p4.get("outcome") not in (None, "connected"):
                raise AcquisitionCleanupError(f"S2 IPv4 probe unexpected outcome: {p4}")
            p6 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV6, "--port", "80", "--timeout", "1.0")
            if p6.get("outcome") not in (None, "refused"):
                raise AcquisitionCleanupError(f"S2 IPv6 RST probe did not report refused: {p6}")
        elif sc in ("S3", "S4"):
            p4 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV4, "--port", "80", "--timeout", "2.0")
            if p4.get("outcome") not in (None, "connected"):
                raise AcquisitionCleanupError(f"{sc} IPv4 probe unexpected outcome: {p4}")
            p6 = self._run_helper("probe-tcp-connect", "--target-ip", TARGET_IPV6, "--port", "80", "--timeout", "2.5")
            if p6.get("outcome") not in (None, "connected"):
                raise AcquisitionCleanupError(f"{sc} IPv6 probe unexpected outcome: {p6}")
        if (sc == "S6" or req_aaaa is not None) and not needs_responder:
            self._run_helper("probe-dns", "--qtype", "A", "--domain", "he.test", "--timeout", "2.0")
            d6 = self._run_helper("probe-dns", "--qtype", "AAAA", "--domain", "he.test", "--timeout", "3.0")
            if sc == "S6" and "elapsed_ms" in d6 and float(d6["elapsed_ms"]) < 350.0:
                raise AcquisitionCleanupError(f"S6 delayed-AAAA DNS verification failed: elapsed_ms={d6['elapsed_ms']}")

    def _spawn_responder(
        self,
        cmd: Sequence[str],
        stdout_path: Path,
        stderr_path: Path,
    ) -> BackgroundProcessHandle:
        try:
            return self.spawner(cmd, stdout_path=stdout_path, stderr_path=stderr_path)  # type: ignore[call-arg]
        except TypeError:
            return self.spawner(cmd)

    def _collect_proc_output(
        self,
        proc: BackgroundProcessHandle,
        stdout_path: Path,
        stderr_path: Path,
    ) -> Tuple[Optional[int], str, str]:
        rc = proc.poll()
        out_txt = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.is_file() else ""
        err_txt = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""
        for attr, path, cur in (("stdout", stdout_path, out_txt), ("stderr", stderr_path, err_txt)):
            stream = getattr(proc, attr, None)
            if stream is not None and not getattr(stream, "closed", True):
                try:
                    extra = stream.read()
                    if extra:
                        combined = cur + str(extra)
                        atomic_write_text(path, combined)
                        if attr == "stdout":
                            out_txt = combined
                        else:
                            err_txt = combined
                except Exception:
                    pass
        return rc, out_txt, err_txt

    def _probe_dns_inside_client_netns(
        self,
        qname: str,
        qtype: str,
        *,
        timeout_s: float = 2.0,
    ) -> Dict[str, Any]:
        """Executes one unprivileged DNS query via dig inside ps028-cl and parses RCODE + answers."""
        dig_wait_s = max(1, math.ceil(timeout_s))
        cmd = _build_setpriv_prefix(self.uid, self.gid, netns=CLIENT_NETNS, net_bind=False) + [
            str(DEFAULT_ENV_PATH),
            "-i",
            "PATH=/usr/bin:/bin",
            str(DEFAULT_DIG_PATH),
            "+noall",
            "+comments",
            "+answer",
            f"@{DNS_SERVER_IP}",
            "-p",
            "53",
            qname,
            qtype,
            "+tries=1",
            f"+time={dig_wait_s}",
        ]
        try:
            res = self.runner(cmd, float(dig_wait_s) + 3.0)
        except subprocess.TimeoutExpired:
            return {"rc": 124, "timed_out": True, "rcode": None, "answer_count": 0, "answers": [], "raw": "timeout"}

        stdout = res.stdout or ""
        timed_out = (res.returncode == 9) or ("connection timed out" in stdout.lower()) or ("no servers could be reached" in stdout.lower())
        rcode: Optional[str] = None
        m_rc = re.search(r"status:\s*([A-Z0-9_]+)", stdout)
        if m_rc:
            rcode = m_rc.group(1).upper()
        ans_cnt: Optional[int] = None
        m_ac = re.search(r"ANSWER:\s*(\d+)", stdout)
        if m_ac:
            ans_cnt = int(m_ac.group(1))
        answers: List[str] = []
        for line in stdout.splitlines():
            s = line.strip()
            if not s or s.startswith(";"):
                continue
            parts = s.split()
            if len(parts) >= 5 and parts[3].upper() == qtype.upper():
                answers.append(parts[4])
        if ans_cnt is None:
            ans_cnt = len(answers)
        return {
            "rc": res.returncode,
            "timed_out": timed_out,
            "rcode": rcode,
            "answer_count": ans_cnt,
            "answers": answers,
            "raw": stdout.strip() or (res.stderr or "").strip(),
        }

    def _verify_responder_readiness(
        self,
        resp_proc: BackgroundProcessHandle,
        item: Dict[str, Any],
        cfg: Dict[str, Any],
        resp_log_abs: Path,
        stdout_path: Path,
        stderr_path: Path,
    ) -> Dict[str, Any]:
        """
        Affirmatively verifies responder process health, identity/capability log evidence,
        positive A/AAAA answers, and condition-specific HTTPS/SVCB readiness BEFORE capture starts.
        """
        tid = item["trial_id"]
        deadline = time.monotonic() + max(0.2, self.readiness_timeout_s)
        active_seen = False
        identity_info: Dict[str, Any] = {}

        while time.monotonic() <= deadline:
            rc_early = resp_proc.poll()
            if rc_early is not None:
                _, _, err_txt = self._collect_proc_output(resp_proc, stdout_path, stderr_path)
                raise AcquisitionCleanupError(
                    f"Experimental DNS responder exited early for {tid} (rc={rc_early}): {err_txt.strip() or 'no stderr'}"
                )
            if resp_log_abs.is_file():
                log_txt = resp_log_abs.read_text(encoding="utf-8", errors="replace")
                if "responder_identity" in log_txt and not identity_info:
                    for line in log_txt.splitlines():
                        if "responder_identity" in line:
                            for tok in line.split():
                                if "=" in tok:
                                    k, v = tok.split("=", 1)
                                    identity_info[k] = v
                            if "uid" in identity_info and str(identity_info.get("uid")) != str(self.uid):
                                raise AcquisitionCleanupError(f"Responder UID mismatch for {tid}: {identity_info}")
                            if "expected_netns" in identity_info and str(identity_info.get("expected_netns")) != ROUTER_NETNS:
                                raise AcquisitionCleanupError(f"Responder netns mismatch for {tid}: {identity_info}")
                if "Experimental E5 DNS responder active" in log_txt:
                    active_seen = True
                    break
            self.sleep_fn(0.05)

        if not active_seen:
            rc_late, _, err_txt = self._collect_proc_output(resp_proc, stdout_path, stderr_path)
            raise AcquisitionCleanupError(
                f"Experimental DNS responder readiness log missing/timed out for {tid} (rc={rc_late}): {err_txt.strip()}"
            )

        readiness_host = f"trial-readiness-{item['schedule_index']}.he.test"
        rules = cfg["rules"]
        a_delay_s = float(rules["A"]["delay_ms"]) / 1000.0
        aaaa_delay_s = float(rules["AAAA"]["delay_ms"]) / 1000.0

        last_err = ""
        while time.monotonic() <= deadline + 2.0:
            if resp_proc.poll() is not None:
                rc_early, _, err_txt = self._collect_proc_output(resp_proc, stdout_path, stderr_path)
                raise AcquisitionCleanupError(
                    f"Experimental DNS responder terminated during readiness probing for {tid} (rc={rc_early}): {err_txt.strip()}"
                )
            a_probe = self._probe_dns_inside_client_netns(readiness_host, "A", timeout_s=max(2.0, a_delay_s + 1.5))
            aaaa_probe = self._probe_dns_inside_client_netns(readiness_host, "AAAA", timeout_s=max(2.0, aaaa_delay_s + 1.5))
            a_ok = (
                not a_probe["timed_out"]
                and a_probe["rc"] == 0
                and a_probe["rcode"] == "NOERROR"
                and rules["A"]["address"] in a_probe["answers"]
            )
            aaaa_ok = (
                not aaaa_probe["timed_out"]
                and aaaa_probe["rc"] == 0
                and aaaa_probe["rcode"] == "NOERROR"
                and rules["AAAA"]["address"] in aaaa_probe["answers"]
            )
            if a_ok and aaaa_ok:
                break
            last_err = f"A={a_probe} AAAA={aaaa_probe}"
            self.sleep_fn(0.05)
        else:
            raise AcquisitionCleanupError(f"Responder A/AAAA readiness failed for {tid}: {last_err}")

        svc_qtype = "SVCB" if (item.get("is_svcb_control") or str(item.get("dns_rule", "")).startswith("svcb_")) else "HTTPS"
        svc_rule = rules[svc_qtype]
        svc_action = svc_rule["action"]
        svc_delay_s = float(svc_rule["delay_ms"]) / 1000.0
        if svc_action == "drop":
            svc_probe = self._probe_dns_inside_client_netns(readiness_host, svc_qtype, timeout_s=1.0)
            if not svc_probe["timed_out"] and svc_probe["rc"] == 0 and svc_probe["rcode"] is not None:
                raise AcquisitionCleanupError(
                    f"Responder {svc_qtype} controlled drop check received unexpected response for {tid}: {svc_probe}"
                )
            svc_status = "SUPPRESSED_DROP_VERIFIED"
        else:
            svc_probe = self._probe_dns_inside_client_netns(readiness_host, svc_qtype, timeout_s=max(2.0, svc_delay_s + 1.5))
            if svc_probe["timed_out"] or svc_probe["rc"] != 0 or svc_probe["rcode"] != svc_rule["rcode"] or svc_probe["answer_count"] != 0:
                raise AcquisitionCleanupError(
                    f"Responder {svc_qtype} readiness failed for {tid} (expected {svc_rule['rcode']}/NODATA): {svc_probe}"
                )
            svc_status = f"{svc_rule['rcode']}_NODATA_VERIFIED"

        return {
            "startup_ok": True,
            "identity": identity_info,
            "readiness_host": readiness_host,
            "a_verified": True,
            "aaaa_verified": True,
            "service_qtype": svc_qtype,
            "service_readiness_status": svc_status,
        }

    @staticmethod
    def _requires_post_completion_delayed_aaaa(item: Dict[str, Any]) -> bool:
        """
        Returns True only when the trial's declared S6 experimental design requires
        post-completion retention of the delayed AAAA response (E3 or S6 smoke/explicit wait).
        """
        if item.get("scenario_id") != "S6":
            return False
        exp_id = item.get("experiment_id")
        pool_id = item.get("pool_id")
        post_wait = float(item.get("post_completion_dns_wait_ms") or 0.0)
        if exp_id == "E3" or pool_id == "smoke" or post_wait > 0.0:
            return True
        if exp_id == "E1" or pool_id == "pilot":
            return False
        return False

    def _evaluate_trial_acceptance(
        self,
        item: Dict[str, Any],
        *,
        execution_completed: bool,
        capture_status: str,
        kernel_drops: Optional[int],
        pcap_sha256: Optional[str],
        cap_meta: Dict[str, Any],
        client_rc: int,
        curl_http_code: Optional[int],
        rvc_abs: Optional[Path],
        rvc_sha256: Optional[str],
        needs_responder: bool,
        responder_startup_ok: bool,
        rlog_abs: Optional[Path],
        rlog_sha256: Optional[str],
    ) -> Dict[str, Any]:
        pkt_cnt = cap_meta.get("packet_count")
        cap_ok = bool(
            capture_status == "COMPLETE"
            and kernel_drops == 0
            and isinstance(pcap_sha256, str)
            and len(pcap_sha256) == 64
            and (pkt_cnt is None or int(pkt_cnt) > 0)
        )

        telemetry_ok = True
        expected_outcome_ok = False
        rvc_status: Optional[str] = None
        if item["client_kind"] == "curl":
            sc = item["scenario_id"]
            fam = item.get("family")
            if (sc == "S1" and fam == "IPv6") or (sc == "S2" and fam == "IPv6"):
                expected_outcome_ok = (client_rc != 0)
            else:
                expected_outcome_ok = (client_rc == 0 and curl_http_code == 200)
        elif item["client_kind"] == "rvc":
            telemetry_ok = False
            rdata: Dict[str, Any] = {}
            if rvc_abs is not None and rvc_abs.is_file() and isinstance(rvc_sha256, str) and len(rvc_sha256) == 64:
                try:
                    rdata = json.loads(rvc_abs.read_text(encoding="utf-8"))
                    rvc_status = rdata.get("status")
                except Exception:
                    rdata = {}
            exp_rvc = str(item.get("expected_rvc_status", "OK"))
            if not exp_rvc or item.get("expected_rvc_status") is None:
                if item.get("dns_rule") == "https_drop_controlled" and item.get("variant_id") == "RVC-WAITALL":
                    exp_rvc = "DNS_TIMEOUT"
                else:
                    exp_rvc = "OK"
            if rdata:
                rt = rdata.get("ground_truth", {}).get("realized_telemetry_ms", {})
                has_core_telemetry = bool("clock_mapping" in rdata and "ground_truth" in rdata)
                if exp_rvc == "DNS_TIMEOUT":
                    telemetry_ok = has_core_telemetry
                    expected_outcome_ok = (rvc_status == "DNS_TIMEOUT")
                else:
                    disp_ok = (rt.get("dispatch_ready_ms") is not None and rt.get("socket_dispatch_overhead_ms") is not None)
                    telemetry_ok = bool(has_core_telemetry and disp_ok)
                    cleanup_ok = bool(rdata.get("cleanup", {}).get("cleanup_ok", True))
                    s6_ok = True
                    if self._requires_post_completion_delayed_aaaa(item):
                        aaaa_m = rt.get("dns_aaaa_resp_ms")
                        conn_m = rt.get("connection_completion_ms")
                        obs_m = rt.get("dns_observation_end_ms")
                        s6_ok = bool(aaaa_m is not None and float(aaaa_m) >= 400.0 and conn_m is not None and obs_m is not None and float(obs_m) > float(conn_m))
                    expected_outcome_ok = bool(
                        client_rc == 0
                        and rvc_status == "OK"
                        and rdata.get("http_status") in (200, None)
                        and cleanup_ok
                        and s6_ok
                    )
        else:
            expected_outcome_ok = (client_rc == 0)

        resp_ev_ok = True
        if needs_responder:
            resp_ev_ok = False
            if responder_startup_ok and rlog_abs is not None and rlog_abs.is_file() and isinstance(rlog_sha256, str) and len(rlog_sha256) == 64:
                hn_dot = str(item["hostname"]).lower().rstrip(".") + "."
                evs: List[Dict[str, Any]] = []
                for ln in rlog_abs.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not ln.strip():
                        continue
                    try:
                        obj = json.loads(ln)
                        if isinstance(obj, dict) and str(obj.get("qname", "")).lower().rstrip(".") + "." == hn_dot:
                            evs.append(obj)
                    except json.JSONDecodeError:
                        continue
                has_pos = any(e.get("qtype") in ("A", "AAAA") and e.get("disposition") == "RESPONDED" for e in evs)
                if item.get("dns_rule") == "https_drop_controlled":
                    has_svc = any(e.get("qtype") == "HTTPS" and e.get("disposition") == "CONTROLLED_DROP" for e in evs)
                elif item.get("is_svcb_control") or str(item.get("dns_rule", "")).startswith("svcb_"):
                    has_svc = any(e.get("qtype") == "SVCB" and e.get("disposition") == "RESPONDED" for e in evs)
                else:
                    has_svc = any(e.get("qtype") == "HTTPS" and e.get("disposition") == "RESPONDED" for e in evs)
                resp_ev_ok = bool(evs and has_pos and has_svc)

        trial_passed = bool(
            execution_completed
            and expected_outcome_ok
            and cap_ok
            and telemetry_ok
            and resp_ev_ok
        )
        return {
            "execution_completed": bool(execution_completed),
            "expected_client_outcome": bool(expected_outcome_ok),
            "rvc_status": rvc_status,
            "capture_integrity_ok": cap_ok,
            "telemetry_completeness_ok": telemetry_ok,
            "responder_evidence_completeness_ok": resp_ev_ok,
            "trial_acceptance_passed": trial_passed,
        }

    def _prepare_network_state(self, item: Dict[str, Any]) -> None:
        sc = str(item["scenario_id"])
        req_aaaa = item.get("aaaa_delay_ms")
        needs_responder = item.get("experiment_id") in ("E5", "E7")

        if not needs_responder and self._standard_dns_paused:
            self._ensure_standard_dns_restored()

        if self._active_scenario != sc or self._active_aaaa_delay != req_aaaa:
            # Step 1-2: Restore clean baseline and verify clean baseline BEFORE any impairment
            self._run_helper("restore-baseline")
            self._run_helper("verify-baseline")
            # Step 3-4: Apply intended scenario & optional custom DNS configuration
            if sc != "S0":
                sc_info = self._run_helper("apply-scenario", "--scenario", sc)
                if "scenario_id" in sc_info and sc_info["scenario_id"] != sc:
                    raise AcquisitionCleanupError(f"apply-scenario returned mismatched scenario_id: {sc_info}")
            if req_aaaa is not None:
                dns_info = self._run_helper("apply-dns", "--a-delay", "0", "--aaaa-delay", str(int(req_aaaa)))
                if "aaaa_delay_ms" in dns_info and int(dns_info["aaaa_delay_ms"]) != int(req_aaaa):
                    raise AcquisitionCleanupError(f"apply-dns AAAA delay mismatch: {dns_info}")
            # Step 5: Verify active scenario state with scenario-specific helper probes
            self._verify_active_scenario_state(sc, req_aaaa, needs_responder=needs_responder)
            self._active_scenario = sc
            self._active_aaaa_delay = req_aaaa

    def _client_command(self, item: Dict[str, Any], rvc_json_abs: Optional[Path]) -> List[str]:
        prefix = _build_setpriv_prefix(self.uid, self.gid, netns=CLIENT_NETNS, net_bind=False)
        ck = item["client_kind"]
        host = item["hostname"]
        timeout_s = float(item["timeout_s"])

        if ck == "curl":
            fam = item["family"]
            flag = "-4" if fam == "IPv4" else "-6"
            ip_addr = TARGET_IPV4 if fam == "IPv4" else TARGET_IPV6
            conn_t = min(3.0, timeout_s)
            return prefix + [
                str(DEFAULT_ENV_PATH),
                "-i",
                "PATH=/usr/bin:/bin",
                str(DEFAULT_CURL_PATH),
                flag,
                "-q",
                "--noproxy",
                "*",
                "--max-redirs",
                "0",
                "--proto",
                "=http",
                "--globoff",
                "--resolve",
                f"{host}:80:{ip_addr}",
                "--connect-timeout",
                f"{conn_t:g}",
                "-m",
                f"{timeout_s:g}",
                "-s",
                "-S",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code} %{remote_ip} %{time_connect}\n",
                f"http://{host}/",
            ]
        elif ck == "rvc":
            assert rvc_json_abs is not None
            client_script = self.repo_root / "research" / "racog" / "reference_client" / "client.py"
            cmd = prefix + [
                str(DEFAULT_ENV_PATH),
                "-i",
                f"PATH=/usr/bin:/bin",
                f"PYTHONPATH={self.repo_root}",
                str(DEFAULT_PYTHON_PATH),
                "-I",
                str(client_script),
                "--variant",
                str(item["variant_id"]),
                "--hostname",
                host,
                "--dns-server",
                DNS_SERVER_IP,
                "--dns-port",
                "53",
                "--http-port",
                "80",
                "--timeout",
                f"{timeout_s:g}",
                "--seed",
                str(self.seed + int(item["schedule_index"])),
                "--expected-ref-rd-wait-ms",
                f"{float(item.get('expected_ref_rd_wait_ms', 0.0)):g}",
                "--expected-ref-progression-ms",
                f"{float(item.get('expected_ref_progression_ms', 0.0)):g}",
                "--post-completion-dns-wait-ms",
                f"{float(item.get('post_completion_dns_wait_ms', 0.0)):g}",
                "--output-json",
                str(rvc_json_abs),
            ]
            if item.get("query_svcb"):
                cmd.append("--query-svcb")
            return cmd
        elif ck == "browser":
            cname = str(item["client_name"])
            if cname == "google-chrome-flag-HappyEyeballsV3":
                extra = ["--enable-features=HappyEyeballsV3"]
            else:
                extra = []
            # Operator-supervised browser launch via confined helper / netns
            browser_bin = "firefox" if "firefox" in cname else "google-chrome"
            return [
                "sudo",
                "-n",
                str(DEFAULT_PYTHON_PATH),
                "-I",
                str(self.helper_path),
                "launch-snap-browser",
                "--native",
                "--reuid",
                str(self.uid),
                "--regid",
                str(self.gid),
                browser_bin,
                "--headless",
                *extra,
                f"http://{host}/",
            ]
        raise ValueError(f"Unsupported client_kind: {ck!r}")

    def _write_manifest(
        self,
        manifest_path: Path,
        entries: List[Dict[str, Any]],
        *,
        status: str,
        execution_status: Optional[str] = None,
        overall_acceptance_passed: Optional[bool] = None,
        halt_reason: Optional[str] = None,
        cleanup_status: Optional[str] = None,
        cleanup_errors: Optional[Sequence[str]] = None,
    ) -> None:
        resolutions = [
            float(e["timestamp_resolution_ms"])
            for e in entries
            if e.get("capture_status") == "COMPLETE" and e.get("timestamp_resolution_ms") is not None
        ]
        formats = sorted({str(e["capture_format"]) for e in entries if e.get("capture_format")})
        payload: Dict[str, Any] = {
            "schema_version": str(self.inventory.get("schema_version", "0.3.2")),
            "pool_id": self.mode,
            "execution_id": self.execution_id,
            "git_commit": self.git_commit,
            "protocol_id": "RACOG-V0.3",
            "seed": self.seed,
            "status": status,
            "execution_status": execution_status or status,
            "overall_acceptance_passed": overall_acceptance_passed,
            "owner_user": self.username,
            "owner_group": self.groupname,
            "packet_ts_precision_ms": max(resolutions) if resolutions else None,
            "capture_metadata": {
                "formats": formats,
                "timestamp_resolutions_ms": sorted(set(resolutions)),
                "tool_identity": self.tool_identity,
                "clock_info": "AF_PACKET kernel timestamps synchronized monotonically per trial via validated 3-point RVC brackets; resolution != accuracy",
                "resolution_is_not_accuracy": True,
            },
            "entries_count": len(entries),
            "entries": entries,
        }
        if self.mode == "smoke":
            payload["overall_smoke_accepted"] = bool(overall_acceptance_passed) if overall_acceptance_passed is not None else False
        if self.frozen_contract is not None and self.frozen_contract_sha256 is not None:
            payload["frozen_contract_sha256"] = self.frozen_contract_sha256
            payload["frozen_m_eq_ms"] = self.frozen_contract["acceptance_margins"]["m_eq_ms"]
            payload["pilot_manifest_sha256"] = self.frozen_contract["pilot_manifest_sha256"]
        if halt_reason:
            payload["halt_reason"] = halt_reason
        if cleanup_status:
            payload["cleanup_status"] = cleanup_status
        if cleanup_errors:
            payload["cleanup_errors"] = list(cleanup_errors)
        atomic_write_json(manifest_path, payload)

    def _write_checksums(self) -> None:
        lines: List[str] = []
        for p in sorted(self.output_dir.rglob("*")):
            if p.is_file() and not p.is_symlink() and p.name != "SHA256SUMS":
                rel = p.relative_to(self.output_dir).as_posix()
                lines.append(f"{compute_sha256(p)}  {rel}")
        atomic_write_text(self.output_dir / "SHA256SUMS", "\n".join(lines) + ("\n" if lines else ""))

    def run(self, *, max_trials: Optional[int] = None) -> Dict[str, Any]:
        schedule = build_execution_schedule(
            self.mode,
            self.inventory,
            seed=self.seed,
            experiments=self.experiments,
        )
        if max_trials is not None:
            schedule = schedule[: int(max_trials)]

        self.output_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("pcaps", "logs", "rvc", "configs", "responder_logs"):
            (self.output_dir / sub).mkdir(parents=True, exist_ok=True)

        atomic_write_json(
            self.output_dir / "schedule.json",
            {
                "mode": self.mode,
                "execution_id": self.execution_id,
                "seed": self.seed,
                "git_commit": self.git_commit,
                "planned_count": len(schedule),
                "schedule": schedule,
            },
        )

        if self.dry_run:
            preview = []
            for item in schedule[:25]:
                rvc_p = (self.output_dir / "rvc" / f"{item['trial_id']}.json") if item["client_kind"] == "rvc" else None
                preview.append({
                    "trial_id": item["trial_id"],
                    "scenario_id": item["scenario_id"],
                    "client_cmd": " ".join(shlex.quote(c) for c in self._client_command(item, rvc_p)),
                })
            atomic_write_json(self.output_dir / "dry_run_preview.json", preview)
            return {
                "status": "DRY_RUN_READY",
                "mode": self.mode,
                "planned_count": len(schedule),
                "output_dir": str(self.output_dir),
            }

        manifest_path = self.output_dir / "manifest.json"
        entries: List[Dict[str, Any]] = []
        self._write_manifest(manifest_path, entries, status="INITIALIZING")

        try:
            # Mandatory initial clean baseline & service checks before any acquisition
            self._run_helper("restore-baseline")
            self._run_helper("verify-baseline")
            st_nginx = self._run_helper("status-nginx")
            if str(st_nginx.get("status", "OK")).upper() not in ("OK", "RUNNING", "ACTIVE"):
                raise AcquisitionCleanupError(f"Nginx baseline service not ready: {st_nginx}")
            st_dns = self._run_helper("status-dns")
            if str(st_dns.get("status", "OK")).upper() not in ("OK", "RUNNING", "ACTIVE"):
                raise AcquisitionCleanupError(f"DNS baseline service not ready: {st_dns}")

            for item in schedule:
                self._prepare_network_state(item)
                tid = item["trial_id"]
                pcap_rel = f"pcaps/{tid}.pcap"
                pcap_abs = self.output_dir / pcap_rel
                tcpdump_log_rel = f"logs/{tid}.tcpdump.log"
                tcpdump_log_abs = self.output_dir / tcpdump_log_rel

                rvc_rel = f"rvc/{tid}.json" if item["client_kind"] == "rvc" else None
                rvc_abs = (self.output_dir / rvc_rel) if rvc_rel else None

                needs_responder = item.get("experiment_id") in ("E5", "E7")
                rlog_rel = f"responder_logs/{tid}.jsonl" if needs_responder else None
                rlog_abs = (self.output_dir / rlog_rel) if rlog_rel else None
                resp_log_abs = self.output_dir / "logs" / f"{tid}.responder.log"
                resp_stdout_rel = f"logs/{tid}.responder.stdout.log" if needs_responder else None
                resp_stderr_rel = f"logs/{tid}.responder.stderr.log" if needs_responder else None
                resp_stdout_abs = (self.output_dir / resp_stdout_rel) if resp_stdout_rel else None
                resp_stderr_abs = (self.output_dir / resp_stderr_rel) if resp_stderr_rel else None
                resp_proc: Optional[BackgroundProcessHandle] = None
                responder_startup_ok = False
                responder_exit_code: Optional[int] = None
                responder_startup_error: Optional[str] = None
                readiness_info: Optional[Dict[str, Any]] = None

                if needs_responder:
                    assert rlog_abs is not None and resp_stdout_abs is not None and resp_stderr_abs is not None
                    cfg_abs = self.output_dir / "configs" / f"{tid}_dns.json"
                    try:
                        # Strict pre-stop config validation BEFORE pausing production DNS service
                        cfg = self.config_builder(item)
                        validate_experimental_dns_config(cfg, allow_loopback_fixture=False)
                        atomic_write_json(cfg_abs, cfg)
                    except Exception as cfg_exc:
                        responder_startup_error = f"Pre-start DNS config validation failed: {cfg_exc}"
                        entries.append({
                            "trial_id": tid,
                            "probe_id": tid,
                            "pool_id": self.mode,
                            "repetition_index": int(item["repetition_index"]),
                            "schedule_index": int(item["schedule_index"]),
                            "scenario_id": item["scenario_id"],
                            "hostname": item["hostname"],
                            "capture_status": "FAILED",
                            "packets_dropped_by_kernel": None,
                            "packets_dropped_known": False,
                            "executed_by": f"setpriv:{self.username}:{self.groupname}(uid={self.uid},gid={self.gid})",
                            "capture_interface": CAPTURE_IFACE,
                            "client_exit_code": -1,
                            "responder_startup_ok": False,
                            "responder_startup_error": responder_startup_error,
                            "execution_completed": False,
                            "expected_client_outcome": False,
                            "capture_integrity_ok": False,
                            "telemetry_completeness_ok": False,
                            "responder_evidence_completeness_ok": False,
                            "trial_acceptance_passed": False,
                        })
                        raise AcquisitionCleanupError(responder_startup_error) from cfg_exc

                    if not self._standard_dns_paused:
                        self._run_helper("stop-dns")
                        self._standard_dns_paused = True

                    resp_script = self.repo_root / "research" / "racog" / "experimental_dns_responder.py"
                    resp_cmd = _build_setpriv_prefix(self.uid, self.gid, netns=ROUTER_NETNS, net_bind=True) + [
                        str(DEFAULT_PYTHON_PATH),
                        "-I",
                        str(resp_script),
                        "--bind",
                        DNS_SERVER_IP,
                        "--port",
                        "53",
                        "--expected-netns",
                        ROUTER_NETNS,
                        "--config",
                        str(cfg_abs),
                        "--log-file",
                        str(resp_log_abs),
                        "--event-log-jsonl",
                        str(rlog_abs),
                    ]
                    try:
                        resp_proc = self._spawn_responder(resp_cmd, resp_stdout_abs, resp_stderr_abs)
                        readiness_info = self._verify_responder_readiness(
                            resp_proc,
                            item,
                            cfg,
                            resp_log_abs,
                            resp_stdout_abs,
                            resp_stderr_abs,
                        )
                        responder_startup_ok = True
                    except Exception as r_exc:
                        responder_startup_ok = False
                        responder_startup_error = str(r_exc)
                        if resp_proc is not None:
                            try:
                                if resp_proc.poll() is None:
                                    resp_proc.send_signal(signal.SIGTERM)
                                    resp_proc.wait(timeout=2.0)
                            except Exception:
                                resp_proc.kill()
                                resp_proc.wait(timeout=2.0)
                            responder_exit_code, _, _ = self._collect_proc_output(
                                resp_proc, resp_stdout_abs, resp_stderr_abs
                            )
                        try:
                            self._ensure_standard_dns_restored()
                        except Exception as dns_rest_exc:
                            responder_startup_error += f" | standard DNS restore failed: {dns_rest_exc}"
                        entries.append({
                            "trial_id": tid,
                            "probe_id": tid,
                            "pool_id": self.mode,
                            "repetition_index": int(item["repetition_index"]),
                            "schedule_index": int(item["schedule_index"]),
                            "scenario_id": item["scenario_id"],
                            "hostname": item["hostname"],
                            "capture_status": "FAILED",
                            "packets_dropped_by_kernel": None,
                            "packets_dropped_known": False,
                            "executed_by": f"setpriv:{self.username}:{self.groupname}(uid={self.uid},gid={self.gid})",
                            "capture_interface": CAPTURE_IFACE,
                            "client_exit_code": -1,
                            "responder_startup_ok": False,
                            "responder_exit_code": responder_exit_code,
                            "responder_startup_error": responder_startup_error,
                            "responder_stdout_log": resp_stdout_rel,
                            "responder_stderr_log": resp_stderr_rel,
                            "execution_completed": False,
                            "expected_client_outcome": False,
                            "capture_integrity_ok": False,
                            "telemetry_completeness_ok": False,
                            "responder_evidence_completeness_ok": False,
                            "trial_acceptance_passed": False,
                        })
                        raise AcquisitionCleanupError(responder_startup_error) from r_exc

                cap_pid: Optional[int] = None
                client_rc = -1
                client_stdout = ""
                client_stderr = ""
                capture_status = "FAILED"
                kernel_drops: Optional[int] = None
                capture_start_rc: Optional[int] = None
                capture_stop_rc: Optional[int] = None
                capture_stop_error: Optional[str] = None
                capture_halt_reason: Optional[str] = None

                try:
                    start_res, start_info = self._run_helper_raw(
                        "start-capture",
                        "--output-pcap",
                        str(pcap_abs),
                        "--log-file",
                        str(tcpdump_log_abs),
                        "--netns",
                        CLIENT_NETNS,
                        "--interface",
                        CAPTURE_IFACE,
                        "--owner-user",
                        self.username,
                        "--owner-group",
                        self.groupname,
                    )
                    capture_start_rc = int(start_res.returncode)
                    if start_res.returncode != 0 or start_info.get("status") != "OK":
                        capture_halt_reason = (
                            f"start-capture failed for {tid} (rc={start_res.returncode}): "
                            f"{start_res.stderr.strip() or start_res.stdout.strip()}"
                        )
                        raise AcquisitionCleanupError(capture_halt_reason)
                    cap_pid = int(start_info.get("tcpdump_pid") or start_info.get("parent_pid"))

                    client_cmd = self._client_command(item, rvc_abs)
                    try:
                        cres = self.runner(client_cmd, float(item["timeout_s"]) + 5.0)
                        client_rc = cres.returncode
                        client_stdout = cres.stdout
                        client_stderr = cres.stderr
                    except subprocess.TimeoutExpired:
                        client_rc = 124
                        client_stderr = "client subprocess timed out"
                finally:
                    if cap_pid is not None:
                        stop_res, stop_info = self._run_helper_raw(
                            "stop-capture",
                            "--pid",
                            str(cap_pid),
                            "--pcap",
                            str(pcap_abs),
                            "--owner-user",
                            self.username,
                            "--owner-group",
                            self.groupname,
                        )
                        capture_stop_rc = int(stop_res.returncode)
                        if stop_res.returncode != 0 or not stop_info.get("pcap_valid", True) or stop_info.get("status") not in (None, "OK"):
                            capture_status = "FAILED"
                            capture_stop_error = stop_res.stderr.strip() or stop_res.stdout.strip() or f"stop-capture rc={stop_res.returncode}"
                            capture_halt_reason = f"stop-capture failed for {tid} (rc={stop_res.returncode}): {capture_stop_error}"
                            parsed_d = _parse_tcpdump_kernel_drops(tcpdump_log_abs)
                            kernel_drops = stop_info.get("packets_dropped_by_kernel") if stop_info.get("packets_dropped_by_kernel") is not None else parsed_d
                        else:
                            kernel_drops = stop_info.get("packets_dropped_by_kernel")
                            if kernel_drops is None:
                                kernel_drops = _parse_tcpdump_kernel_drops(tcpdump_log_abs)
                            if kernel_drops is None:
                                capture_status = "INCOMPLETE"
                                capture_stop_error = "Kernel packet drop count unavailable in stop-capture payload and tcpdump log"
                                capture_halt_reason = f"{tid}: {capture_stop_error}"
                            elif int(kernel_drops) == 0:
                                capture_status = "COMPLETE"
                            else:
                                capture_status = "INCOMPLETE"
                                capture_stop_error = f"Non-zero kernel packet drops: {kernel_drops}"
                                capture_halt_reason = f"{tid}: {capture_stop_error}"

                    if resp_proc is not None:
                        try:
                            if resp_proc.poll() is None:
                                resp_proc.send_signal(signal.SIGTERM)
                                resp_proc.wait(timeout=3.0)
                        except Exception:
                            resp_proc.kill()
                            resp_proc.wait(timeout=2.0)
                        if resp_stdout_abs is not None and resp_stderr_abs is not None:
                            responder_exit_code, _, _ = self._collect_proc_output(
                                resp_proc, resp_stdout_abs, resp_stderr_abs
                            )

                cap_meta = inspect_pcap_capture_metadata(pcap_abs) if pcap_abs.is_file() else {}
                pcap_sha = compute_sha256(pcap_abs) if pcap_abs.is_file() else None
                entry: Dict[str, Any] = {
                    "trial_id": tid,
                    "probe_id": tid,
                    "pool_id": self.mode,
                    "repetition_index": int(item["repetition_index"]),
                    "schedule_index": int(item["schedule_index"]),
                    "scenario_id": item["scenario_id"],
                    "hostname": item["hostname"],
                    "capture_status": capture_status,
                    "packets_dropped_by_kernel": int(kernel_drops) if kernel_drops is not None else None,
                    "packets_dropped_known": kernel_drops is not None,
                    "executed_by": f"setpriv:{self.username}:{self.groupname}(uid={self.uid},gid={self.gid})",
                    "capture_owner_user": self.username,
                    "capture_owner_group": self.groupname,
                    "capture_interface": CAPTURE_IFACE,
                    "capture_start_rc": capture_start_rc,
                    "capture_stop_rc": capture_stop_rc,
                    "client_exit_code": int(client_rc),
                    "pcap_path": pcap_rel,
                    "pcap_sha256": pcap_sha,
                    "capture_format": cap_meta.get("capture_format"),
                    "timestamp_resolution_ms": cap_meta.get("timestamp_resolution_ms"),
                    "capture_tool_identity": self.tool_identity,
                    "capture_clock_info": "AF_PACKET kernel CLOCK_REALTIME",
                    "capture_metadata": cap_meta,
                }
                if capture_stop_error:
                    entry["capture_stop_error"] = capture_stop_error
                for opt_k in (
                    "pilot_kind",
                    "experiment_id",
                    "variant_id",
                    "family",
                    "dns_rule",
                    "common_mode_delay_ms",
                    "shifted_qtypes",
                    "aaaa_delay_ms",
                    "is_svcb_control",
                    "expected_policy_profiles",
                    "client_name",
                ):
                    if opt_k in item:
                        entry[opt_k] = item[opt_k]

                curl_http_code: Optional[int] = None
                if item["client_kind"] == "curl" and client_rc == 0:
                    parts = client_stdout.strip().split()
                    if len(parts) >= 3:
                        try:
                            curl_http_code = int(parts[0])
                            entry["curl_http_code"] = curl_http_code
                            entry["curl_remote_ip"] = parts[1]
                            entry["curl_time_connect_ms"] = round(float(parts[2]) * 1000.0, 4)
                        except ValueError:
                            pass

                rvc_sha: Optional[str] = None
                if rvc_rel is not None and rvc_abs is not None:
                    entry["rvc_json_path"] = rvc_rel
                    rvc_sha = compute_sha256(rvc_abs) if rvc_abs.is_file() else None
                    entry["rvc_sha256"] = rvc_sha

                rlog_sha: Optional[str] = None
                if rlog_rel is not None and rlog_abs is not None:
                    entry["responder_log_path"] = rlog_rel
                    rlog_sha = compute_sha256(rlog_abs) if rlog_abs.is_file() else None
                    entry["responder_log_sha256"] = rlog_sha
                    entry["responder_startup_ok"] = responder_startup_ok
                    entry["responder_exit_code"] = responder_exit_code
                    if resp_stdout_rel:
                        entry["responder_stdout_log"] = resp_stdout_rel
                    if resp_stderr_rel:
                        entry["responder_stderr_log"] = resp_stderr_rel
                    if readiness_info is not None:
                        entry["responder_readiness"] = readiness_info

                if client_stderr.strip():
                    atomic_write_text(self.output_dir / "logs" / f"{tid}.client.stderr.log", client_stderr)

                acc_eval = self._evaluate_trial_acceptance(
                    item,
                    execution_completed=(capture_halt_reason is None),
                    capture_status=capture_status,
                    kernel_drops=kernel_drops,
                    pcap_sha256=pcap_sha,
                    cap_meta=cap_meta,
                    client_rc=client_rc,
                    curl_http_code=curl_http_code,
                    rvc_abs=rvc_abs,
                    rvc_sha256=rvc_sha,
                    needs_responder=needs_responder,
                    responder_startup_ok=responder_startup_ok,
                    rlog_abs=rlog_abs,
                    rlog_sha256=rlog_sha,
                )
                entry.update(acc_eval)

                entries.append(entry)
                self._write_manifest(manifest_path, entries, status="IN_PROGRESS", execution_status="IN_PROGRESS")

                # Hard acquisition stopping condition on unverified or failed capture shutdown
                if capture_halt_reason is not None or capture_status != "COMPLETE":
                    raise AcquisitionCleanupError(
                        capture_halt_reason or f"Unverified capture state '{capture_status}' for {tid}"
                    )

            # Clean end-of-run restoration (must succeed; otherwise raise halt error)
            self._ensure_standard_dns_restored()
            self._run_helper("restore-baseline")
            self._run_helper("verify-baseline")

            all_trials_accepted = (len(entries) == len(schedule)) and all(
                bool(e.get("trial_acceptance_passed")) for e in entries
            )
            final_status = ("SMOKE_ACCEPTED" if all_trials_accepted else "SMOKE_FAILED") if self.mode == "smoke" else "COMPLETED"
            self._write_manifest(
                manifest_path,
                entries,
                status=final_status,
                execution_status="COMPLETED",
                overall_acceptance_passed=all_trials_accepted,
                cleanup_status="CLEANUP_SUCCEEDED",
            )
            self._write_checksums()
            ret: Dict[str, Any] = {
                "status": final_status,
                "execution_status": "COMPLETED",
                "mode": self.mode,
                "executed_count": len(entries),
                "overall_acceptance_passed": all_trials_accepted,
                "cleanup_status": "CLEANUP_SUCCEEDED",
                "output_dir": str(self.output_dir),
                "manifest_path": str(manifest_path),
            }
            if self.mode == "smoke":
                ret["overall_smoke_accepted"] = all_trials_accepted
            return ret

        except Exception as exc:
            # Always execute cleanup explicitly, report cleanup outcome separately, and preserve all captured evidence
            cleanup_errors: List[str] = []
            try:
                self._ensure_standard_dns_restored()
            except Exception as ce_dns:
                cleanup_errors.append(f"dns_restore: {ce_dns}")
            try:
                self._run_helper("restore-baseline")
                self._run_helper("verify-baseline")
            except Exception as ce_base:
                cleanup_errors.append(f"baseline_restore_or_verify: {ce_base}")

            cleanup_status = "CLEANUP_SUCCEEDED" if not cleanup_errors else "CLEANUP_FAILED"
            halt_msg = f"Acquisition halted: {exc}"
            if cleanup_errors:
                halt_msg += f" | CLEANUP_FAILED: {'; '.join(cleanup_errors)}"
            self._write_manifest(
                manifest_path,
                entries,
                status="SMOKE_FAILED" if self.mode == "smoke" else "HALTED",
                execution_status="HALTED",
                overall_acceptance_passed=False,
                halt_reason=halt_msg,
                cleanup_status=cleanup_status,
                cleanup_errors=cleanup_errors,
            )
            self._write_checksums()
            raise AcquisitionCleanupError(halt_msg) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="RACOG v0.3 Operator-Supervised Reproducible Acquisition Runner")
    parser.add_argument("--mode", required=True, choices=["smoke", "pilot", "calibration", "confirmatory", "exploratory"])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--helper-path", type=Path, default=DEFAULT_HELPER_PATH)
    parser.add_argument("--frozen-contract", type=Path, default=None, help="Required for calibration and confirmatory acquisition")
    parser.add_argument("--pilot-dir", type=Path, default=None, help="Pilot raw directory for contract hash authentication")
    parser.add_argument("--seed", type=int, default=20261205)
    parser.add_argument("--experiments", default=None, help="Optional comma-separated confirmatory E1..E8 subset")
    parser.add_argument("--max-trials", type=int, default=None, help="Optional limit (testing/smoke only)")
    parser.add_argument("--dry-run", action="store_true", help="Write schedule and command preview only without invoking sudo")
    args = parser.parse_args()

    exp_list = [e.strip() for e in args.experiments.split(",") if e.strip()] if args.experiments else None
    runner = LiveAcquisitionRunner(
        mode=args.mode,
        output_dir=args.output_dir,
        inventory_path=args.inventory,
        helper_path=args.helper_path,
        frozen_contract_path=args.frozen_contract,
        pilot_dir=args.pilot_dir,
        seed=args.seed,
        experiments=exp_list,
        dry_run=args.dry_run,
    )
    res = runner.run(max_trials=args.max_trials)
    print(json.dumps(res, indent=2))
    if args.mode == "smoke" and not res.get("overall_smoke_accepted"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
