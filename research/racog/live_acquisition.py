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
import json
import os
from pathlib import Path
import random
import re
import shlex
import signal
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple

from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    REPO_ROOT,
    atomic_write_json,
    atomic_write_text,
    compute_sha256,
    expand_planned_inventory,
    git_cmd_out,
    validate_safe_output_dir,
)

DEFAULT_HELPER_PATH = Path("/usr/local/libexec/ps028/privileged_helper.py")
DEFAULT_PYTHON_PATH = Path("/usr/bin/python3")
DEFAULT_CURL_PATH = Path("/usr/bin/curl")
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


def _default_spawner(cmd: Sequence[str]) -> BackgroundProcessHandle:
    return subprocess.Popen(
        list(cmd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def build_e5_e7_responder_config(item: Dict[str, Any]) -> Dict[str, Any]:
    """Builds a bounded authoritative he.test. config JSON for E5 or E7 trials."""
    exp = item.get("experiment_id")
    if exp == "E5":
        rule = str(item.get("dns_rule", ""))
        https_rule: Dict[str, Any] = {"action": "nodata", "delay_ms": 0}
        svcb_rule: Dict[str, Any] = {"action": "nodata", "delay_ms": 0}
        if rule == "https_0ms_nodata":
            https_rule = {"action": "nodata", "delay_ms": 0}
        elif rule == "https_25ms_nodata":
            https_rule = {"action": "nodata", "delay_ms": 25}
        elif rule == "https_50ms_nodata":
            https_rule = {"action": "nodata", "delay_ms": 50}
        elif rule == "https_100ms_nodata":
            https_rule = {"action": "nodata", "delay_ms": 100}
        elif rule == "https_drop_controlled":
            https_rule = {"action": "drop", "delay_ms": 0}
        elif rule == "svcb_0ms_nodata":
            svcb_rule = {"action": "nodata", "delay_ms": 0}
        else:
            raise ValueError(f"Unsupported E5 dns_rule: {rule!r}")
        rules = {
            "A": {"action": "positive", "delay_ms": 0},
            "AAAA": {"action": "positive", "delay_ms": 0},
            "HTTPS": https_rule,
            "SVCB": svcb_rule,
        }
    elif exp == "E7":
        dms = int(item.get("common_mode_delay_ms", 0))
        rules = {
            "A": {"action": "positive", "delay_ms": dms},
            "AAAA": {"action": "positive", "delay_ms": dms},
            "HTTPS": {"action": "nodata", "delay_ms": dms},
            "SVCB": {"action": "nodata", "delay_ms": dms},
        }
    else:
        raise ValueError(f"Responder config requested for non-E5/E7 trial: {exp!r}")

    return {
        "zone": "he.test.",
        "default_ttl": 60,
        "rules": rules,
        "behavior": {
            "unknown_domain_rcode": "NXDOMAIN",
            "unsupported_type_rcode": "NOERROR",
        },
    }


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
    else:
        raise ValueError(f"Unsupported acquisition mode: {mode!r}")

    return items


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
        dry_run: bool = False,
        runner: CommandRunner = _default_runner,
        spawner: ProcessSpawner = _default_spawner,
        sleep_fn: Callable[[float], None] = time.sleep,
        execution_id: Optional[str] = None,
    ) -> None:
        self.mode = mode
        self.inventory_path = inventory_path.resolve()
        self.helper_path = helper_path
        self.repo_root = repo_root.resolve()
        self.seed = int(seed)
        self.experiments = list(experiments) if experiments else None
        self.uid = os.getuid() if uid is None else int(uid)
        self.gid = os.getgid() if gid is None else int(gid)
        self.dry_run = bool(dry_run)
        self.runner = runner
        self.spawner = spawner
        self.sleep_fn = sleep_fn
        self.output_dir = validate_safe_output_dir(output_dir, [self.inventory_path, self.repo_root]) if output_dir.resolve() != self.repo_root else output_dir.resolve()
        if self.output_dir == self.repo_root:
            raise ValueError(f"Output directory cannot equal repository root: {self.output_dir}")
        self.execution_id = execution_id or f"ACQ-{mode.upper()}-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        self.git_commit = git_cmd_out(["rev-parse", "HEAD"], cwd=self.repo_root) or "UNKNOWN"
        self.inventory = json.loads(self.inventory_path.read_text(encoding="utf-8"))

        self._active_scenario: Optional[str] = None
        self._active_aaaa_delay: Optional[int] = None
        self._standard_dns_paused: bool = False

    def _helper_cmd(self, action: str, *args: str) -> List[str]:
        return ["sudo", "-n", str(DEFAULT_PYTHON_PATH), "-I", str(self.helper_path), action, *args]

    def _run_helper(self, action: str, *args: str, timeout_s: float = 15.0) -> Dict[str, Any]:
        res = self.runner(self._helper_cmd(action, *args), timeout_s)
        if res.returncode != 0:
            raise AcquisitionCleanupError(
                f"Helper action '{action}' failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            )
        txt = res.stdout.strip()
        if not txt:
            return {"status": "OK"}
        try:
            return json.loads(txt.splitlines()[-1])
        except json.JSONDecodeError:
            return {"status": "OK", "raw_stdout": txt}

    def _ensure_standard_dns_restored(self) -> None:
        if not self._standard_dns_paused:
            return
        self._run_helper("start-dns")
        st = self._run_helper("status-dns")
        if str(st.get("status", "OK")).upper() not in ("OK", "RUNNING", "ACTIVE"):
            raise AcquisitionCleanupError(f"Standard DNS status check failed after restart: {st}")
        self._standard_dns_paused = False

    def _prepare_network_state(self, item: Dict[str, Any]) -> None:
        sc = str(item["scenario_id"])
        req_aaaa = item.get("aaaa_delay_ms")
        needs_responder = item.get("experiment_id") in ("E5", "E7")

        if not needs_responder and self._standard_dns_paused:
            self._ensure_standard_dns_restored()

        if self._active_scenario != sc or self._active_aaaa_delay != req_aaaa:
            self._run_helper("restore-baseline")
            if sc != "S0":
                self._run_helper("apply-scenario", "--scenario", sc)
            if req_aaaa is not None:
                self._run_helper("apply-dns", "--a-delay", "0", "--aaaa-delay", str(int(req_aaaa)))
            self._run_helper("verify-baseline")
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

    def _write_manifest(self, manifest_path: Path, entries: List[Dict[str, Any]], *, status: str, halt_reason: Optional[str] = None) -> None:
        payload: Dict[str, Any] = {
            "schema_version": str(self.inventory.get("schema_version", "0.3.2")),
            "pool_id": self.mode,
            "execution_id": self.execution_id,
            "git_commit": self.git_commit,
            "protocol_id": "RACOG-V0.3",
            "seed": self.seed,
            "status": status,
            "entries_count": len(entries),
            "entries": entries,
        }
        if halt_reason:
            payload["halt_reason"] = halt_reason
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
            # Mandatory initial clean baseline check before any acquisition
            self._run_helper("restore-baseline")
            self._run_helper("verify-baseline")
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
                resp_proc: Optional[BackgroundProcessHandle] = None

                if needs_responder:
                    assert rlog_abs is not None
                    if not self._standard_dns_paused:
                        self._run_helper("stop-dns")
                        self._standard_dns_paused = True
                    cfg = build_e5_e7_responder_config(item)
                    cfg_abs = self.output_dir / "configs" / f"{tid}_dns.json"
                    atomic_write_json(cfg_abs, cfg)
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
                        str(self.output_dir / "logs" / f"{tid}.responder.log"),
                        "--event-log-jsonl",
                        str(rlog_abs),
                    ]
                    resp_proc = self.spawner(resp_cmd)
                    self.sleep_fn(0.15)
                    if resp_proc.poll() is not None:
                        raise AcquisitionCleanupError(
                            f"Experimental DNS responder terminated prematurely for {tid} (rc={resp_proc.poll()})"
                        )

                cap_pid: Optional[int] = None
                client_rc = -1
                client_stdout = ""
                client_stderr = ""
                capture_status = "FAILED"
                kernel_drops: Optional[int] = None

                try:
                    start_info = self._run_helper(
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
                        str(self.uid),
                        "--owner-group",
                        str(self.gid),
                    )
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
                        try:
                            stop_info = self._run_helper(
                                "stop-capture",
                                "--pid",
                                str(cap_pid),
                                "--pcap",
                                str(pcap_abs),
                                "--owner-user",
                                str(self.uid),
                                "--owner-group",
                                str(self.gid),
                            )
                            kernel_drops = stop_info.get("packets_dropped_by_kernel")
                            if kernel_drops is None:
                                kernel_drops = _parse_tcpdump_kernel_drops(tcpdump_log_abs)
                            if kernel_drops is None:
                                capture_status = "INCOMPLETE"
                                kernel_drops = 0
                            elif int(kernel_drops) == 0 and stop_info.get("pcap_valid", True):
                                capture_status = "COMPLETE"
                            else:
                                capture_status = "INCOMPLETE"
                        except Exception:
                            capture_status = "FAILED"
                            if kernel_drops is None:
                                kernel_drops = 0
                    if kernel_drops is None:
                        kernel_drops = 0

                    if resp_proc is not None:
                        try:
                            if resp_proc.poll() is None:
                                resp_proc.send_signal(signal.SIGTERM)
                                resp_proc.wait(timeout=3.0)
                        except Exception:
                            resp_proc.kill()
                            resp_proc.wait(timeout=2.0)

                entry: Dict[str, Any] = {
                    "trial_id": tid,
                    "probe_id": tid,
                    "pool_id": self.mode,
                    "repetition_index": int(item["repetition_index"]),
                    "schedule_index": int(item["schedule_index"]),
                    "scenario_id": item["scenario_id"],
                    "hostname": item["hostname"],
                    "capture_status": capture_status,
                    "packets_dropped_by_kernel": int(kernel_drops),
                    "executed_by": f"setpriv_uid_{self.uid}_gid_{self.gid}",
                    "capture_interface": CAPTURE_IFACE,
                    "client_exit_code": int(client_rc),
                    "pcap_path": pcap_rel,
                    "pcap_sha256": compute_sha256(pcap_abs) if pcap_abs.is_file() else ("0" * 64),
                }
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

                if item["client_kind"] == "curl" and client_rc == 0:
                    parts = client_stdout.strip().split()
                    if len(parts) >= 3:
                        try:
                            entry["curl_http_code"] = int(parts[0])
                            entry["curl_remote_ip"] = parts[1]
                            entry["curl_time_connect_ms"] = round(float(parts[2]) * 1000.0, 4)
                        except ValueError:
                            pass

                if rvc_rel is not None and rvc_abs is not None:
                    entry["rvc_json_path"] = rvc_rel
                    entry["rvc_sha256"] = compute_sha256(rvc_abs) if rvc_abs.is_file() else ("0" * 64)

                if rlog_rel is not None and rlog_abs is not None:
                    entry["responder_log_path"] = rlog_rel
                    entry["responder_log_sha256"] = compute_sha256(rlog_abs) if rlog_abs.is_file() else ("0" * 64)

                if client_stderr.strip():
                    atomic_write_text(self.output_dir / "logs" / f"{tid}.client.stderr.log", client_stderr)

                entries.append(entry)
                self._write_manifest(manifest_path, entries, status="IN_PROGRESS")

            # Clean end-of-run restoration (must succeed; otherwise raise halt error)
            self._ensure_standard_dns_restored()
            self._run_helper("restore-baseline")
            self._run_helper("verify-baseline")
            self._write_manifest(manifest_path, entries, status="COMPLETED")
            self._write_checksums()
            return {
                "status": "COMPLETED",
                "mode": self.mode,
                "executed_count": len(entries),
                "output_dir": str(self.output_dir),
                "manifest_path": str(manifest_path),
            }

        except Exception as exc:
            # Always preserve captured attempts cleanly before propagating cleanup/acquisition error
            halt_msg = f"Acquisition halted: {exc}"
            self._write_manifest(manifest_path, entries, status="HALTED", halt_reason=halt_msg)
            self._write_checksums()
            try:
                self._ensure_standard_dns_restored()
            except Exception:
                pass
            try:
                self._run_helper("restore-baseline")
            except Exception:
                pass
            raise AcquisitionCleanupError(halt_msg) from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="RACOG v0.3 Operator-Supervised Reproducible Acquisition Runner")
    parser.add_argument("--mode", required=True, choices=["pilot", "calibration", "confirmatory", "exploratory"])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--helper-path", type=Path, default=DEFAULT_HELPER_PATH)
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
        seed=args.seed,
        experiments=exp_list,
        dry_run=args.dry_run,
    )
    res = runner.run(max_trials=args.max_trials)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
