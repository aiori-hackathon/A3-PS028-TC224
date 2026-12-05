"""Shared fail-closed utilities for RACOG v0.3 pilot, acquisition, and prospective validation."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_INVENTORY_PATH = Path(__file__).resolve().parent / "RACOG_LIVE_EXPERIMENT_INVENTORY.json"

ALLOWED_CAPTURE_STATUSES = frozenset({"COMPLETE", "INCOMPLETE", "FAILED"})


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_racog_source_hashes(repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    racog_dir = repo_root / "research" / "racog"
    return {
        p.relative_to(repo_root).as_posix(): compute_sha256(p)
        for p in sorted(racog_dir.rglob("*"))
        if p.is_file() and not p.is_symlink() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
    }


def git_cmd_out(args: Sequence[str], cwd: Path = REPO_ROOT) -> str:
    try:
        res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=10, check=False)
        return res.stdout.strip() if res.returncode == 0 else ""
    except Exception:
        return ""


def atomic_write_text(path: Path, text: str) -> None:
    """Writes text atomically via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def atomic_write_json(path: Path, payload: Any) -> None:
    atomic_write_text(path, json.dumps(payload, indent=2) + "\n")


def validate_safe_output_dir(output_dir: Path, forbidden_paths: Sequence[Optional[Path]]) -> Path:
    """
    Requires a fresh or completely empty `output_dir` with zero ancestor/descendant overlap
    against input directories, inventories, or frozen contracts. Fails before writing any byte.
    """
    out = output_dir.resolve()
    for fpath in forbidden_paths:
        if fpath is None:
            continue
        f_res = Path(fpath).resolve()
        if out == f_res or out.is_relative_to(f_res) or f_res.is_relative_to(out):
            raise ValueError(
                f"Output/input path collision rejected: output_dir={out} overlaps protected path={f_res}"
            )

    if out.is_symlink():
        raise FileExistsError(f"Output directory must not be a symlink: {out}")
    if out.exists():
        if not out.is_dir():
            raise FileExistsError(f"Output path exists and is not a directory: {out}")
        existing = list(out.iterdir())
        if existing:
            raise FileExistsError(
                f"Output directory must be fresh or empty to prevent artifact overwrites ({len(existing)} existing entries in {out})"
            )
    return out


def resolve_confined_path(pool_dir: Path, rel_str: Any, *, label: str) -> Tuple[Optional[Path], Optional[str]]:
    """
    Verifies that `rel_str` is a strictly relative non-symlink path staying inside `pool_dir`.
    Rejects empty paths, absolute paths, `..` traversal, and symlinks anywhere in chain.
    """
    if not isinstance(rel_str, str) or not rel_str.strip():
        return None, f"{label}: missing or non-string relative path"
    p_rel = Path(rel_str)
    if p_rel.is_absolute():
        return None, f"{label}: absolute paths are prohibited ({rel_str!r})"
    if ".." in p_rel.parts:
        return None, f"{label}: parent directory traversal '..' is prohibited ({rel_str!r})"

    pool_res = pool_dir.resolve()
    if pool_dir.is_symlink():
        return None, f"{label}: pool root cannot be a symlink ({pool_dir})"

    cur = pool_res
    for part in p_rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return None, f"{label}: unauthorized symlink component rejected ({cur})"

    target_res = cur.resolve()
    if not target_res.is_relative_to(pool_res):
        return None, f"{label}: path escapes authorized directory ({rel_str!r})"
    return target_res, None


def expand_planned_inventory(inventory: Dict[str, Any]) -> Dict[str, Any]:
    """Expands the authoritative JSON phases into explicit planned cell counts and rules."""
    phases_by_id = {p["phase_id"]: p for p in inventory.get("phases", [])}

    pilot_cells: List[Dict[str, Any]] = []
    for cell in phases_by_id.get("Gate_D_Pilot", {}).get("cells", []):
        if cell["cell_id"] == "PILOT-PROBES":
            for sc in cell["scenarios"]:
                for fam in cell["families"]:
                    pilot_cells.append({
                        "cell_key": f"PILOT_PROBE:{sc}:{fam}",
                        "pilot_kind": "probe",
                        "client": cell["client"],
                        "scenario_id": sc,
                        "family": fam,
                        "planned_count": int(cell["trials_per_cell"]),
                        "per_trial_timeout_s": float(cell["per_trial_timeout_s"]),
                    })
        else:
            var_id = cell["client"]
            for sc in cell["scenarios"]:
                pilot_cells.append({
                    "cell_key": f"PILOT_RVC:{var_id}:{sc}",
                    "pilot_kind": "rvc",
                    "variant_id": var_id,
                    "scenario_id": sc,
                    "planned_count": int(cell["trials_per_cell"]),
                    "per_trial_timeout_s": float(cell["per_trial_timeout_s"]),
                })

    cal_cells: List[Dict[str, Any]] = []
    cal_rules = inventory.get("calibration_acceptance_rules", {})
    for cell in phases_by_id.get("Gate_D_Confirmatory_Calibration", {}).get("cells", []):
        for stratum in cell["strata"]:
            sc, fam = stratum.split(":", 1)
            cid = cell["cell_id"]
            if cid == "CAL-VIABLE":
                cal_cells.append({
                    "cell_key": f"CAL:{sc}:{fam}",
                    "scenario_id": sc,
                    "family": fam,
                    "kind": "VIABLE",
                    "planned_count": int(cell["trials_per_stratum"]),
                    "min_valid_handshakes": int(cell.get("min_valid_per_stratum", cal_rules.get("viable_stratum_min_valid_handshakes", 95))),
                    "expects_viable": True,
                })
            elif cid == "CAL-S1-IPV6-BLACKHOLE":
                cal_cells.append({
                    "cell_key": f"CAL:{sc}:{fam}",
                    "scenario_id": sc,
                    "family": fam,
                    "kind": "BLACKHOLE_NON_VIABLE",
                    "planned_count": int(cell["trials_per_stratum"]),
                    "min_valid_handshakes": 0,
                    "max_valid_handshakes": 0,
                    "min_observed_syn_complete": int(cell.get("min_observed_syn_complete", cal_rules.get("blackhole_s1_ipv6_min_observed_syn_and_complete", 18))),
                    "expects_viable": False,
                })
            elif cid == "CAL-S2-IPV6-RST":
                cal_cells.append({
                    "cell_key": f"CAL:{sc}:{fam}",
                    "scenario_id": sc,
                    "family": fam,
                    "kind": "EXPLICIT_RST_FAILURE",
                    "planned_count": int(cell["trials_per_stratum"]),
                    "min_valid_handshakes": 0,
                    "max_valid_handshakes": 0,
                    "min_validated_rst": int(cell.get("min_validated_rst", cal_rules.get("rst_s2_ipv6_min_validated_rst", 95))),
                    "expects_viable": False,
                })

    conf_cells: List[Dict[str, Any]] = []
    for cell in phases_by_id.get("Gate_E_Confirmatory_RVC", {}).get("cells", []):
        eid = cell["cell_id"]
        n = int(cell["trials_per_cell"])
        if eid in ("E1", "E2", "E3", "E4", "E6"):
            for sc in cell["scenarios"]:
                for var in cell["variants"]:
                    conf_cells.append({
                        "cell_key": f"{eid}:{var}:{sc}",
                        "experiment_id": eid,
                        "variant_id": var,
                        "scenario_id": sc,
                        "planned_count": n,
                    })
        elif eid == "E5":
            for rule in cell["dns_service_rules"]:
                for var in cell["variants"]:
                    conf_cells.append({
                        "cell_key": f"E5:{var}:S0:{rule}",
                        "experiment_id": "E5",
                        "variant_id": var,
                        "scenario_id": "S0",
                        "dns_rule": rule,
                        "planned_count": n,
                    })
            svcb = cell["svcb_control_check"]
            conf_cells.append({
                "cell_key": f"E5:{svcb['variant']}:S0:{svcb['rule']}:SVCB_CONTROL",
                "experiment_id": "E5",
                "variant_id": svcb["variant"],
                "scenario_id": "S0",
                "dns_rule": svcb["rule"],
                "is_svcb_control": True,
                "planned_count": int(svcb["trials"]),
            })
        elif eid == "E7":
            for dms in cell["common_mode_dns_delays_ms"]:
                conf_cells.append({
                    "cell_key": f"E7:RVC-BASE:S0:delay_{dms}ms",
                    "experiment_id": "E7",
                    "variant_id": "RVC-BASE",
                    "scenario_id": "S0",
                    "common_mode_delay_ms": int(dms),
                    "planned_count": n,
                })
        elif eid == "E8":
            for dms in cell["aaaa_delays_near_50ms"]:
                conf_cells.append({
                    "cell_key": f"E8:RVC-BASE:S0:aaaa_{dms}ms",
                    "experiment_id": "E8",
                    "variant_id": "RVC-BASE",
                    "scenario_id": "S0",
                    "aaaa_delay_ms": int(dms),
                    "planned_count": n,
                })

    return {
        "pilot_cells": pilot_cells,
        "calibration_cells": cal_cells,
        "confirmatory_cells": conf_cells,
        "planned_totals": {
            "pilot": sum(c["planned_count"] for c in pilot_cells),
            "calibration": sum(c["planned_count"] for c in cal_cells),
            "confirmatory_E1_to_E8": sum(c["planned_count"] for c in conf_cells),
        },
    }


def authenticate_pool_manifest(
    pool_dir: Path,
    pool_name: str,
    *,
    seen_global_ids: Dict[str, str],
    seen_global_shas: Dict[str, str],
    synthetic_fixture_mode: bool = False,
    expected_git_commit: Optional[str] = None,
    expected_protocol_id: Optional[str] = "RACOG-V0.3",
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """
    Strictly authenticates manifest schema, provenance, path confinement, unique identities,
    unique capture hashes, mandatory RVC/responder hashes, and drop metadata BEFORE dissection.
    """
    errors: List[str] = []
    if not pool_dir.is_dir():
        return None, [f"{pool_name}: directory missing ({pool_dir})"]
    if pool_dir.is_symlink():
        return None, [f"{pool_name}: pool directory symlink prohibited ({pool_dir})"]

    mpath, perr = resolve_confined_path(pool_dir, "manifest.json", label=f"{pool_name}.manifest")
    if perr or mpath is None or not mpath.is_file():
        return None, [perr or f"{pool_name}: manifest.json missing in {pool_dir}"]

    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, [f"{pool_name}: invalid JSON manifest ({exc})"]

    if not isinstance(data, dict):
        return None, [f"{pool_name}: manifest root must be a JSON object"]

    req_meta = ("schema_version", "pool_id", "execution_id", "git_commit", "protocol_id", "entries")
    for rk in req_meta:
        if rk not in data or data[rk] in (None, ""):
            errors.append(f"{pool_name}: missing mandatory manifest header '{rk}'")

    if expected_git_commit and data.get("git_commit") not in (None, expected_git_commit):
        errors.append(
            f"{pool_name}: manifest git_commit mismatch ({data.get('git_commit')} != {expected_git_commit})"
        )
    if expected_protocol_id and data.get("protocol_id") not in (None, expected_protocol_id):
        errors.append(
            f"{pool_name}: manifest protocol_id mismatch ({data.get('protocol_id')} != {expected_protocol_id})"
        )

    if not synthetic_fixture_mode and data.get("is_synthetic_software_verification"):
        errors.append(f"{pool_name}: synthetic fixture rejected in empirical mode")

    entries = data.get("entries")
    if not isinstance(entries, list):
        errors.append(f"{pool_name}: manifest 'entries' must be a list")
        return data, errors

    local_ids: set[str] = set()
    local_slots: set[Tuple[Any, ...]] = set()

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"{pool_name}[{idx}]: entry must be JSON object")
            continue

        eid = entry.get("trial_id") or entry.get("probe_id")
        if not isinstance(eid, str) or not eid.strip():
            errors.append(f"{pool_name}[{idx}]: missing trial_id/probe_id")
            continue

        if eid in local_ids:
            errors.append(f"{pool_name}:{eid}: duplicate ID within pool")
        elif eid in seen_global_ids:
            errors.append(f"{pool_name}:{eid}: duplicate ID across pools (also in {seen_global_ids[eid]})")
        local_ids.add(eid)
        seen_global_ids[eid] = pool_name

        # Unique slot verification
        rep_idx = entry.get("repetition_index")
        if type(rep_idx) is not int or rep_idx < 0:
            errors.append(f"{pool_name}:{eid}: missing or invalid non-bool int repetition_index ({rep_idx!r})")
        else:
            slot_key = (
                pool_name,
                entry.get("pilot_kind"),
                entry.get("experiment_id"),
                entry.get("scenario_id"),
                entry.get("variant_id"),
                entry.get("family"),
                entry.get("dns_rule"),
                entry.get("common_mode_delay_ms"),
                entry.get("aaaa_delay_ms"),
                bool(entry.get("is_svcb_control", False)),
                rep_idx,
            )
            if slot_key in local_slots:
                errors.append(f"{pool_name}:{eid}: duplicate repetition slot {slot_key}")
            local_slots.add(slot_key)

        if not entry.get("scenario_id"):
            errors.append(f"{pool_name}:{eid}: missing scenario_id")

        # Mandatory capture integrity fields
        cap_stat = entry.get("capture_status")
        if cap_stat not in ALLOWED_CAPTURE_STATUSES:
            errors.append(f"{pool_name}:{eid}: invalid/missing capture_status {cap_stat!r}")
        pdrop = entry.get("packets_dropped_by_kernel")
        if type(pdrop) is not int or pdrop < 0:
            errors.append(f"{pool_name}:{eid}: missing/invalid packets_dropped_by_kernel {pdrop!r}")

        # Provenance fields so hashes alone cannot substitute for genuine execution provenance
        if not entry.get("executed_by") or not entry.get("capture_interface"):
            errors.append(f"{pool_name}:{eid}: missing acquisition provenance (executed_by/capture_interface)")

        # PCAP path confinement & mandatory unique hash
        pcap_rel = entry.get("pcap_path")
        exp_sha = entry.get("pcap_sha256")
        if not isinstance(exp_sha, str) or len(exp_sha) != 64:
            errors.append(f"{pool_name}:{eid}: missing or malformed pcap_sha256")
        pcap_abs, perr = resolve_confined_path(pool_dir, pcap_rel, label=f"{pool_name}:{eid}.pcap_path")
        if perr:
            errors.append(perr)
        elif pcap_abs is not None:
            if not pcap_abs.is_file():
                errors.append(f"{pool_name}:{eid}: missing PCAP file {pcap_rel}")
            elif isinstance(exp_sha, str) and len(exp_sha) == 64:
                actual_sha = compute_sha256(pcap_abs)
                if actual_sha != exp_sha:
                    errors.append(f"{pool_name}:{eid}: PCAP SHA-256 mismatch ({actual_sha} != {exp_sha})")
                if actual_sha in seen_global_shas:
                    errors.append(f"{pool_name}:{eid}: duplicate capture SHA-256 ({actual_sha[:12]} already in {seen_global_shas[actual_sha]})")
                seen_global_shas[actual_sha] = f"{pool_name}:{eid}"

        # Mandatory RVC telemetry & hash for RVC trials
        is_rvc = (pool_name == "confirmatory") or (pool_name == "pilot" and entry.get("pilot_kind") == "rvc")
        if is_rvc:
            rvc_rel = entry.get("rvc_json_path")
            rvc_sha = entry.get("rvc_sha256")
            if not isinstance(rvc_sha, str) or len(rvc_sha) != 64:
                errors.append(f"{pool_name}:{eid}: missing mandatory rvc_sha256")
            rvc_abs, rerr = resolve_confined_path(pool_dir, rvc_rel, label=f"{pool_name}:{eid}.rvc_json_path")
            if rerr:
                errors.append(rerr)
            elif rvc_abs is not None:
                if not rvc_abs.is_file():
                    errors.append(f"{pool_name}:{eid}: missing RVC telemetry file {rvc_rel}")
                elif isinstance(rvc_sha, str) and len(rvc_sha) == 64:
                    if compute_sha256(rvc_abs) != rvc_sha:
                        errors.append(f"{pool_name}:{eid}: rvc.json SHA-256 mismatch")

        # Mandatory responder log & hash for E5 and E7
        if pool_name == "confirmatory" and entry.get("experiment_id") in ("E5", "E7"):
            rlog_rel = entry.get("responder_log_path")
            rlog_sha = entry.get("responder_log_sha256")
            if not isinstance(rlog_sha, str) or len(rlog_sha) != 64:
                errors.append(f"{pool_name}:{eid}: missing mandatory responder_log_sha256 for {entry.get('experiment_id')}")
            rlog_abs, rl_err = resolve_confined_path(pool_dir, rlog_rel, label=f"{pool_name}:{eid}.responder_log_path")
            if rl_err:
                errors.append(rl_err)
            elif rlog_abs is not None:
                if not rlog_abs.is_file():
                    errors.append(f"{pool_name}:{eid}: missing responder log {rlog_rel}")
                elif isinstance(rlog_sha, str) and len(rlog_sha) == 64:
                    if compute_sha256(rlog_abs) != rlog_sha:
                        errors.append(f"{pool_name}:{eid}: responder_log SHA-256 mismatch")

    return data, errors


def extract_forced_family_probe(
    entry: Dict[str, Any],
    pool_dir: Path,
    tcp_extractor_fn: Callable[..., Any],
) -> Dict[str, Any]:
    """Extracts wire H = C - S0, explicit RST duration, and observed SYN / capture-complete flags."""
    pid = str(entry.get("probe_id") or entry.get("trial_id"))
    cond = str(entry["scenario_id"])
    fam = str(entry["family"])
    hostname = str(entry.get("hostname", "probe.he.test"))
    pcap_path = (pool_dir / entry["pcap_path"]).resolve()

    cap_ok = (entry.get("capture_status") == "COMPLETE") and (entry.get("packets_dropped_by_kernel") == 0)
    if not cap_ok or entry.get("capture_incomplete"):
        return {
            "probe_id": pid,
            "condition_id": cond,
            "family": fam,
            "status": "CAPTURE_INCOMPLETE",
            "capture_complete": False,
            "syn_observed": False,
            "handshake_ms": None,
            "failure_duration_ms": None,
            "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
            "reason": "Capture incomplete or non-zero packet drops",
        }

    tcp_sum = tcp_extractor_fn(pcap_path, hostname)
    syn_t = tcp_sum.first_syn_ipv6_s if fam == "IPv6" else tcp_sum.first_syn_ipv4_s
    syn_observed = syn_t is not None

    matching_completed = [
        st for st in tcp_sum.streams.values()
        if st.family == fam and st.is_target_service and st.handshake_completed and st.syn_time_s is not None and st.final_ack_time_s is not None
    ]
    if matching_completed:
        st = min(matching_completed, key=lambda x: x.syn_time_s)
        h_ms = (st.final_ack_time_s - st.syn_time_s) * 1000.0
        if h_ms >= 0.0 and math.isfinite(h_ms):
            return {
                "probe_id": pid,
                "condition_id": cond,
                "family": fam,
                "status": "VALID_HANDSHAKE",
                "capture_complete": True,
                "syn_observed": True,
                "handshake_ms": round(h_ms, 4),
                "failure_duration_ms": None,
                "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
                "reason": "Wire SYN->final_ACK extracted",
            }

    rst_t = tcp_sum.first_server_rst_ipv6_s if fam == "IPv6" else tcp_sum.first_server_rst_ipv4_s
    if syn_t is not None and rst_t is not None and rst_t >= syn_t:
        f_ms = (rst_t - syn_t) * 1000.0
        return {
            "probe_id": pid,
            "condition_id": cond,
            "family": fam,
            "status": "EXPLICIT_FAILURE_RST",
            "capture_complete": True,
            "syn_observed": True,
            "handshake_ms": None,
            "failure_duration_ms": round(f_ms, 4),
            "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
            "reason": "Validated SYN->server_RST failure duration extracted",
        }

    return {
        "probe_id": pid,
        "condition_id": cond,
        "family": fam,
        "status": "TIMEOUT_OR_NO_HANDSHAKE" if syn_observed else "NO_SYN_OBSERVED",
        "capture_complete": True,
        "syn_observed": syn_observed,
        "handshake_ms": None,
        "failure_duration_ms": None,
        "curl_time_connect_ms": entry.get("curl_time_connect_ms"),
        "reason": "No completed 3-way handshake observed on target family",
    }
