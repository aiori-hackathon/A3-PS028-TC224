#!/usr/bin/env python3
"""
PS-028 Capture Lifecycle Instrumentation & Runtime Provenance (N3.1-A)
Schema: ps028-capture-telemetry-v2.0

Provides:
1. Bracketed monotonic + UTC wall-clock anchors and clock-discontinuity detection.
2. Truthful tcpdump drop-counter parsing (null for missing/malformed, never zero-coerced).
3. Runtime executable identity, version querying, wrapper-vs-binary distinction, and cached SHA-256.
4. Versioned capture lifecycle telemetry builder (ps028-capture-telemetry-v2.0) preserving
   exact-cutoff uncertainty and multi-dimensional capture quality.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple, Union


CAPTURE_TELEMETRY_SCHEMA_VERSION = "ps028-capture-telemetry-v2.0"

# Cache keyed by (resolved_path_str, st_size, st_mtime_ns, st_ino) -> sha256_hex
_FILE_HASH_CACHE: Dict[Tuple[str, int, int, int], str] = {}


def _clock_resolution_ns(clock_name: str) -> Optional[int]:
    """Return clock resolution in integer nanoseconds, or None if unavailable."""
    try:
        info = time.get_clock_info(clock_name)
        if info and info.resolution > 0:
            return max(1, int(round(info.resolution * 1_000_000_000)))
    except Exception:
        pass
    return None


def sample_clock_anchor() -> Dict[str, Any]:
    """
    Capture a bracketed (monotonic_before_ns, utc_epoch_ns, monotonic_after_ns) anchor.
    Preserves bracket width and clock resolution metadata without claiming nanosecond accuracy.
    """
    mono_before = time.monotonic_ns()
    utc_ns = time.time_ns()
    mono_after = time.monotonic_ns()
    bracket_width = max(0, mono_after - mono_before)
    return {
        "monotonic_clock_id": "CLOCK_MONOTONIC",
        "wall_clock_id": "CLOCK_REALTIME",
        "monotonic_resolution_ns": _clock_resolution_ns("monotonic"),
        "wall_clock_resolution_ns": _clock_resolution_ns("time"),
        "monotonic_before_ns": mono_before,
        "utc_epoch_ns": utc_ns,
        "monotonic_after_ns": mono_after,
        "monotonic_midpoint_ns": (mono_before + mono_after) // 2,
        "bracket_width_ns": bracket_width,
        "precision_note": "NANOSECOND_REPRESENTATION_NOT_NANOSECOND_ACCURACY",
    }


def evaluate_clock_correlation(
    start_anchor: Optional[Dict[str, Any]],
    end_anchor: Optional[Dict[str, Any]],
    discontinuity_threshold_ns: int = 50_000_000,
) -> Dict[str, Any]:
    """
    Compare monotonic vs. UTC elapsed intervals between two bracketed anchors
    to detect wall-clock steps or discontinuities.
    """
    if not start_anchor or not end_anchor:
        return {
            "status": "UNAVAILABLE",
            "monotonic_elapsed_ns": None,
            "utc_elapsed_ns": None,
            "clock_offset_delta_ns": None,
            "combined_bracket_uncertainty_ns": None,
            "wall_clock_discontinuity_detected": None,
            "reason": "MISSING_CLOCK_ANCHORS",
        }

    try:
        m_start = int(start_anchor["monotonic_midpoint_ns"])
        m_end = int(end_anchor["monotonic_midpoint_ns"])
        u_start = int(start_anchor["utc_epoch_ns"])
        u_end = int(end_anchor["utc_epoch_ns"])
        w_start = int(start_anchor.get("bracket_width_ns", 0))
        w_end = int(end_anchor.get("bracket_width_ns", 0))
    except (KeyError, TypeError, ValueError):
        return {
            "status": "INVALID_ANCHORS",
            "monotonic_elapsed_ns": None,
            "utc_elapsed_ns": None,
            "clock_offset_delta_ns": None,
            "combined_bracket_uncertainty_ns": None,
            "wall_clock_discontinuity_detected": None,
            "reason": "MALFORMED_CLOCK_ANCHORS",
        }

    mono_elapsed = m_end - m_start
    utc_elapsed = u_end - u_start
    delta = utc_elapsed - mono_elapsed
    uncertainty = (max(0, w_start) + max(0, w_end)) // 2
    effective_thresh = max(discontinuity_threshold_ns, uncertainty * 4)

    discontinuity = (
        mono_elapsed < 0
        or utc_elapsed < 0
        or abs(delta) > effective_thresh
    )

    if discontinuity:
        status = "DISCONTINUITY_DETECTED"
        reason = (
            f"UTC vs monotonic elapsed mismatch ({delta} ns) or negative elapsed "
            f"(mono={mono_elapsed} ns, utc={utc_elapsed} ns)"
        )
    else:
        status = "CORRELATED_WITHIN_TOLERANCE"
        reason = None

    return {
        "status": status,
        "monotonic_elapsed_ns": mono_elapsed,
        "utc_elapsed_ns": utc_elapsed,
        "clock_offset_delta_ns": delta,
        "combined_bracket_uncertainty_ns": uncertainty,
        "wall_clock_discontinuity_detected": discontinuity,
        "reason": reason,
    }


def inspect_capture_timestamp_support(
    tcpdump_path: Optional[str] = None,
    interface: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect configured and supported capture timestamp sources.
    Never fabricates verification if unprivileged or if query fails.
    """
    result: Dict[str, Any] = {
        "configured_timestamp_source": "default_libpcap",
        "configured_precision": "microsecond_default",
        "supported_timestamp_types": None,
        "clock_domain_verified": False,
        "namespace_clock_note": (
            "Shared Linux kernel clock across namespaces does not establish "
            "nanosecond packet-to-harness synchronization."
        ),
        "verification_status": "UNKNOWN_UNVERIFIED",
    }

    exe = tcpdump_path or shutil.which("tcpdump")
    if not exe:
        result["verification_status"] = "UNKNOWN_TCPDUMP_NOT_FOUND"
        return result

    if interface:
        try:
            proc = subprocess.run(
                [exe, "-J", "-i", interface],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if proc.returncode == 0 and combined.strip():
                types = [
                    line.strip().split()[0]
                    for line in combined.splitlines()
                    if line.strip() and not line.lower().startswith("time stamp types")
                ]
                if types:
                    result["supported_timestamp_types"] = types
                    result["clock_domain_verified"] = False
                    result["verification_status"] = "CAPABILITY_LISTED_ACTUAL_SELECTED_CLOCK_UNVERIFIED"
                    return result
            result["verification_status"] = "UNKNOWN_UNPRIVILEGED_OR_INTERFACE_UNAVAILABLE"
        except Exception as exc:
            result["verification_status"] = f"UNKNOWN_QUERY_ERROR ({exc})"
    else:
        result["verification_status"] = "UNKNOWN_NO_INTERFACE_QUERIED"

    return result


def parse_tcpdump_drop_statistics_v2(log_source: Union[str, Path, None]) -> Dict[str, Any]:
    """
    Truthful tcpdump stderr summary parser for N3.1-A (v2.0).

    Distinguishes:
      - EXPLICIT_ZERO
      - EXPLICIT_NONZERO
      - MISSING_STATISTIC
      - UNSUPPORTED_STATISTIC
      - MALFORMED_STATISTIC
      - RECORDER_OUTPUT_UNAVAILABLE

    Missing or malformed statistics remain None (null) and are NEVER coerced to 0.
    """
    if log_source is None:
        text = None
        origin = None
    elif isinstance(log_source, Path):
        origin = str(log_source)
        try:
            text = log_source.read_text(encoding="utf-8", errors="replace") if log_source.is_file() else None
        except OSError:
            text = None
    elif isinstance(log_source, str) and "\n" not in log_source and len(log_source) < 512 and os.path.exists(log_source):
        origin = log_source
        try:
            text = Path(log_source).read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = None
    else:
        origin = "inline_log_text"
        text = str(log_source)

    fields = (
        ("packets_captured", r"(\S+)\s+packets?\s+captured\b"),
        ("packets_received_by_filter", r"(\S+)\s+packets?\s+received\s+by\s+filter\b"),
        ("packets_dropped_by_kernel", r"(\S+)\s+packets?\s+dropped\s+by\s+kernel\b"),
        ("packets_dropped_by_interface", r"(\S+)\s+packets?\s+dropped\s+by\s+interface\b"),
    )

    if text is None or not text.strip():
        return {
            "schema_version": CAPTURE_TELEMETRY_SCHEMA_VERSION,
            "log_available": False,
            "origin": origin,
            "packets_captured": None,
            "packets_received_by_filter": None,
            "packets_dropped_by_kernel": None,
            "packets_dropped_by_interface": None,
            "total_packets_dropped": None,
            "counter_status": {k: "RECORDER_OUTPUT_UNAVAILABLE" for k, _ in fields},
            "reported_capture_loss": None,
            "loss_accounting_complete": False,
            "capture_loss_message": None,
            "notes": ["RECORDER_OUTPUT_UNAVAILABLE"],
        }

    values: Dict[str, Optional[int]] = {}
    statuses: Dict[str, str] = {}
    malformed_any = False

    for key, pattern in fields:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if not matches:
            if key == "packets_dropped_by_interface" and re.search(
                r"interface\s+drop\s+(?:not\s+supported|unsupported)", text, re.IGNORECASE
            ):
                values[key] = None
                statuses[key] = "UNSUPPORTED_STATISTIC"
            else:
                values[key] = None
                statuses[key] = "MISSING_STATISTIC"
            continue

        if len(matches) > 1:
            # Duplicate conflicting summary lines -> malformed
            unique_vals = set(matches)
            if len(unique_vals) > 1:
                values[key] = None
                statuses[key] = "MALFORMED_STATISTIC"
                malformed_any = True
                continue

        token = matches[0]
        if not re.fullmatch(r"[0-9]+", token):
            values[key] = None
            statuses[key] = "MALFORMED_STATISTIC"
            malformed_any = True
            continue

        val = int(token)
        values[key] = val
        statuses[key] = "EXPLICIT_ZERO" if val == 0 else "EXPLICIT_NONZERO"

    cap = values["packets_captured"]
    rec = values["packets_received_by_filter"]
    drp_k = values["packets_dropped_by_kernel"]
    drp_i = values["packets_dropped_by_interface"]

    known_drops = [v for v in (drp_k, drp_i) if v is not None]
    total_dropped: Optional[int] = sum(known_drops) if known_drops else None
    discrepancy_drop = (rec - cap) if (rec is not None and cap is not None and cap < rec) else 0
    if discrepancy_drop > 0:
        total_dropped = max(total_dropped or 0, discrepancy_drop)

    loss_accounting_complete = all(v is not None for v in (cap, rec, drp_k, drp_i)) and not malformed_any

    notes: List[str] = []
    if drp_k == 0:
        notes.append("ZERO_KERNEL_DROPS_DOES_NOT_ESTABLISH_COMPLETE_END_TO_END_CAPTURE")
    if statuses["packets_dropped_by_interface"] == "MISSING_STATISTIC":
        notes.append("OMITTED_INTERFACE_DROP_COUNTER_DOES_NOT_IMPLY_LACK_OF_SUPPORT")

    reported_capture_loss: Optional[bool]
    loss_msg: Optional[str] = None
    if (drp_k is not None and drp_k > 0) or (drp_i is not None and drp_i > 0) or discrepancy_drop > 0:
        reported_capture_loss = True
        loss_msg = (
            f"Capture loss detected: {total_dropped} packet(s) lost "
            f"(kernel={drp_k}, interface={drp_i}, captured={cap}, received_by_filter={rec})"
        )
    elif malformed_any or drp_k is None or cap is None or rec is None:
        reported_capture_loss = None
        notes.append("CAPTURE_LOSS_INDETERMINATE_DUE_TO_MISSING_OR_MALFORMED_STATS")
    else:
        reported_capture_loss = False

    return {
        "schema_version": CAPTURE_TELEMETRY_SCHEMA_VERSION,
        "log_available": True,
        "origin": origin,
        "packets_captured": cap,
        "packets_received_by_filter": rec,
        "packets_dropped_by_kernel": drp_k,
        "packets_dropped_by_interface": drp_i,
        "total_packets_dropped": total_dropped,
        "counter_status": statuses,
        "reported_capture_loss": reported_capture_loss,
        "loss_accounting_complete": loss_accounting_complete,
        "capture_loss_message": loss_msg,
        "notes": notes,
    }


def hash_file_sha256_cached(path: Union[str, Path]) -> Tuple[Optional[str], Optional[str]]:
    """
    Compute SHA-256 of a regular file with stat-based cache invalidation
    (resolved_path, st_size, st_mtime_ns, st_ino).
    Returns (sha256_hex, error_reason).
    """
    try:
        p = Path(path).resolve()
        if not p.is_file():
            return None, "FILE_NOT_FOUND"
        st = p.stat()
        cache_key = (str(p), st.st_size, st.st_mtime_ns, st.st_ino)
        cached = _FILE_HASH_CACHE.get(cache_key)
        if cached is not None:
            return cached, None
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
        _FILE_HASH_CACHE[cache_key] = digest
        return digest, None
    except OSError as exc:
        return None, f"HASH_READ_ERROR ({exc})"


def _classify_executable_bytes(resolved_path: Path) -> str:
    """Distinguish ELF binaries from shebang wrapper scripts."""
    try:
        with open(resolved_path, "rb") as f:
            magic = f.read(4)
        if magic == b"\x7fELF":
            return "ELF_BINARY"
        if magic.startswith(b"#!"):
            return "WRAPPER_SCRIPT"
        return "UNKNOWN_FORMAT"
    except OSError:
        return "INACCESSIBLE"


def inspect_tool_identity(
    executable_or_name: Optional[str],
    version_args: Tuple[str, ...] = ("--version",),
    query_version: bool = True,
) -> Dict[str, Any]:
    """
    Inspect actual executable path, symlink resolution, wrapper-vs-ELF identity,
    SHA-256 digest, and live --version output without fabricating missing provenance.
    """
    if not executable_or_name:
        return {
            "requested": executable_or_name,
            "resolved_path": None,
            "is_symlink": None,
            "is_snap": None,
            "binary_kind": "MISSING",
            "identity_level": "MISSING_OR_INACCESSIBLE",
            "sha256": None,
            "sha256_error": "EMPTY_EXECUTABLE",
            "version_output": None,
            "version_error": "EMPTY_EXECUTABLE",
        }

    raw = str(executable_or_name)
    located = shutil.which(raw) if "/" not in raw else raw
    if not located or not os.path.exists(located):
        return {
            "requested": raw,
            "resolved_path": None,
            "is_symlink": None,
            "is_snap": None,
            "binary_kind": "MISSING",
            "identity_level": "MISSING_OR_INACCESSIBLE",
            "sha256": None,
            "sha256_error": "EXECUTABLE_NOT_FOUND",
            "version_output": None,
            "version_error": "EXECUTABLE_NOT_FOUND",
        }

    loc_path = Path(located)
    is_sym = loc_path.is_symlink()
    resolved = loc_path.resolve()
    is_snap = "/snap/" in str(loc_path) or "/snap/" in str(resolved)
    binary_kind = _classify_executable_bytes(resolved)
    sha256_hex, sha_err = hash_file_sha256_cached(resolved)

    if is_snap:
        identity_level = "SNAP_CONFINED_PENDING_N3_2"
    elif binary_kind == "WRAPPER_SCRIPT":
        identity_level = "WRAPPER_SCRIPT_ONLY"
    elif binary_kind == "ELF_BINARY" and sha256_hex is not None:
        identity_level = "ELF_BINARY_VERIFIED"
    else:
        identity_level = "PARTIAL_OR_UNVERIFIED"

    version_output: Optional[str] = None
    version_error: Optional[str] = None
    if query_version:
        try:
            proc = subprocess.run(
                [str(resolved), *version_args],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            out = (proc.stdout or proc.stderr or "").strip()
            if proc.returncode == 0 and out:
                version_output = out.splitlines()[0].strip()
            else:
                version_error = f"EXIT_{proc.returncode}: {out or 'empty output'}"
        except Exception as exc:
            version_error = f"QUERY_FAILED ({exc})"

    return {
        "requested": raw,
        "located_path": str(loc_path),
        "resolved_path": str(resolved),
        "is_symlink": is_sym,
        "is_snap": is_snap,
        "binary_kind": binary_kind,
        "identity_level": identity_level,
        "sha256": sha256_hex,
        "sha256_error": sha_err,
        "version_output": version_output,
        "version_error": version_error,
    }


def collect_git_source_provenance(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """
    Record acquisition source Git commit SHA, tree SHA, and clean-vs-dirty worktree status.
    """
    root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent
    try:
        head = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        tree = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        status = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if head.returncode != 0 or tree.returncode != 0:
            return {
                "commit_sha": None,
                "tree_sha": None,
                "is_dirty": None,
                "provenance_state": "UNKNOWN",
            }
        dirty = bool(status.stdout.strip()) if status.returncode == 0 else None
        state = (
            "DIRTY_WORKTREE"
            if dirty is True
            else ("CLEAN_COMMITTED_CHECKOUT" if dirty is False else "UNKNOWN")
        )
        return {
            "commit_sha": head.stdout.strip(),
            "tree_sha": tree.stdout.strip(),
            "is_dirty": dirty,
            "provenance_state": state,
        }
    except Exception:
        return {
            "commit_sha": None,
            "tree_sha": None,
            "is_dirty": None,
            "provenance_state": "UNKNOWN",
        }


def collect_runtime_provenance(
    browser_name: Optional[str] = None,
    browser_executable: Optional[str] = None,
    browser_version_observed: Optional[str] = None,
    repo_root: Optional[Path] = None,
    query_tools: bool = True,
) -> Dict[str, Any]:
    """Collect live tool, browser, and source-checkout provenance."""
    tcpdump_info = inspect_tool_identity("tcpdump", version_args=("--version",), query_version=query_tools)
    tshark_info = inspect_tool_identity("tshark", version_args=("--version",), query_version=query_tools)
    browser_info = inspect_tool_identity(browser_executable, version_args=("--version",), query_version=False)
    browser_info["declared_name"] = browser_name
    browser_info["observed_version_output"] = browser_version_observed
    if browser_info["identity_level"] == "WRAPPER_SCRIPT_ONLY":
        browser_info["wrapper_warning"] = (
            "Resolved path is a wrapper script; hashing the launcher script does not prove "
            "the underlying browser binary identity."
        )
    return {
        "source_checkout": collect_git_source_provenance(repo_root),
        "tools": {
            "tcpdump": tcpdump_info,
            "tshark": tshark_info,
        },
        "browser_runtime": browser_info,
    }


def build_capture_telemetry_v2(
    *,
    recorder_id: str,
    netns: str,
    interface: str,
    capture_filter: str,
    is_simulation: bool,
    lifecycle_events: Dict[str, Any],
    start_anchor: Optional[Dict[str, Any]],
    end_anchor: Optional[Dict[str, Any]],
    helper_start_telemetry: Optional[Dict[str, Any]],
    helper_stop_telemetry: Optional[Dict[str, Any]],
    drop_stats_v2: Dict[str, Any],
    artifact_validation: Dict[str, Any],
    runtime_provenance: Dict[str, Any],
    timestamp_support: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Assemble ps028-capture-telemetry-v2.0 contract preserving directly observed,
    polling-observed, inferred, and unavailable distinctions.
    """
    h_start = helper_start_telemetry or {}
    h_stop = helper_stop_telemetry or {}

    readiness_mono = h_start.get("readiness_ack_monotonic_ns")
    stop_req_mono = h_stop.get("stop_request_monotonic_ns") or lifecycle_events.get(
        "capture_stop_request", {}
    ).get("monotonic_ns")
    proc_exit_mono = (h_stop.get("process_exit_observed") or {}).get("monotonic_ns")

    clock_corr = evaluate_clock_correlation(start_anchor, end_anchor)
    exit_disp = h_stop.get("exit_status_disposition") or (
        "SIMULATION" if is_simulation else "RAW_EXIT_STATUS_UNAVAILABLE"
    )
    readiness_ok = bool(h_start.get("readiness_confirmed")) if not is_simulation else False
    term_ok = bool(h_stop.get("termination_confirmed")) if not is_simulation else False
    pcap_valid = bool(artifact_validation.get("pcap_valid"))
    reported_loss = drop_stats_v2.get("reported_capture_loss")
    loss_complete = bool(drop_stats_v2.get("loss_accounting_complete"))

    early_or_abnormal_exit = exit_disp in (
        "ALREADY_EXITED",
        "UNEXPECTED_NONZERO_EXIT",
        "FORCED_TERMINATION",
        "TERMINATION_UNVERIFIED",
    )

    observed_interval_ms: Optional[float] = None
    continuous_lower_bound_established = False
    interval_note = "UNAVAILABLE_MISSING_READINESS_OR_STOP_REQUEST"
    if (
        not is_simulation
        and isinstance(readiness_mono, int)
        and isinstance(stop_req_mono, int)
        and stop_req_mono >= readiness_mono
    ):
        observed_interval_ms = round((stop_req_mono - readiness_mono) / 1_000_000.0, 3)
        if early_or_abnormal_exit or not readiness_ok or not term_ok:
            interval_note = (
                "OBSERVED_READINESS_TO_STOP_REQUEST_INTERVAL_ONLY_NOT_A_LOWER_BOUND_"
                "DUE_TO_EARLY_OR_ABNORMAL_OR_UNVERIFIED_RECORDER_EXIT"
            )
        elif isinstance(proc_exit_mono, int) and proc_exit_mono < stop_req_mono:
            interval_note = (
                "OBSERVED_READINESS_TO_STOP_REQUEST_INTERVAL_ONLY_RECORDER_EXITED_BEFORE_STOP_REQUEST"
            )
        else:
            interval_note = (
                "OBSERVED_READINESS_TO_STOP_REQUEST_INTERVAL_ONLY_"
                "CONTINUOUS_PACKET_ACQUISITION_NOT_INDEPENDENTLY_ESTABLISHED"
            )

    if is_simulation:
        completeness = "SIMULATION_SYNTHETIC"
    elif not readiness_ok or not term_ok or not pcap_valid:
        completeness = "INCOMPLETE_LIFECYCLE_OR_INVALID_ARTIFACT"
    elif early_or_abnormal_exit:
        completeness = "ABNORMAL_OR_EARLY_RECORDER_EXIT"
    elif reported_loss is True:
        completeness = "COMPLETE_LIFECYCLE_WITH_REPORTED_LOSS"
    elif reported_loss is None or not loss_complete:
        completeness = "COMPLETE_LIFECYCLE_WITH_UNKNOWN_LOSS_DIMENSIONS"
    else:
        completeness = "COMPLETE_LIFECYCLE_ZERO_REPORTED_KERNEL_AND_INTERFACE_DROPS"

    recorder_entry = {
        "recorder_id": recorder_id,
        "recorder_binary": runtime_provenance.get("tools", {}).get("tcpdump"),
        "netns": netns,
        "interface": interface,
        "capture_filter": capture_filter,
        "directionality": {
            "scope": "CLIENT_VETH_INGRESS_AND_EGRESS",
            "limitations": [
                "SINGLE_CLIENT_VANTAGE_CANNOT_ISOLATE_ROUTER_VS_SERVER_DROPS",
            ],
        },
        "lifecycle": {
            "init_request": lifecycle_events.get("capture_init_request"),
            "process_launch_bracket": h_start.get("launch_anchor"),
            "process_spawn_observed": h_start.get("spawn_observed"),
            "readiness_ack_observed": h_start.get("readiness_ack"),
            "browser_launch_boundary": lifecycle_events.get("browser_launch_boundary"),
            "browser_completion_boundary": lifecycle_events.get("browser_completion_boundary"),
            "stop_request": h_stop.get("stop_request") or lifecycle_events.get("capture_stop_request"),
            "signal_attempts": h_stop.get("signal_attempts", []),
            "process_exit_observed": h_stop.get("process_exit_observed"),
            "pcap_finalized_observed": h_stop.get("pcap_finalized_observed"),
        },
        "exit_status": {
            "raw_returncode": h_stop.get("raw_returncode"),
            "disposition": exit_disp,
            "termination_confirmed": term_ok,
        },
        "exact_cutoff": {
            "exact_cutoff_monotonic_ns": None,
            "exact_cutoff_utc_ns": None,
            "available": False,
            "reason": (
                "SIMULATION_MODE"
                if is_simulation
                else "EXACT_PACKET_ACQUISITION_CUTOFF_UNAVAILABLE_FROM_USERLAND_TCPDUMP"
            ),
        },
        "bounded_observation": {
            "observed_readiness_to_stop_request_ms": observed_interval_ms,
            "continuous_capture_lower_bound_established": continuous_lower_bound_established,
            "assumption_note": interval_note,
        },
        "drop_statistics": drop_stats_v2,
        "artifact_validation": artifact_validation,
    }

    return {
        "schema_version": CAPTURE_TELEMETRY_SCHEMA_VERSION,
        "clock_domain": {
            "start_anchor": start_anchor,
            "end_anchor": end_anchor,
            "correlation": clock_corr,
            "capture_timestamp_support": timestamp_support,
        },
        "runtime_provenance": runtime_provenance,
        "recorders": {recorder_id: recorder_entry},
        "quality_dimensions": {
            "recorder_readiness_established": readiness_ok,
            "recorder_termination_established": term_ok,
            "capture_artifact_valid": pcap_valid,
            "clock_domain_quality": clock_corr.get("status"),
            "reported_capture_loss": reported_loss,
            "loss_accounting_complete": loss_complete,
            "lifecycle_observation_completeness": completeness,
        },
    }
