#!/usr/bin/env python3
"""
PS-028 Happy Eyeballs Measurement Lab: Deterministic Campaign Evidence Exporter
Milestone 3: Batch C2 (Evidence Exports) & Batch C4 (Cohorts & S5 Flows)

Generates deterministic, byte-identical derived datasets:
1. lab/derived/phase-c/attempts.csv (282 reconciled attempts: 280 valid + 2 cleanup failures)
2. lab/derived/phase-c/connection_attempts.csv (765 TCP flows across all 280 trials)
3. lab/derived/phase-c/s5_flow_dissection.csv (95 TCP flows across the 40 S5 trials)
4. lab/derived/phase-c/trial_timeline.csv (Unified multi-source chronological timeline)
5. Sibling *.provenance.json sidecar files for each export (Amendment A13).

Guarantees:
- Strict Amendment A13 compliance: Pure experimental data without volatile runtime
  generation timestamps in CSVs.
- Fixed float formatting (f"{val:.2f}" for latencies, f"{val:.6f}" for epoch timestamps).
- Line terminators: "\n" strictly.
- Dialect: csv.QUOTE_MINIMAL, UTF-8 encoding.
- Null representation: empty string "" without zero coercion (Rule R4).
- Fail-closed validation on manifest, schemas, and row invariants (Rule R5).
"""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lab.analyze import (
    FallbackClassification,
    TrialValidity,
    ConnectionOutcome,
    EventSource,
    ExecutionStatus,
    SUPPORTED_SCHEMA_VERSIONS,
    load_trial_from_json,
    load_trials_from_directory,
    assess_rfc8305_conformance,
    generate_rfc8305_csv,
)
from lab.run_trial import dissect_pcap

DEFAULT_CAMPAIGN_DIR = REPO_ROOT / "lab" / "campaigns" / "ps028-a10-live-20261030-01"
DEFAULT_REDERIVED_DIR = REPO_ROOT / "lab" / "derived" / "phase-c" / "rederived_results"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "lab" / "derived" / "phase-c"

HISTORICAL_CAMPAIGN_ID = "ps028-a10-live-20261030-01"
HISTORICAL_MANIFEST_SHA256 = "80a1a5c5c57e5e0ff0e44626f02511f4f5f58f12ba62750be8dda14bac0483a6"
HISTORICAL_ATTEMPTS_COUNT = 282
HISTORICAL_CONNECTION_FLOWS_COUNT = 765
HISTORICAL_S5_FLOWS_COUNT = 95


def _authenticate_historical_campaign(
    campaign_dir: Path,
    manifest: Dict[str, Any],
    manifest_path: Path,
) -> Tuple[bool, bool]:
    """
    Authenticates historical dataset identity separately from canonical rederived-data eligibility.
    Returns (is_historical_campaign, can_use_canonical_rederived).
    Rejects contradictory campaign_dir / manifest_path / campaign_id combinations.
    """
    resolved_camp = campaign_dir.resolve()
    resolved_manifest = manifest_path.resolve()
    default_camp = DEFAULT_CAMPAIGN_DIR.resolve()
    default_manifest = (DEFAULT_CAMPAIGN_DIR / "campaign_manifest.json").resolve()

    manifest_cid = manifest.get("campaign_id")
    if manifest_cid == HISTORICAL_CAMPAIGN_ID:
        if manifest.get("schema_version") != "1.0.0" or len(manifest.get("matrix_slots", [])) != 280:
            raise ValueError(
                f"Historical campaign_id {HISTORICAL_CAMPAIGN_ID!r} has invalid schema or slot count"
            )
        actual_manifest_sha = compute_sha256(manifest_path)
        if actual_manifest_sha != HISTORICAL_MANIFEST_SHA256:
            raise ValueError(
                f"Historical campaign_id {HISTORICAL_CAMPAIGN_ID!r} supplied with non-authentic manifest "
                f"(sha256={actual_manifest_sha}, expected={HISTORICAL_MANIFEST_SHA256})"
            )
        can_use_canonical_rederived = (
            resolved_camp == default_camp and resolved_manifest == default_manifest
        )
        return True, can_use_canonical_rederived

    if resolved_camp == default_camp or resolved_manifest == default_manifest:
        raise ValueError(
            f"Contradictory historical path and non-historical campaign_id {manifest_cid!r}"
        )

    return False, False

ATTEMPTS_CSV_HEADER = [
    "attempt_id",
    "slot_id",
    "slot_index",
    "campaign_id",
    "scenario_id",
    "browser",
    "repetition",
    "attempt_number",
    "trial_id",
    "status",
    "validity_category",
    "classification",
    "http_status",
    "t_connect_ms",
    "t_setup_total_ms",
    "syn_to_synack_ms",
    "cad_ms",
    "pcap_sha256",
    "start_time",
    "end_time",
]

CONNECTION_ATTEMPTS_CSV_HEADER = [
    "trial_id",
    "pcap_sha256",
    "tcp_stream",
    "family",
    "client_ip",
    "client_port",
    "server_ip",
    "server_port",
    "syn_time",
    "synack_time",
    "final_ack_time",
    "rst_time",
    "offset_from_first_syn_ms",
    "outcome",
    "is_primary",
    "retransmitted_syn_count",
]

S5_FLOW_DISSECTION_HEADER = [
    "trial_id",
    "browser",
    "repetition",
    "pcap_sha256",
    "tcp_stream",
    "family",
    "client_endpoint",
    "server_endpoint",
    "syn_time",
    "synack_time",
    "final_ack_time",
    "offset_from_first_syn_ms",
    "flow_category",
    "application_operation",
    "http_method",
    "http_uri",
    "http_status_code",
    "retransmitted_syn_count",
]

TRIAL_TIMELINE_CSV_HEADER = [
    "trial_id",
    "event_index",
    "event_timestamp_epoch",
    "event_source",
    "event_type",
    "address_family",
    "tcp_stream",
    "frame_number",
    "details",
    "pcap_sha256",
    "source_path",
]


def compute_sha256(path: Path) -> str:
    """Computes SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def get_git_info() -> Dict[str, Any]:
    """
    Retrieves current git commit, branch, dirty status, diff digests, and provenance verification status.
    Fails closed without hardcoded fallbacks if git is unavailable.
    """
    commit = "UNKNOWN"
    branch = "UNKNOWN"
    dirty = True  # Fails closed to dirty if status cannot be authoritatively determined
    git_status = "UNAVAILABLE"
    staged_diff_sha = None
    unstaged_diff_sha = None
    untracked_diff_sha = None
    dep_lock_sha = None
    composite_source_digest = None

    try:
        commit_res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=5
        )
        if commit_res.returncode == 0 and commit_res.stdout.strip():
            commit = commit_res.stdout.strip()
    except Exception:
        pass

    try:
        branch_res = subprocess.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=5
        )
        if branch_res.returncode == 0 and branch_res.stdout.strip():
            branch = branch_res.stdout.strip()
    except Exception:
        pass

    try:
        status_res = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=5
        )
        if status_res.returncode == 0:
            dirty = bool(status_res.stdout.strip())
            if commit != "UNKNOWN":
                git_status = "VERIFIED"

            # Compute diff digests for source fingerprint
            staged_res = subprocess.run(
                ["git", "diff", "--staged"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                timeout=5
            )
            unstaged_res = subprocess.run(
                ["git", "diff"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                timeout=5
            )
            staged_bytes = staged_res.stdout if staged_res.returncode == 0 else b""
            unstaged_bytes = unstaged_res.stdout if unstaged_res.returncode == 0 else b""
            staged_diff_sha = hashlib.sha256(staged_bytes).hexdigest()
            unstaged_diff_sha = hashlib.sha256(unstaged_bytes).hexdigest()

            # Hash untracked files (excluding derived output artifacts)
            untracked_files = []
            for line in status_res.stdout.splitlines():
                if line.startswith("?? "):
                    rel_p = line[3:].strip()
                    if not rel_p.startswith("lab/derived"):
                        untracked_files.append(rel_p)
            untracked_files.sort()
            untracked_diff_sha = None
            if untracked_files:
                untracked_h = hashlib.sha256()
                for uf in untracked_files:
                    untracked_h.update(uf.encode("utf-8"))
                    uf_p = REPO_ROOT / uf
                    if uf_p.is_file():
                        try:
                            with open(uf_p, "rb") as f:
                                while chunk := f.read(65536):
                                    untracked_h.update(chunk)
                        except OSError:
                            pass
                untracked_diff_sha = untracked_h.hexdigest()

            lock_p = REPO_ROOT / "requirements.lock"
            dep_lock_sha = compute_sha256(lock_p) if lock_p.is_file() else None

            comp_parts = [commit, staged_diff_sha, unstaged_diff_sha]
            if untracked_diff_sha:
                comp_parts.append(untracked_diff_sha)
            if dep_lock_sha:
                comp_parts.append(dep_lock_sha)
            composite_source_digest = hashlib.sha256(":".join(comp_parts).encode("utf-8")).hexdigest()
        else:
            dirty = True
            git_status = "UNAVAILABLE"
    except Exception:
        dirty = True
        git_status = "UNAVAILABLE"

    return {
        "git_commit": commit,
        "git_branch": branch,
        "git_dirty": dirty,
        "git_status": git_status,
        "staged_diff_sha256": staged_diff_sha,
        "unstaged_diff_sha256": unstaged_diff_sha,
        "untracked_diff_sha256": untracked_diff_sha,
        "dependency_lock_sha256": dep_lock_sha,
        "composite_source_digest": composite_source_digest,
    }


def get_tshark_version() -> str:
    """Retrieves installed tshark version string, or UNAVAILABLE on failure."""
    try:
        res = subprocess.run(["tshark", "-v"], text=True, capture_output=True, timeout=5)
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        match = re.search(r"TShark\s+\(Wireshark\)\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", combined)
        if match:
            return match.group(1)
        for line in combined.splitlines():
            if "TShark (Wireshark)" in line:
                parts = line.split()
                if len(parts) >= 3:
                    return parts[2]
    except Exception:
        pass
    return "UNAVAILABLE"


def get_tcpdump_version() -> str:
    """Retrieves installed tcpdump version string dynamically, or UNAVAILABLE on failure."""
    try:
        res = subprocess.run(["tcpdump", "--version"], text=True, capture_output=True, timeout=5)
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        match = re.search(r"tcpdump\s+version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", combined)
        if match:
            return match.group(1)
        for line in combined.splitlines():
            line_s = line.strip()
            if "tcpdump version" in line_s:
                parts = line_s.split()
                if len(parts) >= 3:
                    return parts[2]
    except Exception:
        pass
    return "UNAVAILABLE"


def write_deterministic_csv(output_path: Path, fieldnames: List[str], rows: List[Dict[str, Any]]) -> str:
    """Writes rows to CSV using deterministic newline and minimal quoting; returns SHA-256."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        writer.writerows(rows)
    return compute_sha256(output_path)


def write_provenance_sidecar(
    target_csv: Path,
    row_count: int,
    manifest_path: Path,
    rederived_dir: Optional[Path] = None,
) -> Path:
    """Writes sibling <target_csv>.provenance.json sidecar adhering to Amendment A13."""
    csv_sha = compute_sha256(target_csv)
    git_info = get_git_info()
    prov_path = target_csv.parent / f"{target_csv.name}.provenance.json"

    try:
        input_manifest_str = str(manifest_path.resolve().relative_to(REPO_ROOT.resolve()))
    except ValueError:
        input_manifest_str = str(manifest_path)

    rederived_str = None
    if rederived_dir and rederived_dir.is_dir():
        try:
            rederived_str = str(rederived_dir.resolve().relative_to(REPO_ROOT.resolve()))
        except ValueError:
            rederived_str = str(rederived_dir)

    tshark_ver = get_tshark_version()
    tcpdump_ver = get_tcpdump_version()

    # Strict provenance contract: clean tree, known commit, verified git status, and both tools available
    is_verified = (
        git_info.get("git_commit") != "UNKNOWN"
        and git_info.get("git_status") == "VERIFIED"
        and not git_info.get("git_dirty", True)
        and tshark_ver != "UNAVAILABLE"
        and tcpdump_ver != "UNAVAILABLE"
    )
    provenance_status = "VERIFIED" if is_verified else "INCOMPLETE"

    provenance = {
        "target_file": target_csv.name,
        "sha256": csv_sha,
        "row_count": row_count,
        "generated_by_command": "python3 lab/export_campaign_evidence.py",
        "provenance_status": provenance_status,
        "git_commit": git_info["git_commit"],
        "git_branch": git_info["git_branch"],
        "git_dirty": git_info["git_dirty"],
        "git_status": git_info["git_status"],
        "source_fingerprint": {
            "git_commit": git_info["git_commit"],
            "git_branch": git_info["git_branch"],
            "git_dirty": git_info["git_dirty"],
            "staged_diff_sha256": git_info.get("staged_diff_sha256"),
            "unstaged_diff_sha256": git_info.get("unstaged_diff_sha256"),
            "untracked_diff_sha256": git_info.get("untracked_diff_sha256"),
            "dependency_lock_sha256": git_info.get("dependency_lock_sha256"),
            "composite_source_digest": git_info.get("composite_source_digest"),
        },
        "python_version": platform.python_version(),
        "tshark_version": tshark_ver,
        "tcpdump_version": tcpdump_ver,
        "platform": platform.platform(),
        "dissector_flags": ["-o", "tcp.relative_sequence_numbers:FALSE"],
        "input_manifest": input_manifest_str,
        "rederived_results_dir": rederived_str,
    }

    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(provenance, f, indent=2)

    return prov_path


# ==============================================================================
# Export 1: attempts.csv (282 Reconciled Attempts)
# ==============================================================================

def export_attempts_ledger(
    campaign_dir: Path = DEFAULT_CAMPAIGN_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    manifest_path: Optional[Path] = None,
    rederived_dir: Optional[Path] = None,
) -> Tuple[Path, Path]:
    """
    Reconciles campaign manifest, rederived results, and failed attempt records
    into deterministic attempts.csv and attempts.csv.provenance.json (282 rows).
    """
    if manifest_path is None:
        manifest_path = campaign_dir / "campaign_manifest.json"

    if not manifest_path.is_file():
        raise FileNotFoundError(f"Authoritative campaign manifest not found: {manifest_path}")

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    is_historical, can_use_canonical_rederived = _authenticate_historical_campaign(
        campaign_dir, manifest, manifest_path
    )
    if rederived_dir is None and can_use_canonical_rederived:
        rederived_dir = DEFAULT_REDERIVED_DIR

    # Fail-closed schema check
    schema_ver = manifest.get("schema_version")
    if schema_ver not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported manifest schema_version: {schema_ver!r}")

    campaign_id = manifest.get("campaign_id", "ps028-a10-live-20261030-01")
    slots = manifest.get("matrix_slots", [])
    if len(slots) != 280:
        raise ValueError(f"Expected exactly 280 planned matrix slots, found {len(slots)}")

    rows: List[Dict[str, Any]] = []

    for slot in slots:
        slot_id = slot["slot_id"]
        slot_index = int(slot["slot_index"])
        scenario_id = slot["scenario_id"]
        browser = slot["browser"]
        repetition = int(slot["repetition"])

        attempts = slot.get("attempts", [])
        if not attempts:
            raise ValueError(f"Slot {slot_id} contains zero execution attempts (fail closed).")

        for att in attempts:
            attempt_number = int(att.get("attempt_number", 1))
            trial_id = att.get("trial_id", "")
            if not trial_id:
                raise ValueError(f"Attempt in slot {slot_id} missing trial_id.")

            attempt_id = f"{slot_id}-att{attempt_number:02d}"
            status = att.get("status", "FAILED")
            validity_cat = att.get("validity", "MEASUREMENT_FAILURE")

            if status == "COMPLETED" and validity_cat == "VALID_LIVE":
                # Ingest completed trial data
                rdata = None
                if rederived_dir and (rederived_dir / f"{trial_id}.json").is_file():
                    with open(rederived_dir / f"{trial_id}.json", "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)
                else:
                    trial_json = campaign_dir / "trials" / trial_id / "result.json"
                    if not trial_json.is_file():
                        raise FileNotFoundError(f"Missing evidence for trial {trial_id}")
                    with open(trial_json, "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)

                classification = (
                    rdata.get("classification")
                    or rdata.get("network_observations", {}).get("classification")
                    or FallbackClassification.INCONCLUSIVE.value
                )
                http_status = str(rdata.get("http_outcome", {}).get("status_code") or "")

                metrics = rdata.get("metrics", {})
                t_conn = metrics.get("t_connect_ms")
                t_setup = metrics.get("t_setup_total_ms")
                syn_synack = metrics.get("syn_to_synack_ms") or rdata.get("network_observations", {}).get("connection_setup_time_ms")
                cad = metrics.get("connection_attempt_delay_ms")

                t_connect_str = f"{t_conn:.2f}" if t_conn is not None else ""
                t_setup_str = f"{t_setup:.2f}" if t_setup is not None else ""
                syn_to_synack_str = f"{syn_synack:.2f}" if syn_synack is not None else ""
                cad_str = f"{cad:.2f}" if cad is not None else ""

                pcap_sha = rdata.get("primary_flow", {}).get("pcap_sha256")
                if not pcap_sha:
                    pcap_file = campaign_dir / "trials" / trial_id / "capture.pcap"
                    if pcap_file.is_file():
                        pcap_sha = compute_sha256(pcap_file)
                    else:
                        pcap_sha = ""

                timestamps = rdata.get("timestamps", {})
                start_time = timestamps.get("start_time", "")
                end_time = timestamps.get("end_time", "")

            else:
                # Ingest preserved failed attempt record
                failed_file = campaign_dir / "trials" / trial_id / "failed_attempt_record.json"
                if not failed_file.is_file():
                    raise FileNotFoundError(f"Preserved failure record missing for failed attempt {trial_id} in {slot_id}")

                with open(failed_file, "r", encoding="utf-8") as ff:
                    fdata = json.load(ff)

                # Require failure record to agree with manifest attempt
                if fdata.get("trial_id") != trial_id:
                    raise ValueError(
                        f"Failed attempt record trial_id mismatch for {trial_id}: got {fdata.get('trial_id')}"
                    )
                if fdata.get("status") != status:
                    raise ValueError(
                        f"Failed attempt record status mismatch for {trial_id}: manifest has {status}, record has {fdata.get('status')}"
                    )
                if fdata.get("validity") != validity_cat:
                    raise ValueError(
                        f"Failed attempt record validity mismatch for {trial_id}: manifest has {validity_cat}, record has {fdata.get('validity')}"
                    )
                if att.get("execution_mode") and fdata.get("execution_mode") != att.get("execution_mode"):
                    raise ValueError(
                        f"Failed attempt record execution_mode mismatch for {trial_id}: manifest has {att.get('execution_mode')}, record has {fdata.get('execution_mode')}"
                    )

                # Reject unrelated or falsely successful result.json in failed attempt directory
                res_json = campaign_dir / "trials" / trial_id / "result.json"
                if res_json.is_file():
                    with open(res_json, "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)
                    if rdata.get("trial_id") and rdata.get("trial_id") != trial_id:
                        raise ValueError(
                            f"Unrelated result.json found in failed attempt directory for {trial_id}: got {rdata.get('trial_id')}"
                        )
                    r_clean = rdata.get("cleanup_status", {})
                    r_pcap = rdata.get("capture_metadata", {})
                    r_net = rdata.get("network_observations", {})
                    r_classification = r_net.get("classification", "")
                    r_val = rdata.get("validity") or ("VALID_LIVE" if rdata.get("status") == "COMPLETED" else None)
                    if (
                        r_clean.get("scenario_restored") is True
                        and r_clean.get("baseline_verified") is True
                        and not r_clean.get("errors")
                        and r_pcap.get("pcap_valid") is True
                        and r_pcap.get("packet_count", 0) > 0
                        and r_classification not in ("", "INCONCLUSIVE")
                        and r_val == "VALID_LIVE"
                    ):
                        raise ValueError(
                            f"Falsely successful result.json found in failed attempt directory for {trial_id}"
                        )

                classification = FallbackClassification.INCONCLUSIVE.value
                http_status = ""
                t_connect_str = ""
                t_setup_str = ""
                syn_to_synack_str = ""
                cad_str = ""
                pcap_sha = ""

                timestamps = fdata.get("timestamps", {})
                start_time = timestamps.get("start_time", "")
                end_time = timestamps.get("end_time", "")

            rows.append({
                "attempt_id": attempt_id,
                "slot_id": slot_id,
                "slot_index": slot_index,
                "campaign_id": campaign_id,
                "scenario_id": scenario_id,
                "browser": browser,
                "repetition": repetition,
                "attempt_number": attempt_number,
                "trial_id": trial_id,
                "status": status,
                "validity_category": validity_cat,
                "classification": classification,
                "http_status": http_status,
                "t_connect_ms": t_connect_str,
                "t_setup_total_ms": t_setup_str,
                "syn_to_synack_ms": syn_to_synack_str,
                "cad_ms": cad_str,
                "pcap_sha256": pcap_sha,
                "start_time": start_time,
                "end_time": end_time,
            })

    # Fail-closed assertion: exactly 282 attempts for historical campaign
    if is_historical and len(rows) != HISTORICAL_ATTEMPTS_COUNT:
        raise ValueError(f"Reconciliation error: expected exactly {HISTORICAL_ATTEMPTS_COUNT} attempts, got {len(rows)}")
    elif not is_historical and len(rows) < len(slots):
        raise ValueError(f"Reconciliation error: expected at least {len(slots)} attempts, got {len(rows)}")

    # Deterministic sort: (slot_index, attempt_number)
    rows.sort(key=lambda r: (int(r["slot_index"]), int(r["attempt_number"])))

    csv_path = output_dir / "attempts.csv"
    write_deterministic_csv(csv_path, ATTEMPTS_CSV_HEADER, rows)
    prov_path = write_provenance_sidecar(csv_path, len(rows), manifest_path, rederived_dir)

    return csv_path, prov_path


# ==============================================================================
# Helper: Dissect and Cache PCAP Evidence
# ==============================================================================

def get_or_dissect_pcap(
    trial_dir: Path,
    trial_id: str,
    hostname: str,
    dissections_cache: Optional[Dict[Any, Dict[str, Any]]] = None,
    pcap_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Retrieves cached PCAP dissection bound to (trial_id, pcap_sha256, hostname)
    or performs dissection using lab.run_trial. Rejects/ignores stale cache entries.
    """
    pcap_path = trial_dir / "capture.pcap"
    if not pcap_path.is_file():
        raise FileNotFoundError(f"capture.pcap not found for trial {trial_id} at {pcap_path}")

    actual_sha = compute_sha256(pcap_path)
    if pcap_sha256 is not None and str(pcap_sha256).lower() != actual_sha.lower():
        raise ValueError(
            f"Trial {trial_id}: capture.pcap SHA-256 mismatch during dissection "
            f"(expected={pcap_sha256}, actual={actual_sha})"
        )

    cache_key = (trial_id, actual_sha, hostname)
    if dissections_cache is not None and cache_key in dissections_cache:
        cached = dissections_cache[cache_key]
        if isinstance(cached, dict):
            cached_sha = cached.get("pcap_sha256")
            cached_host = cached.get("target_hostname")
            if (cached_sha is None or str(cached_sha).lower() == actual_sha.lower()) and (
                cached_host is None or cached_host == hostname
            ):
                return cached

    dissection = dissect_pcap(pcap_path, target_hostname=hostname, pcap_sha256=actual_sha)

    if dissections_cache is not None:
        dissections_cache[cache_key] = dissection

    return dissection


def _verify_trial_result_and_capture(
    tdir: Path,
    trial_id: str,
    slot: Dict[str, Any],
    att: Dict[str, Any],
) -> str:
    """
    Strictly verifies required result.json and capture.pcap evidence for an eligible
    COMPLETED/VALID_LIVE trial across schema 1.0.0 and 1.1.0. Returns verified pcap_sha256.
    """
    rjson_path = tdir / "result.json"
    if not rjson_path.is_file():
        raise FileNotFoundError(
            f"Missing required result.json for VALID_LIVE trial {trial_id} at {rjson_path}"
        )

    pcap_path = tdir / "capture.pcap"
    if not pcap_path.is_file():
        raise FileNotFoundError(
            f"Missing required capture.pcap for VALID_LIVE trial {trial_id} at {pcap_path}"
        )
    actual_size = pcap_path.stat().st_size
    if actual_size <= 0:
        raise ValueError(
            f"Empty capture.pcap for VALID_LIVE trial {trial_id} at {pcap_path}"
        )

    with open(rjson_path, "r", encoding="utf-8") as rf:
        rdata = json.load(rf)
    if not isinstance(rdata, dict):
        raise ValueError(f"Trial {trial_id}: result.json must be a JSON object")

    schema_ver = rdata.get("schema_version")
    if schema_ver not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Trial {trial_id}: unsupported result schema_version {schema_ver!r}")

    # Reconcile trial, scenario, browser, execution_mode, simulation, and validity
    if rdata.get("trial_id") != trial_id:
        raise ValueError(
            f"Trial {trial_id}: result.json trial_id mismatch ({rdata.get('trial_id')!r})"
        )
    if rdata.get("scenario_id") != slot.get("scenario_id"):
        raise ValueError(
            f"Trial {trial_id}: result.json scenario_id mismatch "
            f"(result={rdata.get('scenario_id')!r}, slot={slot.get('scenario_id')!r})"
        )

    raw_browser = rdata.get("browser")
    res_browser = raw_browser.get("name") if isinstance(raw_browser, dict) else raw_browser
    if res_browser != slot.get("browser"):
        raise ValueError(
            f"Trial {trial_id}: result.json browser mismatch "
            f"(result={res_browser!r}, slot={slot.get('browser')!r})"
        )
    if "browser_name" in rdata and rdata.get("browser_name") != slot.get("browser"):
        raise ValueError(
            f"Trial {trial_id}: result.json browser_name mismatch "
            f"(result={rdata.get('browser_name')!r}, slot={slot.get('browser')!r})"
        )

    if att.get("execution_mode") != "LIVE" or rdata.get("execution_mode") != "LIVE":
        raise ValueError(
            f"Trial {trial_id}: invalid execution_mode "
            f"(manifest={att.get('execution_mode')!r}, result={rdata.get('execution_mode')!r})"
        )
    if att.get("is_simulation") is not False or rdata.get("is_simulation") is not False:
        raise ValueError(
            f"Trial {trial_id}: simulation flag must be False "
            f"(manifest={att.get('is_simulation')!r}, result={rdata.get('is_simulation')!r})"
        )
    if schema_ver == "1.1.0" or "validity_category" in rdata:
        if rdata.get("validity_category") != "VALID_LIVE":
            raise ValueError(
                f"Trial {trial_id}: result.json validity_category {rdata.get('validity_category')!r} != 'VALID_LIVE'"
            )

    # Mandatory capture_metadata verification
    cap_meta = rdata.get("capture_metadata")
    if not isinstance(cap_meta, dict):
        raise ValueError(f"Trial {trial_id}: missing mandatory capture_metadata in result.json")

    recorded_sha = cap_meta.get("pcap_sha256")
    if not recorded_sha or not re.fullmatch(r"[0-9a-fA-F]{64}", str(recorded_sha)):
        raise ValueError(
            f"Trial {trial_id}: missing or invalid capture_metadata.pcap_sha256 in result.json"
        )
    if cap_meta.get("pcap_valid") is not True:
        raise ValueError(
            f"Trial {trial_id}: capture_metadata.pcap_valid must be True (got {cap_meta.get('pcap_valid')!r})"
        )
    if cap_meta.get("capture_loss") is not False:
        raise ValueError(
            f"Trial {trial_id}: capture_metadata.capture_loss must be False (got {cap_meta.get('capture_loss')!r})"
        )
    rec_size = cap_meta.get("pcap_size_bytes")
    if not isinstance(rec_size, int) or isinstance(rec_size, bool) or rec_size != actual_size:
        raise ValueError(
            f"Trial {trial_id}: capture_metadata.pcap_size_bytes mismatch "
            f"(recorded={rec_size!r}, actual={actual_size})"
        )
    if "packet_count" in cap_meta:
        pkt_cnt = cap_meta.get("packet_count")
        if not isinstance(pkt_cnt, int) or isinstance(pkt_cnt, bool) or pkt_cnt <= 0:
            raise ValueError(
                f"Trial {trial_id}: capture_metadata.packet_count must be positive integer (got {pkt_cnt!r})"
            )

    pcap_sha = compute_sha256(pcap_path)
    if str(recorded_sha).lower() != pcap_sha.lower():
        raise ValueError(
            f"Trial {trial_id}: capture.pcap SHA-256 mismatch "
            f"(recorded={recorded_sha}, actual={pcap_sha})"
        )

    # Reconcile manifest capture_metadata when present
    att_cap_meta = att.get("capture_metadata")
    if att_cap_meta is not None:
        if not isinstance(att_cap_meta, dict):
            raise ValueError(f"Trial {trial_id}: manifest capture_metadata must be an object")
        att_sha = att_cap_meta.get("pcap_sha256")
        if not att_sha or str(att_sha).lower() != pcap_sha.lower():
            raise ValueError(
                f"Trial {trial_id}: manifest/result capture_metadata.pcap_sha256 disagreement "
                f"(manifest={att_sha!r}, actual={pcap_sha})"
            )
        if att_cap_meta.get("pcap_valid") is not True:
            raise ValueError(
                f"Trial {trial_id}: manifest capture_metadata.pcap_valid must be True"
            )
        if att_cap_meta.get("capture_loss") is not False:
            raise ValueError(
                f"Trial {trial_id}: manifest capture_metadata.capture_loss must be False"
            )
        att_size = att_cap_meta.get("pcap_size_bytes")
        if not isinstance(att_size, int) or isinstance(att_size, bool) or att_size != actual_size:
            raise ValueError(
                f"Trial {trial_id}: manifest capture_metadata.pcap_size_bytes mismatch "
                f"(manifest={att_size!r}, actual={actual_size})"
            )

    return pcap_sha


def _verify_and_dissect_trial_capture(
    tdir: Path,
    trial_id: str,
    slot: Dict[str, Any],
    att: Dict[str, Any],
    dissections_cache: Optional[Dict[Any, Dict[str, Any]]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """
    Verifies required result.json + capture.pcap evidence, dissects streams with
    evidence-bound caching, and rejects empty or failed TCP stream inventories.
    """
    pcap_sha = _verify_trial_result_and_capture(tdir, trial_id, slot, att)
    hostname = f"{trial_id}.he.test"
    dissection = get_or_dissect_pcap(
        tdir, trial_id, hostname, dissections_cache, pcap_sha256=pcap_sha
    )
    if not isinstance(dissection, dict) or dissection.get("error"):
        raise ValueError(
            f"Trial {trial_id}: PCAP dissection failed ({dissection.get('error') if isinstance(dissection, dict) else 'invalid result'})"
        )
    streams = dissection.get("tcp_streams")
    if not isinstance(streams, dict) or len(streams) == 0:
        raise ValueError(
            f"Trial {trial_id}: VALID_LIVE HTTP trial produced empty or invalid tcp_streams inventory"
        )
    return pcap_sha, dissection


def _reconcile_exported_stream_rows(
    rows: List[Dict[str, Any]],
    expected_streams_by_trial: Dict[str, Set[str]],
    expected_pcap_sha_by_trial: Dict[str, str],
    ledger_label: str,
) -> None:
    """
    Fail-closed reconciliation of exported stream rows against dissected per-trial
    stream inventories. Rejects duplicates, omitted streams, unexpected/cross-trial
    rows, and capture provenance mismatches.
    """
    seen_identities: Set[Tuple[str, str]] = set()
    actual_streams_by_trial: Dict[str, Set[str]] = {}

    for idx, row in enumerate(rows):
        tid = row.get("trial_id")
        sid = row.get("tcp_stream")
        row_sha = row.get("pcap_sha256", "")

        if not tid or tid not in expected_streams_by_trial:
            raise ValueError(
                f"{ledger_label} accounting mismatch at row {idx}: "
                f"unexpected or cross-trial trial_id {tid!r}"
            )
        if sid is None or str(sid) == "":
            raise ValueError(
                f"{ledger_label} accounting mismatch for trial {tid}: missing tcp_stream"
            )
        sid_str = str(sid)
        identity = (tid, sid_str)
        if identity in seen_identities:
            raise ValueError(
                f"{ledger_label} accounting mismatch: duplicate stream identity {identity}"
            )
        seen_identities.add(identity)

        exp_sha = expected_pcap_sha_by_trial[tid]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(row_sha)) or str(row_sha).lower() != exp_sha.lower():
            raise ValueError(
                f"{ledger_label} provenance mismatch for {identity}: "
                f"expected pcap_sha256={exp_sha}, got {row_sha!r}"
            )

        actual_streams_by_trial.setdefault(tid, set()).add(sid_str)

    expected_total = 0
    for tid, exp_sids in expected_streams_by_trial.items():
        actual_sids = actual_streams_by_trial.get(tid, set())
        missing_sids = exp_sids - actual_sids
        if missing_sids:
            raise ValueError(
                f"{ledger_label} accounting mismatch for trial {tid}: "
                f"omitted stream(s) {sorted(missing_sids)}"
            )
        unexpected_sids = actual_sids - exp_sids
        if unexpected_sids:
            raise ValueError(
                f"{ledger_label} accounting mismatch for trial {tid}: "
                f"unexpected stream(s) {sorted(unexpected_sids)}"
            )
        expected_total += len(exp_sids)

    if len(rows) != expected_total:
        raise ValueError(
            f"{ledger_label} accounting mismatch: expected {expected_total} streams, got {len(rows)}"
        )


# ==============================================================================
# Export 2: connection_attempts.csv (765 TCP Flows Across Campaign)
# ==============================================================================

def export_connection_attempts(
    campaign_dir: Path = DEFAULT_CAMPAIGN_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    manifest_path: Optional[Path] = None,
    dissections_cache: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[Path, Path]:
    """
    Extracts all per-TCP-flow connection attempts across all 280 valid campaign trials
    into deterministic connection_attempts.csv and sidecar (765 rows).
    """
    if manifest_path is None:
        manifest_path = campaign_dir / "campaign_manifest.json"

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if manifest.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported manifest schema_version: {manifest.get('schema_version')}")

    is_historical, _ = _authenticate_historical_campaign(campaign_dir, manifest, manifest_path)
    slots = manifest.get("matrix_slots", [])
    trials_dir = campaign_dir / "trials"

    rows: List[Dict[str, Any]] = []
    expected_streams_by_trial: Dict[str, Set[str]] = {}
    expected_pcap_sha_by_trial: Dict[str, str] = {}

    for slot in slots:
        for att in slot.get("attempts", []):
            if att.get("status") != "COMPLETED" or att.get("validity") != "VALID_LIVE":
                continue

            trial_id = att["trial_id"]
            if trial_id in expected_streams_by_trial:
                raise ValueError(
                    f"Duplicate COMPLETED/VALID_LIVE trial_id in manifest: {trial_id}"
                )

            tdir = trials_dir / trial_id
            pcap_sha, dissection = _verify_and_dissect_trial_capture(
                tdir, trial_id, slot, att, dissections_cache
            )

            streams = dissection.get("tcp_streams", {})
            expected_streams_by_trial[trial_id] = {str(sid) for sid in streams.keys()}
            expected_pcap_sha_by_trial[trial_id] = pcap_sha

            # Find minimum SYN timestamp in trial
            syn_times = [
                s["syn_time"] for s in streams.values()
                if s.get("syn_time") is not None
            ]
            min_syn_time = min(syn_times) if syn_times else None

            for sid, s in streams.items():
                family = s.get("family", "IPv6")
                c_ep = s.get("client_endpoint", ["", ""])
                s_ep = s.get("server_endpoint", ["", ""])

                syn_time = s.get("syn_time")
                synack_time = s.get("syn_ack_time")
                final_ack_time = s.get("final_ack_time")
                rst_time = s.get("rst_time")

                syn_time_str = f"{syn_time:.6f}" if syn_time is not None else ""
                synack_time_str = f"{synack_time:.6f}" if synack_time is not None else ""
                final_ack_time_str = f"{final_ack_time:.6f}" if final_ack_time is not None else ""
                rst_time_str = f"{rst_time:.6f}" if rst_time is not None else ""

                offset_str = ""
                if syn_time is not None and min_syn_time is not None:
                    offset_ms = (syn_time - min_syn_time) * 1000.0
                    offset_str = f"{offset_ms:.2f}"

                # State machine classification
                hs = s.get("tcp_handshake_completed", False)
                main_get = s.get("main_get", False)
                server_rst = s.get("server_rst_received", False) or s.get("server_rst_validated", False)
                syn_ack = s.get("syn_ack_received", False)

                if hs:
                    if main_get:
                        outcome = ConnectionOutcome.ESTABLISHED_PRIMARY.value
                        is_primary = "True"
                    else:
                        outcome = ConnectionOutcome.ESTABLISHED_ANCILLARY.value
                        is_primary = "False"
                elif server_rst:
                    outcome = ConnectionOutcome.RESET.value
                    is_primary = "False"
                elif not syn_ack:
                    outcome = ConnectionOutcome.NO_SYNACK_TIMEOUT.value
                    is_primary = "False"
                else:
                    outcome = ConnectionOutcome.ABANDONED.value
                    is_primary = "False"

                retrans = s.get("retransmitted_syn_count", 0)

                rows.append({
                    "trial_id": trial_id,
                    "pcap_sha256": pcap_sha,
                    "tcp_stream": str(sid),
                    "family": family,
                    "client_ip": str(c_ep[0]) if len(c_ep) > 0 else "",
                    "client_port": str(c_ep[1]) if len(c_ep) > 1 else "",
                    "server_ip": str(s_ep[0]) if len(s_ep) > 0 else "",
                    "server_port": str(s_ep[1]) if len(s_ep) > 1 else "",
                    "syn_time": syn_time_str,
                    "synack_time": synack_time_str,
                    "final_ack_time": final_ack_time_str,
                    "rst_time": rst_time_str,
                    "offset_from_first_syn_ms": offset_str,
                    "outcome": outcome,
                    "is_primary": is_primary,
                    "retransmitted_syn_count": str(retrans),
                })

    # Deterministic sort: trial_id, syn_time, tcp_stream
    rows.sort(key=lambda r: (r["trial_id"], float(r["syn_time"]) if r["syn_time"] else 0.0, int(r["tcp_stream"])))

    # Fail-closed reconciliation against dissected per-trial stream inventories
    _reconcile_exported_stream_rows(
        rows,
        expected_streams_by_trial,
        expected_pcap_sha_by_trial,
        "Connection attempts",
    )

    # Historical regression invariant (only for authenticated historical baseline)
    if is_historical and len(rows) != HISTORICAL_CONNECTION_FLOWS_COUNT:
        raise ValueError(
            f"Connection attempts accounting mismatch: expected {HISTORICAL_CONNECTION_FLOWS_COUNT} flows, got {len(rows)}"
        )

    csv_path = output_dir / "connection_attempts.csv"
    write_deterministic_csv(csv_path, CONNECTION_ATTEMPTS_CSV_HEADER, rows)
    prov_path = write_provenance_sidecar(csv_path, len(rows), manifest_path)

    return csv_path, prov_path


# ==============================================================================
# Export 3: s5_flow_dissection.csv (95 TCP Flows Across 40 S5 Trials)
# ==============================================================================

def export_s5_flow_dissection(
    campaign_dir: Path = DEFAULT_CAMPAIGN_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    manifest_path: Optional[Path] = None,
    dissections_cache: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[Path, Path]:
    """
    Exports deep flow dissection for the 40 S5 PCAPs, categorizing exactly 95 flows
    into PRIMARY, ANCILLARY, SPECULATIVE, and UNMATCHED (resolving Finding C4-02).
    """
    if manifest_path is None:
        manifest_path = campaign_dir / "campaign_manifest.json"

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if manifest.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported manifest schema_version: {manifest.get('schema_version')}")

    is_historical, _ = _authenticate_historical_campaign(campaign_dir, manifest, manifest_path)
    slots = manifest.get("matrix_slots", [])
    trials_dir = campaign_dir / "trials"

    rows: List[Dict[str, Any]] = []
    expected_s5_streams_by_trial: Dict[str, Set[str]] = {}
    expected_s5_pcap_sha_by_trial: Dict[str, str] = {}

    for slot in slots:
        if slot.get("scenario_id") != "S5":
            continue

        browser = slot["browser"]
        repetition = int(slot["repetition"])

        for att in slot.get("attempts", []):
            if att.get("status") != "COMPLETED" or att.get("validity") != "VALID_LIVE":
                continue

            trial_id = att["trial_id"]
            if trial_id in expected_s5_streams_by_trial:
                raise ValueError(
                    f"Duplicate COMPLETED/VALID_LIVE S5 trial_id in manifest: {trial_id}"
                )

            tdir = trials_dir / trial_id
            pcap_sha, dissection = _verify_and_dissect_trial_capture(
                tdir, trial_id, slot, att, dissections_cache
            )

            streams = dissection.get("tcp_streams", {})
            expected_s5_streams_by_trial[trial_id] = {str(sid) for sid in streams.keys()}
            expected_s5_pcap_sha_by_trial[trial_id] = pcap_sha

            syn_times = [
                s["syn_time"] for s in streams.values()
                if s.get("syn_time") is not None
            ]
            min_syn_time = min(syn_times) if syn_times else None

            for sid, s in streams.items():
                family = s.get("family", "IPv6")
                c_ep = s.get("client_endpoint", ["", ""])
                s_ep = s.get("server_endpoint", ["", ""])

                client_endpoint = f"{c_ep[0]}:{c_ep[1]}" if len(c_ep) >= 2 else ""
                server_endpoint = f"{s_ep[0]}:{s_ep[1]}" if len(s_ep) >= 2 else ""

                syn_time = s.get("syn_time")
                synack_time = s.get("syn_ack_time")
                final_ack_time = s.get("final_ack_time")

                syn_time_str = f"{syn_time:.6f}" if syn_time is not None else ""
                synack_time_str = f"{synack_time:.6f}" if synack_time is not None else ""
                final_ack_time_str = f"{final_ack_time:.6f}" if final_ack_time is not None else ""

                offset_str = ""
                if syn_time is not None and min_syn_time is not None:
                    offset_ms = (syn_time - min_syn_time) * 1000.0
                    offset_str = f"{offset_ms:.2f}"

                hs = s.get("tcp_handshake_completed", False)
                main_get = s.get("main_get", False)
                http_reqs = s.get("http_requests", [])

                if hs:
                    if main_get:
                        flow_category = "PRIMARY"
                        app_op = "DOCUMENT_ROOT"
                        http_method = "GET"
                        http_uri = "/"
                        http_status_code = str(s.get("main_response_code") or s.get("response_code") or 200)
                    elif http_reqs:
                        flow_category = "ANCILLARY"
                        first_req = http_reqs[0]
                        http_method = str(first_req[0]) if len(first_req) > 0 else "GET"
                        http_uri = str(first_req[1]) if len(first_req) > 1 else ""
                        app_op = "FAVICON" if "favicon" in http_uri.lower() else "SUBRESOURCE"
                        resps = s.get("http_responses", [])
                        http_status_code = str(resps[0][0]) if resps else ""
                    else:
                        flow_category = "SPECULATIVE"
                        app_op = "PRECONNECT_IDLE"
                        http_method = ""
                        http_uri = ""
                        http_status_code = ""
                else:
                    flow_category = "UNMATCHED"
                    app_op = "NONE_DROPPED_SYN"
                    http_method = ""
                    http_uri = ""
                    http_status_code = ""

                retrans = s.get("retransmitted_syn_count", 0)

                rows.append({
                    "trial_id": trial_id,
                    "browser": browser,
                    "repetition": repetition,
                    "pcap_sha256": pcap_sha,
                    "tcp_stream": str(sid),
                    "family": family,
                    "client_endpoint": client_endpoint,
                    "server_endpoint": server_endpoint,
                    "syn_time": syn_time_str,
                    "synack_time": synack_time_str,
                    "final_ack_time": final_ack_time_str,
                    "offset_from_first_syn_ms": offset_str,
                    "flow_category": flow_category,
                    "application_operation": app_op,
                    "http_method": http_method,
                    "http_uri": http_uri,
                    "http_status_code": http_status_code,
                    "retransmitted_syn_count": str(retrans),
                })

    # Deterministic sort: trial_id, tcp_stream
    rows.sort(key=lambda r: (r["trial_id"], int(r["tcp_stream"])))

    # Fail-closed reconciliation against dissected S5 per-trial stream inventories
    _reconcile_exported_stream_rows(
        rows,
        expected_s5_streams_by_trial,
        expected_s5_pcap_sha_by_trial,
        "S5 flow dissection",
    )

    # Historical S5 regression invariant (only for authenticated historical baseline)
    if is_historical and len(rows) != HISTORICAL_S5_FLOWS_COUNT:
        raise ValueError(
            f"S5 flow dissection mismatch: expected exactly {HISTORICAL_S5_FLOWS_COUNT} flows, got {len(rows)}"
        )

    csv_path = output_dir / "s5_flow_dissection.csv"
    write_deterministic_csv(csv_path, S5_FLOW_DISSECTION_HEADER, rows)
    prov_path = write_provenance_sidecar(csv_path, len(rows), manifest_path)

    return csv_path, prov_path


# ==============================================================================
# Helper: Validate Campaign Timeline Invariants (Amendment A9 & Rule R5)
# ==============================================================================

def validate_campaign_timeline(
    timeline_rows: List[Dict[str, Any]],
    manifest: Dict[str, Any],
) -> Dict[str, int]:
    """
    Validates complete campaign timeline against authoritative manifest before writing CSV.
    Enforces fail-closed rules:
    - Exactly all valid live trials represented.
    - Full source coverage (HARNESS, PCAP, BROWSER_TELEMETRY) for each valid live trial.
    - Full event field validity across all rows (not just a sample).
    - Chronological event ordering and deterministic indexing.
    - Population event-count reconciliation (valid + exclusions == total).
    """
    valid_trial_ids = set()
    exclusion_trial_ids = set()
    all_attempt_ids = set()

    for slot in manifest.get("matrix_slots", []):
        for att in slot.get("attempts", []):
            tid = att["trial_id"]
            all_attempt_ids.add(tid)
            status = att.get("status", "FAILED")
            validity = att.get("validity", "MEASUREMENT_FAILURE")
            if status == "COMPLETED" and validity == "VALID_LIVE":
                valid_trial_ids.add(tid)
            else:
                exclusion_trial_ids.add(tid)

    # Index timeline rows by trial_id
    timeline_by_trial: Dict[str, List[Dict[str, Any]]] = {}
    for r in timeline_rows:
        tid = r.get("trial_id")
        if not tid or tid not in all_attempt_ids:
            raise ValueError(f"Timeline event has unknown or missing trial_id: {tid!r}")
        timeline_by_trial.setdefault(tid, []).append(r)

    # A. Valid-trial identity
    timeline_trial_ids = set(timeline_by_trial.keys())
    missing_valid = valid_trial_ids - timeline_trial_ids
    if missing_valid:
        raise ValueError(
            f"Timeline validation failed: {len(missing_valid)} valid live trials missing from timeline: {sorted(missing_valid)}"
        )

    unexpected_trials = timeline_trial_ids - (valid_trial_ids | exclusion_trial_ids)
    if unexpected_trials:
        raise ValueError(
            f"Timeline validation failed: unexpected trials found in timeline: {sorted(unexpected_trials)}"
        )

    # B. Per-trial source coverage
    required_valid_sources = {
        EventSource.HARNESS.value,
        EventSource.PCAP.value,
        EventSource.BROWSER_TELEMETRY.value,
    }
    for tid in valid_trial_ids:
        trial_events = timeline_by_trial.get(tid, [])
        sources_present = {ev.get("event_source") for ev in trial_events}
        missing_sources = required_valid_sources - sources_present
        if missing_sources:
            raise ValueError(
                f"Trial {tid}: missing mandatory event source(s) {sorted(missing_sources)}; "
                f"only found {sorted(sources_present)}"
            )

    # C. Event validity across entire generated timeline
    valid_source_enums = {s.value for s in EventSource}
    for idx, ev in enumerate(timeline_rows):
        tid = ev.get("trial_id")
        ev_type = ev.get("event_type")
        if not ev_type or not isinstance(ev_type, str) or not ev_type.strip():
            raise ValueError(f"Row {idx} (trial {tid}): missing or empty event_type")

        ev_source = ev.get("event_source")
        if ev_source not in valid_source_enums:
            raise ValueError(f"Row {idx} (trial {tid}): invalid event_source '{ev_source}'")

        raw_ts = ev.get("event_timestamp_epoch")
        try:
            ts_val = float(raw_ts)
            if not math.isfinite(ts_val):
                raise ValueError("non-finite timestamp")
        except (TypeError, ValueError) as err:
            raise ValueError(f"Row {idx} (trial {tid}): invalid numeric timestamp '{raw_ts}': {err}")

        fam = ev.get("address_family")
        if fam is not None and fam != "" and fam not in ("IPv4", "IPv6"):
            raise ValueError(f"Row {idx} (trial {tid}): invalid address_family '{fam}'")

        stream = ev.get("tcp_stream")
        if stream is not None and stream != "" and not str(stream).isdigit():
            raise ValueError(f"Row {idx} (trial {tid}): invalid tcp_stream '{stream}'")

        src_path = ev.get("source_path")
        if not src_path or not isinstance(src_path, str) or not src_path.strip():
            raise ValueError(f"Row {idx} (trial {tid}): missing or empty source_path")

        if ev_source == EventSource.PCAP.value:
            pcap_sha = ev.get("pcap_sha256")
            if not pcap_sha or not re.fullmatch(r"[0-9a-fA-F]{64}", pcap_sha):
                raise ValueError(
                    f"Row {idx} (trial {tid}): PCAP event missing valid 64-char hex pcap_sha256 digest: '{pcap_sha}'"
                )

    # D. Chronological ordering within each trial
    for tid, t_events in timeline_by_trial.items():
        prev_ts = -1.0
        for seq, ev in enumerate(t_events, start=1):
            cur_idx = int(ev.get("event_index", 0))
            if cur_idx != seq:
                raise ValueError(
                    f"Trial {tid}: event index mismatch at sequence {seq}: expected {seq}, got {cur_idx}"
                )
            cur_ts = float(ev["event_timestamp_epoch"])
            if cur_ts < prev_ts:
                raise ValueError(
                    f"Trial {tid}: chronological ordering inversion at index {cur_idx}: {cur_ts} < {prev_ts}"
                )
            prev_ts = cur_ts

    # E. Event-count reconciliation
    valid_events_count = sum(len(timeline_by_trial.get(tid, [])) for tid in valid_trial_ids)
    exclusion_events_count = sum(len(timeline_by_trial.get(tid, [])) for tid in exclusion_trial_ids)
    total_events_count = len(timeline_rows)

    if valid_events_count + exclusion_events_count != total_events_count:
        raise ValueError(
            f"Event count reconciliation mismatch: valid ({valid_events_count}) + "
            f"exclusion ({exclusion_events_count}) != total ({total_events_count})"
        )

    return {
        "valid_trial_events": valid_events_count,
        "exclusion_events": exclusion_events_count,
        "total_events": total_events_count,
        "valid_trials_count": len(valid_trial_ids),
        "exclusion_trials_count": len(exclusion_trial_ids),
    }


# ==============================================================================
# Export 4: trial_timeline.csv (Multi-Source Unified Timeline)
# ==============================================================================

def export_trial_timeline(
    campaign_dir: Path = DEFAULT_CAMPAIGN_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    manifest_path: Optional[Path] = None,
    dissections_cache: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Tuple[Path, Path]:
    """
    Constructs unified chronological multi-source timeline interleaving HARNESS,
    PCAP, and BROWSER_TELEMETRY events (Amendment A9).
    """
    if manifest_path is None:
        manifest_path = campaign_dir / "campaign_manifest.json"

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if manifest.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported manifest schema_version: {manifest.get('schema_version')}")

    slots = manifest.get("matrix_slots", [])
    trials_dir = campaign_dir / "trials"

    all_timeline_rows: List[Dict[str, Any]] = []

    # Regex patterns for Firefox telemetry
    ff_patterns = [
        ("nsHttpHandler::Init", re.compile(r"nsHttpHandler::Init")),
        ("nsHttpConnectionMgr::Init", re.compile(r"nsHttpConnectionMgr::Init")),
        ("nsHttpChannel::Init", re.compile(r"nsHttpChannel::Init")),
        ("nsHttpConnection::Init", re.compile(r"nsHttpConnection::Init")),
        ("STS_THREAD_INIT", re.compile(r"STS thread init")),
    ]

    for slot in slots:
        browser_name = slot.get("browser")
        for att in slot.get("attempts", []):
            trial_id = att["trial_id"]
            tdir = trials_dir / trial_id
            status = att.get("status", "FAILED")
            validity_cat = att.get("validity", "MEASUREMENT_FAILURE")

            trial_events: List[Dict[str, Any]] = []

            # ------------------------------------------------------------------
            # 1. HARNESS Lifecycle Events
            # ------------------------------------------------------------------
            if status == "COMPLETED" and validity_cat == "VALID_LIVE":
                rjson_path = tdir / "result.json"
                if not rjson_path.is_file():
                    raise FileNotFoundError(
                        f"Trial {trial_id}: mandatory result file missing at {rjson_path} for COMPLETED/VALID_LIVE trial"
                    )
                try:
                    with open(rjson_path, "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)
                except Exception as e:
                    raise ValueError(
                        f"Trial {trial_id}: invalid JSON in result record at {rjson_path}: {e}"
                    )
                ts_dict = rdata.get("timestamps")
                if not isinstance(ts_dict, dict) or not ts_dict:
                    raise ValueError(
                        f"Trial {trial_id}: mandatory timestamps dictionary missing or empty in {rjson_path}"
                    )

                pcap_path = tdir / "capture.pcap"
                if not pcap_path.is_file():
                    raise FileNotFoundError(
                        f"Trial {trial_id}: mandatory packet capture missing at {pcap_path} for VALID_LIVE trial"
                    )
                pcap_sha = compute_sha256(pcap_path)

            elif validity_cat == "CLEANUP_FAILURE":
                rjson_path = tdir / "failed_attempt_record.json"
                if not rjson_path.is_file():
                    raise FileNotFoundError(
                        f"Trial {trial_id}: mandatory failed attempt record missing at {rjson_path} for CLEANUP_FAILURE exclusion"
                    )
                try:
                    with open(rjson_path, "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)
                except Exception as e:
                    raise ValueError(
                        f"Trial {trial_id}: invalid JSON in failed attempt record at {rjson_path}: {e}"
                    )
                if rdata.get("trial_id") != trial_id:
                    raise ValueError(
                        f"Trial {trial_id}: trial_id mismatch in failed attempt record: got {rdata.get('trial_id')}"
                    )
                ts_dict = rdata.get("timestamps")
                if not isinstance(ts_dict, dict) or not ts_dict:
                    raise ValueError(
                        f"Trial {trial_id}: mandatory timestamps dictionary missing or empty in {rjson_path}"
                    )
                pcap_path = tdir / "capture.pcap"
                pcap_sha = ""
            else:
                rjson_path = tdir / "failed_attempt_record.json"
                if rjson_path.is_file():
                    with open(rjson_path, "r", encoding="utf-8") as rf:
                        rdata = json.load(rf)
                    if rdata.get("trial_id") != trial_id:
                        raise ValueError(
                            f"Trial {trial_id}: trial_id mismatch in failed attempt record: got {rdata.get('trial_id')}"
                        )
                    ts_dict = rdata.get("timestamps", {})
                else:
                    rdata = {}
                    ts_dict = {}
                pcap_path = tdir / "capture.pcap"
                pcap_sha = ""

            harness_lifecycle_map = [
                ("start_time", "TRIAL_START", "Harness initiates trial setup"),
                ("scenario_applied_time", "SCENARIO_APPLIED", "Impairment rules applied"),
                ("capture_start_time", "CAPTURE_START", "Packet capture started"),
                ("browser_start_time", "BROWSER_LAUNCH", "Browser process spawned"),
                ("browser_end_time", "BROWSER_EXIT", "Browser process exited"),
                ("capture_stop_time", "CAPTURE_STOP", "Packet capture terminated"),
                ("baseline_restored_time", "BASELINE_RESTORED", "Network baseline restored"),
                ("end_time", "TRIAL_END", "Trial execution complete"),
            ]

            try:
                source_rel_result = str(rjson_path.resolve().relative_to(REPO_ROOT.resolve())) if rjson_path.is_file() else f"trials/{trial_id}/result.json"
            except ValueError:
                source_rel_result = str(rjson_path)

            try:
                source_rel_pcap = str(pcap_path.resolve().relative_to(REPO_ROOT.resolve())) if pcap_path and pcap_path.is_file() else ""
            except ValueError:
                source_rel_pcap = str(pcap_path)

            for key, ev_type, desc in harness_lifecycle_map:
                iso_val = ts_dict.get(key)
                if iso_val:
                    try:
                        dt = datetime.fromisoformat(iso_val)
                        epoch_sec = dt.timestamp()
                        trial_events.append({
                            "timestamp": epoch_sec,
                            "event_source": EventSource.HARNESS.value,
                            "event_type": ev_type,
                            "address_family": "",
                            "tcp_stream": "",
                            "frame_number": "",
                            "details": desc,
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_result,
                        })
                    except Exception as err:
                        raise ValueError(f"Trial {trial_id}: invalid ISO timestamp for {key} in {rjson_path}: {err}")

            # ------------------------------------------------------------------
            # 2. PCAP Events (from authentic capture.pcap)
            # ------------------------------------------------------------------
            if status == "COMPLETED" and validity_cat == "VALID_LIVE":
                hostname = f"{trial_id}.he.test"
                dissection = get_or_dissect_pcap(
                    tdir, trial_id, hostname, dissections_cache, pcap_sha256=pcap_sha
                )

                # DNS Transactions
                for dns_tx in dissection.get("dns_transactions", []):
                    q_time = dns_tx.get("query_time")
                    q_frame = dns_tx.get("query_frame")
                    qname = dns_tx.get("qname", "")
                    qtype = dns_tx.get("qtype", "")
                    trans = dns_tx.get("transport", "UDP")

                    if q_time is not None:
                        trial_events.append({
                            "timestamp": q_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "DNS_QUERY",
                            "address_family": "IPv4" if trans == "UDP" else "",
                            "tcp_stream": "",
                            "frame_number": str(q_frame) if q_frame else "",
                            "details": f"DNS query {qtype} for {qname} via {trans}",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    r_time = dns_tx.get("response_time")
                    r_frame = dns_tx.get("response_frame")
                    rcode = dns_tx.get("rcode", "NOERROR")
                    answers = dns_tx.get("answers", [])
                    if r_time is not None:
                        trial_events.append({
                            "timestamp": r_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "DNS_RESPONSE",
                            "address_family": "IPv4" if trans == "UDP" else "",
                            "tcp_stream": "",
                            "frame_number": str(r_frame) if r_frame else "",
                            "details": f"DNS response {rcode} for {qname} ({len(answers)} answers: {answers})",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                # TCP Streams
                streams = dissection.get("tcp_streams", {})
                for sid, s in streams.items():
                    fam = s.get("family", "IPv6")
                    c_ep = s.get("client_endpoint", ["", ""])
                    s_ep = s.get("server_endpoint", ["", ""])
                    ep_desc = f"{c_ep[0]}:{c_ep[1]} -> {s_ep[0]}:{s_ep[1]}" if len(c_ep) >= 2 and len(s_ep) >= 2 else ""

                    # SYN
                    syn_time = s.get("syn_time")
                    syn_frame = s.get("syn_frame")
                    if syn_time is not None:
                        trial_events.append({
                            "timestamp": syn_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "TCP_SYN",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(syn_frame) if syn_frame else "",
                            "details": f"TCP SYN on stream {sid} ({fam}) {ep_desc}",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # SYN/ACK
                    synack_time = s.get("syn_ack_time")
                    synack_frame = s.get("syn_ack_frame")
                    if synack_time is not None:
                        trial_events.append({
                            "timestamp": synack_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "TCP_SYNACK",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(synack_frame) if synack_frame else "",
                            "details": f"TCP SYN/ACK on stream {sid} ({fam})",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # Final ACK
                    final_ack_time = s.get("final_ack_time")
                    final_ack_frame = s.get("final_ack_frame")
                    if final_ack_time is not None:
                        trial_events.append({
                            "timestamp": final_ack_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "TCP_FINAL_ACK",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(final_ack_frame) if final_ack_frame else "",
                            "details": f"TCP final ACK on stream {sid} ({fam}) [ESTABLISHED]",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # RST
                    rst_time = s.get("rst_time")
                    rst_frame = s.get("rst_frame")
                    if rst_time is not None:
                        trial_events.append({
                            "timestamp": rst_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "TCP_RST",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(rst_frame) if rst_frame else "",
                            "details": f"TCP RST on stream {sid} ({fam})",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # First Payload
                    fp_time = s.get("first_payload_time")
                    fp_frame = s.get("first_payload_frame")
                    if fp_time is not None:
                        trial_events.append({
                            "timestamp": fp_time,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "TCP_FIRST_PAYLOAD",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(fp_frame) if fp_frame else "",
                            "details": f"First server data payload on stream {sid} ({fam})",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # HTTP requests
                    for req in s.get("http_requests", []):
                        m_str, u_str, fnum, t_ep = req[0], req[1], req[2], req[3]
                        trial_events.append({
                            "timestamp": t_ep,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "HTTP_GET" if m_str == "GET" else "HTTP_REQUEST",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(fnum),
                            "details": f"HTTP {m_str} {u_str} on stream {sid}",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

                    # HTTP responses
                    for resp in s.get("http_responses", []):
                        code, fnum, t_ep = resp[0], resp[1], resp[2]
                        trial_events.append({
                            "timestamp": t_ep,
                            "event_source": EventSource.PCAP.value,
                            "event_type": "HTTP_RESPONSE_HEADERS",
                            "address_family": fam,
                            "tcp_stream": str(sid),
                            "frame_number": str(fnum),
                            "details": f"HTTP response {code} on stream {sid}",
                            "pcap_sha256": pcap_sha,
                            "source_path": source_rel_pcap,
                        })

            # ------------------------------------------------------------------
            # 3. BROWSER_TELEMETRY Events
            # ------------------------------------------------------------------
            if status == "COMPLETED" and validity_cat == "VALID_LIVE":
                effective_browser = browser_name or rdata.get("browser", {}).get("name")
                if effective_browser == "google-chrome":
                    netlog_path = tdir / "netlog.json"
                    if not netlog_path.is_file():
                        raise FileNotFoundError(
                            f"Trial {trial_id}: mandatory Chrome NetLog file missing at {netlog_path} for VALID_LIVE trial"
                        )
                    try:
                        with open(netlog_path, "r", encoding="utf-8") as nf:
                            ndata = json.load(nf)
                    except Exception as err:
                        raise ValueError(
                            f"Trial {trial_id}: invalid JSON in Chrome NetLog at {netlog_path}: {err}"
                        )
                    offset_ms = ndata.get("constants", {}).get("timeTickOffset", 0)
                    evt_types = ndata.get("constants", {}).get("logEventTypes", {})
                    evt_inv = {v: k for k, v in evt_types.items()}

                    chrome_salient = {
                        "URL_REQUEST_START_JOB",
                        "HOST_RESOLVER_MANAGER_REQUEST",
                        "TCP_CONNECT_JOB_CONNECT",
                        "SOCKET_CONNECT",
                        "HTTP_TRANSACTION_SEND_REQUEST",
                        "HTTP_TRANSACTION_READ_RESPONSE_HEADERS",
                    }

                    try:
                        source_rel_netlog = str(netlog_path.resolve().relative_to(REPO_ROOT.resolve()))
                    except ValueError:
                        source_rel_netlog = str(netlog_path)
                    for ev in ndata.get("events", []):
                        ename = evt_inv.get(ev.get("type"))
                        if ename in chrome_salient:
                            tick = int(ev.get("time", 0))
                            epoch_sec = (offset_ms + tick) / 1000.0
                            phase = ev.get("phase", 0)
                            trial_events.append({
                                "timestamp": epoch_sec,
                                "event_source": EventSource.BROWSER_TELEMETRY.value,
                                "event_type": ename,
                                "address_family": "",
                                "tcp_stream": "",
                                "frame_number": "",
                                "details": f"NetLog {ename} (phase={phase})",
                                "pcap_sha256": pcap_sha,
                                "source_path": source_rel_netlog,
                            })

                elif effective_browser == "firefox":
                    ff_log = tdir / "browser_telemetry.log"
                    if not ff_log.is_file():
                        raise FileNotFoundError(
                            f"Trial {trial_id}: mandatory Firefox telemetry log missing at {ff_log} for VALID_LIVE trial"
                        )
                    try:
                        source_rel_ff = str(ff_log.resolve().relative_to(REPO_ROOT.resolve()))
                    except ValueError:
                        source_rel_ff = str(ff_log)
                    with open(ff_log, "r", encoding="utf-8", errors="replace") as ff:
                        for line in ff:
                            matched_type = None
                            for name, pat in ff_patterns:
                                if pat.search(line):
                                    matched_type = name
                                    break
                            if matched_type:
                                # Extract timestamp: 2026-10-29 20:59:30.209532 UTC
                                match_ts = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+UTC", line)
                                if match_ts:
                                    dt = datetime.strptime(match_ts.group(1), "%Y-%m-%d %H:%M:%S.%f")
                                    epoch_sec = dt.replace(tzinfo=timezone.utc).timestamp()
                                    trial_events.append({
                                        "timestamp": epoch_sec,
                                        "event_source": EventSource.BROWSER_TELEMETRY.value,
                                        "event_type": matched_type,
                                        "address_family": "",
                                        "tcp_stream": "",
                                        "frame_number": "",
                                        "details": line.strip()[:160],
                                        "pcap_sha256": pcap_sha,
                                        "source_path": source_rel_ff,
                                    })
                else:
                    netlog_path = tdir / "netlog.json"
                    ff_log = tdir / "browser_telemetry.log"
                    if netlog_path.is_file():
                        try:
                            with open(netlog_path, "r", encoding="utf-8") as nf:
                                ndata = json.load(nf)
                        except Exception as err:
                            raise ValueError(
                                f"Trial {trial_id}: invalid JSON in Chrome NetLog at {netlog_path}: {err}"
                            )
                        offset_ms = ndata.get("constants", {}).get("timeTickOffset", 0)
                        evt_types = ndata.get("constants", {}).get("logEventTypes", {})
                        evt_inv = {v: k for k, v in evt_types.items()}
                        chrome_salient = {
                            "URL_REQUEST_START_JOB",
                            "HOST_RESOLVER_MANAGER_REQUEST",
                            "TCP_CONNECT_JOB_CONNECT",
                            "SOCKET_CONNECT",
                            "HTTP_TRANSACTION_SEND_REQUEST",
                            "HTTP_TRANSACTION_READ_RESPONSE_HEADERS",
                        }
                        try:
                            source_rel_netlog = str(netlog_path.resolve().relative_to(REPO_ROOT.resolve()))
                        except ValueError:
                            source_rel_netlog = str(netlog_path)
                        for ev in ndata.get("events", []):
                            ename = evt_inv.get(ev.get("type"))
                            if ename in chrome_salient:
                                tick = int(ev.get("time", 0))
                                epoch_sec = (offset_ms + tick) / 1000.0
                                phase = ev.get("phase", 0)
                                trial_events.append({
                                    "timestamp": epoch_sec,
                                    "event_source": EventSource.BROWSER_TELEMETRY.value,
                                    "event_type": ename,
                                    "address_family": "",
                                    "tcp_stream": "",
                                    "frame_number": "",
                                    "details": f"NetLog {ename} (phase={phase})",
                                    "pcap_sha256": pcap_sha,
                                    "source_path": source_rel_netlog,
                                })
                    elif ff_log.is_file():
                        try:
                            source_rel_ff = str(ff_log.resolve().relative_to(REPO_ROOT.resolve()))
                        except ValueError:
                            source_rel_ff = str(ff_log)
                        with open(ff_log, "r", encoding="utf-8", errors="replace") as ff:
                            for line in ff:
                                matched_type = None
                                for name, pat in ff_patterns:
                                    if pat.search(line):
                                        matched_type = name
                                        break
                                if matched_type:
                                    match_ts = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+UTC", line)
                                    if match_ts:
                                        dt = datetime.strptime(match_ts.group(1), "%Y-%m-%d %H:%M:%S.%f")
                                        epoch_sec = dt.replace(tzinfo=timezone.utc).timestamp()
                                        trial_events.append({
                                            "timestamp": epoch_sec,
                                            "event_source": EventSource.BROWSER_TELEMETRY.value,
                                            "event_type": matched_type,
                                            "address_family": "",
                                            "tcp_stream": "",
                                            "frame_number": "",
                                            "details": line.strip()[:160],
                                            "pcap_sha256": pcap_sha,
                                            "source_path": source_rel_ff,
                                        })
                    else:
                        raise FileNotFoundError(
                            f"Trial {trial_id}: mandatory browser telemetry file missing at {tdir} for VALID_LIVE trial"
                        )

                # Ensure valid live trial produced all 3 expected event sources
                trial_sources = {ev["event_source"] for ev in trial_events}
                missing_trial_sources = {
                    EventSource.HARNESS.value,
                    EventSource.PCAP.value,
                    EventSource.BROWSER_TELEMETRY.value,
                } - trial_sources
                if missing_trial_sources:
                    raise ValueError(
                        f"Trial {trial_id}: missing mandatory event source(s) {sorted(missing_trial_sources)} for VALID_LIVE trial"
                    )

            # Sort events chronologically within trial
            trial_events.sort(key=lambda e: float(e["timestamp"]))

            # Assign sequential event_index and format row
            for idx, ev in enumerate(trial_events, start=1):
                all_timeline_rows.append({
                    "trial_id": trial_id,
                    "event_index": idx,
                    "event_timestamp_epoch": f"{float(ev['timestamp']):.6f}",
                    "event_source": ev["event_source"],
                    "event_type": ev["event_type"],
                    "address_family": ev["address_family"],
                    "tcp_stream": ev["tcp_stream"],
                    "frame_number": ev["frame_number"],
                    "details": ev["details"],
                    "pcap_sha256": ev["pcap_sha256"],
                    "source_path": ev["source_path"],
                })

    # Stable global sort: trial_id, event_index
    all_timeline_rows.sort(key=lambda r: (r["trial_id"], int(r["event_index"])))

    # Comprehensive fail-closed campaign timeline validation before writing CSV
    validate_campaign_timeline(all_timeline_rows, manifest)

    csv_path = output_dir / "trial_timeline.csv"
    write_deterministic_csv(csv_path, TRIAL_TIMELINE_CSV_HEADER, all_timeline_rows)
    prov_path = write_provenance_sidecar(csv_path, len(all_timeline_rows), manifest_path)

    return csv_path, prov_path


def export_rfc8305_assessment(
    campaign_dir: Path,
    output_dir: Path,
    manifest_path: Path,
    rederived_dir: Optional[Path] = None,
) -> Tuple[Path, Path]:
    """Generates deterministic rfc8305_assessment.csv adhering to Amendment A13."""
    with open(manifest_path, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)
    if manifest.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
        raise ValueError(f"Unsupported manifest schema_version: {manifest.get('schema_version')}")

    trials_dir = campaign_dir / "trials"
    valid_trials = []
    seen_trial_ids: Set[str] = set()
    for slot in manifest.get("matrix_slots", []):
        for att in slot.get("attempts", []):
            if att.get("status") != "COMPLETED" or att.get("validity") != "VALID_LIVE":
                continue
            tid = att["trial_id"]
            if tid in seen_trial_ids:
                raise ValueError(f"Duplicate COMPLETED/VALID_LIVE trial_id in manifest: {tid}")
            seen_trial_ids.add(tid)
            tdir = trials_dir / tid
            _verify_trial_result_and_capture(tdir, tid, slot, att)
            trial_ev = load_trial_from_json(tdir / "result.json")
            valid_trials.append(trial_ev)

    assessments = assess_rfc8305_conformance(valid_trials)
    csv_content = generate_rfc8305_csv({"rfc8305_assessment": assessments})

    csv_path = output_dir / "rfc8305_assessment.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        f.write(csv_content)

    prov_path = write_provenance_sidecar(
        target_csv=csv_path,
        row_count=len(assessments),
        manifest_path=manifest_path,
        rederived_dir=rederived_dir,
    )
    return csv_path, prov_path


# ==============================================================================
# CLI Entrypoint & Pipeline Coordinator
# ==============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic Evidence Exporter for PS-028 Happy Eyeballs Measurement Lab"
    )
    parser.add_argument(
        "--campaign-dir",
        type=Path,
        default=DEFAULT_CAMPAIGN_DIR,
        help="Path to campaign directory",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Explicit path to campaign_manifest.json (overrides --campaign-dir)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Directory to write derived CSV and provenance files",
    )
    parser.add_argument(
        "--rederived-dir",
        type=Path,
        default=None,
        help="Directory containing rederived 1.1.0 trial JSONs (defaults to historical rederived dir only for historical campaign)",
    )
    parser.add_argument(
        "--target",
        choices=["all", "attempts", "connection_attempts", "s5_flows", "timeline", "rfc8305"],
        default="all",
        help="Target export dataset",
    )

    args = parser.parse_args()

    manifest_path = args.manifest or (args.campaign_dir / "campaign_manifest.json")
    if not manifest_path.is_file():
        print(f"[ERROR] Campaign manifest not found at {manifest_path}", file=sys.stderr)
        return 1

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest_head = json.load(f)
        if manifest_head.get("schema_version") not in SUPPORTED_SCHEMA_VERSIONS:
            print(
                f"[ERROR] Unsupported manifest schema_version: {manifest_head.get('schema_version')}",
                file=sys.stderr,
            )
            return 1
        # Avoid stale historical record cross-contamination: only default rederived_dir when authenticated
        _, can_use_canonical_rederived = _authenticate_historical_campaign(
            args.campaign_dir, manifest_head, manifest_path
        )
        if args.rederived_dir is None and can_use_canonical_rederived:
            args.rederived_dir = DEFAULT_REDERIVED_DIR
    except Exception as e:
        print(f"[ERROR] Corrupt, unparseable, or unauthenticated manifest at {manifest_path}: {e}", file=sys.stderr)
        return 1

    args.output_dir.mkdir(parents=True, exist_ok=True)
    dissections_cache: Dict[str, Dict[str, Any]] = {}

    print("================================================================================")
    print("PS-028 Milestone 3: Deterministic Campaign Evidence Export Pipeline")
    print(f"Manifest:      {manifest_path}")
    print(f"Output Dir:    {args.output_dir}")
    print(f"Target:        {args.target}")
    print("================================================================================")

    try:
        if args.target in ("all", "attempts"):
            print("[INFO] Generating attempts.csv...")
            c_path, p_path = export_attempts_ledger(
                campaign_dir=args.campaign_dir,
                output_dir=args.output_dir,
                manifest_path=manifest_path,
                rederived_dir=args.rederived_dir,
            )
            print(f"[OK] attempts.csv created ({c_path})")

        if args.target in ("all", "connection_attempts"):
            print("[INFO] Generating connection_attempts.csv...")
            c_path, p_path = export_connection_attempts(
                campaign_dir=args.campaign_dir,
                output_dir=args.output_dir,
                manifest_path=manifest_path,
                dissections_cache=dissections_cache,
            )
            print(f"[OK] connection_attempts.csv created ({c_path})")

        if args.target in ("all", "s5_flows"):
            print("[INFO] Generating s5_flow_dissection.csv...")
            c_path, p_path = export_s5_flow_dissection(
                campaign_dir=args.campaign_dir,
                output_dir=args.output_dir,
                manifest_path=manifest_path,
                dissections_cache=dissections_cache,
            )
            print(f"[OK] s5_flow_dissection.csv created ({c_path})")

        if args.target in ("all", "timeline"):
            print("[INFO] Generating trial_timeline.csv...")
            c_path, p_path = export_trial_timeline(
                campaign_dir=args.campaign_dir,
                output_dir=args.output_dir,
                manifest_path=manifest_path,
                dissections_cache=dissections_cache,
            )
            print(f"[OK] trial_timeline.csv created ({c_path})")

        if args.target in ("all", "rfc8305"):
            print("[INFO] Generating rfc8305_assessment.csv...")
            c_path, p_path = export_rfc8305_assessment(
                campaign_dir=args.campaign_dir,
                output_dir=args.output_dir,
                manifest_path=manifest_path,
                rederived_dir=args.rederived_dir,
            )
            print(f"[OK] rfc8305_assessment.csv created ({c_path})")

        print("================================================================================")
        print("[SUCCESS] All requested evidence exports generated deterministically.")
        print("================================================================================")
        return 0

    except Exception as exc:
        print(f"[FATAL] Export pipeline failed: {exc}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
