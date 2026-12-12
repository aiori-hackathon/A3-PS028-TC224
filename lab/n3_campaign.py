#!/usr/bin/env python3
"""
PS-028 N3.1-C Randomized-Block Campaign Runner & Scientific Outcome Accounting.

Provides:
1. Versioned N3 experimental matrix contract (ps028-n3-experimental-matrix-v1.0).
2. Deterministic randomized-block schedule materialization (ps028-fisher-yates-block-v1).
3. Planned-slot vs. acquisition-attempt separation with immutable attempt directories.
4. Versioned N3 scientific outcome & denominator accounting (ps028-n3-outcome-v1.0).
5. Atomic campaign manifest, fail-closed baseline/cleanup enforcement, and strict resume.
6. Planning-only 6-condition, 60-slot pilot matrix generator (never executes live trials).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import lab.capture_telemetry as capture_telemetry
import lab.concurrency as concurrency
import lab.impair as impair
import lab.run_trial as run_trial

N3_MATRIX_SCHEMA_VERSION = "ps028-n3-experimental-matrix-v1.0"
N3_SCHEDULE_SCHEMA_VERSION = "ps028-n3-schedule-v1.0"
N3_OUTCOME_SCHEMA_VERSION = "ps028-n3-outcome-v1.0"
N3_MANIFEST_SCHEMA_VERSION = "ps028-n3-campaign-manifest-v1.0"
N3_CALIBRATION_READINESS_SCHEMA_VERSION = "ps028-n3-calibration-readiness-v1.0"
RANDOMIZATION_ALGORITHM_ID = "ps028-fisher-yates-block-v1"

ALLOWED_EXECUTION_MODES = frozenset({
    "OFFLINE_PLANNING",
    "HOST_CALIBRATION",
    "SCIENTIFIC_ACQUISITION",
})

ALLOWED_EXPERIMENT_PURPOSES = frozenset({"pilot", "exploratory", "confirmatory"})
SUPPORTED_N3_BROWSERS = frozenset({"google-chrome", "firefox"})
MAX_N3_REPETITION_BLOCKS = 100
MAX_N3_PLANNED_SLOTS = 10000

ELIGIBLE_OUTCOME_CATEGORIES = frozenset({
    "IPV6_SUCCESS",
    "IPV4_SUCCESS",
    "VALID_UNSUCCESSFUL_CONNECTION",
    "UNRESOLVED_OUTCOME",
})
ALL_ATTEMPT_OUTCOME_CATEGORIES = ELIGIBLE_OUTCOME_CATEGORIES | frozenset({
    "INSTRUMENTATION_INVALID",
    "SAFETY_OR_CLEANUP_FAILURE",
    "INTERRUPTED",
})
DEFAULT_RETRY_ELIGIBLE_CATEGORIES = frozenset({
    "INSTRUMENTATION_INVALID",
    "INTERRUPTED",
})

DEFAULT_N3_PRIVATE_CAMPAIGNS_DIR = (
    Path.home() / "ps028-private-evidence" / "national-round-6SFBEti4" / "n3-campaigns"
)


class N3CampaignError(Exception):
    """Base error for N3.1-C campaign planning, execution, and resume."""


class N3MatrixValidationError(N3CampaignError):
    """Raised when an N3 experimental matrix violates contract rules."""


class N3ResumeError(N3CampaignError):
    """Raised when resume reconciliation detects tampering, corruption, or mismatch."""


class N3SafetyHaltError(N3CampaignError):
    """Raised when baseline verification or post-trial cleanup fails."""


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp.{os.getpid()}_{time.time_ns()}")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(payload, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dir_fd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def validate_n3_matrix(matrix: Any) -> Dict[str, Any]:
    """
    Strictly validate an N3 experimental matrix against ps028-n3-experimental-matrix-v1.0.
    Returns normalized matrix dict with deterministic `matrix_sha256`.
    """
    if type(matrix) is not dict:
        raise N3MatrixValidationError("Matrix must be a JSON object")

    required_keys = {
        "schema_version",
        "protocol_id",
        "experiment_purpose",
        "conditions",
        "browsers",
        "repetition_blocks",
        "seed",
        "randomization_algorithm",
        "acquisition_protocol",
        "retry_policy",
        "required_quality_dimensions",
    }
    missing = sorted(required_keys - set(matrix.keys()))
    if missing:
        raise N3MatrixValidationError(f"Matrix missing required keys: {missing}")

    if matrix["schema_version"] != N3_MATRIX_SCHEMA_VERSION:
        raise N3MatrixValidationError(
            f"Unsupported matrix schema_version {matrix['schema_version']!r}; expected {N3_MATRIX_SCHEMA_VERSION!r}"
        )

    protocol_id = matrix["protocol_id"]
    if type(protocol_id) is not str or not protocol_id.strip():
        raise N3MatrixValidationError("protocol_id must be a non-empty string")

    purpose = matrix["experiment_purpose"]
    if purpose not in ALLOWED_EXPERIMENT_PURPOSES:
        raise N3MatrixValidationError(
            f"Invalid experiment_purpose {purpose!r}; must be one of {sorted(ALLOWED_EXPERIMENT_PURPOSES)}"
        )

    raw_conditions = matrix["conditions"]
    if type(raw_conditions) is not list or not raw_conditions:
        raise N3MatrixValidationError("conditions must be a non-empty list")

    seen_cids = set()
    normalized_conditions: List[Dict[str, Any]] = []
    for idx, raw_cond in enumerate(raw_conditions):
        if type(raw_cond) is not dict:
            raise N3MatrixValidationError(f"Condition[{idx}] must be a dict")
        # Accept either {"parameters": {...}, "label": ...} or bare parameter dict
        if "parameters" in raw_cond:
            p_raw = raw_cond["parameters"]
            label = raw_cond.get("label")
        else:
            p_raw = raw_cond
            label = None
        try:
            v = impair.validate_n3_parameters(p_raw)
        except impair.ImpairmentError as exc:
            raise N3MatrixValidationError(f"Condition[{idx}] invalid: {exc}") from exc
        cid, _, csha = impair.canonical_n3_condition_id(v)
        if cid in seen_cids:
            raise N3MatrixValidationError(f"Duplicate canonical condition rejected: {cid}")
        seen_cids.add(cid)
        entry: Dict[str, Any] = {
            "condition_id": cid,
            "condition_sha256": csha,
            "parameters": v,
        }
        if label is not None:
            entry["label"] = str(label)
        normalized_conditions.append(entry)

    raw_browsers = matrix["browsers"]
    if type(raw_browsers) is not list or not raw_browsers:
        raise N3MatrixValidationError("browsers must be a non-empty list")
    seen_browsers = set()
    normalized_browsers: List[str] = []
    for b in raw_browsers:
        if type(b) is not str or b not in SUPPORTED_N3_BROWSERS:
            raise N3MatrixValidationError(
                f"Unsupported browser {b!r}; allowed: {sorted(SUPPORTED_N3_BROWSERS)}"
            )
        if b in seen_browsers:
            raise N3MatrixValidationError(f"Duplicate browser cohort rejected: {b!r}")
        seen_browsers.add(b)
        normalized_browsers.append(b)

    rep_blocks = matrix["repetition_blocks"]
    if type(rep_blocks) is not int or not (1 <= rep_blocks <= MAX_N3_REPETITION_BLOCKS):
        raise N3MatrixValidationError(
            f"repetition_blocks must be an integer in [1, {MAX_N3_REPETITION_BLOCKS}], got {rep_blocks!r}"
        )

    seed = matrix["seed"]
    if type(seed) is not int or seed < 0:
        raise N3MatrixValidationError(f"seed must be a non-negative integer, got {seed!r}")

    algo = matrix["randomization_algorithm"]
    if algo != RANDOMIZATION_ALGORITHM_ID:
        raise N3MatrixValidationError(
            f"Unsupported randomization_algorithm {algo!r}; expected {RANDOMIZATION_ALGORITHM_ID!r}"
        )

    planned_slots = len(normalized_conditions) * len(normalized_browsers) * rep_blocks
    if planned_slots > MAX_N3_PLANNED_SLOTS:
        raise N3MatrixValidationError(
            f"Planned slot count {planned_slots} exceeds maximum allowed {MAX_N3_PLANNED_SLOTS}"
        )

    if "expected_planned_slots" in matrix and matrix["expected_planned_slots"] != planned_slots:
        raise N3MatrixValidationError(
            f"expected_planned_slots ({matrix['expected_planned_slots']}) != computed ({planned_slots})"
        )

    retry_policy = matrix["retry_policy"]
    if type(retry_policy) is not dict:
        raise N3MatrixValidationError("retry_policy must be a dict")
    max_att = retry_policy.get("max_attempts_per_slot")
    if type(max_att) is not int or not (1 <= max_att <= 5):
        raise N3MatrixValidationError("retry_policy.max_attempts_per_slot must be int in [1, 5]")
    if retry_policy.get("never_retry_valid_outcomes") is not True:
        raise N3MatrixValidationError("retry_policy.never_retry_valid_outcomes must be True")

    req_qual = matrix["required_quality_dimensions"]
    if type(req_qual) is not list or not req_qual:
        raise N3MatrixValidationError("required_quality_dimensions must be a non-empty list")

    canonical_payload = {
        "schema_version": N3_MATRIX_SCHEMA_VERSION,
        "protocol_id": protocol_id.strip(),
        "experiment_purpose": purpose,
        "conditions": normalized_conditions,
        "browsers": normalized_browsers,
        "repetition_blocks": rep_blocks,
        "seed": seed,
        "randomization_algorithm": algo,
        "acquisition_protocol": matrix["acquisition_protocol"],
        "retry_policy": retry_policy,
        "required_quality_dimensions": list(req_qual),
        "expected_planned_slots": planned_slots,
    }
    if "planning_status" in matrix:
        canonical_payload["planning_status"] = matrix["planning_status"]

    canonical_json = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    matrix_sha256 = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    canonical_payload["matrix_sha256"] = matrix_sha256
    return canonical_payload


def materialize_n3_schedule(matrix: Dict[str, Any]) -> Dict[str, Any]:
    """
    Materialize a deterministic randomized-block schedule from a validated N3 matrix.
    Each repetition block contains every (condition, browser) pair exactly once,
    shuffled jointly via Fisher-Yates (`random.Random(seed)`).
    """
    validated = validate_n3_matrix(matrix)
    rng = random.Random(validated["seed"])

    slots: List[Dict[str, Any]] = []
    pos = 1
    for block_num in range(1, validated["repetition_blocks"] + 1):
        block_id = f"block-{block_num:03d}"
        block_pairs = [
            (cond, browser)
            for cond in validated["conditions"]
            for browser in validated["browsers"]
        ]
        rng.shuffle(block_pairs)
        for cond, browser in block_pairs:
            slot_id = f"n3-slot-{pos:04d}-b{block_num:03d}-{cond['condition_id']}-{browser}"
            slots.append({
                "slot_id": slot_id,
                "execution_position": pos,
                "block_id": block_id,
                "block_number": block_num,
                "condition_id": cond["condition_id"],
                "condition_sha256": cond["condition_sha256"],
                "parameters": dict(cond["parameters"]),
                "browser": browser,
            })
            pos += 1

    sched_core = {
        "schema_version": N3_SCHEDULE_SCHEMA_VERSION,
        "matrix_sha256": validated["matrix_sha256"],
        "seed": validated["seed"],
        "randomization_algorithm": validated["randomization_algorithm"],
        "total_planned_slots": len(slots),
        "slots": slots,
    }
    sched_json = json.dumps(sched_core, sort_keys=True, separators=(",", ":"))
    sched_core["schedule_sha256"] = hashlib.sha256(sched_json.encode("utf-8")).hexdigest()
    return sched_core


def build_n3_pilot_matrix(seed: int = 20261211) -> Dict[str, Any]:
    """
    Build the planning-only 6-condition, 2-browser, 5-block (60-slot) N3 pilot matrix.
    Explicitly labeled as pilot planning, NOT acquired evidence.
    """
    raw = {
        "schema_version": N3_MATRIX_SCHEMA_VERSION,
        "protocol_id": "ps028-n3-pilot-v1",
        "experiment_purpose": "pilot",
        "planning_status": "PILOT_PLANNING_ONLY_NOT_ACQUIRED_EVIDENCE",
        "conditions": [
            {
                "label": "Condition 1 - Healthy control",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 20, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0},
            },
            {
                "label": "Condition 2 - Moderate IPv6 delay",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 300, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0},
            },
            {
                "label": "Condition 3 - Severe IPv6 delay",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 800, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 0},
            },
            {
                "label": "Condition 4 - AAAA delay",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 20, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 100, "ipv6_syn_packet_loss_pct": 0},
            },
            {
                "label": "Condition 5 - Combined RTT and DNS delay",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 300, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 250, "ipv6_syn_packet_loss_pct": 0},
            },
            {
                "label": "Condition 6 - SYN-loss interaction",
                "parameters": {"ipv4_rtt_ms": 20, "ipv6_rtt_ms": 150, "dns_a_delay_ms": 0, "dns_aaaa_delay_ms": 0, "ipv6_syn_packet_loss_pct": 50},
            },
        ],
        "browsers": ["google-chrome", "firefox"],
        "repetition_blocks": 5,
        "seed": seed,
        "randomization_algorithm": RANDOMIZATION_ALGORITHM_ID,
        "expected_planned_slots": 60,
        "acquisition_protocol": {
            "browser_timeout_s": 15.0,
            "trial_timeout_s": 30.0,
            "fresh_profile_per_attempt": True,
            "doh_trr_disabled": True,
            "include_syn_counters": True,
        },
        "retry_policy": {
            "max_attempts_per_slot": 2,
            "retry_eligible_categories": sorted(DEFAULT_RETRY_ELIGIBLE_CATEGORIES),
            "never_retry_valid_outcomes": True,
        },
        "required_quality_dimensions": [
            "recorder_readiness_established",
            "recorder_termination_established",
            "capture_artifact_valid",
            "reported_capture_loss_false",
            "baseline_verified_before_and_after",
        ],
    }
    return validate_n3_matrix(raw)


def classify_n3_trial_outcome(
    trial_result: Optional[Dict[str, Any]],
    *,
    cleanup_status: Optional[Dict[str, Any]] = None,
    interrupted: bool = False,
) -> Dict[str, Any]:
    """
    Classify one N3 acquisition attempt under ps028-n3-outcome-v1.0.
    Preserves fallback_occurred separately from IPV4_SUCCESS and never
    treats instrumentation failure or cleanup failure as a valid trial outcome.
    """
    if interrupted:
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "INTERRUPTED",
            "scientific_eligibility": False,
            "fallback_occurred": False,
            "winning_family": None,
            "reason": "Trial interrupted by signal",
        }

    cs = cleanup_status or (trial_result or {}).get("cleanup_status") or {}
    if cs.get("cleanup_failed") is True or cs.get("scenario_restored") is False or cs.get("baseline_verified") is False:
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "SAFETY_OR_CLEANUP_FAILURE",
            "scientific_eligibility": False,
            "fallback_occurred": False,
            "winning_family": None,
            "reason": "; ".join(cs.get("errors") or []) or "Baseline cleanup/verification failed",
        }

    if not isinstance(trial_result, dict):
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "INSTRUMENTATION_INVALID",
            "scientific_eligibility": False,
            "fallback_occurred": False,
            "winning_family": None,
            "reason": "Missing trial result record",
        }

    is_sim = bool(trial_result.get("is_simulation"))
    cap_meta = trial_result.get("capture_metadata") or {}
    cap_tel = trial_result.get("capture_telemetry") or {}
    q_dim = cap_tel.get("quality_dimensions") or {}

    if trial_result.get("validity_category") == "MEASUREMENT_FAILURE" or not cap_meta.get("pcap_valid"):
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "INSTRUMENTATION_INVALID",
            "scientific_eligibility": False,
            "fallback_occurred": False,
            "winning_family": None,
            "reason": (
                trial_result.get("classification_reason")
                if cap_meta.get("pcap_valid") and trial_result.get("classification_reason")
                else (cap_meta.get("validation_message") or trial_result.get("classification_reason") or "Invalid PCAP or measurement failure")
            ),
        }

    if not is_sim:
        if (
            q_dim.get("recorder_readiness_established") is False
            or q_dim.get("recorder_termination_established") is False
            or q_dim.get("reported_capture_loss") is not False
        ):
            return {
                "schema_version": N3_OUTCOME_SCHEMA_VERSION,
                "outcome_category": "INSTRUMENTATION_INVALID",
                "scientific_eligibility": False,
                "fallback_occurred": False,
                "winning_family": None,
                "reason": (
                    f"Live capture quality insufficient: completeness={q_dim.get('lifecycle_observation_completeness')}, "
                    f"reported_capture_loss={q_dim.get('reported_capture_loss')}"
                ),
            }

    net_obs = trial_result.get("network_observations") or {}
    cls_name = trial_result.get("classification") or net_obs.get("classification")
    fallback_occ = bool(net_obs.get("fallback_occurred", False))
    http_out = trial_result.get("http_outcome") or {}
    http_ok = bool(http_out.get("success"))
    primary_flow = trial_result.get("primary_flow") or {}
    pf_fam = primary_flow.get("family") or http_out.get("winning_address_family")
    pf_hs = bool(primary_flow.get("tcp_handshake_completed"))

    if cls_name == "DIRECT_IPV6" or (http_ok and pf_fam == "IPv6" and (pf_hs or is_sim)):
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "IPV6_SUCCESS",
            "scientific_eligibility": True,
            "fallback_occurred": fallback_occ,
            "winning_family": "IPv6",
            "reason": trial_result.get("classification_reason"),
        }

    if cls_name in ("IPV6_TO_IPV4_FALLBACK", "DIRECT_IPV4") or (http_ok and pf_fam == "IPv4" and (pf_hs or is_sim)):
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "IPV4_SUCCESS",
            "scientific_eligibility": True,
            "fallback_occurred": (cls_name == "IPV6_TO_IPV4_FALLBACK") or fallback_occ,
            "winning_family": "IPv4",
            "reason": trial_result.get("classification_reason"),
        }

    if cls_name == "CONNECTION_FAILED":
        return {
            "schema_version": N3_OUTCOME_SCHEMA_VERSION,
            "outcome_category": "VALID_UNSUCCESSFUL_CONNECTION",
            "scientific_eligibility": True,
            "fallback_occurred": False,
            "winning_family": None,
            "reason": trial_result.get("classification_reason"),
        }

    return {
        "schema_version": N3_OUTCOME_SCHEMA_VERSION,
        "outcome_category": "UNRESOLVED_OUTCOME",
        "scientific_eligibility": True,
        "fallback_occurred": fallback_occ,
        "winning_family": None,
        "reason": trial_result.get("classification_reason") or "Winning family unresolved",
    }


def select_slot_attempt(attempts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Deterministic slot-attempt selection rule:
    Select the FIRST scientifically eligible attempt in ordinal order (preserving
    valid unsuccessful connections without allowing later reruns to displace them).
    If none are eligible, return the latest attempt for exclusion accounting.
    """
    if not attempts:
        return None
    ordered = sorted(attempts, key=lambda a: int(a.get("attempt_ordinal", 0)))
    for att in ordered:
        if att.get("scientific_eligibility") is True and att.get("outcome_category") in ELIGIBLE_OUTCOME_CATEGORIES:
            return att
    return ordered[-1]


def compute_n3_outcome_accounting(slots: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute mutually exclusive slot & attempt counts and explicit denominators."""
    planned_slots = len(slots)
    attempted_slots = 0
    total_attempts = 0
    eligible_selected = 0
    ipv4_successes = 0
    ipv6_successes = 0
    valid_unsuccessful = 0
    unresolved = 0
    fallback_count = 0
    instr_invalid_attempts = 0
    interrupted_attempts = 0
    retried_slots = 0
    unattempted_slots = 0
    safety_failures = 0

    for slot in slots:
        atts = slot.get("attempts") or []
        if not atts:
            unattempted_slots += 1
            continue
        attempted_slots += 1
        total_attempts += len(atts)
        if len(atts) > 1:
            retried_slots += 1
        for a in atts:
            cat = a.get("outcome_category")
            if cat == "INSTRUMENTATION_INVALID":
                instr_invalid_attempts += 1
            elif cat == "INTERRUPTED":
                interrupted_attempts += 1
            elif cat == "SAFETY_OR_CLEANUP_FAILURE":
                safety_failures += 1

        sel = select_slot_attempt(atts)
        if sel and sel.get("scientific_eligibility") is True:
            eligible_selected += 1
            scat = sel.get("outcome_category")
            if scat == "IPV6_SUCCESS":
                ipv6_successes += 1
            elif scat == "IPV4_SUCCESS":
                ipv4_successes += 1
            elif scat == "VALID_UNSUCCESSFUL_CONNECTION":
                valid_unsuccessful += 1
            elif scat == "UNRESOLVED_OUTCOME":
                unresolved += 1
            if sel.get("fallback_occurred") is True:
                fallback_count += 1

    return {
        "schema_version": N3_OUTCOME_SCHEMA_VERSION,
        "planned_slots": planned_slots,
        "attempted_slots": attempted_slots,
        "unattempted_slots": unattempted_slots,
        "total_acquisition_attempts": total_attempts,
        "retried_slots": retried_slots,
        "scientifically_eligible_selected_attempts": eligible_selected,
        "eligible_partition": {
            "ipv6_successes": ipv6_successes,
            "ipv4_successes": ipv4_successes,
            "valid_unsuccessful_connections": valid_unsuccessful,
            "unresolved_outcomes": unresolved,
        },
        "qualified_outcomes": {
            "fallback_count": fallback_count,
        },
        "exclusions_and_failures": {
            "instrumentation_invalid_attempts": instr_invalid_attempts,
            "interrupted_attempts": interrupted_attempts,
            "safety_failures": safety_failures,
        },
        "denominators": {
            "planned_slot_denominator": planned_slots,
            "eligible_slot_denominator": eligible_selected,
            "resolved_family_denominator": ipv4_successes + ipv6_successes,
        },
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


@contextlib.contextmanager
def _acquire_campaign_lock(lock_path: Path):
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise N3CampaignError(f"Concurrent campaign runner detected (lock held: {lock_path})") from exc
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def validate_n3_calibration_manifest(
    calibration_manifest: Any,
    *,
    matrix: Dict[str, Any],
    source_provenance: Dict[str, Any],
    helper_info: Optional[Dict[str, Any]] = None,
    browser_cohort_info: Optional[Dict[str, Any]] = None,
    verify_evidence_files: bool = True,
) -> Tuple[bool, List[str], Optional[str]]:
    """
    Validate a calibration readiness manifest against ps028-n3-calibration-readiness-v1.0.
    Never accepts a bare PASS marker or synthetic/test-fixture manifest for live acquisition.
    Returns (is_valid, reasons, canonical_manifest_sha256).
    """
    reasons: List[str] = []
    if type(calibration_manifest) is not dict:
        return False, ["calibration_manifest must be a JSON object (missing or non-dict fails closed)"], None

    if calibration_manifest.get("is_test_fixture") is True or calibration_manifest.get("is_simulation") is True:
        reasons.append("Synthetic or test-fixture calibration manifest cannot authorize scientific acquisition")

    if calibration_manifest.get("schema_version") != N3_CALIBRATION_READINESS_SCHEMA_VERSION:
        reasons.append(
            f"Unsupported calibration_manifest schema_version {calibration_manifest.get('schema_version')!r}"
        )

    required_keys = {
        "schema_version",
        "source_provenance",
        "installed_helper",
        "host_environment",
        "browser_cohort",
        "acquisition_protocol",
        "calibrated_condition_ids",
        "calibration_results",
        "baseline_and_invariance",
        "evidence_inventory",
        "owner_approval",
        "unresolved_limitations",
    }
    missing = sorted(required_keys - set(calibration_manifest.keys()))
    if missing:
        reasons.append(f"Calibration manifest missing required fields: {missing}")

    sp = calibration_manifest.get("source_provenance") or {}
    if sp.get("commit_sha") != source_provenance.get("commit_sha"):
        reasons.append("Calibration manifest source commit_sha mismatch")
    if sp.get("tree_sha") != source_provenance.get("tree_sha"):
        reasons.append("Calibration manifest source tree_sha mismatch")
    if sp.get("is_dirty") is not False:
        reasons.append("Calibration manifest requires clean committed source (is_dirty=False)")

    ih = calibration_manifest.get("installed_helper") or {}
    if ih.get("integrity_verified") is not True:
        reasons.append("Calibration manifest installed_helper.integrity_verified must be True")
    if helper_info is not None:
        if ih.get("release_sha") != helper_info.get("release_sha"):
            reasons.append("Calibration manifest installed_helper.release_sha mismatch")
        installed_sha = helper_info.get("installed_sha256") or (helper_info.get("helper_executable") or {}).get("sha256")
        if installed_sha and ih.get("helper_sha256") != installed_sha:
            reasons.append("Calibration manifest installed_helper.helper_sha256 mismatch")

    he = calibration_manifest.get("host_environment") or {}
    if not he.get("kernel_release") or not he.get("distribution"):
        reasons.append("Calibration manifest host_environment missing kernel_release or distribution")

    bc = calibration_manifest.get("browser_cohort") or {}
    req_browsers = matrix.get("browsers") or []
    for bname in req_browsers:
        b_cal = bc.get(bname)
        if not isinstance(b_cal, dict) or b_cal.get("actual_runtime_identity_verified") is not True or not b_cal.get("sha256"):
            reasons.append(f"Calibration manifest missing verified runtime identity for browser '{bname}'")
        elif browser_cohort_info is not None:
            cur_b = (browser_cohort_info.get("browsers") or {}).get(bname) or {}
            if cur_b.get("sha256") and b_cal.get("sha256") != cur_b.get("sha256"):
                reasons.append(f"Browser '{bname}' SHA-256 mismatch vs calibration manifest")
            if cur_b.get("version_output") and b_cal.get("version_output") != cur_b.get("version_output"):
                reasons.append(f"Browser '{bname}' version mismatch vs calibration manifest")

    if calibration_manifest.get("acquisition_protocol") != matrix.get("acquisition_protocol"):
        reasons.append("Calibration manifest acquisition_protocol mismatch")

    cal_conds = set(calibration_manifest.get("calibrated_condition_ids") or [])
    req_conds = {c["condition_id"] for c in matrix.get("conditions", [])}
    if not req_conds.issubset(cal_conds):
        reasons.append(f"Calibration manifest missing conditions: {sorted(req_conds - cal_conds)}")

    cr = calibration_manifest.get("calibration_results") or {}
    for rk in ("rtt_verified", "dns_verified", "syn_loss_verified", "nftables_json_verified", "browser_acceptance_verified"):
        if cr.get(rk) is not True:
            reasons.append(f"Calibration result '{rk}' is not verified True")

    bi = calibration_manifest.get("baseline_and_invariance") or {}
    if bi.get("baseline_verified") is not True or bi.get("host_invariance_verified") is not True:
        reasons.append("Calibration baseline_verified and host_invariance_verified must both be True")

    inv = calibration_manifest.get("evidence_inventory")
    if not isinstance(inv, list) or not inv:
        reasons.append("Calibration manifest evidence_inventory must be a non-empty list")
    else:
        for item in inv:
            if not isinstance(item, dict) or not item.get("path") or not item.get("sha256"):
                reasons.append(f"Malformed evidence_inventory entry: {item!r}")
                break
            if verify_evidence_files:
                ep = Path(item["path"])
                if not ep.is_file() or _sha256_file(ep) != item["sha256"]:
                    reasons.append(f"Calibration evidence file missing or checksum mismatch: {ep}")
                    break

    oa = calibration_manifest.get("owner_approval") or {}
    if not oa.get("approved_by") or not oa.get("approval_timestamp_utc") or oa.get("approval_scope") != "N3_SCIENTIFIC_ACQUISITION":
        reasons.append("Calibration manifest missing valid owner_approval attestation")

    if not isinstance(calibration_manifest.get("unresolved_limitations"), list):
        reasons.append("Calibration manifest must explicitly list unresolved_limitations")

    canon_sha = hashlib.sha256(
        json.dumps(calibration_manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return (len(reasons) == 0), reasons, canon_sha


def evaluate_n3_live_readiness(
    *,
    matrix: Dict[str, Any],
    source_provenance: Dict[str, Any],
    calibration_manifest: Optional[Dict[str, Any]] = None,
    verify_evidence_files: bool = True,
) -> Dict[str, Any]:
    """
    Fail-closed N3 scientific-acquisition readiness gate.
    Requires verified installed helper, N3 browser-cohort provenance, and a
    validated calibration_manifest covering all intended conditions.
    """
    import lab.partner_preflight as partner_preflight

    reasons: List[str] = []
    os_info = partner_preflight.get_os_and_kernel()
    helper_info = partner_preflight.get_helper_deployment_status()
    req_browsers = tuple(matrix.get("browsers") or ("google-chrome", "firefox"))

    # Extract calibration runtime process evidence only from validated calibration_manifest
    # (never trusting unverified caller dictionaries or simulation records).
    runtime_process_evidence: Dict[str, Any] = {}
    if isinstance(calibration_manifest, dict) and calibration_manifest.get("is_test_fixture") is not True and calibration_manifest.get("is_simulation") is not True:
        cal_bc = calibration_manifest.get("browser_cohort") or {}
        for bname in req_browsers:
            b_cal = cal_bc.get(bname)
            if isinstance(b_cal, dict) and b_cal.get("actual_runtime_identity_verified") is True:
                if "namespace_verified" in b_cal and b_cal.get("namespace_verified") is not True:
                    continue
                if b_cal.get("expected_netns") and b_cal.get("namespace_verified") is not True:
                    continue
                rt_ev = b_cal.get("runtime_process_evidence")
                if isinstance(rt_ev, dict):
                    if ("namespace_verified" in rt_ev and rt_ev.get("namespace_verified") is not True) or (
                        rt_ev.get("expected_netns") and rt_ev.get("namespace_verified") is not True
                    ):
                        continue
                    runtime_process_evidence[bname] = rt_ev
                elif b_cal.get("actual_runtime_executable") and b_cal.get("actual_runtime_executable_sha256") and b_cal.get("observed_pid") and b_cal.get("acquisition_id"):
                    runtime_process_evidence[bname] = {
                        "pid": b_cal.get("observed_pid"),
                        "acquisition_id": b_cal.get("acquisition_id"),
                        "proc_exe": b_cal.get("actual_runtime_executable"),
                        "sha256": b_cal.get("actual_runtime_executable_sha256"),
                    }

    browser_cohort = partner_preflight.get_n3_browser_cohort_provenance(
        required_browsers=req_browsers,
        runtime_process_evidence=runtime_process_evidence if runtime_process_evidence else None,
    )

    helper_ok = bool(helper_info.get("deployment_ready", helper_info.get("ready", False)))
    if not helper_ok:
        reasons.append(f"Installed privileged helper not ready (status={helper_info.get('status')})")
    if not os_info.get("compatible"):
        reasons.append("Host OS/kernel not compatible")
    if not browser_cohort.get("cohort_ready"):
        reasons.append(
            f"N3 browser cohort not ready (all_found={browser_cohort.get('all_found')}, "
            f"runtime_verified={browser_cohort.get('all_runtime_identity_verified')})"
        )

    cal_ok, cal_reasons, cal_sha = validate_n3_calibration_manifest(
        calibration_manifest,
        matrix=matrix,
        source_provenance=source_provenance,
        helper_info=helper_info,
        browser_cohort_info=browser_cohort,
        verify_evidence_files=verify_evidence_files,
    )
    if not cal_ok:
        reasons.extend(cal_reasons)

    ready = len(reasons) == 0
    return {
        "schema_version": N3_CALIBRATION_READINESS_SCHEMA_VERSION,
        "ready": ready,
        "status": "READY" if ready else "NOT_READY_FAIL_CLOSED",
        "reasons": reasons,
        "source_provenance": source_provenance,
        "helper_info": {
            "status": helper_info.get("status"),
            "release_sha": helper_info.get("release_sha"),
            "helper_sha256": helper_info.get("installed_sha256"),
            "deployment_ready": helper_ok,
        },
        "browser_cohort": browser_cohort,
        "host_os": os_info,
        "calibration_manifest_sha256": cal_sha,
    }


def run_n3_host_calibration_trial(
    *,
    n3_params: Dict[str, Any],
    browser_pref: str,
    calibration_session_id: str,
    output_dir: Path,
    owner_authorized: bool,
    trial_id: Optional[str] = None,
    include_counters: bool = True,
    lock_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Separately authorized HOST_CALIBRATION execution pathway.
    Does not require a pre-existing calibration_manifest and never writes
    n3_campaign_manifest.json pilot/research records.
    """
    if owner_authorized is not True or not str(calibration_session_id or "").strip():
        raise N3SafetyHaltError("HOST_CALIBRATION requires explicit owner_authorized=True and calibration_session_id")
    v = impair.validate_n3_parameters(n3_params)
    cid, _, _ = impair.canonical_n3_condition_id(v)
    return run_trial.run_trial(
        scenario_id="S0",
        browser_pref=browser_pref,
        trial_id=trial_id,
        output_dir=output_dir,
        is_simulation=False,
        skip_baseline_check=False,
        lock_file=lock_file,
        n3_params=v,
        n3_include_counters=include_counters,
        n3_execution_context={
            "mode": "HOST_CALIBRATION",
            "condition_id": cid,
            "calibration_session_id": calibration_session_id,
            "owner_authorized": True,
        },
    )


class N3CampaignRunner:
    """
    Sequential, fail-closed, resumable N3 campaign runner using persisted
    randomized-block schedules and N3.1-A/N3.1-B contracts.
    """

    def __init__(
        self,
        *,
        matrix: Dict[str, Any],
        campaign_id: Optional[str] = None,
        output_dir: Optional[Path] = None,
        is_simulation: bool = False,
        resume: bool = False,
        browser_timeout: float = 15.0,
        trial_timeout: float = 30.0,
        lock_file: Optional[Path] = None,
        lock_timeout: float = 10.0,
        execution_mode: str = "SCIENTIFIC_ACQUISITION",
        calibration_manifest: Optional[Dict[str, Any]] = None,
        verify_evidence_files: bool = True,
    ):
        if execution_mode not in ALLOWED_EXECUTION_MODES:
            raise N3CampaignError(f"Invalid execution_mode {execution_mode!r}; allowed: {sorted(ALLOWED_EXECUTION_MODES)}")
        if not is_simulation and execution_mode != "SCIENTIFIC_ACQUISITION":
            raise N3SafetyHaltError(
                f"Live N3CampaignRunner requires execution_mode='SCIENTIFIC_ACQUISITION', got {execution_mode!r}"
            )
        self.matrix = validate_n3_matrix(matrix)
        self.is_simulation = bool(is_simulation)
        self.execution_mode = execution_mode
        self.resume = bool(resume)
        self.browser_timeout = float(browser_timeout)
        self.trial_timeout = float(trial_timeout)
        self.lock_file = concurrency.resolve_lab_lock_file(lock_file, is_live=not self.is_simulation)
        self.lock_timeout = float(lock_timeout)
        self.calibration_manifest = calibration_manifest
        self.verify_evidence_files = bool(verify_evidence_files)
        self._live_readiness: Optional[Dict[str, Any]] = None

        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.campaign_id = campaign_id or f"n3-{self.matrix['experiment_purpose']}-{ts}"
        self.output_dir = Path(output_dir or (DEFAULT_N3_PRIVATE_CAMPAIGNS_DIR / self.campaign_id)).resolve()
        self.attempts_dir = self.output_dir / "attempts"
        self.manifest_path = self.output_dir / "n3_campaign_manifest.json"
        self.schedule_path = self.output_dir / "n3_schedule.json"
        self.campaign_lock_path = self.output_dir / ".n3_campaign.lock"
        self.source_provenance = capture_telemetry.collect_git_source_provenance(REPO_ROOT)

    def _init_or_reconcile_manifest(self) -> Dict[str, Any]:
        if self.resume:
            if not self.manifest_path.is_file():
                raise N3ResumeError(f"Cannot resume: manifest not found at {self.manifest_path}")
            try:
                manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise N3ResumeError(f"Corrupted manifest at {self.manifest_path}: {exc}") from exc

            if manifest.get("schema_version") != N3_MANIFEST_SCHEMA_VERSION:
                raise N3ResumeError(f"Incompatible manifest schema: {manifest.get('schema_version')}")
            if manifest.get("matrix_sha256") != self.matrix["matrix_sha256"]:
                raise N3ResumeError("Matrix SHA-256 mismatch on resume; refusing incompatible matrix change")
            if bool(manifest.get("is_simulation")) != self.is_simulation:
                raise N3ResumeError("Execution mode (LIVE vs SIMULATION) mismatch on resume")
            if manifest.get("source_provenance", {}).get("commit_sha") != self.source_provenance.get("commit_sha"):
                raise N3ResumeError("Acquisition source Git commit mismatch on resume")
            if manifest.get("source_provenance", {}).get("tree_sha") != self.source_provenance.get("tree_sha"):
                raise N3ResumeError("Acquisition source Git tree mismatch on resume")
            if not self.is_simulation and self._live_readiness is not None:
                if manifest.get("calibration_manifest_sha256") != self._live_readiness.get("calibration_manifest_sha256"):
                    raise N3ResumeError("Calibration manifest SHA-256 mismatch on resume")
                exp_helper = manifest.get("helper_provenance") or {}
                cur_helper = self._live_readiness.get("helper_info") or {}
                if exp_helper.get("release_sha") != cur_helper.get("release_sha") or exp_helper.get("helper_sha256") != cur_helper.get("helper_sha256"):
                    raise N3ResumeError("Installed privileged helper identity mismatch on resume")
                exp_browsers = (manifest.get("browser_cohort_provenance") or {}).get("browsers") or {}
                cur_browsers = (self._live_readiness.get("browser_cohort") or {}).get("browsers") or {}
                for bname in self.matrix.get("browsers", []):
                    eb = exp_browsers.get(bname) or {}
                    cb = cur_browsers.get(bname) or {}
                    if eb.get("sha256") != cb.get("sha256") or eb.get("version_output") != cb.get("version_output"):
                        raise N3ResumeError(
                            f"Browser '{bname}' runtime identity changed on resume "
                            f"(expected version={eb.get('version_output')!r} sha={eb.get('sha256')!r}, "
                            f"got version={cb.get('version_output')!r} sha={cb.get('sha256')!r})"
                        )

            if not self.schedule_path.is_file():
                raise N3ResumeError(f"Persisted schedule missing at {self.schedule_path}")
            persisted_sched = json.loads(self.schedule_path.read_text(encoding="utf-8"))
            if persisted_sched.get("schedule_sha256") != manifest.get("schedule_sha256"):
                raise N3ResumeError("Persisted schedule SHA-256 mismatch on resume")

            seen_attempts = set()
            for slot in manifest.get("slots", []):
                prev_ord = 0
                for att in slot.get("attempts", []):
                    aid = att.get("attempt_id")
                    if not aid or aid in seen_attempts:
                        raise N3ResumeError(f"Duplicate or missing attempt_id during resume: {aid!r}")
                    seen_attempts.add(aid)
                    ord_val = int(att.get("attempt_ordinal", 0))
                    if ord_val != prev_ord + 1:
                        raise N3ResumeError(f"Non-sequential attempt_ordinal {ord_val} for {aid}")
                    prev_ord = ord_val
                    if att.get("execution_state") == "IN_PROGRESS":
                        att["execution_state"] = "INTERRUPTED"
                        att["outcome_category"] = "INTERRUPTED"
                        att["scientific_eligibility"] = False
                        att["failure_reason"] = "Marked INTERRUPTED during resume reconciliation of unfinished attempt"
                    elif att.get("result_json_path"):
                        rpath = Path(att["result_json_path"])
                        if not rpath.is_file():
                            raise N3ResumeError(f"Missing attempt evidence file: {rpath}")
                        if att.get("result_json_sha256") and _sha256_file(rpath) != att["result_json_sha256"]:
                            raise N3ResumeError(f"Checksum mismatch on attempt result.json: {rpath}")
                        try:
                            rdata = json.loads(rpath.read_text(encoding="utf-8"))
                        except Exception as exc:
                            raise N3ResumeError(f"Corrupted attempt result.json at {rpath}: {exc}") from exc
                        if rdata.get("trial_id") != att.get("trial_id") or rdata.get("scenario_id") != slot.get("condition_id"):
                            raise N3ResumeError(f"Attempt result identity mismatch in {rpath}")
                        exp_pcap_sha = att.get("pcap_sha256")
                        if exp_pcap_sha and not self.is_simulation:
                            pcap_p = rpath.parent / "capture.pcap"
                            if not pcap_p.is_file() or _sha256_file(pcap_p) != exp_pcap_sha:
                                raise N3ResumeError(f"PCAP missing or checksum mismatch for {aid}")

            if self.attempts_dir.is_dir():
                for child in self.attempts_dir.iterdir():
                    if child.is_dir() and child.name not in seen_attempts:
                        raise N3ResumeError(f"Orphaned attempt directory detected: {child.name}")
            manifest["outcome_accounting"] = compute_n3_outcome_accounting(manifest["slots"])
            _atomic_write_json(self.manifest_path, manifest)
            return manifest

        if self.manifest_path.exists():
            raise N3CampaignError(f"Manifest already exists at {self.manifest_path}; pass resume=True to resume")

        schedule = materialize_n3_schedule(self.matrix)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.attempts_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write_json(self.schedule_path, schedule)

        slots = [
            {
                **s,
                "status": "PENDING",
                "attempts": [],
                "selected_attempt_id": None,
            }
            for s in schedule["slots"]
        ]
        manifest = {
            "schema_version": N3_MANIFEST_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "status": "INITIALIZED",
            "is_simulation": self.is_simulation,
            "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "updated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "matrix_sha256": self.matrix["matrix_sha256"],
            "schedule_sha256": schedule["schedule_sha256"],
            "matrix": self.matrix,
            "source_provenance": self.source_provenance,
            "execution_mode": self.execution_mode,
            "calibration_manifest_sha256": (self._live_readiness or {}).get("calibration_manifest_sha256"),
            "helper_provenance": (self._live_readiness or {}).get("helper_info"),
            "browser_cohort_provenance": (self._live_readiness or {}).get("browser_cohort"),
            "slots": slots,
            "outcome_accounting": compute_n3_outcome_accounting(slots),
            "cleanup_state": {"last_baseline_verified": None, "safety_halted": False},
            "termination_reason": None,
        }
        _atomic_write_json(self.manifest_path, manifest)
        return manifest

    def run(self) -> Dict[str, Any]:
        if not self.is_simulation:
            self._live_readiness = evaluate_n3_live_readiness(
                matrix=self.matrix,
                source_provenance=self.source_provenance,
                calibration_manifest=self.calibration_manifest,
                verify_evidence_files=self.verify_evidence_files,
            )
            if not self._live_readiness["ready"]:
                raise N3SafetyHaltError(
                    f"Live N3 acquisition readiness gate failed closed: {'; '.join(self._live_readiness['reasons'])}"
                )

        with _acquire_campaign_lock(self.campaign_lock_path):
            return self._run_locked()

    def _run_locked(self) -> Dict[str, Any]:
        manifest = self._init_or_reconcile_manifest()
        max_attempts = self.matrix["retry_policy"]["max_attempts_per_slot"]
        manifest["status"] = "RUNNING"

        for slot in manifest["slots"]:
            existing_sel = select_slot_attempt(slot["attempts"])
            if existing_sel and existing_sel.get("scientific_eligibility") is True:
                slot["status"] = "COMPLETED"
                slot["selected_attempt_id"] = existing_sel["attempt_id"]
                continue
            if len(slot["attempts"]) >= max_attempts:
                slot["status"] = "EXHAUSTED"
                slot["selected_attempt_id"] = existing_sel["attempt_id"] if existing_sel else None
                continue

            while len(slot["attempts"]) < max_attempts:
                if not impair.self_test_baseline(dry_run=self.is_simulation, lock_file=self.lock_file):
                    manifest["status"] = "HALTED_SAFETY"
                    manifest["cleanup_state"] = {"last_baseline_verified": False, "safety_halted": True}
                    manifest["termination_reason"] = "Pre-trial baseline verification failed"
                    manifest["outcome_accounting"] = compute_n3_outcome_accounting(manifest["slots"])
                    _atomic_write_json(self.manifest_path, manifest)
                    raise N3SafetyHaltError("Pre-trial baseline verification failed; refusing next acquisition")

                ordinal = len(slot["attempts"]) + 1
                prev_aid = slot["attempts"][-1]["attempt_id"] if slot["attempts"] else None
                attempt_id = f"{slot['slot_id']}-a{ordinal:02d}"
                attempt_dir = self.attempts_dir / attempt_id
                attempt_dir.mkdir(parents=True, exist_ok=True)
                trial_id = f"trial-n3-b{slot['block_number']:03d}-p{slot['execution_position']:04d}-a{ordinal:02d}"

                attempt_rec: Dict[str, Any] = {
                    "attempt_id": attempt_id,
                    "attempt_ordinal": ordinal,
                    "retry_of_attempt_id": prev_aid,
                    "trial_id": trial_id,
                    "attempt_dir": str(attempt_dir),
                    "execution_state": "IN_PROGRESS",
                    "scientific_eligibility": False,
                    "outcome_category": None,
                    "fallback_occurred": False,
                    "failure_reason": None,
                    "cleanup_status": None,
                    "result_json_path": None,
                }
                slot["attempts"].append(attempt_rec)
                manifest["updated_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                _atomic_write_json(self.manifest_path, manifest)

                cleanup_out: Dict[str, Any] = {}
                try:
                    t_res = run_trial.run_trial(
                        scenario_id="S0",
                        browser_pref=slot["browser"],
                        trial_id=trial_id,
                        output_dir=attempt_dir,
                        timeout=self.trial_timeout,
                        browser_timeout=self.browser_timeout,
                        is_simulation=self.is_simulation,
                        skip_baseline_check=self.is_simulation,
                        lock_file=self.lock_file,
                        lock_timeout=self.lock_timeout,
                        caller_manages_signals=True,
                        cleanup_outcome=cleanup_out,
                        n3_params=slot["parameters"],
                        n3_include_counters=bool(self.matrix["acquisition_protocol"].get("include_syn_counters", True)),
                        n3_execution_context=None if self.is_simulation else {
                            "mode": "SCIENTIFIC_ACQUISITION",
                            "condition_id": slot["condition_id"],
                            "acquisition_protocol": self.matrix["acquisition_protocol"],
                            "calibration_manifest": self.calibration_manifest,
                            "source_provenance": self.source_provenance,
                            "verify_evidence_files": self.verify_evidence_files,
                            "expected_browser_sha256": (self._live_readiness.get("browser_cohort") or {}).get("browsers", {}).get(slot["browser"], {}).get("candidate_executable_sha256"),
                        },
                    )
                    outcome = classify_n3_trial_outcome(t_res, cleanup_status=t_res.get("cleanup_status"))
                    attempt_rec["execution_state"] = "FINISHED"
                    attempt_rec["scientific_eligibility"] = outcome["scientific_eligibility"]
                    attempt_rec["outcome_category"] = outcome["outcome_category"]
                    attempt_rec["fallback_occurred"] = outcome["fallback_occurred"]
                    attempt_rec["failure_reason"] = outcome["reason"]
                    attempt_rec["cleanup_status"] = t_res.get("cleanup_status")
                    rjson_p = attempt_dir / "result.json"
                    attempt_rec["result_json_path"] = str(rjson_p)
                    if rjson_p.is_file():
                        attempt_rec["result_json_sha256"] = _sha256_file(rjson_p)
                    attempt_rec["pcap_sha256"] = (t_res.get("capture_metadata") or {}).get("pcap_sha256")
                    attempt_rec["browser_version"] = t_res.get("browser_version")
                except KeyboardInterrupt:
                    outcome = classify_n3_trial_outcome(None, cleanup_status=cleanup_out, interrupted=True)
                    attempt_rec.update({
                        "execution_state": "INTERRUPTED",
                        "scientific_eligibility": False,
                        "outcome_category": "INTERRUPTED",
                        "failure_reason": outcome["reason"],
                        "cleanup_status": cleanup_out,
                    })
                    manifest["status"] = "INTERRUPTED"
                    manifest["termination_reason"] = "Interrupted by signal"
                    manifest["outcome_accounting"] = compute_n3_outcome_accounting(manifest["slots"])
                    _atomic_write_json(self.manifest_path, manifest)
                    raise
                except Exception as exc:
                    cs_eff = cleanup_out if cleanup_out.get("restoration_attempted") else {"cleanup_failed": True, "errors": [str(exc)]}
                    outcome = classify_n3_trial_outcome(None, cleanup_status=cs_eff)
                    attempt_rec.update({
                        "execution_state": "FAILED",
                        "scientific_eligibility": False,
                        "outcome_category": outcome["outcome_category"],
                        "failure_reason": str(exc),
                        "cleanup_status": cs_eff,
                    })

                manifest["outcome_accounting"] = compute_n3_outcome_accounting(manifest["slots"])
                manifest["updated_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
                _atomic_write_json(self.manifest_path, manifest)

                if attempt_rec["outcome_category"] == "SAFETY_OR_CLEANUP_FAILURE":
                    manifest["status"] = "HALTED_SAFETY"
                    manifest["cleanup_state"] = {"last_baseline_verified": False, "safety_halted": True}
                    manifest["termination_reason"] = f"Safety/cleanup failure on {attempt_id}: {attempt_rec['failure_reason']}"
                    _atomic_write_json(self.manifest_path, manifest)
                    raise N3SafetyHaltError(manifest["termination_reason"])

                if attempt_rec["scientific_eligibility"] is True:
                    break
                if attempt_rec["outcome_category"] not in DEFAULT_RETRY_ELIGIBLE_CATEGORIES:
                    break

            sel = select_slot_attempt(slot["attempts"])
            slot["selected_attempt_id"] = sel["attempt_id"] if sel else None
            slot["status"] = "COMPLETED" if (sel and sel.get("scientific_eligibility")) else "EXHAUSTED"

        acct = compute_n3_outcome_accounting(manifest["slots"])
        manifest["outcome_accounting"] = acct
        manifest["cleanup_state"] = {"last_baseline_verified": True, "safety_halted": False}
        if acct["unattempted_slots"] == 0 and acct["exclusions_and_failures"]["safety_failures"] == 0:
            manifest["status"] = "COMPLETED_SIMULATION" if self.is_simulation else "COMPLETED"
            manifest["termination_reason"] = "All planned slots executed"
        else:
            manifest["status"] = "INCOMPLETE"
        manifest["updated_at_utc"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        _atomic_write_json(self.manifest_path, manifest)
        return manifest


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PS-028 N3.1-C Campaign Planner & Runner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_plan = sub.add_parser("plan-pilot", help="Generate planning-only 60-slot pilot matrix & schedule")
    p_plan.add_argument("--seed", type=int, default=20261211)
    p_plan.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    if args.cmd == "plan-pilot":
        mat = build_n3_pilot_matrix(seed=args.seed)
        sched = materialize_n3_schedule(mat)
        out_obj = {"matrix": mat, "schedule": sched}
        if args.out:
            _atomic_write_json(Path(args.out), out_obj)
        else:
            print(json.dumps(out_obj, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
