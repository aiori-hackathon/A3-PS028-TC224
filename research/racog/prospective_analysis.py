"""Fail-closed executable prospective validation analyzer (Gate D & Gate E1-E8).

Enforces:
- Fresh/empty non-overlapping output directory (refuses collisions before writing).
- Immutable pre-frozen acceptance contract authentication (rejects missing/tampered contracts).
- Strict manifest schema validation before dissection (unique within/cross-pool IDs,
  unique capture SHA-256 hashes, mandatory RVC & responder hashes, path confinement,
  acquisition provenance, capture drop checks).
- Exact authoritative inventory cell counts & calibrated viable/blackhole/RST rules.
- Segregation of empirical verdicts (`RACOG_V0_3_*`) from synthetic software
  verification status (`SOFTWARE_VERIFICATION_*`).
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
import json
import math
import os
import shutil
import statistics
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.calibration import (
    MAX_PERMISSIBLE_EQUIVALENCE_MARGIN_MS,
    MAX_PERMISSIBLE_UC_MS,
    CalibrationStratumSummary,
    build_calibrated_handshake_reference,
    propagate_calibration_uncertainty,
    summarize_calibration_stratum,
)
from research.racog.compute_racog import evaluate_trial_racog
from research.racog.dns_extractor import extract_dns_readiness
from research.racog.prospective_common import (
    DEFAULT_INVENTORY_PATH,
    HEX64_RE,
    atomic_write_json,
    atomic_write_text,
    authenticate_frozen_contract,
    authenticate_pool_manifest,
    collect_racog_source_hashes,
    compute_sha256,
    expand_planned_inventory,
    extract_forced_family_probe,
    validate_safe_output_dir,
)
from research.racog.reference_policy import (
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.schema import DnsTransaction, EligibilityStatus, HandshakeReference, RacogMetricsResult
from research.racog.statistics import summarize_stratum_racog
from research.racog.tcp_extractor import extract_tcp_evidence
from research.racog.validation_analysis import (
    evaluate_component_leakage,
    evaluate_dual_ground_truth_recovery,
)


def _write_csv_atomic(path: Path, rows: Sequence[Dict[str, Any]], default_headers: Sequence[str] = ()) -> None:
    if not rows:
        hdr = ",".join(default_headers) + ("\n" if default_headers else "")
        atomic_write_text(path, hdr)
        return
    fieldnames: List[str] = []
    seen = set()
    for r in rows:
        for k in r.keys():
            if k not in seen:
                seen.add(k)
                fieldnames.append(k)
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in fieldnames})
    atomic_write_text(path, buf.getvalue())


def _compute_expected_recovery_deviation(entry: Dict[str, Any], metrics: RacogMetricsResult) -> Tuple[Optional[float], Optional[float], Optional[float], str]:
    exp_id = str(entry.get("experiment_id", ""))
    comp_map = {
        "delta_i": metrics.delta_i_ms,
        "delta_f": metrics.delta_f_ms,
        "delta_s": metrics.delta_s_ms,
        "delta_t": metrics.delta_t_ms,
        "gp": metrics.gp_ms,
    }
    gt = entry.get("_rvc_data", {}).get("ground_truth", {})
    cfg_t = gt.get("configured_timers", {})
    real_t = gt.get("realized_telemetry_ms", {})

    if exp_id == "E2":
        cfg_x = cfg_t.get("expected_delta_f_ms")
        real_x = real_t.get("realized_injected_delta_f_ms")
        return (
            float(cfg_x) if cfg_x is not None else None,
            float(real_x) if real_x is not None else None,
            comp_map["delta_f"],
            "delta_f",
        )
    if exp_id in ("E3", "E4"):
        cfg_x = cfg_t.get("expected_delta_i_ms")
        real_x = real_t.get("realized_injected_delta_i_ms")
        return (
            float(cfg_x) if cfg_x is not None else None,
            float(real_x) if real_x is not None else None,
            comp_map["delta_i"],
            "delta_i",
        )
    return None, None, None, ""


def _authenticate_frozen_contract(
    contract_path: Optional[Path],
    pilot_dir: Optional[Path],
    inventory_path: Path,
    *,
    synthetic_fixture_mode: bool,
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    return authenticate_frozen_contract(
        contract_path,
        pilot_dir,
        inventory_path,
        synthetic_fixture_mode=synthetic_fixture_mode,
    )


def _load_responder_events(log_path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not log_path.is_file():
        return out
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except json.JSONDecodeError:
            continue
    return out


E5_ORDINARY_DNS_RULES: Dict[str, int] = {
    "https_0ms_nodata": 0,
    "https_25ms_nodata": 25,
    "https_50ms_nodata": 50,
    "https_100ms_nodata": 100,
}
E5_SPECIAL_DNS_RULES = ("https_drop_controlled", "svcb_0ms_nodata")


def normalize_e5_service_condition(
    entry: Dict[str, Any],
    *,
    allowed_rules: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Derives normalized E5 condition metadata strictly from authenticated inventory
    dns_rule / is_svcb_control fields without mutating manifests or inferring from wire RTTs.
    """
    dns_rule = entry.get("dns_rule")
    if not isinstance(dns_rule, str) or not dns_rule.strip():
        raise ValueError(f"Missing or non-string E5 dns_rule ({dns_rule!r})")
    dns_rule = dns_rule.strip()

    raw_svcb = entry.get("is_svcb_control", False)
    if not isinstance(raw_svcb, bool):
        raise ValueError(f"Malformed non-boolean E5 is_svcb_control ({raw_svcb!r})")

    if dns_rule not in E5_ORDINARY_DNS_RULES and dns_rule not in E5_SPECIAL_DNS_RULES:
        raise ValueError(f"Unknown E5 dns_rule {dns_rule!r}")
    if allowed_rules is not None and dns_rule not in allowed_rules:
        raise ValueError(f"Out-of-inventory E5 dns_rule {dns_rule!r}")

    raw_delay = entry.get("https_delay_ms")
    if dns_rule == "svcb_0ms_nodata":
        if not raw_svcb:
            raise ValueError("Conflicting E5 metadata: svcb_0ms_nodata requires is_svcb_control=True")
        if raw_delay is not None and (isinstance(raw_delay, bool) or not isinstance(raw_delay, (int, float)) or float(raw_delay) != 0.0):
            raise ValueError(f"Conflicting https_delay_ms={raw_delay!r} on svcb_0ms_nodata")
        return {"category": "SVCB_CONTROL", "dns_rule": dns_rule, "https_delay_ms": 0, "is_svcb_control": True}

    if raw_svcb:
        raise ValueError(f"Conflicting E5 metadata: is_svcb_control=True incompatible with dns_rule={dns_rule!r}")

    if dns_rule == "https_drop_controlled":
        if raw_delay is not None:
            raise ValueError(f"Conflicting https_delay_ms={raw_delay!r} on https_drop_controlled")
        return {"category": "DROP_CONTROL", "dns_rule": dns_rule, "https_delay_ms": None, "is_svcb_control": False}

    expected_delay = E5_ORDINARY_DNS_RULES[dns_rule]
    if raw_delay is not None:
        if isinstance(raw_delay, bool) or not isinstance(raw_delay, (int, float)) or not math.isfinite(float(raw_delay)):
            raise ValueError(f"Malformed https_delay_ms={raw_delay!r} on {dns_rule}")
        if float(raw_delay) != float(expected_delay):
            raise ValueError(f"Conflicting https_delay_ms={raw_delay!r} vs dns_rule={dns_rule!r} (expected {expected_delay})")

    return {"category": "ORDINARY", "dns_rule": dns_rule, "https_delay_ms": expected_delay, "is_svcb_control": False}


def _tx_has_any_response(tx: DnsTransaction) -> bool:
    """Returns True if a wire DNS transaction observed any response packet regardless of RCODE."""
    rc = str(tx.rcode or "").strip().upper()
    ms = str(tx.match_status or "").strip().upper()
    return (
        tx.response_time_s is not None
        or tx.response_frame is not None
        or ms in ("MATCHED", "ORPHAN_RESPONSE", "DUPLICATE_RESPONSE", "AMBIGUOUS")
        or rc not in ("", "UNANSWERED", "TIMEOUT", "DROPPED")
    )


def _tx_has_nonempty_answers(tx: DnsTransaction) -> bool:
    """Returns True when a DNS wire transaction carries non-empty answer/CNAME/SVCB records."""
    return (
        int(tx.answer_count or 0) > 0
        or len(tx.answers) > 0
        or len(tx.svcb_records) > 0
        or len(tx.cnames) > 0
    )


def _classify_wire_qtype_state(
    wire_transactions: Sequence[DnsTransaction],
    *,
    trial_id: str,
    hostname: str,
    qtype: str,
    require_nodata: bool = True,
) -> Dict[str, Any]:
    """
    Distinguishes clearly for a single (trial_id, hostname, qtype):
      1. has_query: measured wire query present
      2. has_any_response: any corresponding wire response regardless of RCODE
      3. has_qualifying_nodata_response: unambiguous non-truncated NOERROR/NODATA match
         (TCP non-truncated fallback qualifies only on its complete TCP transaction)
      4. genuinely_unanswered: query present with zero response/ambiguity/truncation anywhere
    """
    tid_clean = str(trial_id or "").strip()
    hn_clean = str(hostname or "").strip().lower().rstrip(".")
    qt_clean = str(qtype or "").strip().upper()
    hn_dot = hn_clean + "."
    if not tid_clean or not hn_clean or hn_clean.startswith("trial-readiness-"):
        return {
            "trial_txs": [],
            "qualifying_txs": [],
            "has_query": False,
            "has_any_response": False,
            "has_qualifying_nodata_response": False,
            "genuinely_unanswered": False,
        }

    trial_txs = [
        tx
        for tx in wire_transactions
        if str(tx.trial_id or "").strip() == tid_clean
        and (str(tx.qname or "").strip().lower().rstrip(".") + ".") == hn_dot
        and not str(tx.qname or "").strip().lower().startswith("trial-readiness-")
        and str(tx.qtype or "").strip().upper() == qt_clean
    ]
    has_query = any(tx.query_time_s is not None for tx in trial_txs)
    has_any_response = any(_tx_has_any_response(tx) for tx in trial_txs)

    by_id_transport: Dict[Tuple[int, str], int] = {}
    for tx in trial_txs:
        if tx.dns_id is not None and str(tx.transport or "").strip():
            key = (int(tx.dns_id), str(tx.transport).strip().upper())
            by_id_transport[key] = by_id_transport.get(key, 0) + 1

    qualifying_txs: List[DnsTransaction] = []
    for tx in trial_txs:
        tx_proto = str(tx.transport or "").strip().upper()
        if tx.dns_id is None or tx_proto not in ("UDP", "TCP"):
            continue
        if by_id_transport.get((int(tx.dns_id), tx_proto), 0) != 1:
            continue
        if (
            str(tx.match_status or "").strip().upper() == "MATCHED"
            and tx.query_time_s is not None
            and tx.response_time_s is not None
            and not tx.duplicate_response
            and not tx.reused_tid_ambiguity
            and not tx.truncated
            and str(tx.rcode or "").strip().upper() == "NOERROR"
            and (not require_nodata or not _tx_has_nonempty_answers(tx))
        ):
            qualifying_txs.append(tx)

    genuinely_unanswered = bool(trial_txs) and all(
        tx.query_time_s is not None
        and tx.dns_id is not None
        and str(tx.transport or "").strip().upper() in ("UDP", "TCP")
        and str(tx.match_status or "").strip().upper() == "UNANSWERED_QUERY"
        and not _tx_has_any_response(tx)
        and not tx.duplicate_response
        and not tx.reused_tid_ambiguity
        and not tx.truncated
        and by_id_transport.get((int(tx.dns_id), str(tx.transport).strip().upper()), 0) == 1
        for tx in trial_txs
    )
    return {
        "trial_txs": trial_txs,
        "qualifying_txs": qualifying_txs,
        "has_query": has_query,
        "has_any_response": has_any_response,
        "has_qualifying_nodata_response": len(qualifying_txs) > 0,
        "genuinely_unanswered": genuinely_unanswered,
    }


def _match_responder_event(
    events: Sequence[Dict[str, Any]],
    *,
    qtype: str,
    hostname: str,
    trial_id: str,
    wire_transactions: Sequence[DnsTransaction],
    expected_disposition: str = "RESPONDED",
    require_nodata: bool = True,
) -> bool:
    """
    Strictly correlates a measured trial's DNS wire transaction with an authoritative
    experimental responder JSONL event across trial_id, hostname, qtype, tx_id, transport,
    unambiguous match, NOERROR/NODATA (or unambiguous unanswered CONTROLLED_DROP), and
    absence of truncation (unless a separate complete TCP fallback succeeds on wire + log).
    """
    tid_clean = str(trial_id or "").strip()
    hn_clean = str(hostname or "").strip().lower().rstrip(".")
    qt_clean = str(qtype or "").strip().upper()
    disp_clean = str(expected_disposition or "").strip().upper()
    if not tid_clean or not hn_clean or hn_clean.startswith("trial-readiness-"):
        return False
    if disp_clean not in ("RESPONDED", "CONTROLLED_DROP"):
        return False
    hn_dot = hn_clean + "."

    wstate = _classify_wire_qtype_state(
        wire_transactions,
        trial_id=tid_clean,
        hostname=hn_clean,
        qtype=qt_clean,
        require_nodata=require_nodata,
    )

    def _ev_common_valid(ev: Dict[str, Any]) -> Optional[Tuple[int, str, str]]:
        if str(ev.get("qtype") or "").strip().upper() != qt_clean:
            return None
        ev_q = str(ev.get("qname") or "").strip().lower().rstrip(".") + "."
        if ev_q != hn_dot or ev_q.startswith("trial-readiness-"):
            return None
        if "trial_id" in ev:
            ev_tid = ev.get("trial_id")
            if not isinstance(ev_tid, str) or ev_tid.strip() != tid_clean:
                return None
        ev_txid = ev.get("tx_id")
        if isinstance(ev_txid, bool) or not isinstance(ev_txid, int):
            return None
        ev_proto = str(ev.get("proto") or "").strip().upper()
        if ev_proto not in ("UDP", "TCP"):
            return None
        ev_disp = str(ev.get("disposition") or "").strip().upper()
        return int(ev_txid), ev_proto, ev_disp

    if disp_clean == "CONTROLLED_DROP":
        if not wstate["genuinely_unanswered"]:
            return False
        # Contradictory responder events (e.g., RESPONDED alongside CONTROLLED_DROP) reject DROP
        for ev in events:
            if str(ev.get("qtype") or "").strip().upper() != qt_clean:
                continue
            ev_q = str(ev.get("qname") or "").strip().lower().rstrip(".") + "."
            if ev_q != hn_dot or ev_q.startswith("trial-readiness-"):
                continue
            if "trial_id" in ev and (not isinstance(ev.get("trial_id"), str) or ev["trial_id"].strip() != tid_clean):
                continue
            if str(ev.get("disposition") or "").strip().upper() != "CONTROLLED_DROP":
                return False

        wire_unanswered = {(int(tx.dns_id), str(tx.transport).strip().upper()): tx for tx in wstate["trial_txs"] if tx.dns_id is not None}
        for ev in events:
            parsed = _ev_common_valid(ev)
            if parsed is None:
                continue
            ev_txid, ev_proto, ev_disp = parsed
            if ev_disp != "CONTROLLED_DROP":
                continue
            if "action" in ev and ev["action"] is not None and str(ev["action"]).strip().lower() != "drop":
                continue
            if "rcode" in ev and ev["rcode"] is not None and str(ev["rcode"]).strip().upper() not in ("", "DROPPED"):
                continue
            if (ev_txid, ev_proto) in wire_unanswered:
                return True
        return False

    qualifying_map = {(int(tx.dns_id), str(tx.transport).strip().upper()): tx for tx in wstate["qualifying_txs"] if tx.dns_id is not None}
    if not qualifying_map:
        return False

    for ev in events:
        parsed = _ev_common_valid(ev)
        if parsed is None:
            continue
        ev_txid, ev_proto, ev_disp = parsed
        if ev_disp != "RESPONDED":
            continue
        if str(ev.get("rcode") or "").strip().upper() != "NOERROR":
            continue
        if require_nodata and str(ev.get("action") or "").strip().lower() != "nodata":
            continue
        if (ev_txid, ev_proto) in qualifying_map:
            return True
    return False


def _format_verdict(kind: str, synthetic_fixture_mode: bool, verdict_namespace: str = "PROSPECTIVE_DEFAULT") -> str:
    if synthetic_fixture_mode:
        if kind == "VALIDATED":
            return "SOFTWARE_VERIFICATION_PASSED"
        if kind == "BLOCKED":
            return "SOFTWARE_VERIFICATION_BLOCKED"
        return "SOFTWARE_VERIFICATION_FAILED"
    if verdict_namespace == "POST_CONFIRMATORY_REANALYSIS":
        if kind == "VALIDATED":
            return "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED"
        if kind == "BLOCKED":
            return "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_BLOCKED"
        return "RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_FAILED"
    if kind == "VALIDATED":
        return "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE"
    if kind == "BLOCKED":
        return "RACOG_V0_3_BLOCKED_BY_MISSING_PREREQUISITES"
    return "RACOG_V0_3_VALIDATION_FAILED"


EXPECTED_MANDATORY_CRITERION_IDS = frozenset({
    "GATE_FROZEN_CONTRACT_AUTH",
    "GATE_MANIFEST_SCHEMA_AND_HASH_AUTH",
    "GATE_D_CALIBRATION_COMPLETENESS",
    "GATE_EXACT_CONFIRMATORY_INVENTORY_COUNTS",
    "E1_REFERENCE_MATCHING",
    "E2_RECOVERY_AND_LEAKAGE",
    "E3_RECOVERY_AND_LEAKAGE",
    "E4_RECOVERY_AND_LEAKAGE",
    "E5_SERVICE_RECORD_AND_SVCB_CONTROL",
    "E6_EXPLICIT_REJECTION_FT_FR",
    "E7_COMMON_MODE_DNS_INVARIANCE",
    "E8_BOUNDARY_NEAR_RD50",
})


def _validate_post_confirmatory_provenance(
    provenance_payload: Any,
    *,
    synthetic_fixture_mode: bool,
    bootstrap_iters: int,
    seed: int,
    tshark_bin: Optional[str],
) -> None:
    """Validates mandatory cryptographic & preservation provenance before core post-confirmatory execution."""
    if not isinstance(provenance_payload, dict):
        raise ValueError("POST_CONFIRMATORY_REANALYSIS requires verified provenance_payload")
    if provenance_payload.get("schema_version") != "racog-post-confirmatory-reanalysis-provenance/v1":
        raise ValueError("Invalid post-confirmatory provenance schema_version")
    auth_sha = provenance_payload.get("authorization_sha256")
    if not isinstance(auth_sha, str) or not HEX64_RE.match(auth_sha):
        raise ValueError("Missing or malformed authorization_sha256 in provenance_payload")
    t1 = provenance_payload.get("tier1_original_authentication")
    t2 = provenance_payload.get("tier2_corrected_closure")
    summary = provenance_payload.get("authorization_document_summary")
    if not isinstance(t1, dict) or not isinstance(t2, dict) or not isinstance(summary, dict):
        raise ValueError("Incomplete Tier1/Tier2/authorization summary in provenance_payload")
    for k in ("original_source", "frozen_contract_sha256", "inventory_sha256", "original_manifests_sha256", "original_pool_sha256sums_sha256", "original_scientific_outputs"):
        if k not in t1:
            raise ValueError(f"Missing tier1.{k} in provenance_payload")
    orig_out = t1["original_scientific_outputs"]
    if orig_out.get("exit_code") != 1 or not isinstance(orig_out.get("recovery_exit_code_sha256"), str) or not HEX64_RE.match(orig_out["recovery_exit_code_sha256"]):
        raise ValueError("Missing verified original exit_code=1 / recovery_exit_code_sha256 in provenance_payload")
    tshark_meta = t2.get("tshark")
    if not isinstance(tshark_meta, dict) or not tshark_meta.get("tshark_realpath") or not HEX64_RE.match(str(tshark_meta.get("tshark_sha256", ""))):
        raise ValueError("Missing pinned Tier2 TShark identity in provenance_payload")
    if not synthetic_fixture_mode:
        if summary.get("approval_status") != "APPROVED_FOR_POST_CONFIRMATORY_REANALYSIS":
            raise ValueError("Post-confirmatory execution requires APPROVED_FOR_POST_CONFIRMATORY_REANALYSIS in provenance_payload")
        if bootstrap_iters != 2000 or seed != 20261205:
            raise ValueError("Authoritative post-confirmatory execution requires bootstrap_iters=2000 and seed=20261205")
        if tshark_bin != tshark_meta.get("tshark_realpath"):
            raise ValueError("Pinned state.tshark_bin must match verified Tier2 tshark_realpath")


def _verify_staged_package(stage_dir: Path, *, require_provenance: bool) -> None:
    """Independently verifies complete staged output directory and its internal SHA256SUMS manifest."""
    sums_path = stage_dir / "SHA256SUMS"
    if not sums_path.is_file() or sums_path.is_symlink():
        raise RuntimeError("Staged output missing regular SHA256SUMS file")
    recorded: Dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not HEX64_RE.match(parts[0]):
            raise RuntimeError(f"Malformed staged SHA256SUMS entry: {line!r}")
        rel = parts[1]
        if rel in recorded:
            raise RuntimeError(f"Duplicate staged SHA256SUMS entry: {rel}")
        fpath = (stage_dir / rel).resolve()
        if not fpath.is_file() or (stage_dir / rel).is_symlink() or not fpath.is_relative_to(stage_dir.resolve()):
            raise RuntimeError(f"Invalid staged file referenced in SHA256SUMS: {rel}")
        actual = compute_sha256(fpath)
        if actual != parts[0]:
            raise RuntimeError(f"Staged file checksum mismatch for {rel}: {actual} != {parts[0]}")
        recorded[rel] = actual

    on_disk = {
        p.relative_to(stage_dir).as_posix()
        for p in stage_dir.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS"
    }
    if on_disk != set(recorded):
        raise RuntimeError(f"Staged file set does not match SHA256SUMS: diff={sorted(on_disk ^ set(recorded))}")

    required_files = {
        "racog_validation_acceptance.json",
        "racog_calibration_trials.csv",
        "racog_calibration_summary.csv",
        "racog_validation_trials.csv",
        "racog_cell_accounting.csv",
        "racog_deviation_recovery.csv",
        "racog_component_leakage.csv",
        "racog_mandatory_acceptance_matrix.csv",
    }
    if require_provenance:
        required_files.add("racog_reanalysis_provenance.json")
    missing_req = sorted(required_files - set(recorded))
    if missing_req:
        raise RuntimeError(f"Staged output missing mandatory result artifacts: {missing_req}")


@dataclasses.dataclass(frozen=True)
class _AuthenticatedProspectiveState:
    """Internal handoff carrying verified contracts, manifests, extractors, and pinned runtime parameters."""

    out_dir: Path
    pilot_dir: Path
    calibration_dir: Path
    confirmatory_dir: Path
    contract: Dict[str, Any]
    frozen_contract_sha: str
    inventory: Dict[str, Any]
    expanded: Dict[str, Any]
    cal_m: Dict[str, Any]
    conf_m: Dict[str, Any]
    acceptance_matrix: List[Dict[str, Any]]
    auth_errors: List[str]
    evidence_class: str
    synthetic_fixture_mode: bool
    verdict_namespace: str
    bootstrap_iters: int
    seed: int
    min_cell_trials_override: Optional[int]
    required_experiments: Optional[Sequence[str]]
    dns_extractor_fn: Callable[..., Any]
    tcp_extractor_fn: Callable[..., Any]
    tshark_bin: Optional[str] = None


def run_prospective_validation_pipeline(
    *,
    pilot_dir: Optional[Path],
    calibration_dir: Optional[Path],
    confirmatory_dir: Optional[Path],
    output_dir: Path,
    frozen_contract_path: Optional[Path] = None,
    inventory_path: Path = DEFAULT_INVENTORY_PATH,
    bootstrap_iters: int = 2000,
    seed: int = 20261205,
    synthetic_fixture_mode: bool = False,
    min_cell_trials_override: Optional[int] = None,
    required_experiments: Optional[Sequence[str]] = None,
    dns_extractor_fn: Callable[..., Any] = extract_dns_readiness,
    tcp_extractor_fn: Callable[..., Any] = extract_tcp_evidence,
) -> Dict[str, Any]:
    """Executes fail-closed Gate D + Gate E1-E8 acceptance against a frozen pilot contract."""
    if not synthetic_fixture_mode:
        if (
            min_cell_trials_override is not None
            or required_experiments is not None
            or dns_extractor_fn is not extract_dns_readiness
            or tcp_extractor_fn is not extract_tcp_evidence
        ):
            raise ValueError(
                "Overrides and injected extractors are strictly restricted to synthetic_fixture_mode=True"
            )

    inventory_path = Path(inventory_path).resolve()
    out_dir = validate_safe_output_dir(
        output_dir,
        [pilot_dir, calibration_dir, confirmatory_dir, inventory_path, frozen_contract_path],
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    expanded = expand_planned_inventory(inventory)
    evidence_class = "SOFTWARE_VERIFICATION_SYNTHETIC" if synthetic_fixture_mode else "EMPIRICAL_LIVE_LABORATORY"

    # 1. Authenticate input directory presence & disjointness
    missing_prereqs: List[str] = []
    for pname, pdir in (("pilot_dir", pilot_dir), ("calibration_dir", calibration_dir), ("confirmatory_dir", confirmatory_dir)):
        if pdir is None or not Path(pdir).is_dir():
            missing_prereqs.append(f"Missing {pname}: {pdir}")

    pool_paths = [Path(p).resolve() for p in (pilot_dir, calibration_dir, confirmatory_dir) if p is not None]
    if len(pool_paths) != len(set(pool_paths)):
        missing_prereqs.append("pilot_dir, calibration_dir, and confirmatory_dir must be distinct directories.")

    contract, contract_errs = _authenticate_frozen_contract(
        frozen_contract_path,
        Path(pilot_dir).resolve() if pilot_dir else None,
        inventory_path,
        synthetic_fixture_mode=synthetic_fixture_mode,
    )

    if missing_prereqs or contract is None or contract_errs:
        reasons = missing_prereqs + contract_errs
        verdict = _format_verdict("BLOCKED" if missing_prereqs or contract is None else "FAILED", synthetic_fixture_mode)
        acc = {
            "verdict": verdict,
            "evidence_class": evidence_class,
            "is_synthetic_software_verification": synthetic_fixture_mode,
            "calibration_executed": False,
            "confirmatory_validation_executed": False,
            "frozen_contract_authenticated": contract is not None and not contract_errs,
            "missing_prerequisites": reasons,
            "mandatory_acceptance_matrix": [
                {
                    "criterion_id": "GATE_FROZEN_CONTRACT_AND_PREREQUISITES",
                    "passed": False,
                    "status": "FAIL",
                    "details": "; ".join(reasons),
                }
            ],
        }
        _write_csv_atomic(out_dir / "racog_mandatory_acceptance_matrix.csv", acc["mandatory_acceptance_matrix"])
        atomic_write_json(out_dir / "racog_validation_acceptance.json", acc)
        return acc

    assert pilot_dir is not None and calibration_dir is not None and confirmatory_dir is not None
    pilot_dir = Path(pilot_dir).resolve()
    calibration_dir = Path(calibration_dir).resolve()
    confirmatory_dir = Path(confirmatory_dir).resolve()

    seen_ids: Dict[str, str] = {}
    seen_shas: Dict[str, str] = {}
    exp_commit = None if synthetic_fixture_mode else contract.get("candidate_source_commit")

    pilot_m, pilot_errs = authenticate_pool_manifest(
        pilot_dir, "pilot", seen_global_ids=seen_ids, seen_global_shas=seen_shas,
        synthetic_fixture_mode=synthetic_fixture_mode, expected_git_commit=exp_commit,
    )
    cal_m, cal_errs = authenticate_pool_manifest(
        calibration_dir, "calibration", seen_global_ids=seen_ids, seen_global_shas=seen_shas,
        synthetic_fixture_mode=synthetic_fixture_mode, expected_git_commit=exp_commit,
    )
    conf_m, conf_errs = authenticate_pool_manifest(
        confirmatory_dir, "confirmatory", seen_global_ids=seen_ids, seen_global_shas=seen_shas,
        synthetic_fixture_mode=synthetic_fixture_mode, expected_git_commit=exp_commit,
    )

    auth_errors = list(pilot_errs) + list(cal_errs) + list(conf_errs)
    assert frozen_contract_path is not None
    frozen_contract_sha = compute_sha256(Path(frozen_contract_path).resolve())
    for pool_lbl, mdata in (("calibration", cal_m), ("confirmatory", conf_m)):
        if mdata is not None:
            rec_sha = mdata.get("frozen_contract_sha256")
            if rec_sha is not None and rec_sha != frozen_contract_sha:
                auth_errors.append(
                    f"{pool_lbl}: manifest frozen_contract_sha256 mismatch ({rec_sha} != {frozen_contract_sha})"
                )
            elif not synthetic_fixture_mode and rec_sha is None:
                auth_errors.append(
                    f"{pool_lbl}: missing mandatory frozen_contract_sha256 binding in empirical manifest"
                )
    acceptance_matrix: List[Dict[str, Any]] = [
        {
            "criterion_id": "GATE_FROZEN_CONTRACT_AUTH",
            "passed": True,
            "status": "PASS",
            "details": f"Authenticated immutable contract m_eq={contract['acceptance_margins']['m_eq_ms']} ms, u_c={contract['acceptance_margins']['u_c_ms']} ms",
        },
        {
            "criterion_id": "GATE_MANIFEST_SCHEMA_AND_HASH_AUTH",
            "passed": len(auth_errors) == 0,
            "status": "PASS" if not auth_errors else "FAIL",
            "details": "All manifests, hashes, slots, provenance, and paths authenticated" if not auth_errors else "; ".join(auth_errors[:6]),
        },
    ]

    if auth_errors or cal_m is None or conf_m is None:
        acc_fail = {
            "verdict": _format_verdict("FAILED", synthetic_fixture_mode),
            "evidence_class": evidence_class,
            "is_synthetic_software_verification": synthetic_fixture_mode,
            "calibration_executed": False,
            "confirmatory_validation_executed": False,
            "frozen_contract_authenticated": True,
            "frozen_m_eq_ms": contract["acceptance_margins"]["m_eq_ms"],
            "u_c_ms": contract["acceptance_margins"]["u_c_ms"],
            "auth_errors": auth_errors,
            "mandatory_acceptance_matrix": acceptance_matrix,
        }
        _write_csv_atomic(out_dir / "racog_mandatory_acceptance_matrix.csv", acceptance_matrix)
        atomic_write_json(out_dir / "racog_validation_acceptance.json", acc_fail)
        return acc_fail

    state = _AuthenticatedProspectiveState(
        out_dir=out_dir,
        pilot_dir=pilot_dir,
        calibration_dir=calibration_dir,
        confirmatory_dir=confirmatory_dir,
        contract=contract,
        frozen_contract_sha=frozen_contract_sha,
        inventory=inventory,
        expanded=expanded,
        cal_m=cal_m,
        conf_m=conf_m,
        acceptance_matrix=acceptance_matrix,
        auth_errors=auth_errors,
        evidence_class=evidence_class,
        synthetic_fixture_mode=synthetic_fixture_mode,
        verdict_namespace="PROSPECTIVE_DEFAULT",
        bootstrap_iters=bootstrap_iters,
        seed=seed,
        min_cell_trials_override=min_cell_trials_override,
        required_experiments=required_experiments,
        dns_extractor_fn=dns_extractor_fn,
        tcp_extractor_fn=tcp_extractor_fn,
        tshark_bin=None,
    )
    return _execute_authenticated_scientific_core(state)


def _execute_authenticated_scientific_core(
    state: _AuthenticatedProspectiveState,
    *,
    pre_publish_hook: Optional[Callable[[Path, Dict[str, Any]], Tuple[bool, List[str]]]] = None,
    provenance_payload: Optional[Dict[str, Any]] = None,
    _stage_test_hook: Optional[Callable[[str, Path], None]] = None,
) -> Dict[str, Any]:
    """
    Executes the complete Gate D calibration + E1-E8 confirmatory scientific evaluation
    over `_AuthenticatedProspectiveState`, staging all outputs on the same filesystem
    and publishing the verified directory through a single atomic rename.
    """
    if not isinstance(state, _AuthenticatedProspectiveState):
        raise ValueError("Refusing execution without _AuthenticatedProspectiveState")
    if state.verdict_namespace not in ("PROSPECTIVE_DEFAULT", "POST_CONFIRMATORY_REANALYSIS"):
        raise ValueError(f"Unsupported verdict_namespace: {state.verdict_namespace!r}")

    if not state.synthetic_fixture_mode and (
        state.min_cell_trials_override is not None
        or state.required_experiments is not None
        or state.dns_extractor_fn is not extract_dns_readiness
        or state.tcp_extractor_fn is not extract_tcp_evidence
        or _stage_test_hook is not None
    ):
        raise ValueError("Overrides, stage test hooks, and injected extractors are forbidden outside synthetic_fixture_mode=True")

    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS":
        if pre_publish_hook is None or not callable(pre_publish_hook):
            raise ValueError("POST_CONFIRMATORY_REANALYSIS requires an active pre_publish_hook for preservation verification")
        _validate_post_confirmatory_provenance(
            provenance_payload,
            synthetic_fixture_mode=state.synthetic_fixture_mode,
            bootstrap_iters=state.bootstrap_iters,
            seed=state.seed,
            tshark_bin=state.tshark_bin,
        )

    final_dir = state.out_dir
    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS" and (final_dir.exists() or final_dir.is_symlink()):
        raise FileExistsError(f"Authoritative output destination already exists: {final_dir}")

    if not final_dir.parent.exists() or final_dir.parent.is_symlink():
        raise FileNotFoundError(f"Output parent directory missing or symlinked: {final_dir.parent}")

    stage_dir = Path(tempfile.mkdtemp(prefix=f".staging-{final_dir.name}-", dir=str(final_dir.parent)))
    os.chmod(stage_dir, 0o700)
    try:
        return _compute_and_publish_staged(
            state,
            stage_dir=stage_dir,
            final_dir=final_dir,
            pre_publish_hook=pre_publish_hook,
            provenance_payload=provenance_payload,
            _stage_test_hook=_stage_test_hook,
        )
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)


def _compute_and_publish_staged(
    state: _AuthenticatedProspectiveState,
    *,
    stage_dir: Path,
    final_dir: Path,
    pre_publish_hook: Optional[Callable[[Path, Dict[str, Any]], Tuple[bool, List[str]]]],
    provenance_payload: Optional[Dict[str, Any]],
    _stage_test_hook: Optional[Callable[[str, Path], None]],
) -> Dict[str, Any]:
    out_dir = stage_dir
    contract = state.contract
    frozen_contract_sha = state.frozen_contract_sha
    inventory = state.inventory
    expanded = state.expanded
    calibration_dir = state.calibration_dir
    confirmatory_dir = state.confirmatory_dir
    cal_m = state.cal_m
    conf_m = state.conf_m
    acceptance_matrix = list(state.acceptance_matrix)
    auth_errors = list(state.auth_errors)
    evidence_class = state.evidence_class
    synthetic_fixture_mode = state.synthetic_fixture_mode
    bootstrap_iters = state.bootstrap_iters
    seed = state.seed
    min_cell_trials_override = state.min_cell_trials_override
    required_experiments = state.required_experiments
    dns_extractor_fn = state.dns_extractor_fn
    tcp_extractor_fn = state.tcp_extractor_fn

    # 2. Gate D Calibration Extraction & Inventory Verification
    cal_trial_rows: List[Dict[str, Any]] = []
    cal_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for ent in cal_m["entries"]:
        row = extract_forced_family_probe(
            ent, calibration_dir, tcp_extractor_fn, tshark_bin=state.tshark_bin if tcp_extractor_fn is extract_tcp_evidence else None,
        )
        cal_trial_rows.append(row)
        cal_groups.setdefault((row["condition_id"], row["family"]), []).append(row)

    _write_csv_atomic(out_dir / "racog_calibration_trials.csv", cal_trial_rows)

    cal_summaries: Dict[Tuple[str, str], CalibrationStratumSummary] = {}
    cal_summary_rows: List[Dict[str, Any]] = []
    cal_issues: List[str] = []

    for c_spec in expanded["calibration_cells"]:
        cond = c_spec["scenario_id"]
        fam = c_spec["family"]
        grp = cal_groups.get((cond, fam), [])
        planned_n = min_cell_trials_override if min_cell_trials_override is not None else c_spec["planned_count"]
        h_samples = [float(r["handshake_ms"]) for r in grp if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        f_samples = [float(r["failure_duration_ms"]) for r in grp if r["status"] == "EXPLICIT_FAILURE_RST" and r["failure_duration_ms"] is not None]
        n_exp_fail = sum(1 for r in grp if r["status"] == ("EXPLICIT_FAILURE_RST" if c_spec["kind"] == "EXPLICIT_RST_FAILURE" else "TIMEOUT_OR_NO_HANDSHAKE")) if not c_spec["expects_viable"] else 0
        n_unexp_fail = sum(1 for r in grp if r["status"] != "VALID_HANDSHAKE") - n_exp_fail
        n_syn_cap_ok = sum(1 for r in grp if r["syn_observed"] and r["capture_complete"])

        summ = summarize_calibration_stratum(
            condition_id=cond,
            family=fam,
            handshake_samples_ms=h_samples,
            n_planned=planned_n,
            n_failed=sum(1 for r in grp if r["status"] != "VALID_HANDSHAKE"),
            failure_durations_ms=f_samples,
            calibration_id=str(cal_m.get("execution_id", "gate-d-cal")),
            seed=seed,
            bootstrap_iters=min(500, bootstrap_iters),
        )
        cal_summaries[(cond, fam)] = summ

        if len(grp) != planned_n:
            cal_issues.append(f"{cond}:{fam}:executed={len(grp)}!=planned={planned_n}")
        elif c_spec["kind"] == "VIABLE":
            min_val = min_cell_trials_override if min_cell_trials_override is not None else c_spec["min_valid_handshakes"]
            if summ.n_valid < min_val or summ.n_valid < 2:
                cal_issues.append(f"{cond}:{fam}:valid={summ.n_valid}<min={max(2, min_val)}")
        elif c_spec["kind"] == "BLACKHOLE_NON_VIABLE":
            min_syn = min_cell_trials_override if min_cell_trials_override is not None else c_spec["min_observed_syn_complete"]
            if summ.n_valid > 0:
                cal_issues.append(f"{cond}:{fam}:unexpected_valid={summ.n_valid}")
            if n_syn_cap_ok < min_syn:
                cal_issues.append(f"{cond}:{fam}:syn_observed_complete={n_syn_cap_ok}<min={min_syn}")
        elif c_spec["kind"] == "EXPLICIT_RST_FAILURE":
            min_rst = min_cell_trials_override if min_cell_trials_override is not None else c_spec["min_validated_rst"]
            if summ.n_valid > 0 or len(f_samples) < min_rst or summ.failure_duration_median_ms is None:
                cal_issues.append(f"{cond}:{fam}:validated_rst={len(f_samples)}<min={min_rst}")

        cal_summary_rows.append({
            "condition_id": cond,
            "family": fam,
            "n_planned": planned_n,
            "n_executed": len(grp),
            "n_valid": summ.n_valid,
            "n_expected_failure": n_exp_fail,
            "n_unexpected_failure": n_unexp_fail,
            "n_missing": max(0, planned_n - len(grp)),
            "median_ms": round(summ.median_ms, 4) if summ.median_ms is not None else "",
            "iqr_ms": round(summ.iqr_ms, 4) if summ.iqr_ms is not None else "",
            "failure_duration_median_ms": round(summ.failure_duration_median_ms, 4) if summ.failure_duration_median_ms is not None else "",
            "failure_duration_iqr_ms": round(summ.failure_duration_iqr_ms, 4) if summ.failure_duration_iqr_ms is not None else "",
            "status": "PASS" if not any(x.startswith(f"{cond}:{fam}:") for x in cal_issues) else "FAIL_CALIBRATION",
        })

    _write_csv_atomic(out_dir / "racog_calibration_summary.csv", cal_summary_rows)
    cal_complete = len(cal_issues) == 0
    acceptance_matrix.append({
        "criterion_id": "GATE_D_CALIBRATION_COMPLETENESS",
        "passed": cal_complete,
        "status": "PASS" if cal_complete else "FAIL",
        "details": "All calibration strata met planned valid/failure/blackhole sample rules" if cal_complete else "; ".join(cal_issues),
    })

    # Build calibrated references ONLY when calibration strata exist & ran validly
    cal_hrefs: Dict[str, Optional[HandshakeReference]] = {}
    for cond in ("S0", "S1", "S2", "S3", "S4", "S6"):
        s4 = cal_summaries.get((cond, "IPv4"))
        s6 = cal_summaries.get((cond, "IPv6"))
        if s4 is None or s6 is None or s4.n_executed == 0 or s6.n_executed == 0:
            cal_hrefs[cond] = None
        else:
            cal_hrefs[cond] = build_calibrated_handshake_reference(s4, s6, is_stochastic=False, calibration_id=s4.calibration_id)

    # 3. Confirmatory E1-E8 Extraction
    val_rows: List[Dict[str, Any]] = []
    e6_sens_rows: List[Dict[str, Any]] = []
    by_exp: Dict[str, List[Dict[str, Any]]] = {}

    for ent in conf_m["entries"]:
        tid = str(ent["trial_id"])
        exp_id = str(ent["experiment_id"])
        var_id = str(ent["variant_id"])
        cond_id = str(ent["scenario_id"])
        hostname = str(ent.get("hostname", "trial.he.test"))
        pcap_abs = (confirmatory_dir / ent["pcap_path"]).resolve()
        psha = str(ent["pcap_sha256"])

        rvc_abs = (confirmatory_dir / ent["rvc_json_path"]).resolve()
        rvc_data = json.loads(rvc_abs.read_text(encoding="utf-8"))
        rvc_status = str(rvc_data.get("status", "UNKNOWN"))
        ent["_rvc_data"] = rvc_data

        resp_events: List[Dict[str, Any]] = []
        if ent.get("responder_log_path"):
            resp_events = _load_responder_events((confirmatory_dir / ent["responder_log_path"]).resolve())

        cap_ok = (ent.get("capture_status") == "COMPLETE") and (ent.get("packets_dropped_by_kernel") == 0)
        href = cal_hrefs.get(cond_id)
        if not cap_ok or href is None:
            row = {
                "trial_id": tid, "experiment_id": exp_id, "variant_id": var_id, "condition_id": cond_id,
                "status": "CAPTURE_INCOMPLETE" if not cap_ok else "CALIBRATION_UNAVAILABLE",
                "rvc_status": rvc_status,
                "racog_p_eligibility": "CAPTURE_INCOMPLETE" if not cap_ok else "REFERENCE_UNAVAILABLE",
                "racog_o_eligibility": "CAPTURE_INCOMPLETE" if not cap_ok else "REFERENCE_UNAVAILABLE",
                "gp_ms": None, "go_ms": None, "k_pi_ms": None,
                "delta_i_ms": None, "delta_f_ms": None, "delta_s_ms": None, "delta_t_ms": None,
                "cw_minus_q_ms": None, "first_syn_family": None, "b6_minus_a0_ms": None,
                "c_pi_ci_low_ms": None, "c_pi_ci_high_ms": None,
                "configured_x": None, "realized_x": None, "recovered_x_hat": None, "target_component": "",
                "responder_https_matched": False, "responder_svcb_matched": False, "responder_drop_verified": False,
                "wire_has_https": False, "wire_has_https_query": False, "wire_has_https_any_response": False, "wire_has_svcb_matched": False,
                "matched_a_rtt_ms": None, "matched_aaaa_rtt_ms": None, "matched_https_rtt_ms": None,
            }
            val_rows.append(row)
            by_exp.setdefault(exp_id, []).append({**ent, "_row": row})
            continue

        dsum = (
            dns_extractor_fn(pcap_abs, tid, psha, hostname, tshark_bin=state.tshark_bin)
            if (state.tshark_bin is not None and dns_extractor_fn is extract_dns_readiness)
            else dns_extractor_fn(pcap_abs, tid, psha, hostname)
        )
        tsum = (
            tcp_extractor_fn(pcap_abs, hostname, tshark_bin=state.tshark_bin)
            if (state.tshark_bin is not None and tcp_extractor_fn is extract_tcp_evidence)
            else tcp_extractor_fn(pcap_abs, hostname)
        )

        if exp_id == "E6":
            pol = POLICY_FR_D10_SERVICE_AWARE if var_id == "RVC-FR-D10" else (POLICY_FR_D100_SERVICE_AWARE if var_id == "RVC-FR-D100" else POLICY_FT_SERVICE_AWARE)
        elif ent.get("policy_id") == POLICY_FT_A_AAAA_ONLY.policy_id:
            pol = POLICY_FT_A_AAAA_ONLY
        else:
            pol = POLICY_FT_SERVICE_AWARE

        mres = evaluate_trial_racog(
            dns_summary=dsum, tcp_summary=tsum, policy=pol, handshake_ref=href,
            capture_incomplete=False, expects_explicit_failure_ipv6=(cond_id == "S2"),
        )

        # E6: Compute FT, FR-D10, and FR-D100 sensitivity references for every S2 trial
        if exp_id == "E6":
            for p_sens in (POLICY_FT_SERVICE_AWARE, POLICY_FR_D10_SERVICE_AWARE, POLICY_FR_D100_SERVICE_AWARE):
                s_res = evaluate_trial_racog(dsum, tsum, p_sens, href, capture_incomplete=False, expects_explicit_failure_ipv6=True)
                e6_sens_rows.append({
                    "trial_id": tid,
                    "variant_id": var_id,
                    "reference_policy_id": p_sens.policy_id,
                    "eligibility": s_res.racog_p_eligibility.value,
                    "gp_ms": s_res.gp_ms,
                    "delta_f_ms": s_res.delta_f_ms,
                    "note": "FR is a parameterized sensitivity reference, not uniquely mandated by IETF RFC/draft.",
                })

        c_v4 = [float(r["handshake_ms"]) for r in cal_groups.get((cond_id, "IPv4"), []) if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        c_v6 = [float(r["handshake_ms"]) for r in cal_groups.get((cond_id, "IPv6"), []) if r["status"] == "VALID_HANDSHAKE" and r["handshake_ms"] is not None]
        f_v6 = [float(r["failure_duration_ms"]) for r in cal_groups.get((cond_id, "IPv6"), []) if r["status"] == "EXPLICIT_FAILURE_RST" and r["failure_duration_ms"] is not None]
        origin_candidates = [t for t in (dsum.q_earliest_s, dsum.a0_s, tsum.s0_s, tsum.sw_s) if t is not None]
        origin_s = min(origin_candidates) if origin_candidates else 0.0
        prop = propagate_calibration_uncertainty(
            dns_summary=dsum, policy=pol, origin_s=origin_s,
            samples_ipv4_ms=c_v4, samples_ipv6_ms=c_v6,
            viable_ipv4=href.viable_ipv4, viable_ipv6=href.viable_ipv6,
            failure_samples_ipv6_ms=f_v6, expects_explicit_failure_ipv6=(cond_id == "S2"),
            n_draws=min(200, bootstrap_iters), seed=seed,
        )

        # Distinguish measured query, any wire response regardless of RCODE, qualifying NODATA response, and DROP
        wire_https_state = _classify_wire_qtype_state(
            dsum.transactions, trial_id=tid, hostname=hostname, qtype="HTTPS", require_nodata=True,
        )
        wire_svcb_state = _classify_wire_qtype_state(
            dsum.transactions, trial_id=tid, hostname=hostname, qtype="SVCB", require_nodata=True,
        )
        wire_has_https = wire_https_state["has_qualifying_nodata_response"]
        wire_has_https_query = wire_https_state["has_query"]
        wire_has_https_any_response = wire_https_state["has_any_response"]
        wire_has_svcb_matched = wire_svcb_state["has_qualifying_nodata_response"]

        resp_https_matched = _match_responder_event(
            resp_events, qtype="HTTPS", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="RESPONDED",
        )
        resp_svcb_matched = _match_responder_event(
            resp_events, qtype="SVCB", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="RESPONDED",
        )
        resp_drop_verified = _match_responder_event(
            resp_events, qtype="HTTPS", hostname=hostname, trial_id=tid,
            wire_transactions=dsum.transactions, expected_disposition="CONTROLLED_DROP",
        )

        cfg_x, real_x, rec_x, tgt_comp = _compute_expected_recovery_deviation(ent, mres)
        cw_q = (tsum.cw_s - dsum.q_earliest_s) * 1000.0 if (tsum.cw_s is not None and dsum.q_earliest_s is not None) else None
        b6_a0 = (dsum.b6_s - dsum.a0_s) * 1000.0 if (dsum.b6_s is not None and dsum.a0_s is not None) else None
        trial_ok = (rvc_status == "OK" and mres.racog_p_eligibility == EligibilityStatus.ELIGIBLE and mres.decomposition_arithmetic_eligible)

        row = {
            "trial_id": tid, "experiment_id": exp_id, "variant_id": var_id, "condition_id": cond_id,
            "status": "OK" if trial_ok else f"FAIL({rvc_status}/{mres.racog_p_eligibility.value})",
            "rvc_status": rvc_status,
            "racog_p_eligibility": mres.racog_p_eligibility.value,
            "racog_o_eligibility": mres.racog_o_eligibility.value,
            "decomposition_arithmetic_eligible": mres.decomposition_arithmetic_eligible,
            "gp_ms": mres.gp_ms, "go_ms": mres.go_ms, "k_pi_ms": mres.k_pi_ms,
            "delta_i_ms": mres.delta_i_ms, "delta_f_ms": mres.delta_f_ms,
            "delta_s_ms": mres.delta_s_ms, "delta_t_ms": mres.delta_t_ms,
            "cw_minus_q_ms": round(cw_q, 4) if cw_q is not None else None,
            "first_syn_family": tsum.s0_family,
            "b6_minus_a0_ms": round(b6_a0, 4) if b6_a0 is not None else None,
            "c_pi_ci_low_ms": round(prop["c_pi_ci_low_ms"], 4) if prop["c_pi_ci_low_ms"] is not None else None,
            "c_pi_ci_high_ms": round(prop["c_pi_ci_high_ms"], 4) if prop["c_pi_ci_high_ms"] is not None else None,
            "configured_x": cfg_x, "realized_x": real_x, "recovered_x_hat": rec_x, "target_component": tgt_comp,
            "responder_https_matched": resp_https_matched,
            "responder_svcb_matched": resp_svcb_matched,
            "responder_drop_verified": resp_drop_verified,
            "wire_has_https": wire_has_https,
            "wire_has_https_query": wire_has_https_query,
            "wire_has_https_any_response": wire_has_https_any_response,
            "wire_has_svcb_matched": wire_has_svcb_matched,
            "matched_a_rtt_ms": dsum.matched_a_rtt_ms,
            "matched_aaaa_rtt_ms": dsum.matched_aaaa_rtt_ms,
            "matched_https_rtt_ms": dsum.matched_https_rtt_ms,
            "dns_service_state": dsum.service_state.value,
        }
        val_rows.append(row)
        by_exp.setdefault(exp_id, []).append({**ent, "_row": row})

    _write_csv_atomic(out_dir / "racog_validation_trials.csv", val_rows)
    if e6_sens_rows:
        _write_csv_atomic(out_dir / "racog_e6_policy_sensitivity.csv", e6_sens_rows)

    # 4. Exact Per-Cell Inventory Verification & Criterion Checks
    m_eq = float(contract["acceptance_margins"]["m_eq_ms"])
    leak_margin = float(contract["acceptance_margins"]["leakage_margin_ms"])
    slope_margin = float(contract["acceptance_margins"]["leakage_slope_margin"])
    req_exps = list(required_experiments) if required_experiments is not None else ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"]

    # Planned vs executed cell accounting across E1-E8
    cell_acct_rows: List[Dict[str, Any]] = []
    cell_count_issues: List[str] = []
    for c_spec in expanded["confirmatory_cells"]:
        if c_spec["experiment_id"] not in req_exps:
            continue
        matched = []
        for it in by_exp.get(c_spec["experiment_id"], []):
            if it["variant_id"] != c_spec["variant_id"] or it["scenario_id"] != c_spec["scenario_id"]:
                continue
            if c_spec.get("dns_rule") and it.get("dns_rule") != c_spec["dns_rule"]:
                continue
            if bool(c_spec.get("is_svcb_control", False)) != bool(it.get("is_svcb_control", False)):
                continue
            if c_spec.get("common_mode_delay_ms") is not None and it.get("common_mode_delay_ms") != c_spec["common_mode_delay_ms"]:
                continue
            if c_spec.get("aaaa_delay_ms") is not None and it.get("aaaa_delay_ms") != c_spec["aaaa_delay_ms"]:
                continue
            matched.append(it)
        planned_n = min_cell_trials_override if min_cell_trials_override is not None else c_spec["planned_count"]
        if len(matched) != planned_n:
            cell_count_issues.append(f"{c_spec['cell_key']}:executed={len(matched)}!=planned={planned_n}")
        n_ok = sum(1 for m in matched if m["_row"]["status"] == "OK")
        cell_acct_rows.append({
            "cell_key": c_spec["cell_key"],
            "n_planned": planned_n,
            "n_executed": len(matched),
            "n_valid_ok": n_ok,
            "n_non_ok": len(matched) - n_ok,
            "n_missing": max(0, planned_n - len(matched)),
            "count_matches_planned": len(matched) == planned_n,
        })
    _write_csv_atomic(out_dir / "racog_cell_accounting.csv", cell_acct_rows)
    acceptance_matrix.append({
        "criterion_id": "GATE_EXACT_CONFIRMATORY_INVENTORY_COUNTS",
        "passed": len(cell_count_issues) == 0,
        "status": "PASS" if not cell_count_issues else "FAIL",
        "details": "All required confirmatory cells match exact planned counts" if not cell_count_issues else "; ".join(cell_count_issues[:6]),
    })

    def _valid_eligible(items: Sequence[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], bool]:
        rows = [x["_row"] for x in items]
        all_ok = len(rows) > 0 and all(r["status"] == "OK" and r["gp_ms"] is not None for r in rows)
        return rows, all_ok

    rec_rows: List[Dict[str, Any]] = []
    leak_rows: List[Dict[str, Any]] = []

    if "E1" in req_exps:
        e1_items = by_exp.get("E1", [])
        e1_fails: List[str] = []
        for sc in ("S0", "S1", "S3", "S4", "S6"):
            sc_items = [x for x in e1_items if x["_row"]["condition_id"] == sc]
            sc_rows, all_ok = _valid_eligible(sc_items)
            if not all_ok:
                e1_fails.append(f"{sc}:incomplete_or_failed(n={len(sc_rows)})")
                continue
            st = summarize_stratum_racog(sc_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e1_fails.append(f"{sc}:ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
        e1_pass = not e1_fails
        acceptance_matrix.append({
            "criterion_id": "E1_REFERENCE_MATCHING",
            "passed": e1_pass,
            "status": "PASS" if e1_pass else "FAIL",
            "details": "All E1 scenarios within frozen equivalence margin" if e1_pass else "; ".join(e1_fails),
        })

    for exp_id, comp_key, req_vars, req_scen in (
        ("E2", "delta_f", ("RVC-CAD150", "RVC-CAD200", "RVC-BASE", "RVC-CAD300", "RVC-CAD350"), "S1"),
        ("E3", "delta_i", ("RVC-RD0", "RVC-BASE", "RVC-RD100", "RVC-RD150"), "S6"),
        ("E4", "delta_i", ("RVC-BASE", "RVC-DISPATCH50", "RVC-DISPATCH100"), "S0"),
    ):
        if exp_id not in req_exps:
            continue
        items = [x for x in by_exp.get(exp_id, []) if x["_row"]["condition_id"] == req_scen]
        rows, all_ok = _valid_eligible(items)
        other_keys = [k for k in ("delta_i", "delta_f", "delta_s", "delta_t") if k != comp_key]
        col_map = {"delta_i": "delta_i_ms", "delta_f": "delta_f_ms", "delta_s": "delta_s_ms", "delta_t": "delta_t_ms"}
        ctrl_rows = [r for r in rows if r["variant_id"] == "RVC-BASE"]
        ctrl_dict = {k: [r[col_map[k]] for r in ctrl_rows] for k in other_keys}

        cfg_xs = [r["configured_x"] for r in rows]
        real_xs = [r["realized_x"] for r in rows]
        rec_ys = [r["recovered_x_hat"] for r in rows]
        all_finite = (
            bool(rows) and all_ok and len({r["variant_id"] for r in rows}) == len(req_vars)
            and all(x is not None and math.isfinite(float(x)) for x in cfg_xs)
            and all(x is not None and math.isfinite(float(x)) for x in real_xs)
            and all(y is not None and math.isfinite(float(y)) for y in rec_ys)
        )
        rec_pass = False
        rec_detail = ""
        if all_finite:
            dual = evaluate_dual_ground_truth_recovery(
                configured_x=[float(x) for x in cfg_xs],
                realized_x=[float(x) for x in real_xs],
                recovered_x_hat=[float(y) for y in rec_ys],
                equivalence_margin_ms=m_eq,
                bootstrap_iters=min(500, bootstrap_iters),
                seed=seed,
            )
            for layer_name, metrics_d in (("configured", dual["relative_to_configured"]), ("realized", dual["relative_to_realized"])):
                rec_rows.append({"experiment_id": exp_id, "truth_layer": layer_name, "component": comp_key, **metrics_d})
            rec_pass = bool(dual["relative_to_configured"]["overall_recovery_pass"] and dual["relative_to_realized"]["overall_recovery_pass"])
            rec_detail = f"cfg_pass={dual['relative_to_configured']['overall_recovery_pass']}, real_pass={dual['relative_to_realized']['overall_recovery_pass']}"
        else:
            rec_rows.append({"experiment_id": exp_id, "truth_layer": "configured_and_realized", "component": comp_key, "n": len(rows), "overall_recovery_pass": False, "status": "INCOMPLETE_OR_NONFINITE"})
            rec_detail = "Incomplete/failed sweep cells"

        l_out = evaluate_component_leakage(
            injected_component=comp_key,
            target_values=cfg_xs,
            other_components={k: [r[col_map[k]] for r in rows] for k in other_keys},
            leakage_margin_ms=leak_margin,
            slope_margin=slope_margin,
            control_components=ctrl_dict if ctrl_rows else None,
        )
        for lr in l_out:
            leak_rows.append({"experiment_id": exp_id, **lr})
        leak_pass = bool(l_out and all(lr["within_margin"] for lr in l_out) and all_ok)
        acceptance_matrix.append({
            "criterion_id": f"{exp_id}_RECOVERY_AND_LEAKAGE",
            "passed": bool(rec_pass and leak_pass),
            "status": "PASS" if (rec_pass and leak_pass) else "FAIL",
            "details": f"{rec_detail}; leakage_pass={leak_pass}",
        })

    _write_csv_atomic(out_dir / "racog_deviation_recovery.csv", rec_rows)
    _write_csv_atomic(out_dir / "racog_component_leakage.csv", leak_rows)

    if "E5" in req_exps:
        e5_items = by_exp.get("E5", [])
        e5_fails: List[str] = []
        e5_inv_cell = next(
            (c for ph in inventory.get("phases", []) for c in ph.get("cells", []) if c.get("cell_id") == "E5"),
            {},
        )
        e5_allowed_rules: Optional[List[str]] = None
        if e5_inv_cell:
            e5_allowed_rules = list(e5_inv_cell.get("dns_service_rules", []))
            svcb_chk = e5_inv_cell.get("svcb_control_check") or {}
            if svcb_chk.get("rule"):
                e5_allowed_rules.append(str(svcb_chk["rule"]))
        exp_e5_cell_n = (
            min_cell_trials_override
            if (synthetic_fixture_mode and min_cell_trials_override is not None)
            else int(e5_inv_cell.get("trials_per_cell", 20))
        )

        base_by_d: Dict[int, List[Dict[str, Any]]] = {}
        wait_by_d: Dict[int, List[Dict[str, Any]]] = {}
        drop_base: List[Dict[str, Any]] = []
        drop_wait: List[Dict[str, Any]] = []
        svcb_ctrl: List[Dict[str, Any]] = []
        for it in e5_items:
            try:
                norm = normalize_e5_service_condition(it, allowed_rules=e5_allowed_rules)
            except ValueError as exc:
                e5_fails.append(f"{it.get('trial_id', 'unknown')}:invalid_e5_metadata({exc})")
                continue
            if norm["category"] == "SVCB_CONTROL":
                svcb_ctrl.append(it)
            elif norm["category"] == "DROP_CONTROL":
                if it.get("variant_id") == "RVC-BASE":
                    drop_base.append(it)
                elif it.get("variant_id") == "RVC-WAITALL":
                    drop_wait.append(it)
                else:
                    e5_fails.append(f"{it.get('trial_id')}:unexpected_drop_variant({it.get('variant_id')})")
            else:
                dms = int(norm["https_delay_ms"])
                if it.get("variant_id") == "RVC-BASE":
                    base_by_d.setdefault(dms, []).append(it)
                elif it.get("variant_id") == "RVC-WAITALL":
                    wait_by_d.setdefault(dms, []).append(it)
                else:
                    e5_fails.append(f"{it.get('trial_id')}:unexpected_ordinary_variant({it.get('variant_id')})")

        for dms in (0, 25, 50, 100):
            br = base_by_d.get(dms, [])
            wr = wait_by_d.get(dms, [])
            if len(br) != exp_e5_cell_n or any(
                x["_row"]["status"] != "OK" or not x["_row"]["wire_has_https"] or not x["_row"]["responder_https_matched"]
                for x in br
            ):
                e5_fails.append(f"RVC-BASE@{dms}ms:missing_count_or_ok_or_https_wire_or_responder_match")
            if len(wr) != exp_e5_cell_n or any(
                x["_row"]["status"] != "OK" or not x["_row"]["wire_has_https"] or not x["_row"]["responder_https_matched"]
                for x in wr
            ):
                e5_fails.append(f"RVC-WAITALL@{dms}ms:missing_count_or_ok_or_https_wire_or_responder_match")
        if 100 in wait_by_d and 100 in base_by_d and not e5_fails:
            m_wait_100 = statistics.fmean(float(x["_row"]["gp_ms"]) for x in wait_by_d[100])
            m_base_100 = statistics.fmean(float(x["_row"]["gp_ms"]) for x in base_by_d[100])
            if m_wait_100 <= m_base_100 + 20.0:
                e5_fails.append(f"WAITALL(100ms) mean GP {m_wait_100:.2f} did not exceed BASE {m_base_100:.2f} + 20ms")

        for label, dset, exp_rvc in (("drop_base", drop_base, "OK"), ("drop_wait", drop_wait, "DNS_TIMEOUT")):
            if len(dset) != exp_e5_cell_n or any(
                not x["_row"]["responder_drop_verified"]
                or not x["_row"]["wire_has_https_query"]
                or x["_row"].get("wire_has_https_any_response", False)
                or x["_row"]["wire_has_https"]
                or x["_row"]["rvc_status"] != exp_rvc
                for x in dset
            ):
                e5_fails.append(f"{label}:unverified_drop_or_unexpected_rvc_status(expected={exp_rvc})")

        if len(svcb_ctrl) != exp_e5_cell_n or any(
            not x["_row"]["wire_has_svcb_matched"] or not x["_row"]["responder_svcb_matched"] or x["_row"]["status"] != "OK"
            for x in svcb_ctrl
        ):
            e5_fails.append("svcb_control:missing_matched_SVCB_type64_packet_or_responder_event")

        e5_pass = not e5_fails
        acceptance_matrix.append({
            "criterion_id": "E5_SERVICE_RECORD_AND_SVCB_CONTROL",
            "passed": e5_pass,
            "status": "PASS" if e5_pass else "FAIL",
            "details": "Verified E5 HTTPS 0/25/50/100ms, responder-matched controlled DROP (BASE OK + WAITALL timeout), and type-64 SVCB control" if e5_pass else "; ".join(e5_fails),
        })

    if "E6" in req_exps:
        e6_items = by_exp.get("E6", [])
        e6_fails: List[str] = []
        for var in ("RVC-BASE", "RVC-FR-D10", "RVC-FR-D100"):
            v_items = [x for x in e6_items if x["_row"]["variant_id"] == var]
            v_rows, ok = _valid_eligible(v_items)
            if not ok:
                e6_fails.append(f"{var}:failed_or_empty")
                continue
            st = summarize_stratum_racog(v_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e6_fails.append(f"{var}:ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
        e6_pass = not e6_fails
        acceptance_matrix.append({
            "criterion_id": "E6_EXPLICIT_REJECTION_FT_FR",
            "passed": e6_pass,
            "status": "PASS" if e6_pass else "FAIL",
            "details": "Matching FT, FR-D10, and FR-D100 validated with full multi-policy sensitivity preserved" if e6_pass else "; ".join(e6_fails),
        })

    if "E7" in req_exps:
        e7_items = by_exp.get("E7", [])
        e7_fails: List[str] = []
        means_cwq: Dict[int, float] = {}
        for dms in (0, 100, 250, 500):
            lvl_items = [x for x in e7_items if x.get("common_mode_delay_ms") == dms]
            lvl_rows, ok = _valid_eligible(lvl_items)
            if not ok:
                e7_fails.append(f"delay={dms}ms:incomplete_or_failed")
                continue
            for it in lvl_items:
                r = it["_row"]
                sq = set(it.get("shifted_qtypes") or [])
                if not {"A", "AAAA", "HTTPS"}.issubset(sq):
                    e7_fails.append(f"delay={dms}ms:missing_shifted_qtypes_parity({sorted(sq)})")
                    break
                if not (r["wire_has_https"] and r["responder_https_matched"]):
                    e7_fails.append(f"delay={dms}ms:missing_HTTPS_wire_or_responder_match")
                    break
                for rk in ("matched_a_rtt_ms", "matched_aaaa_rtt_ms", "matched_https_rtt_ms"):
                    rv = r.get(rk)
                    if rv is None or float(rv) < (dms - 2.0 * m_eq) or float(rv) > (dms + 2.0 * m_eq + 25.0):
                        e7_fails.append(f"delay={dms}ms:{rk}={rv}_outside_bounds")
                        break
                else:
                    continue
                break
            st = summarize_stratum_racog(lvl_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st.get("ci_mean_gp_low_ms"), st.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e7_fails.append(f"delay={dms}ms:gp_ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
            cwq_vals = [float(r["cw_minus_q_ms"]) for r in lvl_rows if r["cw_minus_q_ms"] is not None]
            if len(cwq_vals) != len(lvl_rows):
                e7_fails.append(f"delay={dms}ms:missing_cw_minus_q")
            else:
                means_cwq[dms] = statistics.fmean(cwq_vals)
        if 0 in means_cwq:
            base_cwq = means_cwq[0]
            for dms in (100, 250, 500):
                if dms in means_cwq:
                    shift_obs = means_cwq[dms] - base_cwq
                    if abs(shift_obs - dms) > 2.0 * m_eq:
                        e7_fails.append(f"delay={dms}ms:Cw-Q_shift={shift_obs:.2f}_outside_{dms}+/-{2.0*m_eq}")
        e7_pass = not e7_fails
        acceptance_matrix.append({
            "criterion_id": "E7_COMMON_MODE_DNS_INVARIANCE",
            "passed": e7_pass,
            "status": "PASS" if e7_pass else "FAIL",
            "details": "RACOG-P-C invariant and two-sided A/AAAA/HTTPS RTT + Cw-Q parity verified at 0/100/250/500ms" if e7_pass else "; ".join(e7_fails),
        })

    if "E8" in req_exps:
        e8_items = by_exp.get("E8", [])
        e8_fails: List[str] = []
        e8_rows, ok = _valid_eligible(e8_items)
        if not ok:
            e8_fails.append("incomplete_or_failed_E8_trials")
        else:
            below = [r for r in e8_rows if r["b6_minus_a0_ms"] is not None and float(r["b6_minus_a0_ms"]) < 50.0 - 0.5]
            above = [r for r in e8_rows if r["b6_minus_a0_ms"] is not None and float(r["b6_minus_a0_ms"]) > 50.0 + 0.5]
            if not below or not above:
                e8_fails.append("missing_observed_separations_on_both_sides_of_RD50")
            else:
                rate_below_v6 = sum(1 for r in below if r["first_syn_family"] == "IPv6") / len(below)
                rate_above_v4 = sum(1 for r in above if r["first_syn_family"] == "IPv4") / len(above)
                if rate_below_v6 < 0.8 or rate_above_v4 < 0.8:
                    e8_fails.append(f"observed_RD50_branch_rates:below_v6={rate_below_v6:.2f},above_v4={rate_above_v4:.2f}")
            st_e8 = summarize_stratum_racog(e8_rows, n_iters=min(500, bootstrap_iters), seed=seed)
            ci_lo, ci_hi = st_e8.get("ci_mean_gp_low_ms"), st_e8.get("ci_mean_gp_high_ms")
            if ci_lo is None or ci_hi is None or ci_lo < -m_eq or ci_hi > m_eq:
                e8_fails.append(f"E8_gp_ci=[{ci_lo},{ci_hi}]_outside_+/-{m_eq}")
        e8_pass = not e8_fails
        acceptance_matrix.append({
            "criterion_id": "E8_BOUNDARY_NEAR_RD50",
            "passed": e8_pass,
            "status": "PASS" if e8_pass else "FAIL",
            "details": "Observed (B6-A0) boundary branch transition & RACOG-P-C accuracy verified" if e8_pass else "; ".join(e8_fails),
        })

    _write_csv_atomic(out_dir / "racog_mandatory_acceptance_matrix.csv", acceptance_matrix)

    crit_ids = [str(c.get("criterion_id", "")) for c in acceptance_matrix]
    has_dup_criteria = len(crit_ids) != len(set(crit_ids))
    exact_12_ok = (len(crit_ids) == 12) and not has_dup_criteria and (frozenset(crit_ids) == EXPECTED_MANDATORY_CRITERION_IDS)
    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS" and not synthetic_fixture_mode and not exact_12_ok:
        all_passed = False
    else:
        all_passed = all(c["passed"] for c in acceptance_matrix) and len(acceptance_matrix) >= 4 and not has_dup_criteria

    verdict = _format_verdict("VALIDATED" if all_passed else "FAILED", synthetic_fixture_mode, state.verdict_namespace)
    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS" and verdict == "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE":
        raise RuntimeError("Segregation invariant violated: post-confirmatory path attempted to emit original prospective pass verdict")

    acceptance_payload: Dict[str, Any] = {
        "verdict": verdict,
        "evidence_class": evidence_class,
        "is_synthetic_software_verification": synthetic_fixture_mode,
        "calibration_executed": cal_complete,
        "confirmatory_validation_executed": len(val_rows) > 0,
        "frozen_contract_authenticated": True,
        "frozen_contract_sha256": frozen_contract_sha,
        "all_mandatory_criteria_passed": all_passed,
        "frozen_m_eq_ms": m_eq,
        "u_c_ms": contract["acceptance_margins"]["u_c_ms"],
        "auth_errors": auth_errors,
        "calibration_issues": cal_issues,
        "cell_count_issues": cell_count_issues,
        "mandatory_acceptance_matrix": acceptance_matrix,
    }
    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS":
        acceptance_payload["verdict_namespace"] = "POST_CONFIRMATORY_REANALYSIS"
        acceptance_payload["bootstrap_iters"] = bootstrap_iters
        acceptance_payload["seed"] = seed

    if provenance_payload is not None:
        atomic_write_json(out_dir / "racog_reanalysis_provenance.json", provenance_payload)

    atomic_write_json(out_dir / "racog_validation_acceptance.json", acceptance_payload)

    if _stage_test_hook is not None:
        _stage_test_hook("before_checksums", stage_dir)

    manifest_lines = [
        f"{compute_sha256(p)}  {p.relative_to(stage_dir).as_posix()}"
        for p in sorted(stage_dir.rglob("*"))
        if p.is_file() and p.name != "SHA256SUMS"
    ]
    atomic_write_text(stage_dir / "SHA256SUMS", "\n".join(manifest_lines) + "\n")
    _verify_staged_package(stage_dir, require_provenance=(provenance_payload is not None))

    if pre_publish_hook is not None:
        hook_ok, hook_errs = pre_publish_hook(stage_dir, acceptance_payload)
        if not hook_ok:
            blocked_payload = {
                "verdict": _format_verdict("BLOCKED", synthetic_fixture_mode, state.verdict_namespace),
                "evidence_class": evidence_class,
                "is_synthetic_software_verification": synthetic_fixture_mode,
                "verdict_namespace": state.verdict_namespace,
                "calibration_executed": False,
                "confirmatory_validation_executed": False,
                "frozen_contract_authenticated": True,
                "frozen_contract_sha256": frozen_contract_sha,
                "all_mandatory_criteria_passed": False,
                "blocked_reasons": list(hook_errs),
                "mandatory_acceptance_matrix": [
                    {
                        "criterion_id": "GATE_POST_EXECUTION_PRESERVATION",
                        "passed": False,
                        "status": "FAIL",
                        "details": "; ".join(hook_errs),
                    }
                ],
            }
            if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS":
                diag_path = final_dir.parent / f".{final_dir.name}.blocked.json"
                atomic_write_json(diag_path, blocked_payload)
            else:
                atomic_write_json(final_dir / "racog_validation_acceptance.json", blocked_payload)
            return blocked_payload

    if _stage_test_hook is not None:
        _stage_test_hook("before_rename", stage_dir)

    if state.verdict_namespace == "POST_CONFIRMATORY_REANALYSIS" and (final_dir.exists() or final_dir.is_symlink()):
        raise FileExistsError(f"Refusing atomic rename over existing destination: {final_dir}")

    os.rename(str(stage_dir), str(final_dir))
    return acceptance_payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Run RACOG v0.3 Gate D & Gate E prospective acceptance engine.")
    parser.add_argument("--pilot-dir", type=Path, required=True)
    parser.add_argument("--calibration-dir", type=Path, required=True)
    parser.add_argument("--confirmatory-dir", type=Path, required=True)
    parser.add_argument("--frozen-contract", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--bootstrap-iters", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261205)
    args = parser.parse_args()

    res = run_prospective_validation_pipeline(
        pilot_dir=args.pilot_dir,
        calibration_dir=args.calibration_dir,
        confirmatory_dir=args.confirmatory_dir,
        frozen_contract_path=args.frozen_contract,
        output_dir=args.output_dir,
        inventory_path=args.inventory,
        bootstrap_iters=args.bootstrap_iters,
        seed=args.seed,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["verdict"] == "RACOG_V0_3_VALIDATED_WITHIN_DECLARED_SCOPE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
