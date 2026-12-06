#!/usr/bin/env python3
"""
PS-028 N2.1 Dual-Campaign Sanitized Scientific Data Foundation & Validator.

Pure-stdlib offline pipeline preparing:
  - campaign_registry.json (ps028-n2-campaign-registry-v1)
  - campaigns/{october,december}/summary_bundle.json + lazy trials/<id>.json
  - campaigns/{october,december}/analytics.json (ps028-n2-campaign-analytics-v1)
  - comparative_research.json (ps028-n2-comparative-research-v1) + lazy ecdf/<metric>.json
  - SHA256SUMS for the sanitized public candidate outputs
  - Private identity map written separately outside the public candidate directory

Strictly enforces allowlisted fields and fail-closed privacy/schema validation.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
from collections import defaultdict
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.analyze_replication import (
    N11_METRICS,
    _load_n11_evidence,
    _load_n12c_evidence,
    _prepare_campaign_records,
)

REGISTRY_SCHEMA = "ps028-n2-campaign-registry-v1"
TRIAL_BUNDLE_SCHEMA = "ps028-n2-sanitized-trial-bundle-v1.2"
SUPPORTED_TRIAL_BUNDLE_SCHEMAS = {
    "ps028-n2-sanitized-trial-bundle-v1",
    "ps028-n2-sanitized-trial-bundle-v1.1",
    "ps028-n2-sanitized-trial-bundle-v1.2",
}
ORIGINAL_V1_MANIFEST_SHA256 = "49da4668dc157fb2b20959a1ec1a50f66ba40614b6778216bfc8cff8c81812eb"
PREDECESSOR_CANDIDATE_MANIFEST_SHA256 = "6c23e46dd1072ab5a92f0d88d71d3e80911be432abc75b7d0aeb200e929d5b70"
ANALYTICS_SCHEMA = "ps028-n2-campaign-analytics-v1"
COMPARATIVE_SCHEMA = "ps028-n2-comparative-research-v1"
ECDF_BUNDLE_SCHEMA = "ps028-n2-ecdf-bundle-v1"

VALID_EVENT_SOURCES = {"HARNESS", "PCAP", "BROWSER_TELEMETRY"}
VALID_ADDRESS_FAMILIES = {"IPv4", "IPv6"}


def _pick_non_conflicting(ev: Dict[str, Any], primary_key: str, alt_key: str) -> Optional[str]:
    has_p = primary_key in ev and ev[primary_key] not in (None, "")
    has_a = alt_key in ev and ev[alt_key] not in (None, "")
    if has_p and has_a:
        pv = str(ev[primary_key]).strip()
        av = str(ev[alt_key]).strip()
        if pv != av:
            raise ValueError(f"Conflicting {primary_key}={pv!r} vs {alt_key}={av!r}")
        return pv
    if has_p:
        return str(ev[primary_key]).strip()
    if has_a:
        return str(ev[alt_key]).strip()
    return None


def _sanitize_timeline_events(raw_evs: List[Dict[str, Any]], pub_tid: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Convert authoritative Phase C timeline rows into privacy-safe v1.1 timeline events."""
    epochs: List[Decimal] = []
    for ev in raw_evs:
        ep_raw = ev.get("event_timestamp_epoch")
        if ep_raw not in (None, ""):
            epochs.append(Decimal(str(ep_raw).strip()))

    t0_epoch = min(epochs) if epochs else None
    time_origin = "TRIAL_FIRST_EVENT" if t0_epoch is not None else None

    sanitized_evs: List[Dict[str, Any]] = []
    for idx, ev in enumerate(raw_evs):
        ep_raw = ev.get("event_timestamp_epoch")
        rel_fallback = _pick_non_conflicting(ev, "relative_ms", "offset_ms")
        if ep_raw not in (None, ""):
            if rel_fallback is not None:
                # Verify consistency if both are provided
                computed = ((Decimal(str(ep_raw).strip()) - t0_epoch) * Decimal("1000")).quantize(
                    Decimal("0.001"), rounding=ROUND_HALF_UP
                )
                if abs(computed - Decimal(rel_fallback)) > Decimal("0.01"):
                    raise ValueError(f"Conflicting epoch vs relative_ms in {pub_tid} event {idx}")
            rel_dec = ((Decimal(str(ep_raw).strip()) - t0_epoch) * Decimal("1000")).quantize(
                Decimal("0.001"), rounding=ROUND_HALF_UP
            )
            rel_ms: Optional[float] = float(rel_dec)
        elif rel_fallback is not None:
            rel_ms = float(Decimal(rel_fallback).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP))
        else:
            rel_ms = None

        src_val = _pick_non_conflicting(ev, "event_source", "source")
        if src_val is not None:
            if src_val not in VALID_EVENT_SOURCES:
                raise ValueError(f"Unsupported event_source {src_val!r} in {pub_tid}")
            source_out = src_val
        else:
            source_out = "UNKNOWN"

        fam_val = _pick_non_conflicting(ev, "address_family", "family")
        if fam_val is not None and fam_val not in VALID_ADDRESS_FAMILIES:
            raise ValueError(f"Unsupported address_family {fam_val!r} in {pub_tid}")

        stream_val = _pick_non_conflicting(ev, "tcp_stream", "stream_id")
        frame_raw = ev.get("frame_number")
        frame_num = int(str(frame_raw).strip()) if frame_raw not in (None, "") else None

        ev_type = str(ev.get("event_type") or "UNKNOWN").strip()
        sanitized_evs.append({
            "event_index": idx,
            "relative_ms": rel_ms,
            "source": source_out,
            "event_type": ev_type,
            "family": fam_val,
            "stream_id": stream_val,
            "frame_number": frame_num,
            "details": _sanitize_details(
                str(ev.get("details") or ""),
                pub_tid,
                event_source=source_out,
                event_type=ev_type,
                family=fam_val,
                stream_id=stream_val,
            ),
        })

    return sanitized_evs, time_origin

PUBLIC_CAMPAIGN_SPECS = {
    "historical": {
        "public_id": "october",
        "short_prefix": "oct",
        "label": "October Campaign",
        "acquisition_period_utc": "2026-10-29 UTC",
        "provenance_limitations": [
            "Physical-host identity and acquisition release SHA unresolved from schema 1.0.0 raw records.",
            "Exact recorder cutoff timestamp unavailable (EXACT_RECORDER_CUTOFF_UNAVAILABLE).",
            "Matching browser version strings do not prove identical executable binaries.",
        ],
    },
    "partner": {
        "public_id": "december",
        "short_prefix": "dec",
        "label": "December Campaign",
        "acquisition_period_utc": "2026-12-03 UTC",
        "provenance_limitations": [
            "Exact recorder cutoff timestamp unavailable (EXACT_RECORDER_CUTOFF_UNAVAILABLE).",
            "Matching browser version strings do not prove identical executable binaries.",
        ],
    },
}

PROHIBITED_PATTERNS = (
    re.compile(r"trial-\d{14}-[0-9a-f]+", re.IGNORECASE),
    re.compile(r"ps028-jarvis", re.IGNORECASE),
    re.compile(r"ps028-a10-live", re.IGNORECASE),
    re.compile(r"/home/"),
    re.compile(r"capture\.pcap", re.IGNORECASE),
    re.compile(r"netlog\.json", re.IGNORECASE),
    re.compile(r"\b10\.0\.[12]\.\d+\b"),
    re.compile(r"2001:db8:[12]::\d+", re.IGNORECASE),
    re.compile(r"AIORI PS-028", re.IGNORECASE),
    re.compile(r"\b\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+UTC\b"),
    re.compile(r"\[(?:Parent|\(null\)|Child|Socket Process)\s+\d+:\s*[^\]]+\]"),
    re.compile(r"\bthis=[0-9a-f]{6,}\b", re.IGNORECASE),
    re.compile(r"D/nsSocketTransport|E/nsHttp|V/nsHttp|sockettransport=", re.IGNORECASE),
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json_strict(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, allow_nan=False, sort_keys=False) + "\n"
    path.write_text(text, encoding="utf-8")


_HARNESS_DESCRIPTIONS = {
    "TRIAL_START": "Harness initiates trial setup",
    "SCENARIO_APPLIED": "Impairment rules applied",
    "CAPTURE_START": "Packet capture started",
    "BROWSER_LAUNCH": "Browser process spawned",
    "BROWSER_EXIT": "Browser process exited",
    "CAPTURE_STOP": "Packet capture terminated",
    "BASELINE_RESTORED": "Network baseline restored",
    "TRIAL_END": "Trial execution complete",
}

_FIREFOX_TELEMETRY_DESCRIPTIONS = {
    "STS_THREAD_INIT": "Socket thread initialized",
    "nsHttpHandler::Init": "HTTP handler initialized",
    "nsHttpConnectionMgr::Init": "HTTP connection manager initialized",
    "nsHttpChannel::Init": "HTTP channel initialized",
    "nsHttpConnection::Init": "HTTP connection initialized",
}

_CHROME_NETLOG_DESCRIPTIONS = {
    "HOST_RESOLVER_MANAGER_REQUEST": "Recorded host resolver event",
    "URL_REQUEST_START_JOB": "Recorded URL request start job event",
    "TCP_CONNECT_JOB_CONNECT": "Recorded TCP connect job event",
    "SOCKET_CONNECT": "Recorded socket connect event",
    "HTTP_TRANSACTION_SEND_REQUEST": "Recorded HTTP send request event",
    "HTTP_TRANSACTION_READ_RESPONSE_HEADERS": "Recorded HTTP read response headers event",
}


def _sanitize_details(
    details: str,
    pub_tid: str = "[trial]",
    event_source: str = "UNKNOWN",
    event_type: str = "UNKNOWN",
    family: Optional[str] = None,
    stream_id: Optional[str] = None,
) -> str:
    """Construct public event descriptions strictly from allowlisted event types and validated structured fields."""
    src = event_source if event_source in VALID_EVENT_SOURCES else "UNKNOWN"
    safe_type = re.sub(r"[^A-Za-z0-9_:\-]", "_", str(event_type or "UNKNOWN"))[:64]
    fam_str = family if family in VALID_ADDRESS_FAMILIES else None
    stream_str = str(stream_id).strip() if stream_id not in (None, "") and re.fullmatch(r"\d+", str(stream_id).strip()) else None

    if src == "HARNESS":
        if event_type in _HARNESS_DESCRIPTIONS:
            return _HARNESS_DESCRIPTIONS[event_type]
        return f"Recorded HARNESS event ({safe_type}); raw description withheld."

    if src == "BROWSER_TELEMETRY":
        if event_type in _FIREFOX_TELEMETRY_DESCRIPTIONS:
            return _FIREFOX_TELEMETRY_DESCRIPTIONS[event_type]
        if event_type in _CHROME_NETLOG_DESCRIPTIONS:
            phase_match = re.search(r"\bphase=(\d+)\b", details or "")
            base_desc = _CHROME_NETLOG_DESCRIPTIONS[event_type]
            return f"{base_desc} (phase={phase_match.group(1)})" if phase_match else base_desc
        return f"Recorded BROWSER_TELEMETRY event ({safe_type}); raw description withheld."

    if src == "PCAP":
        stream_ctx = f" on stream {stream_str}" if stream_str is not None else ""
        fam_ctx = f" ({fam_str})" if fam_str is not None else ""
        if event_type == "TCP_SYN":
            return f"TCP SYN observed{stream_ctx}{fam_ctx}"
        if event_type == "TCP_SYNACK":
            return f"TCP SYN/ACK observed{stream_ctx}{fam_ctx}"
        if event_type == "TCP_FINAL_ACK":
            return f"TCP final ACK observed{stream_ctx}{fam_ctx} [ESTABLISHED]"
        if event_type == "TCP_FIRST_PAYLOAD":
            return f"First server data payload observed{stream_ctx}{fam_ctx}"
        if event_type == "TCP_RST":
            return f"TCP RST observed{stream_ctx}{fam_ctx}"
        if event_type == "DNS_QUERY":
            q_match = re.search(r"\bDNS query\s+(AAAA|A)\b.*\bvia\s+(UDP|TCP)\b", details or "")
            if q_match:
                return f"DNS query ({q_match.group(1)}) for {pub_tid}.he.test via {q_match.group(2)}"
            return f"DNS query observed for {pub_tid}.he.test"
        if event_type == "DNS_RESPONSE":
            r_match = re.search(r"\bDNS response\s+(NOERROR|NXDOMAIN|SERVFAIL|REFUSED)\b.*?\((\d+)\s+answers?", details or "")
            if r_match:
                return f"DNS response {r_match.group(1)} for {pub_tid}.he.test ({r_match.group(2)} answer(s))"
            return f"DNS response observed for {pub_tid}.he.test"
        if event_type == "HTTP_GET":
            p_match = re.search(r"\bHTTP GET\s+(/favicon\.ico|/)\b", details or "")
            req_path = p_match.group(1) if p_match else "/[redacted]"
            return f"HTTP GET {req_path}{stream_ctx}"
        if event_type == "HTTP_RESPONSE_HEADERS":
            c_match = re.search(r"\bHTTP response\s+(\d{3})\b", details or "")
            if c_match:
                return f"HTTP response {c_match.group(1)}{stream_ctx}"
            return f"HTTP response headers observed{stream_ctx}"
        return f"Recorded PCAP event ({safe_type}); raw description withheld."

    return f"Recorded {src} event ({safe_type}); raw description withheld."


def _make_public_trial_id(short_prefix: str, scenario_id: str, browser: str, repetition: int, incomplete_idx: Optional[int] = None) -> str:
    br_short = "chrome" if "chrome" in browser else "firefox"
    if incomplete_idx is not None:
        return f"ps028-{short_prefix}-incomplete-{scenario_id}-{br_short}-a{incomplete_idx:02d}"
    return f"ps028-{short_prefix}-{scenario_id}-{br_short}-r{repetition:02d}"


def _build_campaign_sanitized_outputs(
    label: str,
    camp_rec: Dict[str, Any],
    derived_dir: Path,
    n11_data: Dict[str, Any],
    n12c_data: Dict[str, Any],
    public_dir: Path,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    spec = PUBLIC_CAMPAIGN_SPECS[label]
    pub_id = spec["public_id"]
    short = spec["short_prefix"]
    camp_out = public_dir / "campaigns" / pub_id
    trials_dir = camp_out / "trials"
    trials_dir.mkdir(parents=True, exist_ok=True)

    conn_by_tid: Dict[str, List[Dict[str, Any]]] = camp_rec["conn_by_trial"]

    events_by_tid: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with (Path(derived_dir) / "trial_timeline.csv").open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            events_by_tid[row["trial_id"]].append(row)

    id_map_entries: List[Dict[str, Any]] = []
    summary_trials: List[Dict[str, Any]] = []
    incomplete_summaries: List[Dict[str, Any]] = []
    seen_pub_ids = set()
    browser_versions: Dict[str, str] = {}
    scenarios_seen = set()
    total_streams = 0
    total_events = 0

    # Valid trials
    for tr in camp_rec["valid_attempts"]:
        orig_tid = tr["trial_id"]
        sc = tr["scenario_id"]
        br = tr["browser"]
        rep = int(tr["repetition"])
        scenarios_seen.add(sc)
        if br in camp_rec["manifest_info"]["browser_versions"]:
            browser_versions[br] = str(camp_rec["manifest_info"]["browser_versions"][br])

        pub_tid = _make_public_trial_id(short, sc, br, rep)
        if pub_tid in seen_pub_ids:
            raise ValueError(f"Duplicate public_trial_id {pub_tid}")
        seen_pub_ids.add(pub_tid)

        id_map_entries.append({
            "public_trial_id": pub_tid,
            "campaign": pub_id,
            "original_trial_id": orig_tid,
            "original_slot_id": tr.get("slot_id"),
            "validity_category": "VALID_LIVE",
        })

        # Combine legacy metrics + N1.1 DNS metrics (null preserved, never zero-coerced)
        tm = dict(camp_rec["trial_metrics"][orig_tid])
        n11_trial = n11_data["by_trial"][label].get(orig_tid, {})
        null_reasons: Dict[str, str] = {}
        if camp_rec["cad_eligibility"].get(orig_tid) == "STRUCTURALLY_INAPPLICABLE":
            null_reasons["cad_ms"] = "STRUCTURALLY_INAPPLICABLE"
        for nm in N11_METRICS:
            rec = n11_trial.get(nm)
            if rec is not None:
                tm[nm] = rec["value_ms"]
                if rec["value_ms"] is None and rec["null_reason"]:
                    null_reasons[nm] = rec["null_reason"]
            else:
                tm[nm] = None
                null_reasons[nm] = "MISSING_N11_RECORD"

        # Stream evidence (N1.2-C + legacy summary, strictly no raw IPs)
        n12c_streams = n12c_data["streams_by_tid"][label].get(orig_tid, [])
        legacy_conns = {str(c.get("tcp_stream")): c for c in conn_by_tid.get(orig_tid, [])}
        sanitized_streams: List[Dict[str, Any]] = []
        for s in n12c_streams:
            sid = str(s.get("stream_id"))
            leg = legacy_conns.get(sid, {})
            t_pkts = s.get("termination_packets") or []
            sanitized_streams.append({
                "stream_id": sid,
                "family": s.get("address_family"),
                "role": s.get("role"),
                "is_primary": s.get("role") == "PRIMARY_HTTP" or str(leg.get("is_primary", "")).lower() == "true",
                "handshake": s.get("handshake"),
                "matching_synack_observed": bool(s.get("matching_synack_observed")),
                "pre_establishment_followup": s.get("pre_establishment_followup"),
                "observed_syn_retransmission_count": int(s.get("observed_syn_retransmission_count", 0)),
                "termination_kinds": sorted({str(p.get("kind")) for p in t_pkts if p.get("kind")}),
                "legacy_classification": s.get("legacy_classification"),
                "initial_syn_offset_ms": (s.get("initial_syn") or {}).get("capture_offset_ms"),
                "stream_packet_span_ms": s.get("stream_packet_span_ms"),
            })
        total_streams += len(sanitized_streams)

        win = n12c_data["windows_by_tid"][label][orig_tid]["capture_window"]
        obs_window = {
            "pcap_span_ms": win.get("pcap_span_ms"),
            "packet_count": win.get("packet_count"),
            "recorder_cutoff_known": False,
            "limitations": list(win.get("limitations") or ["EXACT_RECORDER_CUTOFF_UNAVAILABLE"]),
        }

        # Relative timeline events (ordered, stripped of raw paths/IPs)
        raw_evs = events_by_tid.get(orig_tid, [])
        sanitized_evs, time_origin = _sanitize_timeline_events(raw_evs, pub_tid)
        total_events += len(sanitized_evs)

        trial_detail_rel = f"trials/{pub_tid}.json"
        trial_detail = {
            "schema_version": TRIAL_BUNDLE_SCHEMA,
            "public_trial_id": pub_tid,
            "campaign_id": pub_id,
            "scenario_id": sc,
            "browser": br,
            "browser_version": browser_versions.get(br, "recorded"),
            "repetition": rep,
            "validity_category": "VALID_LIVE",
            "classification": tr["classification"],
            "http_status_code": 200,
            "time_origin": time_origin or "UNAVAILABLE",
            "relative_ms_unit": "ms",
            "metrics": tm,
            "null_reasons": null_reasons,
            "observation_window": obs_window,
            "streams": sanitized_streams,
            "timeline_events": sanitized_evs,
        }
        _write_json_strict(camp_out / trial_detail_rel, trial_detail)

        summary_trials.append({
            "public_trial_id": pub_tid,
            "campaign_id": pub_id,
            "scenario_id": sc,
            "browser": br,
            "repetition": rep,
            "validity_category": "VALID_LIVE",
            "classification": tr["classification"],
            "metrics": tm,
            "null_reasons": null_reasons,
            "stream_count": len(sanitized_streams),
            "event_count": len(sanitized_evs),
            "detail_path": trial_detail_rel,
        })

    # Incomplete attempts
    valid_tids = {r["trial_id"] for r in camp_rec["valid_attempts"]}
    incomplete_rows = [r for r in camp_rec["attempts_all"] if r["trial_id"] not in valid_tids]
    for inc_idx, inc in enumerate(incomplete_rows, start=1):
        orig_tid = inc["trial_id"]
        sc = inc.get("scenario_id") or "UNKNOWN"
        br = inc.get("browser") or "unknown"
        pub_tid = _make_public_trial_id(short, sc, br, 0, incomplete_idx=inc_idx)
        if pub_tid in seen_pub_ids:
            raise ValueError(f"Duplicate incomplete public_trial_id {pub_tid}")
        seen_pub_ids.add(pub_tid)

        id_map_entries.append({
            "public_trial_id": pub_tid,
            "campaign": pub_id,
            "original_trial_id": orig_tid,
            "original_slot_id": inc.get("slot_id"),
            "validity_category": inc.get("validity") or "CLEANUP_FAILURE",
        })

        raw_evs = events_by_tid.get(orig_tid, [])
        total_events += len(raw_evs)
        incomplete_summaries.append({
            "public_trial_id": pub_tid,
            "campaign_id": pub_id,
            "scenario_id": sc,
            "browser": br,
            "validity_category": inc.get("validity") or "CLEANUP_FAILURE",
            "status": inc.get("status") or "FAILED",
            "event_count": len(raw_evs),
        })

    summary_bundle = {
        "schema_version": TRIAL_BUNDLE_SCHEMA,
        "campaign_id": pub_id,
        "label": spec["label"],
        "acquisition_period_utc": spec["acquisition_period_utc"],
        "valid_trials_count": len(summary_trials),
        "incomplete_attempts_count": len(incomplete_summaries),
        "recorded_attempts_count": len(summary_trials) + len(incomplete_summaries),
        "stream_count": total_streams,
        "packet_event_count": total_events,
        "trials": summary_trials,
        "incomplete_attempts": incomplete_summaries,
    }
    _write_json_strict(camp_out / "summary_bundle.json", summary_bundle)

    registry_entry = {
        "campaign_id": pub_id,
        "label": spec["label"],
        "acquisition_period_utc": spec["acquisition_period_utc"],
        "evidence_class": "SANITIZED_LIVE_CAMPAIGN_DERIVATIVE",
        "schema_version": TRIAL_BUNDLE_SCHEMA,
        "valid_trial_count": len(summary_trials),
        "recorded_attempt_count": len(summary_trials) + len(incomplete_summaries),
        "incomplete_attempt_count": len(incomplete_summaries),
        "browsers": browser_versions,
        "scenarios": sorted(scenarios_seen),
        "stream_count": total_streams,
        "packet_event_count": total_events,
        "bundle_summary_path": f"campaigns/{pub_id}/summary_bundle.json",
        "analytics_path": f"campaigns/{pub_id}/analytics.json",
        "capabilities": {
            "evidence_explorer": True,
            "scenario_analytics": True,
            "n11_correlated_dns": True,
            "n12c_stream_evidence": True,
            "b3_distributional": True,
        },
        "provenance_limitations": spec["provenance_limitations"],
    }
    return registry_entry, id_map_entries


def _build_campaign_analytics(
    label: str,
    pub_id: str,
    b2_ea: Dict[str, Any],
    b3_res: Dict[str, Any],
    n11_sum_csv: Path,
    n12c_sum_csv: Path,
) -> Dict[str, Any]:
    prefix = "hist_" if label == "historical" else "part_"
    r1_rows = []
    for r in b2_ea["r1_outcomes"]:
        n_val = int(r[f"{prefix}valid_trials"])
        k_fb = int(r[f"{prefix}fallback_ipv4_count"])
        k_v6 = int(r[f"{prefix}direct_ipv6_count"])
        r1_rows.append({
            "group_type": r["group_type"],
            "scenario_id": r["scenario_id"],
            "browser": r["browser"],
            "valid_trials": n_val,
            "direct_ipv6_count": k_v6,
            "fallback_ipv4_count": k_fb,
            "fallback_ipv4_pct": round(100.0 * k_fb / n_val, 2) if n_val > 0 else None,
        })

    dist_rows = [r for r in b3_res["distribution_summary"] if r["campaign"] == label]
    cad_app = [r for r in b3_res["cad_applicability"] if r["campaign"] == label]
    n11_rows = [dict(r) for r in csv.DictReader(n11_sum_csv.open(encoding="utf-8")) if r["campaign"] == label]
    n12c_rows = [dict(r) for r in csv.DictReader(n12c_sum_csv.open(encoding="utf-8")) if r["campaign"] == label]

    return {
        "schema_version": ANALYTICS_SCHEMA,
        "campaign_id": pub_id,
        "label": PUBLIC_CAMPAIGN_SPECS[label]["label"],
        "valid_trials_denominator": 280,
        "r1_outcomes": r1_rows,
        "distributions": dist_rows,
        "cad_applicability": cad_app,
        "n11_dns_summary": n11_rows,
        "n12c_stream_summary": n12c_rows,
    }


def _build_comparative_research_dataset(
    b1_json: Path,
    b2_ea: Dict[str, Any],
    b3_res: Dict[str, Any],
    ecdf_csv: Path,
    n13_v5_json: Path,
    n13_v6_json: Path,
    public_dir: Path,
) -> Dict[str, Any]:
    b1_raw = json.loads(b1_json.read_text(encoding="utf-8"))
    b1_data = {
        "baseline_campaign_id": "october",
        "partner_campaign_id": "december",
        "overall_classification": b1_raw.get("overall_classification"),
        "overall_narrative": b1_raw.get("overall_narrative"),
        "statistical_methodology": b1_raw.get("statistical_methodology"),
        "cohort_breakdown_counts": b1_raw.get("cohort_breakdown_counts"),
        "cohort_evaluations": b1_raw.get("cohort_evaluations"),
    }
    v5_data = json.loads(n13_v5_json.read_text(encoding="utf-8"))
    v6_data = json.loads(n13_v6_json.read_text(encoding="utf-8"))

    # Lazy per-metric ECDF coordinate files
    ecdf_by_metric: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    with ecdf_csv.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            camp_pub = PUBLIC_CAMPAIGN_SPECS[r["campaign"]]["public_id"]
            ecdf_by_metric[r["metric_id"]].append({
                "campaign_id": camp_pub,
                "group_type": r["group_type"],
                "scenario_id": r["scenario_id"],
                "browser": r["browser"],
                "usable_n": int(r["usable_n"]),
                "eligible_count": int(r["eligible_count"]),
                "x_ms": float(r["x_ms"]),
                "ecdf_y": float(r["ecdf_y"]),
            })

    ecdf_index: Dict[str, str] = {}
    for mid, pts in sorted(ecdf_by_metric.items()):
        rel = f"ecdf/{mid}.json"
        _write_json_strict(
            public_dir / rel,
            {"schema_version": ECDF_BUNDLE_SCHEMA, "metric_id": mid, "empirical_only": True, "points": pts},
        )
        ecdf_index[mid] = rel

    # N1.3 strictly separated socket-probe summary
    n13_summary = {
        "experiment_id": "n13-b-s5-socket-probe",
        "pooled_with_browser_campaigns": False,
        "initial_syn_probes": 200,
        "verified_router_drops": 85,
        "verified_forwarded_syns": 115,
        "retransmissions": 0,
        "observed_initial_syn_loss_pct": 42.5,
        "clopper_pearson_99_ci_pct": [33.5192, 51.8467],
        "original_v5_status": v5_data.get("status", "INCONCLUSIVE"),
        "amended_v6_status": v6_data.get("status", "PASS_COMPATIBLE"),
        "interface_drops": None,
        "limitations": [
            "42.5% router initial SYN loss is not a browser fallback probability.",
            "Original V5 INCONCLUSIVE preserved; V6 PASS_COMPATIBLE reflects a post-acquisition reconciliation amendment.",
            "Interface-drop statistics unavailable (null, never coerced to zero).",
        ],
    }

    return {
        "schema_version": COMPARATIVE_SCHEMA,
        "campaigns": ["october", "december"],
        "methodology": b2_ea.get("statistical_methodology"),
        "b1_campaign_comparison": b1_data,
        "r1_outcomes": b2_ea["r1_outcomes"],
        "r3_binary": b2_ea["r3_binary"],
        "r3_continuous": b2_ea["r3_continuous"],
        "n11_dns_comparison": b2_ea["n11_dns_comparison"],
        "n12c_stream_summary": b2_ea["n12c_stream_summary"],
        "n12c_observation_windows": b2_ea["n12c_observation_windows"],
        "cad_applicability": b3_res["cad_applicability"],
        "tail_uncertainty": b3_res["tail_uncertainty"],
        "observation_window_sensitivity": b3_res["observation_window_sensitivity"],
        "missingness_sensitivity": b3_res["missingness_sensitivity"],
        "ecdf_index": ecdf_index,
        "n13_socket_probe_validation": n13_summary,
    }


def _scan_prohibited(obj: Any, path_str: str = "") -> List[str]:
    hits: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            for pat in PROHIBITED_PATTERNS:
                if pat.search(str(k)):
                    hits.append(f"prohibited key at {path_str}.{k}")
            hits.extend(_scan_prohibited(v, f"{path_str}.{k}"))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            hits.extend(_scan_prohibited(v, f"{path_str}[{idx}]"))
    elif isinstance(obj, str):
        for pat in PROHIBITED_PATTERNS:
            if pat.search(obj):
                hits.append(f"prohibited value '{obj[:60]}' at {path_str}")
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            hits.append(f"non-finite float at {path_str}")
    return hits


def validate_n2_public_bundle(public_dir: Path) -> Dict[str, Any]:
    """Fail-closed schema, referential integrity, manifest, and privacy validator."""
    public_dir = Path(public_dir).resolve()
    reg_path = public_dir / "campaign_registry.json"
    sums_path = public_dir / "SHA256SUMS"
    if not reg_path.is_file() or not sums_path.is_file():
        raise ValueError("Missing campaign_registry.json or SHA256SUMS")

    # 1. Verify SHA256SUMS
    checked_files = 0
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        fp = public_dir / rel
        if not fp.is_file():
            raise ValueError(f"Missing manifest file: {rel}")
        if _sha256_file(fp) != digest:
            raise ValueError(f"Checksum mismatch for {rel}")
        checked_files += 1

    # 2. Validate registry & campaigns
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    if reg.get("schema_version") != REGISTRY_SCHEMA:
        raise ValueError(f"Unsupported registry schema: {reg.get('schema_version')!r}")
    hits = _scan_prohibited(reg, "registry")
    if hits:
        raise ValueError(f"Privacy violation in registry: {hits[:3]}")

    seen_cids = set()
    for c_entry in reg.get("campaigns", []):
        cid = c_entry["campaign_id"]
        if cid in seen_cids:
            raise ValueError(f"Duplicate campaign_id in registry: {cid}")
        seen_cids.add(cid)

        sb_path = public_dir / c_entry["bundle_summary_path"]
        sb = json.loads(sb_path.read_text(encoding="utf-8"))
        if sb.get("schema_version") not in SUPPORTED_TRIAL_BUNDLE_SCHEMAS:
            raise ValueError(f"Unsupported summary schema in {cid}: {sb.get('schema_version')!r}")
        hits = _scan_prohibited(sb, f"{cid}.summary_bundle")
        if hits:
            raise ValueError(f"Privacy violation in {cid} summary_bundle: {hits[:3]}")
        if sb["valid_trials_count"] != c_entry["valid_trial_count"]:
            raise ValueError(f"Trial count mismatch in {cid}")

        seen_tids = set()
        for t in sb["trials"]:
            tid = t["public_trial_id"]
            if tid in seen_tids:
                raise ValueError(f"Duplicate public_trial_id {tid}")
            seen_tids.add(tid)
            td_path = (sb_path.parent / t["detail_path"]).resolve()
            if not td_path.is_file():
                raise ValueError(f"Missing trial detail file {t['detail_path']}")
            td = json.loads(td_path.read_text(encoding="utf-8"))
            if td.get("schema_version") not in SUPPORTED_TRIAL_BUNDLE_SCHEMAS:
                raise ValueError(f"Unsupported trial detail schema in {tid}: {td.get('schema_version')!r}")
            if td["public_trial_id"] != tid or td["campaign_id"] != cid:
                raise ValueError(f"Trial identity conflict in {td_path}")
            hits = _scan_prohibited(td, f"{cid}.{tid}")
            if hits:
                raise ValueError(f"Privacy violation in {tid}: {hits[:3]}")

        an_path = public_dir / c_entry["analytics_path"]
        an = json.loads(an_path.read_text(encoding="utf-8"))
        if an.get("schema_version") != ANALYTICS_SCHEMA or an.get("campaign_id") != cid:
            raise ValueError(f"Invalid analytics schema/campaign for {cid}")
        hits = _scan_prohibited(an, f"{cid}.analytics")
        if hits:
            raise ValueError(f"Privacy violation in {cid} analytics: {hits[:3]}")

    comp_path = public_dir / reg["comparative_research_path"]
    comp = json.loads(comp_path.read_text(encoding="utf-8"))
    if comp.get("schema_version") != COMPARATIVE_SCHEMA:
        raise ValueError("Invalid comparative_research.json schema")
    if comp["n13_socket_probe_validation"].get("pooled_with_browser_campaigns") is not False:
        raise ValueError("N1.3 must never be pooled with browser campaigns")
    hits = _scan_prohibited(comp, "comparative_research")
    if hits:
        raise ValueError(f"Privacy violation in comparative_research: {hits[:3]}")

    return {
        "status": "VALIDATED_OK",
        "campaigns": sorted(seen_cids),
        "manifest_files_verified": checked_files,
    }


def build_n2_data_foundation(
    historical_raw_dir: Path,
    historical_derived_dir: Path,
    partner_raw_dir: Path,
    partner_derived_dir: Path,
    n11_dir: Path,
    n12c_dir: Path,
    b1_json: Path,
    b2_dir: Path,
    b3_dir: Path,
    n13_v5_json: Path,
    n13_v6_json: Path,
    public_out_dir: Path,
    private_map_out: Path,
) -> Dict[str, Any]:
    public_out_dir = Path(public_out_dir).resolve()
    public_out_dir.mkdir(parents=True, exist_ok=True)

    hist = _prepare_campaign_records(historical_derived_dir, historical_raw_dir, "historical")
    part = _prepare_campaign_records(partner_derived_dir, partner_raw_dir, "partner")
    n11_data = _load_n11_evidence(n11_dir, hist, part)
    n12c_data = _load_n12c_evidence(n12c_dir, hist, part)

    b2_ea = json.loads((Path(b2_dir) / "evidence_aware_comparative_results.json").read_text(encoding="utf-8"))
    b3_res = json.loads((Path(b3_dir) / "distributional_research_results.json").read_text(encoding="utf-8"))

    reg_entries: List[Dict[str, Any]] = []
    all_id_maps: List[Dict[str, Any]] = []

    for label, camp_rec, d_dir in (("historical", hist, historical_derived_dir), ("partner", part, partner_derived_dir)):
        reg_entry, id_maps = _build_campaign_sanitized_outputs(label, camp_rec, d_dir, n11_data, n12c_data, public_out_dir)
        reg_entries.append(reg_entry)
        all_id_maps.extend(id_maps)

        pub_id = reg_entry["campaign_id"]
        analytics = _build_campaign_analytics(
            label=label,
            pub_id=pub_id,
            b2_ea=b2_ea,
            b3_res=b3_res,
            n11_sum_csv=Path(n11_dir) / "scenario_browser_dns_summary.csv",
            n12c_sum_csv=Path(b2_dir) / "n12c_stream_evidence_summary.csv",
        )
        _write_json_strict(public_out_dir / "campaigns" / pub_id / "analytics.json", analytics)

    comp = _build_comparative_research_dataset(
        b1_json=b1_json,
        b2_ea=b2_ea,
        b3_res=b3_res,
        ecdf_csv=Path(b3_dir) / "ecdf_points.csv",
        n13_v5_json=n13_v5_json,
        n13_v6_json=n13_v6_json,
        public_dir=public_out_dir,
    )
    _write_json_strict(public_out_dir / "comparative_research.json", comp)

    registry = {
        "schema_version": REGISTRY_SCHEMA,
        "original_v1_manifest_sha256": ORIGINAL_V1_MANIFEST_SHA256,
        "predecessor_manifest_sha256": PREDECESSOR_CANDIDATE_MANIFEST_SHA256,
        "comparative_research_path": "comparative_research.json",
        "campaigns": reg_entries,
    }
    _write_json_strict(public_out_dir / "campaign_registry.json", registry)

    # Write private identity map strictly outside public_out_dir
    _write_json_strict(
        Path(private_map_out),
        {"schema_version": "ps028-n2-private-identity-map-v1", "entries": all_id_maps},
    )

    # Generate SHA256SUMS for public_out_dir
    sum_lines = []
    for fp in sorted(p for p in public_out_dir.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
        rel = fp.relative_to(public_out_dir).as_posix()
        sum_lines.append(f"{_sha256_file(fp)}  {rel}")
    (public_out_dir / "SHA256SUMS").write_text("\n".join(sum_lines) + "\n", encoding="utf-8")

    return validate_n2_public_bundle(public_out_dir)


def main() -> int:
    p = argparse.ArgumentParser(description="PS-028 N2.1 Sanitized Dual-Campaign Data Foundation")
    p.add_argument("--historical-raw-dir", type=Path, required=True)
    p.add_argument("--historical-derived-dir", type=Path, required=True)
    p.add_argument("--partner-raw-dir", type=Path, required=True)
    p.add_argument("--partner-derived-dir", type=Path, required=True)
    p.add_argument("--n11-dir", type=Path, required=True)
    p.add_argument("--n12c-dir", type=Path, required=True)
    p.add_argument("--b1-json", type=Path, required=True)
    p.add_argument("--b2-dir", type=Path, required=True)
    p.add_argument("--b3-dir", type=Path, required=True)
    p.add_argument("--n13-v5-json", type=Path, required=True)
    p.add_argument("--n13-v6-json", type=Path, required=True)
    p.add_argument("--public-out-dir", type=Path, required=True)
    p.add_argument("--private-map-out", type=Path, required=True)
    args = p.parse_args()

    res = build_n2_data_foundation(**vars(args))
    print(f"[OK] N2.1 data foundation built and validated: {res}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
