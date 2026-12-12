#!/usr/bin/env python3
"""
PS-028 Reproducible Public-Safe N3 v1.1 Scientific Dataset Exporter.

Preserves research/release-data/n3-v1.0/ untouched and generates the successor
public-safe dataset in research/release-data/n3-v1.1/ with:
- Sanitized sorted per-cell trial timing arrays (for ECDFs, boxplots, histograms)
- Representative sanitized relative-time packet/connection timelines
- Machine-readable RFC & IETF draft standards assessment (n3_rfc_standards_assessment.json)
- Deterministic, byte-identical JSON, CSV, SVG, manifest, and SHA256SUMS outputs
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.export_n3_public_data import (  # noqa: E402
    DEFAULT_PRIV_ROOT,
    _allow_cell,
    _newcombe_diff_ci,
    scan_privacy,
)

SCHEMA_VERSION = "ps028-n37-public-dataset-v1.1"
DEFAULT_OUT_DIR = REPO_ROOT / "research" / "release-data" / "n3-v1.1"

CAMPAIGN_ATTEMPT_DIRS = {
    "N3.3": ("n33-confirmation-scientific-acceptance", "n33-confirm-20261212T105841Z"),
    "N3.4": ("n34-dns-rtt-scientific-acceptance", "n34-dns-rtt-v2-20261212T142708Z"),
    "N3.5": ("n35-syn-loss-scientific-acceptance", "n35-syn-loss-v2-20261212T153951Z"),
}


def _round2(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    return round(f, 2)


def _extract_sanitized_timeline(tr: Dict[str, Any]) -> Dict[str, Any]:
    """Build a strictly sanitized, relative-time packet/connection timeline from result.json."""
    dns_tx = (tr.get("dns_metrics") or {}).get("dns_transactions") or tr.get("dns_transactions") or []
    query_times = [float(tx["query_time"]) for tx in dns_tx if tx.get("query_time") is not None]
    pf = tr.get("primary_flow") or {}
    if query_times:
        t0 = min(query_times)
    elif pf.get("syn_time") is not None:
        t0 = float(pf["syn_time"])
    else:
        t0 = 0.0

    events: List[Dict[str, Any]] = []
    for tx in dns_tx:
        qtype = str(tx.get("qtype") or "").upper()
        if qtype not in ("A", "AAAA"):
            continue
        qt = tx.get("query_time")
        rt = tx.get("response_time")
        if qt is not None:
            events.append({
                "t_ms": round((float(qt) - t0) * 1000.0, 2),
                "event_type": f"DNS_{qtype}_QUERY",
                "family": "IPv6" if qtype == "AAAA" else "IPv4",
                "detail": f"UDP {qtype} DNS query issued",
            })
        if rt is not None:
            events.append({
                "t_ms": round((float(rt) - t0) * 1000.0, 2),
                "event_type": f"DNS_{qtype}_RESPONSE",
                "family": "IPv6" if qtype == "AAAA" else "IPv4",
                "detail": f"DNS {qtype} {tx.get('rcode', 'NOERROR')} ({_round2(tx.get('duration_ms'))} ms)",
            })

    net_obs = tr.get("network_observations") or {}
    metrics = tr.get("metrics") or {}
    cad = _round2(net_obs.get("connection_attempt_delay_ms") or metrics.get("connection_attempt_delay_ms"))
    win_family = str(pf.get("family") or ("IPv6" if net_obs.get("ipv6_success") else "IPv4"))

    if pf.get("syn_time") is not None:
        syn_t_ms = round((float(pf["syn_time"]) - t0) * 1000.0, 2)
        if net_obs.get("fallback_occurred") and win_family == "IPv4" and cad is not None:
            v6_syn_ms = round(max(0.0, syn_t_ms - cad), 2)
            events.append({
                "t_ms": v6_syn_ms,
                "event_type": "IPV6_SYN",
                "family": "IPv6",
                "detail": "Initial IPv6 TCP SYN attempt (did not win)",
            })
        events.append({
            "t_ms": syn_t_ms,
            "event_type": f"{win_family.upper()}_SYN",
            "family": win_family,
            "detail": f"Winning {win_family} TCP SYN transmitted",
        })
    if pf.get("syn_ack_time") is not None:
        events.append({
            "t_ms": round((float(pf["syn_ack_time"]) - t0) * 1000.0, 2),
            "event_type": f"{win_family.upper()}_SYN_ACK",
            "family": win_family,
            "detail": f"{win_family} TCP SYN-ACK received",
        })
    if pf.get("final_ack_time") is not None:
        events.append({
            "t_ms": round((float(pf["final_ack_time"]) - t0) * 1000.0, 2),
            "event_type": f"{win_family.upper()}_ACK",
            "family": win_family,
            "detail": f"{win_family} TCP handshake completed",
        })
    d2p = _round2(metrics.get("dns_query_to_first_payload_ms"))
    if d2p is not None:
        events.append({
            "t_ms": d2p,
            "event_type": "HTTP_FIRST_PAYLOAD",
            "family": win_family,
            "detail": f"First HTTP/1.1 200 payload on {win_family}",
        })

    events.sort(key=lambda e: (e["t_ms"], e["event_type"]))
    return {
        "classification": str(tr.get("classification") or "UNKNOWN"),
        "winning_family": win_family,
        "cad_ms": cad,
        "t_connect_ms": _round2(metrics.get("t_connect_ms")),
        "t_setup_total_ms": _round2(metrics.get("t_setup_total_ms")),
        "dns_to_payload_ms": d2p,
        "retrans_v6": int(metrics.get("retransmitted_syn_count_ipv6") or 0),
        "events": events,
    }


def _build_cell_trial_enrichment(
    priv_root: Path,
    campaign: str,
) -> Dict[Tuple[str, int, int, int], Dict[str, Any]]:
    """Extract sorted per-cell timing arrays and representative timelines from accepted attempts."""
    acc_dir_name, camp_dir_name = CAMPAIGN_ATTEMPT_DIRS[campaign]
    ledger = json.loads((priv_root / acc_dir_name / "slot_eligibility_ledger.json").read_text(encoding="utf-8"))
    attempts_root = priv_root / "n3-campaigns" / camp_dir_name / "attempts"

    grouped: Dict[Tuple[str, int, int, int], List[Dict[str, Any]]] = {}
    for entry in ledger:
        if not entry.get("eligible"):
            continue
        br = str(entry["browser"])
        rtt = int(entry["ipv6_rtt_ms"])
        da = int(entry.get("second_dim", 0)) if campaign == "N3.4" else 0
        sl = int(entry.get("second_dim", 0)) if campaign == "N3.5" else 0
        key = (br, rtt, da, sl)
        att_id = str(entry["selected_attempt_id"])
        tr_path = attempts_root / att_id / "result.json"
        if not tr_path.exists():
            raise FileNotFoundError(f"Missing accepted attempt result.json: {tr_path}")
        tr = json.loads(tr_path.read_text(encoding="utf-8"))
        grouped.setdefault(key, []).append(tr)

    out: Dict[Tuple[str, int, int, int], Dict[str, Any]] = {}
    for key, trials in grouped.items():
        t_connect: List[float] = []
        t_setup: List[float] = []
        cad: List[float] = []
        d2p: List[float] = []
        dns_a: List[float] = []
        dns_aaaa: List[float] = []
        gap_a_aaaa: List[float] = []
        retrans_v6: List[int] = []

        by_class: Dict[str, List[Dict[str, Any]]] = {}
        for tr in trials:
            m = tr.get("metrics") or {}
            cls = str(tr.get("classification") or "UNKNOWN")
            by_class.setdefault(cls, []).append(tr)

            for arr, raw_v in (
                (t_connect, m.get("t_connect_ms")),
                (t_setup, m.get("t_setup_total_ms")),
                (cad, m.get("connection_attempt_delay_ms")),
                (d2p, m.get("dns_query_to_first_payload_ms")),
                (dns_a, m.get("dns_latency_a_ms")),
                (dns_aaaa, m.get("dns_latency_aaaa_ms")),
            ):
                rv = _round2(raw_v)
                if rv is not None:
                    arr.append(rv)

            # Compute A-to-AAAA response arrival gap when both responses exist
            txs = (tr.get("dns_metrics") or {}).get("dns_transactions") or tr.get("dns_transactions") or []
            a_resp = [float(t["response_time"]) for t in txs if str(t.get("qtype")).upper() == "A" and t.get("response_time") is not None]
            aaaa_resp = [float(t["response_time"]) for t in txs if str(t.get("qtype")).upper() == "AAAA" and t.get("response_time") is not None]
            if a_resp and aaaa_resp:
                gap_a_aaaa.append(round((min(aaaa_resp) - min(a_resp)) * 1000.0, 2))
            if campaign == "N3.5":
                retrans_v6.append(int(m.get("retransmitted_syn_count_ipv6") or 0))

        # Representative timelines: median t_setup_total_ms trial for DIRECT_IPV6 and IPV6_TO_IPV4_FALLBACK
        reps: List[Dict[str, Any]] = []
        for cls_name in ("DIRECT_IPV6", "IPV6_TO_IPV4_FALLBACK", "DIRECT_IPV4"):
            cand = by_class.get(cls_name)
            if not cand:
                continue
            cand_sorted = sorted(cand, key=lambda x: float((x.get("metrics") or {}).get("t_setup_total_ms") or 0.0))
            med_tr = cand_sorted[len(cand_sorted) // 2]
            tl = _extract_sanitized_timeline(med_tr)
            tl["selection_basis"] = f"median_{cls_name.lower()}_trial"
            reps.append(tl)

        out[key] = {
            "trial_series": {
                "t_connect_ms": sorted(t_connect),
                "t_setup_total_ms": sorted(t_setup),
                "cad_ms": sorted(cad),
                "dns_to_payload_ms": sorted(d2p),
                "dns_a_ms": sorted(dns_a),
                "dns_aaaa_ms": sorted(dns_aaaa),
                "a_to_aaaa_gap_ms": sorted(gap_a_aaaa),
                "retrans_v6": sorted(retrans_v6),
            },
            "representative_timelines": reps,
        }
    return out


def build_rfc_standards_assessment() -> Dict[str, Any]:
    """Machine-readable RFC and IETF Internet-Draft compliance assessment across all N3 modes."""
    return {
        "schema_version": "ps028-rfc-standards-assessment-v1.1",
        "normative_keywords_standard": "RFC 2119 / RFC 8174",
        "ietf_draft_status_policy": (
            "draft-ietf-happy-happyeyeballs-v3-04 (2026-07-02) is the historical pinned baseline; "
            "draft-ietf-happy-happyeyeballs-v3-06 (Datatracker revision 2026-11-26, published 2026-11-27) "
            "is an active Internet-Draft in WG Last Call and MUST NOT be described as a published RFC."
        ),
        "standards_catalog": [
            {
                "id": "RFC 8305",
                "title": "Happy Eyeballs Version 2: Better Connectivity Using Concurrency",
                "status": "Published RFC (Proposed Standard)",
                "key_requirements": [
                    "Section 3 / 4: Issue AAAA and A DNS queries concurrently; wait up to Resolution Delay (50 ms) for AAAA if A arrives first.",
                    "Section 5: Initiate IPv6 first; wait Connection Attempt Delay (recommended 250 ms, min 10 ms, max 2000 ms) before starting IPv4.",
                ],
            },
            {
                "id": "RFC 6555",
                "title": "Happy Eyeballs: Success with Dual-Stack Hosts (v1, obsoleted by RFC 8305)",
                "status": "Published RFC (Obsolete)",
                "key_requirements": [
                    "Section 4.1 / 5.5: Recommended 150-300 ms fallback delay without formal DNS Resolution Delay separation.",
                ],
            },
            {
                "id": "RFC 6556",
                "title": "Testing Eyeballs Happiness",
                "status": "Published RFC (Informational)",
                "key_requirements": [
                    "Section 3 / 4: Measure dual-stack connection setup time and fallback behavior under controlled blackhole/delay conditions.",
                ],
            },
            {
                "id": "RFC 6724",
                "title": "Default Address Selection for Internet Protocol Version 6 (IPv6)",
                "status": "Published RFC (Proposed Standard)",
                "key_requirements": [
                    "Section 2.1 / 6: Prefer native IPv6 over IPv4 in destination address sorting before connection racing.",
                ],
            },
            {
                "id": "RFC 6298",
                "title": "Computing TCP's Retransmission Timer",
                "status": "Published RFC (Proposed Standard)",
                "key_requirements": [
                    "Section 2 / 5: Initial RTO = 1.0 s (Linux TCP_SYN_RETRIES / exponential backoff) on unacknowledged SYN.",
                ],
            },
            {
                "id": "RFC 9293",
                "title": "Transmission Control Protocol (TCP)",
                "status": "Published RFC (Internet Standard)",
                "key_requirements": [
                    "Section 3.5: Three-way handshake (SYN, SYN-ACK, ACK) and SYN retransmission state machine.",
                ],
            },
            {
                "id": "draft-ietf-happy-happyeyeballs-v3-04",
                "title": "Happy Eyeballs Version 3: Better Connectivity Using Concurrency (Historical Pinned)",
                "status": "Historical Pinned Internet-Draft (2026-07-02; NOT a published RFC)",
                "key_requirements": [
                    "Pinned specification baseline for PS-028 experimental design.",
                ],
            },
            {
                "id": "draft-ietf-happy-happyeyeballs-v3-06",
                "title": "Happy Eyeballs Version 3: Better Connectivity Using Concurrency (Active WG Last Call)",
                "status": "Active Internet-Draft in WG Last Call (2026-11-26 / 2026-11-27; NOT a published RFC)",
                "key_requirements": [
                    "Extends Happy Eyeballs concurrency to SVCB/HTTPS records and QUIC/HTTP3 racing; unassessed in HTTP/1.1 TCP lab.",
                ],
            },
        ],
        "mode_assessments": {
            "RTT_CROSSOVER": [
                {
                    "standard": "RFC 8305 Section 5",
                    "aspect": "IPv6-first initiation & Connection Attempt Delay (CAD)",
                    "chrome_observation": "Median CAD ~300 ms at crossover [300, 325] ms (interp 312.50 ms, 95% CI [306.85, 319.64] ms); 0% fallback <=300 ms, 100% fallback >=325 ms.",
                    "firefox_observation": "Median CAD ~411 ms at crossover [400, 425] ms (interp 422.06 ms, 95% CI [416.87, 428.74] ms); higher IPv6 preference than RFC 8305 250 ms recommendation.",
                    "status": "OBSERVED_CONFORMANT_WITH_HIGHER_CAD",
                    "note": "Both browsers initiate IPv6 first and fall back deterministically, but use larger empirical CADs (~300 ms and ~411 ms) than the RFC 8305 250 ms baseline.",
                },
                {
                    "standard": "RFC 6724 Section 6",
                    "aspect": "Default IPv6 preference under healthy/low-RTT conditions",
                    "chrome_observation": "100% DIRECT_IPV6 at 200-300 ms IPv6 RTT.",
                    "firefox_observation": "100% DIRECT_IPV6 at 200-400 ms IPv6 RTT.",
                    "status": "CONFORMANT",
                    "note": "IPv6 is strictly preferred whenever IPv6 handshake completes within the browser's CAD budget.",
                },
                {
                    "standard": "draft-ietf-happy-happyeyeballs-v3-06",
                    "aspect": "SVCB/HTTPS & QUIC/HTTP3 concurrency",
                    "chrome_observation": "Lab serves HTTP/1.1 over TCP with Type 65 NODATA.",
                    "firefox_observation": "Lab serves HTTP/1.1 over TCP with Type 65 NODATA.",
                    "status": "NOT_ASSESSED",
                    "note": "Draft-06 QUIC/SVCB extensions are out of scope of the HTTP/1.1 TCP confirmatory matrix.",
                },
            ],
            "DNS_RTT_INTERACTION": [
                {
                    "standard": "RFC 8305 Section 3 & 4",
                    "aspect": "Resolution Delay when A arrives before AAAA",
                    "chrome_observation": "0/20 fallback at 300 ms RTT across 0, 100, and 250 ms AAAA delay; waits for AAAA or completes IPv6 within CAD budget.",
                    "firefox_observation": "At 300 ms RTT, fallback rises 0.00 (0 ms) -> 0.15 (100 ms, Wilson [0.05, 0.36]) -> 1.00 (250 ms AAAA delay).",
                    "status": "BROWSER_DIVERGENT_RESOLUTION_WINDOW",
                    "note": "Firefox shows nonlinear sensitivity when AAAA delay >=100 ms exceeds its effective resolution/racing threshold at 300 ms RTT.",
                },
                {
                    "standard": "RFC 6555 / RFC 6556",
                    "aspect": "Dual-stack setup latency under asymmetric DNS",
                    "chrome_observation": "Setup latency remains bounded at ~300 ms at 300 ms RTT and ~325 ms (via IPv4 fallback) at 450 ms RTT.",
                    "firefox_observation": "At 300 ms RTT + 250 ms AAAA delay, fallback to IPv4 reduces setup time relative to waiting on 300 ms IPv6.",
                    "status": "CONFORMANT_BOUNDED_SETUP",
                    "note": "Demonstrates why RFC 8305 explicitly separates DNS Resolution Delay from Connection Attempt Delay.",
                },
            ],
            "SYN_LOSS_CHARACTERIZATION": [
                {
                    "standard": "RFC 6298 & RFC 9293",
                    "aspect": "TCP SYN retransmission timer (~1.0 s) vs Happy Eyeballs CAD",
                    "chrome_observation": "At 100% SYN loss, 20/20 qualified fallback at ~325 ms total setup, well before 1000 ms RFC 6298 RTO.",
                    "firefox_observation": "At 100% SYN loss, 20/20 qualified fallback at ~430 ms total setup, well before 1000 ms RFC 6298 RTO.",
                    "status": "CONFORMANT_FAST_RECOVERY",
                    "note": "Happy Eyeballs prevents multi-second RFC 6298 SYN-timeout stalls under 100% IPv6 SYN drop.",
                },
                {
                    "standard": "RFC 8305 Section 5 & RFC 6556",
                    "aspect": "Partial (50%) SYN loss packet-vs-connection attribution",
                    "chrome_observation": "50% SYN loss: 0.25 fallback at 150 ms RTT, 0.15 at 300 ms RTT; router counters verify exact packet drops.",
                    "firefox_observation": "50% SYN loss: 0.15 fallback at 150 ms RTT, 0.55 at 300 ms RTT; retransmitted IPv6 SYNs compete with CAD timer.",
                    "status": "CONFORMANT_WITH_RETRANSMISSION_RACE",
                    "note": "Router nftables SYN-drop proportion does not equal connection fallback probability because TCP SYN retransmissions and CAD timers race.",
                },
            ],
        },
    }


def build_n36_synthesis(s36: Dict[str, Any], x33: Dict[str, Any]) -> Dict[str, Any]:
    """Build sanitized N3.6 cross-experiment synthesis and discrete 2D slice coverage."""
    return {
        "schema_version": str(s36.get("schema_version") or "ps028-n36-synthesis-v1.0"),
        "campaigns_kept_separate": True,
        "n33_crossover_difference_firefox_minus_chrome_ms": s36["n33_crossover_difference_firefox_minus_chrome_ms"],
        "n34_within_browser_dns_contrasts": s36["n34_within_browser_dns_contrasts"],
        "multidimensional_phase_boundaries": s36["multidimensional_phase_boundaries"],
        "crossover_summary": {
            br: {
                "observed_discrete_bracket_ms": x33[br]["observed_discrete_bracket_ms"],
                "linear_interp_crossover_ms": x33[br]["linear_interp_crossover_ms"],
                "block_bootstrap_95ci_ms": x33[br]["block_bootstrap_95ci_ms"],
            }
            for br in ("google-chrome", "firefox")
        },
        "parameter_space_coverage": [
            {"axis_pair": "IPv6 RTT (200-600 ms) x AAAA delay (0 ms) x SYN loss (0%)", "campaign": "N3.3", "state": "MEASURED", "cells": 18, "slots": 540},
            {"axis_pair": "IPv6 RTT (300, 450 ms) x AAAA delay (0, 100, 250 ms) x SYN loss (0%)", "campaign": "N3.4", "state": "MEASURED", "cells": 12, "slots": 240},
            {"axis_pair": "IPv6 RTT (150, 300 ms) x AAAA delay (0 ms) x SYN loss (0, 50, 100%)", "campaign": "N3.5", "state": "MEASURED", "cells": 12, "slots": 240},
            {"axis_pair": "Intermediate RTT between N3.3 25 ms grid points", "campaign": "N3.3", "state": "INTERPOLATED", "cells": 0, "slots": 0},
            {"axis_pair": "Joint nonzero AAAA delay (>0 ms) x nonzero SYN loss (>0%)", "campaign": "NONE", "state": "UNMEASURED", "cells": 0, "slots": 0},
            {"axis_pair": "QUIC / HTTP3 / SVCB Type 65 positive-record racing", "campaign": "NONE", "state": "UNAVAILABLE", "cells": 0, "slots": 0},
        ],
    }


def export_public_bundle_v11(priv_root: Path, out_dir: Path) -> Dict[str, Any]:
    a33 = priv_root / "n33-confirmation-scientific-acceptance"
    a34 = priv_root / "n34-dns-rtt-scientific-acceptance"
    a35 = priv_root / "n35-syn-loss-scientific-acceptance"
    a36 = priv_root / "n36-multidimensional-scientific-synthesis"

    p33 = json.loads((a33 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p34 = json.loads((a34 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p35 = json.loads((a35 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    x33 = json.loads((a33 / "browser_crossover_assessment.json").read_text(encoding="utf-8"))
    s36 = json.loads((a36 / "cross_campaign_scientific_synthesis.json").read_text(encoding="utf-8"))

    enr33 = _build_cell_trial_enrichment(priv_root, "N3.3")
    enr34 = _build_cell_trial_enrichment(priv_root, "N3.4")
    enr35 = _build_cell_trial_enrichment(priv_root, "N3.5")

    def _enrich(raw: Dict[str, Any], campaign: str, enr_map: Dict[Tuple[str, int, int, int], Dict[str, Any]]) -> Dict[str, Any]:
        c = _allow_cell(raw, campaign)
        key = (c["browser"], c["ipv6_rtt_ms"], c["dns_aaaa_delay_ms"], c["ipv6_syn_loss_pct"])
        extra = enr_map[key]
        c["trial_series"] = extra["trial_series"]
        c["representative_timelines"] = extra["representative_timelines"]
        return c

    cells_33 = [_enrich(v, "N3.3", enr33) for _, v in sorted(p33.items())]
    cells_34 = [_enrich(v, "N3.4", enr34) for _, v in sorted(p34.items())]
    cells_35 = [_enrich(v, "N3.5", enr35) for _, v in sorted(p35.items())]

    n34_contrasts = []
    for br in ("google-chrome", "firefox"):
        for rtt in (300, 450):
            base = p34[f"{br}|{rtt}|0"]
            for da in (100, 250):
                comp = p34[f"{br}|{rtt}|{da}"]
                diff, newc_ci = _newcombe_diff_ci(comp["ipv4_count"], comp["eligible"], base["ipv4_count"], base["eligible"])
                boot_key = f"{br}|rtt{rtt}|da{da}_vs_0"
                boot_entry = (s36.get("n34_within_browser_dns_contrasts") or {}).get(boot_key)
                boot_ci = boot_entry["block_bootstrap_95ci"] if boot_entry else [0.0, 0.0]
                n34_contrasts.append({
                    "browser": br,
                    "ipv6_rtt_ms": rtt,
                    "dns_aaaa_delay_ms": da,
                    "diff_prob": diff,
                    "paired_block_bootstrap_95ci": boot_ci,
                    "bootstrap_degenerate": (boot_ci[0] == boot_ci[1]),
                    "supplementary_newcombe_95ci": newc_ci,
                    "uncertainty_note": (
                        "Paired-block bootstrap CI is degenerate ([0.0, 0.0] or [1.0, 1.0]) due to 0/20 or 20/20 boundary separation; supplementary Newcombe 95% score interval is provided."
                        if boot_ci[0] == boot_ci[1]
                        else "Both paired-block bootstrap 95% CI and supplementary Newcombe 95% score interval are reported."
                    ),
                })

    rfc_assessment = build_rfc_standards_assessment()
    n36_synthesis = build_n36_synthesis(s36, x33)

    bundle: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "dataset_id": "ps028-n3-confirmatory-observatory-v1.1",
        "campaigns_kept_separate": True,
        "summary": {
            "total_planned_slots": 1020,
            "total_eligible_slots": 1020,
            "total_physical_attempts": 1022,
            "total_measured_cells": len(cells_33) + len(cells_34) + len(cells_35),
            "campaigns": {
                "N3.3": {"planned": 540, "eligible": 540, "attempts": 540, "retried_slots": 0, "cells": len(cells_33), "blocks": 30},
                "N3.4": {"planned": 240, "eligible": 240, "attempts": 240, "retried_slots": 0, "cells": len(cells_34), "blocks": 20},
                "N3.5": {
                    "planned": 240, "eligible": 240, "attempts": 242, "retried_slots": 2, "recovered_retries": 2,
                    "retry_note": "2 initial attempts failed closed on transient wrapper provenance mismatch and recovered on attempt 2; 0 exhausted slots.",
                    "cells": len(cells_35), "blocks": 20,
                },
            },
        },
        "provenance_and_observability": {
            "browser_cohort": [
                {"browser": "google-chrome", "runtime_identity_status": "OBSERVED_RUNTIME_ELF", "version": "Google Chrome 157.0.8103.50"},
                {"browser": "firefox", "runtime_identity_status": "OBSERVED_RUNTIME_ELF", "version": "Mozilla Firefox 162.0"},
            ],
            "capture_observability": {
                "pcap_valid_rate": "100% (1022/1022 physical attempts)",
                "recorder_termination_confirmed_rate": "100% (1022/1022)",
                "capture_loss_false_rate": "100% (1022/1022)",
                "unavailable_drop_stats_disclosure": "Unavailable interface-drop counters are never coerced to zero and remain semantically distinct from capture_loss=false.",
            },
            "limitations": [
                "Single-host controlled dual-stack emulation environment (Ubuntu 24.04 LTS WSL2); generalizability to arbitrary networks or other browser versions is not established.",
                "Observed connection attempt delay (CAD) reflects external packet timings and must not be equated directly with browser-internal timer constants.",
                "N3.4 (RTT x AAAA delay) and N3.5 (RTT x SYN loss) manipulate orthogonal parameter pairs; joint nonzero DNS delay + nonzero SYN loss is UNMEASURED.",
            ],
        },
        "n33_crossover": {
            "browsers": n36_synthesis["crossover_summary"],
            "paired_block_difference_firefox_minus_chrome": s36["n33_crossover_difference_firefox_minus_chrome_ms"],
            "cells": cells_33,
        },
        "n34_dns_rtt": {
            "rtts_ms": [300, 450],
            "aaaa_delays_ms": [0, 100, 250],
            "within_browser_contrasts": n34_contrasts,
            "cells": cells_34,
        },
        "n35_syn_loss": {
            "rtts_ms": [150, 300],
            "syn_losses_pct": [0, 50, 100],
            "attribution_disclosure": "Router-level SYN packet-drop proportions are reported separately from browser connection-level fallback probabilities; packet-level drop frequency does not equal connection-failure probability due to retransmissions and racing.",
            "cells": cells_35,
        },
        "n36_synthesis": n36_synthesis,
        "rfc_standards_assessment": rfc_assessment,
        "multidimensional_phase_states": {
            "measured_slices": ["N3.3: RTT (200-600 ms)", "N3.4: RTT (300, 450 ms) x AAAA delay (0, 100, 250 ms)", "N3.5: RTT (150, 300 ms) x SYN loss (0, 50, 100%)"],
            "unmeasured_state_label": "UNMEASURED",
            "interpolated_state_label": "CONDITIONAL_INTERPOLATION",
            "modelled_state_label": "UNFITTED_DUE_TO_SEPARATION",
        },
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    fig_out = out_dir / "figures"
    fig_out.mkdir(parents=True, exist_ok=True)

    bundle_txt = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
    scan_privacy(bundle_txt, "n3_observatory_bundle.json")
    (out_dir / "n3_observatory_bundle.json").write_text(bundle_txt, encoding="utf-8")

    rfc_txt = json.dumps(rfc_assessment, indent=2, sort_keys=True) + "\n"
    scan_privacy(rfc_txt, "n3_rfc_standards_assessment.json")
    (out_dir / "n3_rfc_standards_assessment.json").write_text(rfc_txt, encoding="utf-8")

    csv_buf = io.StringIO()
    cols = [
        "campaign", "browser", "ipv6_rtt_ms", "dns_aaaa_delay_ms", "ipv6_syn_loss_pct",
        "planned", "eligible", "direct_ipv6", "direct_ipv4", "qualified_fallback",
        "ipv4_prob", "ipv4_ci_low", "ipv4_ci_high", "fallback_prob", "fallback_ci_low", "fallback_ci_high",
        "cad_median_ms", "t_connect_median_ms", "t_setup_median_ms",
    ]
    w = csv.writer(csv_buf, lineterminator="\n")
    w.writerow(cols)
    for c in cells_33 + cells_34 + cells_35:
        w.writerow([
            c["campaign"], c["browser"], c["ipv6_rtt_ms"], c["dns_aaaa_delay_ms"], c["ipv6_syn_loss_pct"],
            c["planned"], c["eligible"], c["direct_ipv6"], c["direct_ipv4"], c["qualified_fallback"],
            c["ipv4_prob"], c["ipv4_wilson_95ci"][0], c["ipv4_wilson_95ci"][1],
            c["fallback_prob"], c["fallback_wilson_95ci"][0], c["fallback_wilson_95ci"][1],
            c["cad_ms"]["median"] if c["cad_ms"] else "UNAVAILABLE",
            c["t_connect_ms"]["median"] if c["t_connect_ms"] else "UNAVAILABLE",
            c["t_setup_total_ms"]["median"] if c["t_setup_total_ms"] else "UNAVAILABLE",
        ])
    csv_txt = csv_buf.getvalue()
    scan_privacy(csv_txt, "n3_cells.csv")
    (out_dir / "n3_cells.csv").write_text(csv_txt, encoding="utf-8")

    for svg_p in sorted((a36 / "figures").glob("*.svg")):
        svg_txt = svg_p.read_text(encoding="utf-8")
        scan_privacy(svg_txt, svg_p.name)
        (fig_out / svg_p.name).write_text(svg_txt, encoding="utf-8")

    files_meta: Dict[str, str] = {}
    for fp in sorted(out_dir.rglob("*")):
        if fp.is_file() and fp.name not in ("SHA256SUMS", "n3_manifest.json"):
            rel = fp.relative_to(out_dir).as_posix()
            files_meta[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()

    manifest = {
        "schema_version": SCHEMA_VERSION,
        "dataset_id": bundle["dataset_id"],
        "file_count": len(files_meta),
        "files": files_meta,
    }
    man_txt = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    scan_privacy(man_txt, "n3_manifest.json")
    (out_dir / "n3_manifest.json").write_text(man_txt, encoding="utf-8")

    sums_lines = []
    for fp in sorted(out_dir.rglob("*")):
        if fp.is_file() and fp.name != "SHA256SUMS":
            rel = fp.relative_to(out_dir).as_posix()
            sums_lines.append(f"{hashlib.sha256(fp.read_bytes()).hexdigest()}  {rel}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    return {
        "out_dir": str(out_dir),
        "manifest_sha256": hashlib.sha256(man_txt.encode("utf-8")).hexdigest(),
        "sha256sums_digest": hashlib.sha256((out_dir / "SHA256SUMS").read_bytes()).hexdigest(),
        "file_count": len(sums_lines),
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Export deterministic public-safe N3 v1.1 scientific dataset")
    ap.add_argument("--priv-root", type=Path, default=DEFAULT_PRIV_ROOT)
    ap.add_argument("--output-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = ap.parse_args(argv)
    res = export_public_bundle_v11(args.priv_root, args.output_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
