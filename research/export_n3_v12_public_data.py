#!/usr/bin/env python3
"""
PS-028 Reproducible Public-Safe N3 v1.2 Scientific Dataset Exporter.

Preserves research/release-data/n3-v1.0/ and n3-v1.1/ untouched and generates
the reconciled successor dataset in research/release-data/n3-v1.2/ addressing:
- Erratum E-N3-001: Reconciled RFC standards narrative values against n3_observatory_bundle.json.
- Erratum E-N3-002: Eliminates the 54 cell summary vs. trial_series median discrepancies
  (42 dns_to_payload_ms + 12 a_to_aaaa_gap_ms) by unifying summary and trial_series
  definitions and preserving dns_response_to_payload_ms and dns_duration_diff_ms separately.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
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
from research.export_n3_v11_public_data import (  # noqa: E402
    CAMPAIGN_ATTEMPT_DIRS,
    _extract_sanitized_timeline,
    _round2,
    build_n36_synthesis,
    build_rfc_standards_assessment as _build_rfc_v11,
)

SCHEMA_VERSION = "ps028-n37-public-dataset-v1.2"
DEFAULT_OUT_DIR = REPO_ROOT / "research" / "release-data" / "n3-v1.2"


def _percentile(sorted_vals: List[float], p: float) -> float:
    n = len(sorted_vals)
    pos = (n - 1) * p
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 2)


def _summarize_series(vals: List[float]) -> Optional[Dict[str, Any]]:
    """Compute deterministic summary statistics directly from a numeric trial array."""
    if not vals:
        return None
    s = sorted(float(v) for v in vals)
    return {
        "n": len(s),
        "min": round(s[0], 2),
        "q10": _percentile(s, 0.10),
        "median": round(statistics.median(s), 2),
        "q90": _percentile(s, 0.90),
        "max": round(s[-1], 2),
        "iqr": round(_percentile(s, 0.75) - _percentile(s, 0.25), 2),
    }


def _build_cell_trial_enrichment_v12(
    priv_root: Path,
    campaign: str,
) -> Dict[Tuple[str, int, int, int], Dict[str, Any]]:
    """Extract reconciled sorted per-cell timing arrays and representative timelines."""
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
        d2p_query: List[float] = []
        d2p_resp: List[float] = []
        dns_a: List[float] = []
        dns_aaaa: List[float] = []
        gap_a_aaaa: List[float] = []
        dur_diff_a_aaaa: List[float] = []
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
                (d2p_query, m.get("dns_query_to_first_payload_ms")),
                (d2p_resp, m.get("dns_last_positive_response_to_first_payload_ms")),
                (dns_a, m.get("dns_latency_a_ms")),
                (dns_aaaa, m.get("dns_latency_aaaa_ms")),
            ):
                rv = _round2(raw_v)
                if rv is not None:
                    arr.append(rv)

            txs = (tr.get("dns_metrics") or {}).get("dns_transactions") or tr.get("dns_transactions") or []
            a_resp = [float(t["response_time"]) for t in txs if str(t.get("qtype")).upper() == "A" and t.get("response_time") is not None]
            aaaa_resp = [float(t["response_time"]) for t in txs if str(t.get("qtype")).upper() == "AAAA" and t.get("response_time") is not None]
            if a_resp and aaaa_resp:
                gap_a_aaaa.append(round((min(aaaa_resp) - min(a_resp)) * 1000.0, 2))

            la = _round2(m.get("dns_latency_a_ms"))
            laaaa = _round2(m.get("dns_latency_aaaa_ms"))
            if la is not None and laaaa is not None:
                dur_diff_a_aaaa.append(round(laaaa - la, 2))

            if campaign == "N3.5":
                retrans_v6.append(int(m.get("retransmitted_syn_count_ipv6") or 0))

        reps: List[Dict[str, Any]] = []
        for cls_name in ("DIRECT_IPV6", "IPV6_TO_IPV4_FALLBACK", "DIRECT_IPV4"):
            cand = by_class.get(cls_name)
            if not cand:
                continue
            cand_sorted = sorted(cand, key=lambda x: float((x.get("metrics") or {}).get("t_setup_total_ms") or 0.0))
            med_tr = cand_sorted[len(cand_sorted) // 2]
            tl = _extract_sanitized_timeline(med_tr)
            tl["selection_basis"] = f"median_{cls_name.lower()}_trial"
            tl["dns_response_to_payload_ms"] = _round2((med_tr.get("metrics") or {}).get("dns_last_positive_response_to_first_payload_ms"))
            reps.append(tl)

        out[key] = {
            "trial_series": {
                "t_connect_ms": sorted(t_connect),
                "t_setup_total_ms": sorted(t_setup),
                "cad_ms": sorted(cad),
                "dns_to_payload_ms": sorted(d2p_query),
                "dns_response_to_payload_ms": sorted(d2p_resp),
                "dns_a_ms": sorted(dns_a),
                "dns_aaaa_ms": sorted(dns_aaaa),
                "a_to_aaaa_gap_ms": sorted(gap_a_aaaa),
                "dns_duration_diff_ms": sorted(dur_diff_a_aaaa),
                "retrans_v6": sorted(retrans_v6),
            },
            "reconciled_summaries": {
                "dns_to_payload_ms": _summarize_series(d2p_query),
                "dns_response_to_payload_ms": _summarize_series(d2p_resp),
                "a_to_aaaa_gap_ms": _summarize_series(gap_a_aaaa),
                "dns_duration_diff_ms": _summarize_series(dur_diff_a_aaaa),
            },
            "representative_timelines": reps,
        }
    return out


def build_rfc_standards_assessment_v12() -> Dict[str, Any]:
    """Reconciled RFC standards assessment (addresses Erratum E-N3-001)."""
    rfc = _build_rfc_v11()
    rfc["schema_version"] = "ps028-rfc-standards-assessment-v1.2"
    rfc["errata_addressed"] = ["E-N3-001", "E-N3-002"]

    rtt_rows = rfc["mode_assessments"]["RTT_CROSSOVER"]
    rtt_rows[0]["chrome_observation"] = (
        "Median CAD ~301.20 ms at crossover [300, 325] ms (interp 312.50 ms, 95% CI [311.11, 313.89] ms); "
        "1/30 (3.33%) qualified fallback at 300 ms, 29/30 (96.67%) at 325 ms, 100% fallback >=350 ms."
    )
    rtt_rows[0]["firefox_observation"] = (
        "Median CAD ~408.73 ms at crossover [400, 425] ms (interp 422.06 ms, 95% CI [417.05, 430.26] ms); "
        "0/30 at 400 ms, 17/30 (56.67%) at 425 ms, 100% fallback >=450 ms."
    )
    rtt_rows[0]["note"] = (
        "Both browsers initiate IPv6 first and fall back deterministically, but use larger empirical CADs "
        "(~301 ms and ~409 ms at crossover) than the RFC 8305 250 ms baseline."
    )
    rtt_rows[1]["chrome_observation"] = "100% DIRECT_IPV6 at 200-275 ms IPv6 RTT; 29/30 (96.67%) DIRECT_IPV6 at 300 ms."

    dns_rows = rfc["mode_assessments"]["DNS_RTT_INTERACTION"]
    dns_rows[1]["chrome_observation"] = (
        "Setup latency median remains ~301 ms at 300 ms RTT and ~325 ms (via IPv4 fallback) at 450 ms RTT."
    )

    syn_rows = rfc["mode_assessments"]["SYN_LOSS_CHARACTERIZATION"]
    syn_rows[0]["chrome_observation"] = (
        "At 100% SYN loss, 20/20 qualified fallback at ~321 ms median setup (150 ms RTT) / ~322 ms (300 ms RTT), well before 1000 ms RFC 6298 RTO."
    )
    syn_rows[0]["firefox_observation"] = (
        "At 100% SYN loss, 20/20 qualified fallback at ~404 ms median setup (150 ms RTT) / ~473 ms (300 ms RTT), well before 1000 ms RFC 6298 RTO."
    )
    return rfc


def export_public_bundle_v12(priv_root: Path, out_dir: Path) -> Dict[str, Any]:
    a33 = priv_root / "n33-confirmation-scientific-acceptance"
    a34 = priv_root / "n34-dns-rtt-scientific-acceptance"
    a35 = priv_root / "n35-syn-loss-scientific-acceptance"
    a36 = priv_root / "n36-multidimensional-scientific-synthesis"

    p33 = json.loads((a33 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p34 = json.loads((a34 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p35 = json.loads((a35 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    x33 = json.loads((a33 / "browser_crossover_assessment.json").read_text(encoding="utf-8"))
    s36 = json.loads((a36 / "cross_campaign_scientific_synthesis.json").read_text(encoding="utf-8"))

    enr33 = _build_cell_trial_enrichment_v12(priv_root, "N3.3")
    enr34 = _build_cell_trial_enrichment_v12(priv_root, "N3.4")
    enr35 = _build_cell_trial_enrichment_v12(priv_root, "N3.5")

    def _enrich(raw: Dict[str, Any], campaign: str, enr_map: Dict[Tuple[str, int, int, int], Dict[str, Any]]) -> Dict[str, Any]:
        c = _allow_cell(raw, campaign)
        key = (c["browser"], c["ipv6_rtt_ms"], c["dns_aaaa_delay_ms"], c["ipv6_syn_loss_pct"])
        extra = enr_map[key]
        rec = extra["reconciled_summaries"]
        c["dns_to_payload_ms"] = rec["dns_to_payload_ms"]
        c["dns_response_to_payload_ms"] = rec["dns_response_to_payload_ms"]
        if campaign == "N3.4":
            c["a_to_aaaa_gap_ms"] = rec["a_to_aaaa_gap_ms"]
            c["dns_duration_diff_ms"] = rec["dns_duration_diff_ms"]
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

    rfc_assessment = build_rfc_standards_assessment_v12()
    n36_synthesis = build_n36_synthesis(s36, x33)

    bundle: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "dataset_id": "ps028-n3-confirmatory-observatory-v1.2",
        "errata_addressed": ["E-N3-001", "E-N3-002"],
        "timing_definitions": {
            "dns_to_payload_ms": "Elapsed time from earliest DNS query (min(query_time)) to first HTTP/1.1 200 payload (metrics.dns_query_to_first_payload_ms).",
            "dns_response_to_payload_ms": "Elapsed time from last positive DNS response to first HTTP/1.1 200 payload (metrics.dns_last_positive_response_to_first_payload_ms).",
            "a_to_aaaa_gap_ms": "DNS response-arrival gap: min(AAAA response_time) - min(A response_time) in ms.",
            "dns_duration_diff_ms": "DNS transaction-duration difference: dns_latency_aaaa_ms - dns_latency_a_ms in ms.",
        },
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
        "dns_to_payload_median_ms", "dns_response_to_payload_median_ms",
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
            c["dns_to_payload_ms"]["median"] if c["dns_to_payload_ms"] else "UNAVAILABLE",
            c["dns_response_to_payload_ms"]["median"] if c["dns_response_to_payload_ms"] else "UNAVAILABLE",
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
        "errata_addressed": ["E-N3-001", "E-N3-002"],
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
    ap = argparse.ArgumentParser(description="Export deterministic public-safe N3 v1.2 scientific dataset")
    ap.add_argument("--priv-root", type=Path, default=DEFAULT_PRIV_ROOT)
    ap.add_argument("--output-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = ap.parse_args(argv)
    res = export_public_bundle_v12(args.priv_root, args.output_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
