#!/usr/bin/env python3
"""
PS-028 Reproducible Public-Safe N3 Scientific Dataset Exporter.

Reads exclusively from the verified N3.3, N3.4, N3.5, and N3.6 private acceptance
checkpoints, applies strict field allowlisting and privacy scanning, and writes
deterministic, byte-identical public-safe JSON, CSV, SVG, and SHA256SUMS assets
into research/release-data/n3-v1.0/ (or --output-dir).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "ps028-n37-public-dataset-v1.0"
DEFAULT_PRIV_ROOT = Path.home() / "ps028-private-evidence" / "national-round-6SFBEti4"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT_DIR = REPO_ROOT / "research" / "release-data" / "n3-v1.0"

PRIVACY_FORBIDDEN_PATTERNS = [
    re.compile(r"/home/[^\s\"']+"),
    re.compile(r"/usr/local/[^\s\"']+"),
    re.compile(r"ps028-private-evidence", re.IGNORECASE),
    re.compile(r"promothesh", re.IGNORECASE),
    re.compile(r"DELLg15", re.IGNORECASE),
    re.compile(r"\.pcap\b", re.IGNORECASE),
    re.compile(r"172\.21\.\d+\.\d+"),
    re.compile(r"10\.0\.[12]\.\d+"),
    re.compile(r"2001:db8:[12]::\d+", re.IGNORECASE),
    re.compile(r"2026-12-1[12]T\d{2}:\d{2}:\d{2}"),
    re.compile(r"\bn3-(?:slot|val40-slot)-\d{4}\b"),
]

ALLOWED_CELL_TIMING_KEYS = ("n", "median", "iqr", "q10", "q90", "min", "max")


def _newcombe_diff_ci(k1: int, n1: int, k2: int, n2: int, z: float = 1.959963984540054) -> Tuple[float, List[float]]:
    """Wilson-score Newcombe 95% confidence interval for p1 - p2 (non-degenerate at 0/1 boundaries)."""
    def _wilson(k: int, n: int) -> Tuple[float, float]:
        p = k / n
        denom = 1.0 + z * z / n
        c = (p + z * z / (2.0 * n)) / denom
        h = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / denom
        return max(0.0, c - h), min(1.0, c + h)

    p1, p2 = k1 / n1, k2 / n2
    l1, u1 = _wilson(k1, n1)
    l2, u2 = _wilson(k2, n2)
    diff = p1 - p2
    lo = diff - math.sqrt((p1 - l1) ** 2 + (u2 - p2) ** 2)
    hi = diff + math.sqrt((u1 - p1) ** 2 + (p2 - l2) ** 2)
    return round(diff, 4), [round(max(-1.0, lo), 4), round(min(1.0, hi), 4)]


def _allow_timing(obj: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not isinstance(obj, dict):
        return None
    return {k: obj[k] for k in ALLOWED_CELL_TIMING_KEYS if k in obj}


def _allow_cell(raw: Dict[str, Any], campaign: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "campaign": campaign,
        "browser": str(raw["browser"]),
        "ipv6_rtt_ms": int(raw["ipv6_rtt_ms"]),
        "dns_aaaa_delay_ms": int(raw.get("dns_aaaa_delay_ms", 0)),
        "ipv6_syn_loss_pct": int(raw.get("ipv6_syn_loss_pct", 0)),
        "planned": int(raw["planned"]),
        "attempted": int(raw["attempted"]),
        "resolved": int(raw["resolved"]),
        "eligible": int(raw["eligible"]),
        "direct_ipv6": int(raw["direct_ipv6"]),
        "direct_ipv4": int(raw["direct_ipv4"]),
        "qualified_fallback": int(raw["qualified_fallback"]),
        "other_valid": int(raw["other_valid"]),
        "ipv4_count": int(raw["ipv4_count"]),
        "ipv4_prob": raw["ipv4_prob"],
        "ipv4_wilson_95ci": list(raw["ipv4_wilson_95ci"]),
        "ipv4_sensitivity_bounds": list(raw["ipv4_sensitivity_bounds"]),
        "fallback_prob": raw["fallback_prob"],
        "fallback_wilson_95ci": list(raw["fallback_wilson_95ci"]),
        "fallback_sensitivity_bounds": list(raw["fallback_sensitivity_bounds"]),
        "cad_ms": _allow_timing(raw.get("cad_ms")),
        "t_connect_ms": _allow_timing(raw.get("t_connect_ms")),
        "t_setup_total_ms": _allow_timing(raw.get("t_setup_total_ms")),
        "dns_to_payload_ms": _allow_timing(raw.get("dns_to_payload_ms")),
    }
    if campaign == "N3.4":
        out["dns_a_ms"] = _allow_timing(raw.get("dns_a_ms"))
        out["dns_aaaa_ms"] = _allow_timing(raw.get("dns_aaaa_ms"))
        out["a_to_aaaa_gap_ms"] = _allow_timing(raw.get("a_to_aaaa_gap_ms"))
    if campaign == "N3.5":
        rc = raw.get("router_counters") or {}
        out["retrans_v6"] = _allow_timing(raw.get("retrans_v6"))
        out["router_counters"] = {
            "trials_with_counters": int(rc.get("trials_with_counters", 0)),
            "syn_total_sum": int(rc.get("syn_total_sum", 0)),
            "syn_dropped_sum": int(rc.get("syn_dropped_sum", 0)),
            "syn_not_dropped_sum": int(rc.get("syn_not_dropped_sum", 0)),
            "empirical_packet_drop_prop": rc.get("empirical_packet_drop_prop"),
            "conserved_all_trials": bool(rc.get("conserved_all_trials", False)),
        }
    return out


def scan_privacy(text: str, label: str) -> None:
    for pat in PRIVACY_FORBIDDEN_PATTERNS:
        m = pat.search(text)
        if m:
            raise ValueError(f"Privacy violation in {label}: matched {pat.pattern!r} -> {m.group(0)!r}")


def export_public_bundle(priv_root: Path, out_dir: Path) -> Dict[str, Any]:
    a33 = priv_root / "n33-confirmation-scientific-acceptance"
    a34 = priv_root / "n34-dns-rtt-scientific-acceptance"
    a35 = priv_root / "n35-syn-loss-scientific-acceptance"
    a36 = priv_root / "n36-multidimensional-scientific-synthesis"

    p33 = json.loads((a33 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p34 = json.loads((a34 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    p35 = json.loads((a35 / "per_cell_statistical_results.json").read_text(encoding="utf-8"))
    x33 = json.loads((a33 / "browser_crossover_assessment.json").read_text(encoding="utf-8"))
    s36 = json.loads((a36 / "cross_campaign_scientific_synthesis.json").read_text(encoding="utf-8"))

    cells_33 = [_allow_cell(v, "N3.3") for _, v in sorted(p33.items())]
    cells_34 = [_allow_cell(v, "N3.4") for _, v in sorted(p34.items())]
    cells_35 = [_allow_cell(v, "N3.5") for _, v in sorted(p35.items())]

    # Supplementary Newcombe 95% intervals for N3.4 contrasts (non-degenerate at 0/1)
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

    bundle: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "dataset_id": "ps028-n3-confirmatory-observatory-v1.0",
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
            "browsers": {
                br: {
                    "observed_discrete_bracket_ms": x33[br]["observed_discrete_bracket_ms"],
                    "linear_interp_crossover_ms": x33[br]["linear_interp_crossover_ms"],
                    "block_bootstrap_95ci_ms": x33[br]["block_bootstrap_95ci_ms"],
                }
                for br in ("google-chrome", "firefox")
            },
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

    # Export sanitized CSV of all 42 cells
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

    # Copy & privacy-scan all 15 SVG figures from N3.6
    for svg_p in sorted((a36 / "figures").glob("*.svg")):
        svg_txt = svg_p.read_text(encoding="utf-8")
        scan_privacy(svg_txt, svg_p.name)
        (fig_out / svg_p.name).write_text(svg_txt, encoding="utf-8")

    # Write deterministic manifest + SHA256SUMS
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
    ap = argparse.ArgumentParser(description="Export deterministic public-safe N3 scientific dataset")
    ap.add_argument("--priv-root", type=Path, default=DEFAULT_PRIV_ROOT)
    ap.add_argument("--output-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = ap.parse_args(argv)
    res = export_public_bundle(args.priv_root, args.output_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
