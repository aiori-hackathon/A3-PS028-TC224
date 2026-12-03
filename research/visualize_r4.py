#!/usr/bin/env python3
"""
PS-028 R4 Publication-Quality Scientific Visualization Generator.

Generates 9 publication-grade vector SVG figures directly from authentic R1-R3
analysis data and rasterizes high-resolution 2x-DPI PNGs via headless Chrome.
"""

from __future__ import annotations

import html
import json
import math
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HIST_COLOR = "#1f4e78"
PART_COLOR = "#d95f02"
HIST_FILL = "#cfe2f3"
PART_FILL = "#fce5cd"
GRID_COLOR = "#e5e7eb"
TEXT_COLOR = "#111827"
MUTED_COLOR = "#4b5563"

SCENARIOS = ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
BROWSERS = ["google-chrome", "firefox"]
BROWSER_SHORT = {"google-chrome": "Chrome", "firefox": "Firefox"}


def _esc(s: Any) -> str:
    return html.escape(str(s), quote=True)


def _svg_wrap(width: int, height: int, body: List[str]) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" style="background:#ffffff;font-family:Arial,Helvetica,sans-serif;">\n'
        + "\n".join(body)
        + "\n</svg>\n"
    )


def validate_svg_xml(svg_text: str) -> None:
    """Validates XML well-formedness of generated SVG content before rasterization."""
    try:
        root = ET.fromstring(svg_text)
    except ET.ParseError as exc:
        raise ValueError(f"Generated SVG is not well-formed XML: {exc}") from exc
    if not root.tag.endswith("svg"):
        raise ValueError(f"Expected root <svg> element, got {root.tag!r}")


def _render_png(svg_path: Path, png_path: Path, width: int, height: int) -> None:
    validate_svg_xml(svg_path.read_text(encoding="utf-8"))
    cmd = [
        "google-chrome",
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--force-device-scale-factor=2",
        f"--window-size={width},{height}",
        f"--screenshot={png_path}",
        f"file://{svg_path.resolve()}",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if res.returncode != 0 or not png_path.is_file() or png_path.stat().st_size == 0:
        raise RuntimeError(f"Failed to render PNG {png_path}: {res.stderr}")


def _heat_color(pct: float) -> str:
    # Accessible sequential blue-white-orange-red ramp for 0..100% fallback
    t = max(0.0, min(1.0, pct / 100.0))
    r = int(247 - t * (247 - 190))
    g = int(250 - t * (250 - 65))
    b = int(252 - t * (252 - 30))
    return f"rgb({r},{g},{b})"


def _fig01_fallback_heatmap(r1_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 980, 480
    body: List[str] = [
        f'<text x="490" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 1. IPv4 Fallback Rate (%) by Scenario, Browser, and Campaign</text>',
        f'<text x="490" y="56" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'VALID_LIVE trials (n = 20 per cell; 280 Historical vs 280 Partner; 2 historical incomplete attempts excluded)</text>',
    ]
    cols = [
        ("Hist Chrome", "historical", "google-chrome"),
        ("Part Chrome", "partner", "google-chrome"),
        ("Hist Firefox", "historical", "firefox"),
        ("Part Firefox", "partner", "firefox"),
    ]
    cell_lookup = {(r["scenario_id"], r["browser"]): r for r in r1_rows if r["group_type"] == "CELL"}
    x0, y0, cw, ch = 150, 95, 165, 44
    for ci, (cname, _, _) in enumerate(cols):
        cx = x0 + ci * cw + cw / 2
        body.append(f'<text x="{cx}" y="{y0 - 12}" text-anchor="middle" font-size="13" font-weight="bold" fill="{TEXT_COLOR}">{_esc(cname)}</text>')

    for ri, sc in enumerate(SCENARIOS):
        ry = y0 + ri * ch
        body.append(f'<text x="{x0 - 14}" y="{ry + ch / 2 + 5}" text-anchor="end" font-size="13" font-weight="bold" fill="{TEXT_COLOR}">{sc}</text>')
        for ci, (_, camp, br) in enumerate(cols):
            row = cell_lookup[(sc, br)]
            pct = float(row["hist_fallback_ipv4_pct"] if camp == "historical" else row["part_fallback_ipv4_pct"])
            cnt = int(row["hist_fallback_ipv4_count"] if camp == "historical" else row["part_fallback_ipv4_count"])
            n_val = int(row["hist_valid_trials"] if camp == "historical" else row["part_valid_trials"])
            rx = x0 + ci * cw
            bg = _heat_color(pct)
            fg = "#ffffff" if pct >= 55.0 else TEXT_COLOR
            body.append(f'<rect x="{rx}" y="{ry}" width="{cw - 4}" height="{ch - 4}" rx="4" fill="{bg}" stroke="#cbd5e1"/>')
            body.append(f'<text x="{rx + (cw - 4)/2}" y="{ry + ch/2 + 4}" text-anchor="middle" font-size="12" font-weight="bold" fill="{fg}">{pct:.1f}% ({cnt}/{n_val})</text>')

    body.append(f'<text x="490" y="{h - 20}" text-anchor="middle" font-size="11" fill="{MUTED_COLOR}">'
                '12 of 14 scenario-browser cells show identical fallback proportions; S4 Firefox (+5.0 pp) and S5 Firefox (-10.0 pp) differ non-significantly.</text>')
    svg_p = out_dir / "fig01_fallback_heatmap.svg"
    png_p = out_dir / "fig01_fallback_heatmap.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig02_forest_plot(r3_bin: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    rows = [r for r in r3_bin if r["group_type"] in ("CELL", "OVERALL") or (r["group_type"] == "SCENARIO" and r["scenario_id"] == "S5")]
    w, h = 1020, 620
    body = [
        f'<text x="510" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 2. Fallback Proportion Differences (Partner - Historical) with Newcombe-Wilson 95% CIs</text>',
        f'<text x="510" y="52" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Percentage-point (pp) differences across 14 scenario-browser cells (n=20/cell), pooled S5 (n=40), and overall matrix (n=280)</text>',
    ]
    x_min, x_max = -45.0, 45.0
    px0, px1 = 300, 820

    def x_map(v: float) -> float:
        return px0 + (v - x_min) / (x_max - x_min) * (px1 - px0)

    y0, rh = 85, 29
    # Vertical grid & zero line
    for tick in [-40, -20, 0, 20, 40]:
        tx = x_map(tick)
        col = "#374151" if tick == 0 else GRID_COLOR
        dash = "" if tick == 0 else 'stroke-dasharray="3,3"'
        body.append(f'<line x1="{tx}" y1="{y0 - 8}" x2="{tx}" y2="{y0 + len(rows)*rh}" stroke="{col}" {dash} stroke-width="1.2"/>')
        body.append(f'<text x="{tx}" y="{y0 + len(rows)*rh + 18}" text-anchor="middle" font-size="11" fill="{MUTED_COLOR}">{tick:+d} pp</text>')

    for idx, r in enumerate(rows):
        cy = y0 + idx * rh + rh / 2
        label = f"{r['scenario_id']} - {BROWSER_SHORT.get(r['browser'], r['browser'])}" if r["group_type"] == "CELL" else f"{r['group_type']} ({r['scenario_id']})"
        diff = float(r["diff_part_minus_hist_pp"])
        lo = float(r["newcombe_95_low_pp"])
        hi = float(r["newcombe_95_high_pp"])
        fw = "bold" if r["group_type"] != "CELL" else "normal"
        body.append(f'<text x="{px0 - 12}" y="{cy + 4}" text-anchor="end" font-size="11.5" font-weight="{fw}" fill="{TEXT_COLOR}">{_esc(label)}</text>')
        body.append(f'<line x1="{x_map(lo)}" y1="{cy}" x2="{x_map(hi)}" y2="{cy}" stroke="{HIST_COLOR}" stroke-width="2"/>')
        body.append(f'<circle cx="{x_map(diff)}" cy="{cy}" r="4.2" fill="{PART_COLOR}" stroke="#ffffff" stroke-width="1"/>')
        body.append(f'<text x="{px1 + 14}" y="{cy + 4}" font-size="11" fill="{TEXT_COLOR}">{diff:+.2f} [{lo:+.2f}, {hi:+.2f}]</text>')

    svg_p = out_dir / "fig02_proportion_diff_forest.svg"
    png_p = out_dir / "fig02_proportion_diff_forest.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _boxplot_figure(
    r2_rows: Sequence[Dict[str, Any]],
    metric_id: str,
    title: str,
    subtitle: str,
    y_label: str,
    out_stem: str,
    out_dir: Path,
) -> Tuple[Path, Path, int, int]:
    w, h = 1120, 560
    lookup = {
        (r["scenario_id"], r["browser"], r["campaign"]): r
        for r in r2_rows
        if r["metric_id"] == metric_id and r["group_type"] == "CELL"
    }
    max_val = max(float(r["p95"]) for r in lookup.values() if r["p95"] is not None)
    y_max = max(30.0, math.ceil(max_val / 50.0) * 50.0)

    px0, px1, py0, py1 = 90, 1080, 95, 470

    def y_map(v: float) -> float:
        return py1 - (min(v, y_max) / y_max) * (py1 - py0)

    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">{_esc(title)}</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">{_esc(subtitle)}</text>',
        f'<rect x="{px0}" y="{py0}" width="{px1 - px0}" height="{py1 - py0}" fill="none" stroke="#9ca3af"/>',
        f'<text x="28" y="{(py0 + py1)/2}" text-anchor="middle" transform="rotate(-90 28 {(py0 + py1)/2})" font-size="13" fill="{TEXT_COLOR}">{_esc(y_label)}</text>',
    ]

    for k in range(6):
        tv = y_max * k / 5.0
        ty = y_map(tv)
        body.append(f'<line x1="{px0}" y1="{ty}" x2="{px1}" y2="{ty}" stroke="{GRID_COLOR}"/>')
        body.append(f'<text x="{px0 - 8}" y="{ty + 4}" text-anchor="end" font-size="11" fill="{MUTED_COLOR}">{tv:.0f}</text>')

    group_w = (px1 - px0) / len(SCENARIOS)
    for si, sc in enumerate(SCENARIOS):
        gx = px0 + si * group_w
        if si > 0:
            body.append(f'<line x1="{gx}" y1="{py0}" x2="{gx}" y2="{py1}" stroke="#e5e7eb" stroke-dasharray="2,2"/>')
        body.append(f'<text x="{gx + group_w/2}" y="{py1 + 22}" text-anchor="middle" font-size="12" font-weight="bold" fill="{TEXT_COLOR}">{sc}</text>')
        sub_w = group_w / 4.0
        bars = [
            ("google-chrome", "historical", HIST_COLOR, HIST_FILL, "C-H"),
            ("google-chrome", "partner", PART_COLOR, PART_FILL, "C-P"),
            ("firefox", "historical", HIST_COLOR, HIST_FILL, "F-H"),
            ("firefox", "partner", PART_COLOR, PART_FILL, "F-P"),
        ]
        for bi, (br, camp, col, fill, tag) in enumerate(bars):
            cx = gx + (bi + 0.5) * sub_w
            rec = lookup[(sc, br, camp)]
            p05 = float(rec["p05"])
            p25 = float(rec["p25"])
            med = float(rec["median"])
            p75 = float(rec["p75"])
            p95 = float(rec["p95"])
            bw = 16
            body.append(f'<line x1="{cx}" y1="{y_map(p05)}" x2="{cx}" y2="{y_map(p95)}" stroke="{col}" stroke-width="1.5"/>')
            top_y, bot_y = y_map(p75), y_map(p25)
            body.append(f'<rect x="{cx - bw/2}" y="{top_y}" width="{bw}" height="{max(2.0, bot_y - top_y)}" fill="{fill}" stroke="{col}" stroke-width="1.6"/>')
            body.append(f'<line x1="{cx - bw/2}" y1="{y_map(med)}" x2="{cx + bw/2}" y2="{y_map(med)}" stroke="{col}" stroke-width="2.5"/>')
            body.append(f'<text x="{cx}" y="{py1 + 38}" text-anchor="middle" font-size="9" fill="{MUTED_COLOR}">{tag}</text>')

    # Legend
    body.append(f'<rect x="{px0}" y="66" width="14" height="12" fill="{HIST_FILL}" stroke="{HIST_COLOR}" stroke-width="1.5"/>')
    body.append(f'<text x="{px0 + 20}" y="76" font-size="11.5" fill="{TEXT_COLOR}">Historical (box: IQR, line: median, whiskers: p05-p95)</text>')
    body.append(f'<rect x="{px0 + 390}" y="66" width="14" height="12" fill="{PART_FILL}" stroke="{PART_COLOR}" stroke-width="1.5"/>')
    body.append(f'<text x="{px0 + 410}" y="76" font-size="11.5" fill="{TEXT_COLOR}">Partner JARVIS (C=Chrome, F=Firefox)</text>')

    svg_p = out_dir / f"{out_stem}.svg"
    png_p = out_dir / f"{out_stem}.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig04_cad_ecdf(hist_trials: Sequence[Dict[str, Any]], part_trials: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 1040, 560
    panels = ["S1", "S2", "S4", "S5"]
    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 4. Connection Attempt Delay (CAD) Empirical CDFs for Eligible Multi-Family Trials</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Structurally inapplicable trials (single-family attempts) are excluded and never coerced to zero; vertical dashed line = 10 ms RFC 8305 floor</text>',
    ]
    pw, ph = 420, 185
    coords = [(85, 85), (565, 85), (85, 325), (565, 325)]

    for sc, (px0, py0) in zip(panels, coords):
        px1, py1 = px0 + pw, py0 + ph
        hv = sorted(float(r["cad_ms"]) for r in hist_trials if r["scenario_id"] == sc and r["cad_ms"] != "")
        pv = sorted(float(r["cad_ms"]) for r in part_trials if r["scenario_id"] == sc and r["cad_ms"] != "")
        x_max = max(max(hv, default=100.0), max(pv, default=100.0), 100.0) * 1.05

        def xm(v: float) -> float:
            return px0 + (v / x_max) * pw

        def ym(p: float) -> float:
            return py1 - p * ph

        body.append(f'<rect x="{px0}" y="{py0}" width="{pw}" height="{ph}" fill="none" stroke="#9ca3af"/>')
        body.append(f'<text x="{px0 + pw/2}" y="{py0 - 8}" text-anchor="middle" font-size="12.5" font-weight="bold" fill="{TEXT_COLOR}">{sc} (n_hist={len(hv)}, n_part={len(pv)})</text>')
        if x_max >= 10.0:
            fx = xm(10.0)
            body.append(f'<line x1="{fx}" y1="{py0}" x2="{fx}" y2="{py1}" stroke="#dc2626" stroke-dasharray="4,3" stroke-width="1.2"/>')

        for vals, col in [(hv, HIST_COLOR), (pv, PART_COLOR)]:
            if not vals:
                continue
            pts = [f"{xm(0.0):.1f},{ym(0.0):.1f}"]
            n = len(vals)
            for idx, v in enumerate(vals):
                pts.append(f"{xm(v):.1f},{ym(idx/n):.1f}")
                pts.append(f"{xm(v):.1f},{ym((idx+1)/n):.1f}")
            body.append(f'<polyline fill="none" stroke="{col}" stroke-width="2" points="{" ".join(pts)}"/>')

        for tick_p in [0.0, 0.5, 1.0]:
            body.append(f'<text x="{px0 - 6}" y="{ym(tick_p) + 4}" text-anchor="end" font-size="10" fill="{MUTED_COLOR}">{tick_p:.1f}</text>')
        for frac in [0.0, 0.5, 1.0]:
            tv = x_max * frac
            body.append(f'<text x="{xm(tv)}" y="{py1 + 15}" text-anchor="middle" font-size="10" fill="{MUTED_COLOR}">{tv:.0f} ms</text>')

    body.append(f'<line x1="85" y1="538" x2="115" y2="538" stroke="{HIST_COLOR}" stroke-width="2.5"/><text x="122" y="542" font-size="11.5" fill="{TEXT_COLOR}">Historical</text>')
    body.append(f'<line x1="210" y1="538" x2="240" y2="538" stroke="{PART_COLOR}" stroke-width="2.5"/><text x="247" y="542" font-size="11.5" fill="{TEXT_COLOR}">Partner JARVIS</text>')
    body.append(f'<line x1="360" y1="538" x2="390" y2="538" stroke="#dc2626" stroke-dasharray="4,3" stroke-width="1.5"/><text x="397" y="542" font-size="11.5" fill="{TEXT_COLOR}">10 ms RFC 8305 Mandatory Floor Reference (not standalone conformance)</text>')

    svg_p = out_dir / "fig04_cad_ecdf.svg"
    png_p = out_dir / "fig04_cad_ecdf.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig06_dns_latency(r2_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 1040, 520
    lookup = {(r["metric_id"], r["scenario_id"], r["campaign"]): r for r in r2_rows if r["group_type"] == "SCENARIO"}
    px0, px1, py0, py1 = 95, 1000, 95, 445
    y_max = 550.0

    def ym(v: float) -> float:
        return py1 - (min(v, y_max) / y_max) * (py1 - py0)

    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 6. Timeline-Derived DNS A and AAAA Intervals Across Scenarios (Highlighting S6)</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Earliest DNS_RESPONSE minus earliest DNS_QUERY from trial_timeline.csv (n = 40/scenario; not transaction-ID correlated)</text>',
        f'<rect x="{px0}" y="{py0}" width="{px1 - px0}" height="{py1 - py0}" fill="none" stroke="#9ca3af"/>',
        f'<text x="30" y="{(py0+py1)/2}" text-anchor="middle" transform="rotate(-90 30 {(py0+py1)/2})" font-size="13" fill="{TEXT_COLOR}">DNS Latency (ms)</text>',
    ]
    for tv in [0, 100, 200, 300, 400, 500]:
        body.append(f'<line x1="{px0}" y1="{ym(tv)}" x2="{px1}" y2="{ym(tv)}" stroke="{GRID_COLOR}"/>')
        body.append(f'<text x="{px0 - 8}" y="{ym(tv) + 4}" text-anchor="end" font-size="11" fill="{MUTED_COLOR}">{tv}</text>')

    gw = (px1 - px0) / len(SCENARIOS)
    for si, sc in enumerate(SCENARIOS):
        gx = px0 + si * gw
        if sc == "S6":
            body.append(f'<rect x="{gx + 4}" y="{py0 + 2}" width="{gw - 8}" height="{py1 - py0 - 4}" fill="#fef3c7" opacity="0.5"/>')
        body.append(f'<text x="{gx + gw/2}" y="{py1 + 20}" text-anchor="middle" font-size="12" font-weight="bold" fill="{TEXT_COLOR}">{sc}</text>')
        series = [
            ("dns_a_latency_ms", "historical", "#6baed6"),
            ("dns_a_latency_ms", "partner", "#fdae6b"),
            ("dns_aaaa_latency_ms", "historical", HIST_COLOR),
            ("dns_aaaa_latency_ms", "partner", PART_COLOR),
        ]
        bw = 20
        for bi, (mid, camp, col) in enumerate(series):
            rec = lookup[(mid, sc, camp)]
            med = float(rec["median"])
            bx = gx + 14 + bi * (bw + 4)
            by = ym(med)
            body.append(f'<rect x="{bx}" y="{by}" width="{bw}" height="{max(2.0, py1 - by)}" fill="{col}"/>')

    body.append(f'<rect x="{px0}" y="66" width="14" height="12" fill="#6baed6"/><text x="{px0+20}" y="76" font-size="11">Hist DNS A</text>')
    body.append(f'<rect x="{px0+120}" y="66" width="14" height="12" fill="#fdae6b"/><text x="{px0+140}" y="76" font-size="11">Part DNS A</text>')
    body.append(f'<rect x="{px0+240}" y="66" width="14" height="12" fill="{HIST_COLOR}"/><text x="{px0+260}" y="76" font-size="11">Hist DNS AAAA</text>')
    body.append(f'<rect x="{px0+380}" y="66" width="14" height="12" fill="{PART_COLOR}"/><text x="{px0+400}" y="76" font-size="11">Part DNS AAAA</text>')

    svg_p = out_dir / "fig06_dns_latency_comparison.svg"
    png_p = out_dir / "fig06_dns_latency_comparison.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig07_s5_composition(s5_trial: Sequence[Dict[str, Any]], s5_stream: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 1080, 500
    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 7. Scenario S5 (50% IPv6 SYN Loss): Trial-Level Fallback vs Stream-Level Composition</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Panel A: Trial fallback % (n=20/browser, 40 pooled). Panel B: Stream categories (95 Historical vs 93 Partner streams clustered in 40 trials each)</text>',
    ]
    # Panel A
    px0, py0, pw, ph = 80, 95, 380, 330
    py1 = py0 + ph
    body.append(f'<rect x="{px0}" y="{py0}" width="{pw}" height="{ph}" fill="none" stroke="#9ca3af"/>')
    body.append(f'<text x="{px0 + pw/2}" y="{py0 - 10}" text-anchor="middle" font-size="13" font-weight="bold" fill="{TEXT_COLOR}">A. Trial-Level IPv4 Fallback (%)</text>')
    for tv in [0, 10, 20, 30, 40]:
        ty = py1 - (tv / 40.0) * ph
        body.append(f'<line x1="{px0}" y1="{ty}" x2="{px0 + pw}" y2="{ty}" stroke="{GRID_COLOR}"/>')
        body.append(f'<text x="{px0 - 8}" y="{ty + 4}" text-anchor="end" font-size="10.5" fill="{MUTED_COLOR}">{tv}%</text>')
    for gi, r in enumerate(s5_trial):
        gx = px0 + 30 + gi * 115
        hf = float(r["hist_fallback_pct"])
        pf = float(r["part_fallback_pct"])
        hy = py1 - (hf / 40.0) * ph
        py = py1 - (pf / 40.0) * ph
        body.append(f'<rect x="{gx}" y="{hy}" width="32" height="{py1 - hy}" fill="{HIST_COLOR}"/>')
        body.append(f'<text x="{gx + 16}" y="{hy - 5}" text-anchor="middle" font-size="10" fill="{HIST_COLOR}">{hf:.1f}%</text>')
        body.append(f'<rect x="{gx + 38}" y="{py}" width="32" height="{py1 - py}" fill="{PART_COLOR}"/>')
        body.append(f'<text x="{gx + 54}" y="{py - 5}" text-anchor="middle" font-size="10" fill="{PART_COLOR}">{pf:.1f}%</text>')
        body.append(f'<text x="{gx + 35}" y="{py1 + 20}" text-anchor="middle" font-size="11" font-weight="bold" fill="{TEXT_COLOR}">{BROWSER_SHORT.get(r["browser"], "Pooled")}</text>')

    # Panel B: Stacked bar of stream categories
    qx0, qy0, qw, qh = 540, 95, 480, 330
    qy1 = qy0 + qh
    body.append(f'<rect x="{qx0}" y="{qy0}" width="{qw}" height="{qh}" fill="none" stroke="#9ca3af"/>')
    body.append(f'<text x="{qx0 + qw/2}" y="{qy0 - 10}" text-anchor="middle" font-size="13" font-weight="bold" fill="{TEXT_COLOR}">B. S5 Stream Category Composition (%)</text>')
    cat_colors = {"PRIMARY": "#1b9e77", "ANCILLARY": "#386cb0", "SPECULATIVE": "#e6ab02", "UNMATCHED": "#d95f02"}
    cats = ["PRIMARY", "ANCILLARY", "SPECULATIVE", "UNMATCHED"]
    stream_lk = {(r["browser"], r["flow_category"]): r for r in s5_stream}
    bars_b = [("google-chrome", "hist", "Chr-H"), ("google-chrome", "part", "Chr-P"), ("firefox", "hist", "FF-H"), ("firefox", "part", "FF-P"), ("ALL", "hist", "All-H"), ("ALL", "part", "All-P")]
    for bi, (br, camp, lbl) in enumerate(bars_b):
        bx = qx0 + 25 + bi * 74
        cur_y = qy1
        for cat in cats:
            rec = stream_lk[(br, cat)]
            pct = float(rec["hist_stream_pct"] if camp == "hist" else rec["part_stream_pct"])
            bh = (pct / 100.0) * qh
            body.append(f'<rect x="{bx}" y="{cur_y - bh}" width="44" height="{bh}" fill="{cat_colors[cat]}" stroke="#ffffff"/>')
            cur_y -= bh
        body.append(f'<text x="{bx + 22}" y="{qy1 + 20}" text-anchor="middle" font-size="10.5" font-weight="bold" fill="{TEXT_COLOR}">{lbl}</text>')

    for ci, cat in enumerate(cats):
        lx = qx0 + ci * 120
        body.append(f'<rect x="{lx}" y="{qy1 + 42}" width="12" height="12" fill="{cat_colors[cat]}"/>')
        body.append(f'<text x="{lx + 17}" y="{qy1 + 52}" font-size="10.5" fill="{TEXT_COLOR}">{cat}</text>')

    svg_p = out_dir / "fig07_s5_trial_and_stream_composition.svg"
    png_p = out_dir / "fig07_s5_trial_and_stream_composition.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig08_harness_duration(r2_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 920, 480
    lk = {(r["browser"], r["campaign"]): r for r in r2_rows if r["metric_id"] == "browser_harness_duration_ms" and r["group_type"] == "BROWSER"}
    px0, px1, py0, py1 = 95, 860, 95, 410
    y_max = 4500.0

    def ym(v: float) -> float:
        return py1 - (min(v, y_max) / y_max) * (py1 - py0)

    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 8. Browser Harness Lifecycle Duration (BROWSER_LAUNCH to BROWSER_EXIT)</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Reflects process lifecycle overhead outside network handshakes (n = 140 trials per browser per campaign; box = IQR, whiskers = p05-p95)</text>',
        f'<rect x="{px0}" y="{py0}" width="{px1 - px0}" height="{py1 - py0}" fill="none" stroke="#9ca3af"/>',
        f'<text x="28" y="{(py0+py1)/2}" text-anchor="middle" transform="rotate(-90 28 {(py0+py1)/2})" font-size="13" fill="{TEXT_COLOR}">Duration (ms)</text>',
    ]
    for tv in [0, 1000, 2000, 3000, 4000]:
        body.append(f'<line x1="{px0}" y1="{ym(tv)}" x2="{px1}" y2="{ym(tv)}" stroke="{GRID_COLOR}"/>')
        body.append(f'<text x="{px0 - 8}" y="{ym(tv) + 4}" text-anchor="end" font-size="11" fill="{MUTED_COLOR}">{tv}</text>')

    items = [
        ("google-chrome", "historical", HIST_COLOR, HIST_FILL, "Chrome Historical"),
        ("google-chrome", "partner", PART_COLOR, PART_FILL, "Chrome Partner"),
        ("firefox", "historical", HIST_COLOR, HIST_FILL, "Firefox Historical"),
        ("firefox", "partner", PART_COLOR, PART_FILL, "Firefox Partner"),
    ]
    for idx, (br, camp, col, fill, lbl) in enumerate(items):
        cx = px0 + 110 + idx * 175
        rec = lk[(br, camp)]
        p05, p25, med, p75, p95 = float(rec["p05"]), float(rec["p25"]), float(rec["median"]), float(rec["p75"]), float(rec["p95"])
        body.append(f'<line x1="{cx}" y1="{ym(p05)}" x2="{cx}" y2="{ym(p95)}" stroke="{col}" stroke-width="2"/>')
        body.append(f'<rect x="{cx - 28}" y="{ym(p75)}" width="56" height="{max(2.0, ym(p25) - ym(p75))}" fill="{fill}" stroke="{col}" stroke-width="2"/>')
        body.append(f'<line x1="{cx - 28}" y1="{ym(med)}" x2="{cx + 28}" y2="{ym(med)}" stroke="{col}" stroke-width="3"/>')
        body.append(f'<text x="{cx}" y="{py1 + 22}" text-anchor="middle" font-size="11.5" font-weight="bold" fill="{TEXT_COLOR}">{lbl}</text>')
        body.append(f'<text x="{cx}" y="{ym(p95) - 8}" text-anchor="middle" font-size="10.5" fill="{col}">med={med:.0f} ms</text>')

    svg_p = out_dir / "fig08_browser_harness_duration.svg"
    png_p = out_dir / "fig08_browser_harness_duration.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def _fig09_missingness_matrix(r2_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Tuple[Path, Path, int, int]:
    w, h = 1080, 580
    metrics = []
    seen = set()
    for r in r2_rows:
        if r["metric_id"] not in seen:
            seen.add(r["metric_id"])
            metrics.append(r["metric_id"])
    lk = {(r["metric_id"], r["scenario_id"], r["campaign"]): r for r in r2_rows if r["group_type"] == "SCENARIO"}
    x0, y0, cw, ch = 260, 95, 112, 36
    body = [
        f'<text x="{w/2}" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="{TEXT_COLOR}">'
        'Figure 9. Metric Eligibility and Availability Matrix (Avail / Eligible; Hist | Part)</text>',
        f'<text x="{w/2}" y="54" text-anchor="middle" font-size="12" fill="{MUTED_COLOR}">'
        'Distinguishes structurally inapplicable observations (gray) from eligible/available (green/amber) and eligible-unavailable (red)</text>',
    ]
    for si, sc in enumerate(SCENARIOS):
        body.append(f'<text x="{x0 + si*cw + cw/2}" y="{y0 - 10}" text-anchor="middle" font-size="12.5" font-weight="bold" fill="{TEXT_COLOR}">{sc}</text>')
    for mi, mid in enumerate(metrics):
        ry = y0 + mi * ch
        body.append(f'<text x="{x0 - 10}" y="{ry + ch/2 + 4}" text-anchor="end" font-size="11" fill="{TEXT_COLOR}">{mid}</text>')
        for si, sc in enumerate(SCENARIOS):
            rh = lk[(mid, sc, "historical")]
            rp = lk[(mid, sc, "partner")]
            ha, he = int(rh["n_available"]), int(rh["n_eligible"])
            pa, pe = int(rp["n_available"]), int(rp["n_eligible"])
            hi, pi = int(rh.get("n_structurally_inapplicable", 0)), int(rp.get("n_structurally_inapplicable", 0))
            if he == 0 and pe == 0:
                bg = "#e5e7eb"
            elif ha < he or pa < pe:
                bg = "#fecaca"
            elif hi > 0 or pi > 0:
                bg = "#fef3c7"
            else:
                bg = "#d1fae5"
            body.append(f'<rect x="{x0 + si*cw}" y="{ry}" width="{cw - 4}" height="{ch - 4}" rx="3" fill="{bg}" stroke="#d1d5db"/>')
            body.append(f'<text x="{x0 + si*cw + (cw - 4)/2}" y="{ry + ch/2 + 4}" text-anchor="middle" font-size="10.2" fill="{TEXT_COLOR}">{ha}/{he} | {pa}/{pe}</text>')

    ly = y0 + len(metrics) * ch + 22
    for lx, bg, lbl in [
        (x0, "#d1fae5", "100% Eligible & Available (0 inapplicable)"),
        (x0 + 265, "#fef3c7", "Partial Eligible (single-family inapplicable)"),
        (x0 + 525, "#e5e7eb", "0 Eligible (structurally inapplicable)"),
    ]:
        body.append(f'<rect x="{lx}" y="{ly}" width="14" height="14" fill="{bg}" stroke="#d1d5db"/>')
        body.append(f'<text x="{lx + 20}" y="{ly + 11}" font-size="10.5" fill="{TEXT_COLOR}">{_esc(lbl)}</text>')

    svg_p = out_dir / "fig09_metric_eligibility_missingness.svg"
    png_p = out_dir / "fig09_metric_eligibility_missingness.png"
    svg_p.write_text(_svg_wrap(w, h, body), encoding="utf-8")
    _render_png(svg_p, png_p, w, h)
    return svg_p, png_p, w, h


def generate_all_figures(
    r1_rows: Sequence[Dict[str, Any]],
    r2_rows: Sequence[Dict[str, Any]],
    r3_bin: Sequence[Dict[str, Any]],
    s5_trial: Sequence[Dict[str, Any]],
    s5_stream: Sequence[Dict[str, Any]],
    hist_trials: Sequence[Dict[str, Any]],
    part_trials: Sequence[Dict[str, Any]],
    output_dir: Path,
    input_hashes: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    fig_dir = output_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    specs = [
        ("fig01", "Scenario-browser fallback comparison heatmap",
         "Heatmap of IPv4 fallback proportions across all 14 scenario x browser cells (n=20/cell, 280 VALID_LIVE trials per campaign; 2 historical CLEANUP_FAILURE attempts excluded).",
         _fig01_fallback_heatmap(r1_rows, fig_dir)),
        ("fig02", "Proportion-difference forest plot with Newcombe-Wilson 95% CIs",
         "Newcombe-Wilson 95% confidence intervals for partner minus historical fallback proportion differences (percentage points) across all 14 cells, pooled S5 (n=40), and overall matrix (n=280).",
         _fig02_forest_plot(r3_bin, fig_dir)),
        ("fig03", "T_connect distributions by campaign, browser, and scenario",
         "Winning-flow TCP handshake duration (SYN to final ACK) across S0-S6 by browser and campaign; medians track configured RTTs (~20 ms baseline, ~150 ms in S3).",
         _boxplot_figure(
            r2_rows, "t_connect_ms",
            "Figure 3. Winning-Flow T_connect Distributions by Scenario, Browser, and Campaign",
            "SYN to final ACK duration of primary winning TCP flow (n = 20 trials per cell)",
            "T_connect (ms)", "fig03_t_connect_distributions", fig_dir
        )),
        ("fig04", "CAD empirical cumulative distribution functions for eligible trials",
         "Empirical CDFs of Connection Attempt Delay (CAD) for eligible multi-family trials in S1, S2, S4, and S5; structurally inapplicable single-family trials are excluded and never coerced to zero. The 10 ms dashed line is a reference threshold, not a standalone protocol-conformance verdict.",
         _fig04_cad_ecdf(hist_trials, part_trials, fig_dir)),
        ("fig05", "T_setup_total distributions by campaign, browser, and scenario",
         "Total connection setup duration from earliest TCP SYN across any family to winning primary handshake completion across S0-S6.",
         _boxplot_figure(
            r2_rows, "t_setup_total_ms",
            "Figure 5. Total Connection Setup (T_setup_total) Distributions by Scenario, Browser, and Campaign",
            "First SYN across any family to winning primary handshake completion (n = 20 trials per cell)",
            "T_setup_total (ms)", "fig05_t_setup_total_distributions", fig_dir
        )),
        ("fig06", "Timeline-derived DNS A and AAAA intervals highlighting S6",
         "Timeline-derived DNS intervals (earliest DNS_RESPONSE minus earliest DNS_QUERY by record type from trial_timeline.csv; not transaction-ID correlated), highlighting the ~500 ms AAAA delay in S6.",
         _fig06_dns_latency(r2_rows, fig_dir)),
        ("fig07", "S5 trial-level fallback comparison and stream-category composition",
         "Panel A shows trial-level IPv4 fallback proportions in S5 (n=20/browser, 40 pooled). Panel B shows S5 stream-category composition (95 historical vs 93 partner streams). Recorded SYN retransmission evidence does not support retransmission recovery as the dominant observed explanation; multiple distinct IPv6 connection opportunities are consistent with direct IPv6 outcomes, while dropped-packet causal attribution remains unresolved.",
         _fig07_s5_composition(s5_trial, s5_stream, fig_dir)),
        ("fig08", "Browser harness lifecycle duration comparison",
         "Host wall-clock duration between HARNESS BROWSER_LAUNCH and BROWSER_EXIT markers (n=140/browser/campaign), illustrating process lifecycle overhead distinct from network handshake latency.",
         _fig08_harness_duration(r2_rows, fig_dir)),
        ("fig09", "Metric eligibility and missingness matrix",
         "Per-scenario metric eligibility and availability matrix (n_available / n_eligible), distinguishing structurally inapplicable observations (e.g., single-family CAD) from eligible-but-unavailable observations.",
         _fig09_missingness_matrix(r2_rows, fig_dir)),
    ]

    prov: List[Dict[str, Any]] = []
    captions: List[str] = ["# PS-028 R4 Publication-Quality Figure Captions", ""]
    for fid, title, caption, (svg_p, png_p, w, h) in specs:
        prov.append({
            "figure_id": fid,
            "title": title,
            "caption": caption,
            "svg_file": f"figures/{svg_p.name}",
            "png_file": f"figures/{png_p.name}",
            "width_px": w,
            "height_px": h,
            "input_hashes": input_hashes or {},
        })
        captions.append(f"## {fid.upper()}: {title}")
        captions.append(caption)
        captions.append(f"- Files: `figures/{svg_p.name}`, `figures/{png_p.name}` ({w}x{h} @ 2x DPI)")
        captions.append("")

    (output_dir / "figure_captions.md").write_text("\n".join(captions), encoding="utf-8")
    (output_dir / "figure_provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    return {"figures": prov, "captions_path": output_dir / "figure_captions.md", "provenance_path": output_dir / "figure_provenance.json"}
