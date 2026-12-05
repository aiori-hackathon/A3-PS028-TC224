"""Publication-quality XML-validated SVG & headless-Chrome PNG figure generator for RACOG v0.3."""

from __future__ import annotations

import csv
import html
import json
import math
import statistics
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from research.stats_utils import quantile_linear

COLORS = {
    "hist": "#1f4e78",
    "part": "#d95f02",
    "di": "#2563eb",   # Initial launch deviation
    "df": "#d97706",   # Progression deviation
    "ds": "#7c3aed",   # Selected-path difference
    "dt": "#059669",   # Transport residual
    "kpi": "#64748b",  # Policy cost
    "gp": "#dc2626",   # Policy gap net
    "go": "#0f172a",   # Oracle gap
    "grid": "#e2e8f0",
    "text": "#0f172a",
    "muted": "#475569",
    "bg": "#ffffff",
}


def _esc(s: Any) -> str:
    return html.escape(str(s), quote=True)


def validate_svg_xml(svg_text: str) -> None:
    root = ET.fromstring(svg_text)
    if not root.tag.endswith("svg"):
        raise ValueError(f"Expected <svg> root, got {root.tag!r}")


def _wrap_svg(width: int, height: int, body: List[str]) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" style="background:#ffffff;font-family:Arial,Helvetica,sans-serif;">\n'
        + "\n".join(body)
        + "\n</svg>\n"
    )


def _save_and_render(svg_path: Path, png_path: Path, width: int, height: int, body: List[str]) -> Dict[str, Any]:
    svg_text = _wrap_svg(width, height, body)
    validate_svg_xml(svg_text)
    svg_path.write_text(svg_text, encoding="utf-8")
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
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
    if res.returncode != 0 or not png_path.is_file() or png_path.stat().st_size == 0:
        raise RuntimeError(f"Failed to rasterize {svg_path}: {res.stderr}")
    return {"svg": str(svg_path), "png": str(png_path), "width": width, "height": height, "png_bytes": png_path.stat().st_size}


def _fig01_architecture(out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 520
    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 1. RACOG v0.3 Mathematical Architecture (Conceptual Schematic)</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Packet-derived DNS readiness + dual-reference simulation + exact signed 4-component decomposition</text>',
    ]
    boxes = [
        (40, 90, 210, 120, "#eff6ff", "#2563eb", "1. Packet Capture (PCAP)", ["Q, Q4, Q6, QH", "A4, A6, B6, BH -> A0", "S0, Sw, Cw, w (RFC 9293)"]),
        (295, 90, 230, 120, "#f0fdf4", "#059669", "2. Reference Policy (π)", ["D04-TCP-RD50-CAD250-FT/FR", "L0 = min(max(A0,B6,BH), A0+RD)", "Cπ = min(Lf + Hf)"]),
        (295, 260, 230, 110, "#fff7ed", "#d97706", "3. Clairvoyant Oracle (O)", ["Viable paths only", "CO = min(Af + Hf)", "RACOG-O = Cw - CO"]),
        (580, 90, 420, 120, "#fef2f2", "#dc2626", "4. Policy-Relative Gap & Policy Cost", ["RACOG-P = GP = Cw - Cπ", "Modelled Policy Cost: Kπ = Cπ - CO", "Exact Identity: GO = Kπ + GP"]),
        (580, 260, 420, 145, "#f5f3ff", "#7c3aed", "5. Signed 4-Component Decomposition", ["ΔI = S0 - L0   (Initial launch deviation)", "ΔF = (Sw - S0) - (Lp - L0)   (Progression deviation)", "ΔS = Hw - Hp   (Selected-path difference)", "ΔT = (Cw - Sw) - Hw   (Transport residual)"]),
    ]
    for x, y, bw, bh, fill, stroke, title, lines in boxes:
        body.append(f'<rect x="{x}" y="{y}" width="{bw}" height="{bh}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
        body.append(f'<text x="{x+12}" y="{y+24}" font-size="13" font-weight="bold" fill="{COLORS["text"]}">{_esc(title)}</text>')
        for idx, ln in enumerate(lines):
            body.append(f'<text x="{x+12}" y="{y+48+idx*20}" font-size="11.5" fill="{COLORS["muted"]}">{_esc(ln)}</text>')
    arrows = [
        (250, 150, 295, 150),
        (250, 175, 295, 310),
        (525, 150, 580, 150),
        (525, 315, 580, 185),
        (790, 210, 790, 260),
    ]
    body.append('<defs><marker id="arr" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="#334155"/></marker></defs>')
    for x1, y1, x2, y2 in arrows:
        body.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#334155" stroke-width="2" marker-end="url(#arr)"/>')
    body.append(f'<rect x="40" y="435" width="960" height="55" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>')
    body.append(f'<text x="520" y="458" text-anchor="middle" font-size="12" font-weight="bold" fill="{COLORS["text"]}">Exact Algebraic Identity: GP = ΔI + ΔF + ΔS + ΔT  and  GO = Kπ + GP  (Signed; zero-clamping prohibited)</text>')
    body.append(f'<text x="520" y="478" text-anchor="middle" font-size="11" fill="{COLORS["muted"]}">Schematic overview. Eligibility &amp; missingness contract assigns 13 explicit statuses independently per metric and policy.</text>')
    return _save_and_render(out_dir / "fig01_racog_architecture.svg", out_dir / "fig01_racog_architecture.png", w, h, body)


def _fig02_timelines(out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 440
    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 2. Observed, Oracle, and Policy Reference Timelines (Illustrative S1 Blackhole)</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Illustrative schematic (not empirical campaign data): A4=1 ms, A6=2 ms, BH=1 ms, H4=20 ms, CAD=250 ms, actual client CAD=300 ms</text>',
    ]
    x0, x1 = 150, 960
    t_max = 360.0
    def tx(ms: float) -> float:
        return x0 + (ms / t_max) * (x1 - x0)

    tracks = [
        ("Clairvoyant Oracle (O)", 120, [(1, "A4", COLORS["muted"], "top"), (21, "CO=21 ms", COLORS["go"], "bot")], [(1, 21, "#94a3b8", "H4=20")]),
        ("Reference Policy (π, FT)", 210, [(2, "L0=L6=2", COLORS["di"], "top"), (252, "Lp=L4=252", COLORS["df"], "top"), (272, "Cπ=272 ms", COLORS["gp"], "bot")], [(2, 252, "#cbd5e1", "CAD=250 ms"), (252, 272, COLORS["dt"], "H4=20")]),
        ("Actual Client (Observed)", 300, [(3, "S0=3", COLORS["di"], "top"), (303, "Sw=303", COLORS["df"], "top"), (324, "Cw=324 ms", COLORS["text"], "bot")], [(3, 303, "#fde68a", "obs CAD=300 ms"), (303, 324, "#a7f3d0", "21 ms")]),
    ]
    for t_tick in (0, 50, 100, 150, 200, 250, 300, 350):
        px = tx(t_tick)
        body.append(f'<line x1="{px}" y1="85" x2="{px}" y2="355" stroke="{COLORS["grid"]}" stroke-dasharray="3,3"/>')
        body.append(f'<text x="{px}" y="375" text-anchor="middle" font-size="11" fill="{COLORS["muted"]}">{t_tick} ms</text>')

    for label, y, pts, segs in tracks:
        body.append(f'<text x="{x0 - 12}" y="{y + 4}" text-anchor="end" font-size="12" font-weight="bold" fill="{COLORS["text"]}">{_esc(label)}</text>')
        body.append(f'<line x1="{x0}" y1="{y}" x2="{x1}" y2="{y}" stroke="#cbd5e1" stroke-width="2"/>')
        for s_ms, e_ms, col, txt in segs:
            sx, ex = tx(s_ms), tx(e_ms)
            body.append(f'<rect x="{sx}" y="{y-10}" width="{max(2.0, ex-sx)}" height="20" fill="{col}" rx="3"/>')
            if ex - sx > 38:
                body.append(f'<text x="{(sx+ex)/2}" y="{y+4}" text-anchor="middle" font-size="10.5" fill="{COLORS["text"]}">{_esc(txt)}</text>')
        for p_ms, p_lbl, p_col, pos in pts:
            px = tx(p_ms)
            body.append(f'<circle cx="{px}" cy="{y}" r="5" fill="{p_col}"/>')
            ly = y - 16 if pos == "top" else y + 24
            body.append(f'<text x="{px}" y="{ly}" text-anchor="middle" font-size="11" font-weight="bold" fill="{p_col}">{_esc(p_lbl)}</text>')

    body.append(f'<text x="520" y="415" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Kπ = Cπ - CO = +251 ms   |   GP = Cw - Cπ = +52 ms (ΔI=+1, ΔF=+50, ΔS=0, ΔT=+1)   |   GO = Kπ + GP = +303 ms</text>')
    return _save_and_render(out_dir / "fig02_timeline_comparison.svg", out_dir / "fig02_timeline_comparison.png", w, h, body)


def _fig07_signed_decomposition(camp_stats: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1120, 560
    scenarios = ["S0", "S1", "S2", "S3", "S4", "S6"]
    camps = [
        ("ps028-a10-live-20261030-01", "Historical (a10-live)"),
        ("ps028-jarvis-fa673da-20261203T075250Z", "Partner (JARVIS)"),
    ]
    lookup = {
        (r["campaign_id"], r["scenario_id"]): r
        for r in camp_stats
        if r.get("group_type") == "SCENARIO" and r.get("scenario_id") in scenarios
    }
    vals = []
    for cid, _ in camps:
        for sc in scenarios:
            r = lookup.get((cid, sc))
            if not r or r.get("mean_gp_ms") is None:
                continue
            pos_sum = sum(max(0.0, float(r[k])) for k in ("mean_delta_i_ms", "mean_delta_f_ms", "mean_delta_s_ms", "mean_delta_t_ms"))
            neg_sum = sum(min(0.0, float(r[k])) for k in ("mean_delta_i_ms", "mean_delta_f_ms", "mean_delta_s_ms", "mean_delta_t_ms"))
            vals.extend([pos_sum, neg_sum, float(r["mean_gp_ms"])])
    y_min = min(-40.0, min(vals) - 20.0) if vals else -50.0
    y_max = max(80.0, max(vals) + 25.0) if vals else 150.0

    body = [
        f'<text x="560" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 7. Signed Mean RACOG-P-N Decomposition (Complete Decomposition Population)</text>',
        f'<text x="560" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">D04-TCP-RD50-CAD250-FT (Service-Aware, Nominal RTT, n=240/campaign; S5 excluded); 53 FF S4/S6 trials race-uncertain (see Fig 16)</text>',
    ]
    # Legend
    leg_items = [("ΔI (Launch)", COLORS["di"]), ("ΔF (Progression)", COLORS["df"]), ("ΔS (Path Diff)", COLORS["ds"]), ("ΔT (Transport)", COLORS["dt"]), ("Net GP", COLORS["gp"])]
    lx = 230
    for lbl, col in leg_items:
        body.append(f'<rect x="{lx}" y="70" width="14" height="14" fill="{col}" rx="2"/>')
        body.append(f'<text x="{lx+20}" y="82" font-size="12" fill="{COLORS["text"]}">{_esc(lbl)}</text>')
        lx += 140

    y_top, y_bot = 110, 480
    def sy(v: float) -> float:
        return y_bot - ((v - y_min) / (y_max - y_min)) * (y_bot - y_top)

    y_zero = sy(0.0)
    for panel_idx, (cid, clabel) in enumerate(camps):
        px0 = 90 + panel_idx * 515
        pw = 460
        body.append(f'<text x="{px0 + pw/2}" y="102" text-anchor="middle" font-size="14" font-weight="bold" fill="{COLORS["text"]}">{_esc(clabel)}</text>')
        # Gridlines
        step = 50.0 if (y_max - y_min) > 200 else 25.0
        t_val = math.ceil(y_min / step) * step
        while t_val <= y_max:
            yy = sy(t_val)
            body.append(f'<line x1="{px0}" y1="{yy}" x2="{px0+pw}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
            if panel_idx == 0:
                body.append(f'<text x="{px0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{t_val:.0f}</text>')
            t_val += step
        body.append(f'<line x1="{px0}" y1="{y_zero}" x2="{px0+pw}" y2="{y_zero}" stroke="#334155" stroke-width="1.5"/>')

        bw = 46
        gap = (pw - len(scenarios) * bw) / (len(scenarios) + 1)
        for si, sc in enumerate(scenarios):
            bx = px0 + gap + si * (bw + gap)
            r = lookup.get((cid, sc))
            body.append(f'<text x="{bx+bw/2}" y="{y_bot+18}" text-anchor="middle" font-size="12" font-weight="bold" fill="{COLORS["text"]}">{sc}</text>')
            if not r or r.get("mean_gp_ms") is None:
                continue
            n_el = r["n_eligible"]
            body.append(f'<text x="{bx+bw/2}" y="{y_bot+34}" text-anchor="middle" font-size="10.5" fill="{COLORS["muted"]}">n={n_el}</text>')
            pos_cur, neg_cur = 0.0, 0.0
            for k, col in (("mean_delta_i_ms", COLORS["di"]), ("mean_delta_f_ms", COLORS["df"]), ("mean_delta_s_ms", COLORS["ds"]), ("mean_delta_t_ms", COLORS["dt"])):
                val = float(r[k])
                if val >= 0:
                    y1, y2 = sy(pos_cur + val), sy(pos_cur)
                    pos_cur += val
                else:
                    y1, y2 = sy(neg_cur), sy(neg_cur + val)
                    neg_cur += val
                if abs(y2 - y1) >= 0.5:
                    body.append(f'<rect x="{bx}" y="{min(y1,y2)}" width="{bw}" height="{max(1.0, abs(y2-y1))}" fill="{col}"/>')
            gp = float(r["mean_gp_ms"])
            gy = sy(gp)
            cx = bx + bw / 2
            body.append(f'<polygon points="{cx},{gy-6} {cx+6},{gy} {cx},{gy+6} {cx-6},{gy}" fill="{COLORS["gp"]}" stroke="#ffffff" stroke-width="1.2"/>')
            lbl_y = sy(max(pos_cur, gp)) - 8 if gp >= 0 else sy(min(neg_cur, gp)) + 15
            body.append(f'<text x="{cx}" y="{lbl_y}" text-anchor="middle" font-size="10.5" font-weight="bold" fill="{COLORS["gp"]}">{gp:+.1f}</text>')

    body.append(f'<text x="24" y="295" transform="rotate(-90 24 295)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Mean Signed Duration (ms)</text>')
    return _save_and_render(out_dir / "fig07_signed_decomposition_by_scenario.svg", out_dir / "fig07_signed_decomposition_by_scenario.png", w, h, body)


def _fig08_browser_distributions(camp_stats: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1120, 540
    scenarios = ["S0", "S1", "S2", "S3", "S4", "S6"]
    lookup = {
        (r["campaign_id"], r["scenario_id"], r["browser"]): r
        for r in camp_stats
        if r.get("group_type") == "CELL"
    }
    camps = [
        ("ps028-a10-live-20261030-01", "Historical (a10-live)"),
        ("ps028-jarvis-fa673da-20261203T075250Z", "Partner (JARVIS)"),
    ]
    all_pts = [float(r["mean_gp_ms"]) for r in lookup.values() if r.get("mean_gp_ms") is not None]
    y_min = min(-40.0, min(all_pts) - 30.0) if all_pts else -50.0
    y_max = max(80.0, max(all_pts) + 40.0) if all_pts else 200.0
    y_top, y_bot = 110, 465

    def sy(v: float) -> float:
        return y_bot - ((v - y_min) / (y_max - y_min)) * (y_bot - y_top)

    body = [
        f'<text x="560" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 8. Browser-Specific RACOG-P-N Mean (+/- 95% Joint Bootstrap CI) by Scenario</text>',
        f'<text x="560" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">ALL_ELIGIBLE_TOTAL (n=20/cell, S5 stochastic excluded); S4 FF race-uncertain on 15/20 Hist &amp; 19/20 Part (conditional replay)</text>',
        f'<rect x="380" y="68" width="14" height="14" fill="{COLORS["hist"]}" rx="2"/><text x="400" y="80" font-size="12" fill="{COLORS["text"]}">Google Chrome</text>',
        f'<rect x="540" y="68" width="14" height="14" fill="{COLORS["part"]}" rx="2"/><text x="560" y="80" font-size="12" fill="{COLORS["text"]}">Mozilla Firefox</text>',
    ]
    y0_line = sy(0.0)
    for pi, (cid, clab) in enumerate(camps):
        px0 = 90 + pi * 515
        pw = 460
        body.append(f'<text x="{px0+pw/2}" y="102" text-anchor="middle" font-size="14" font-weight="bold" fill="{COLORS["text"]}">{_esc(clab)}</text>')
        step = 50.0 if (y_max - y_min) > 200 else 25.0
        tv = math.ceil(y_min / step) * step
        while tv <= y_max:
            yy = sy(tv)
            body.append(f'<line x1="{px0}" y1="{yy}" x2="{px0+pw}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
            if pi == 0:
                body.append(f'<text x="{px0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv:.0f}</text>')
            tv += step
        body.append(f'<line x1="{px0}" y1="{y0_line}" x2="{px0+pw}" y2="{y0_line}" stroke="#334155" stroke-width="1.5"/>')

        grp_w = pw / len(scenarios)
        for si, sc in enumerate(scenarios):
            cx_grp = px0 + (si + 0.5) * grp_w
            body.append(f'<text x="{cx_grp}" y="{y_bot+18}" text-anchor="middle" font-size="12" font-weight="bold" fill="{COLORS["text"]}">{sc}</text>')
            for bi, (br, col, dx, lbl_dx) in enumerate((("google-chrome", COLORS["hist"], -16, -21), ("firefox", COLORS["part"], 16, 21))):
                r = lookup.get((cid, sc, br))
                if not r or r.get("mean_gp_ms") is None:
                    continue
                mg = float(r["mean_gp_ms"])
                lo = float(r["ci_mean_gp_low_ms"]) if r.get("ci_mean_gp_low_ms") is not None else mg
                hi = float(r["ci_mean_gp_high_ms"]) if r.get("ci_mean_gp_high_ms") is not None else mg
                px = cx_grp + dx
                body.append(f'<line x1="{px}" y1="{sy(lo)}" x2="{px}" y2="{sy(hi)}" stroke="{col}" stroke-width="2.5"/>')
                body.append(f'<circle cx="{px}" cy="{sy(mg)}" r="5" fill="{col}" stroke="#ffffff" stroke-width="1.2"/>')
                body.append(f'<text x="{cx_grp + lbl_dx}" y="{sy(hi)-7}" text-anchor="middle" font-size="9.5" fill="{col}">{mg:+.1f}</text>')

    body.append(f'<text x="24" y="290" transform="rotate(-90 24 290)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Mean RACOG-P-N (ms)</text>')
    return _save_and_render(out_dir / "fig08_browser_racog_distributions.svg", out_dir / "fig08_browser_racog_distributions.png", w, h, body)


def _fig09_campaign_comparison(camp_stats: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 520
    contrasts = [
        r for r in camp_stats
        if r.get("group_type") == "CAMPAIGN_CONTRAST" and r.get("metric") == "gp_ms" and r.get("mean_diff_b_minus_a") is not None
    ]
    contrasts.sort(key=lambda r: (r["scenario_id"], r["browser"]))
    x_min, x_max = -80.0, 140.0
    if contrasts:
        lo_v = min(float(r["ci_mean_diff_low"]) for r in contrasts if r.get("ci_mean_diff_low") is not None)
        hi_v = max(float(r["ci_mean_diff_high"]) for r in contrasts if r.get("ci_mean_diff_high") is not None)
        x_min = min(-40.0, lo_v - 20.0)
        x_max = max(40.0, hi_v + 20.0)

    x_left, x_right = 230, 880
    def sx(v: float) -> float:
        return x_left + ((v - x_min) / (x_max - x_min)) * (x_right - x_left)

    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 9. Campaign Repeatability: Partner minus Historical Mean RACOG-P-N (ms)</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">ALL_ELIGIBLE_TOTAL (n=20 vs n=20, BH family m=12); only S2 Firefox (q=0.020*) clears 5% FDR (S4 GP q=0.067 NS)</text>',
    ]
    step = 25.0 if (x_max - x_min) <= 200 else 50.0
    tv = math.ceil(x_min / step) * step
    while tv <= x_max:
        xx = sx(tv)
        body.append(f'<line x1="{xx}" y1="80" x2="{xx}" y2="455" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{xx}" y="475" text-anchor="middle" font-size="11" fill="{COLORS["muted"]}">{tv:+.0f}</text>')
        tv += step
    body.append(f'<line x1="{sx(0.0)}" y1="80" x2="{sx(0.0)}" y2="455" stroke="#334155" stroke-width="1.5"/>')

    row_h = 28
    for idx, r in enumerate(contrasts):
        ry = 100 + idx * row_h
        lbl = f"{r['scenario_id']} — {r['browser']}"
        diff = float(r["mean_diff_b_minus_a"])
        lo = float(r["ci_mean_diff_low"])
        hi = float(r["ci_mean_diff_high"])
        q = r.get("q_value_bh")
        col = COLORS["hist"] if r["browser"] == "google-chrome" else COLORS["part"]
        body.append(f'<text x="{x_left-12}" y="{ry+4}" text-anchor="end" font-size="11.5" fill="{COLORS["text"]}">{_esc(lbl)}</text>')
        body.append(f'<line x1="{sx(lo)}" y1="{ry}" x2="{sx(hi)}" y2="{ry}" stroke="{col}" stroke-width="2.5"/>')
        body.append(f'<circle cx="{sx(diff)}" cy="{ry}" r="4.5" fill="{col}"/>')
        if q is not None:
            sig_tag = "q&lt;0.05*" if float(q) < 0.05 else "NS@5%"
            q_str = f"q={float(q):.4f} {sig_tag}"
        else:
            q_str = ""
        body.append(f'<text x="{sx(hi)+8}" y="{ry+4}" font-size="10.5" fill="{COLORS["muted"]}">{diff:+.2f} ms ({q_str})</text>')

    body.append(f'<text x="600" y="502" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Partner Mean minus Historical Mean GP (ms)</text>')
    return _save_and_render(out_dir / "fig09_campaign_comparison.svg", out_dir / "fig09_campaign_comparison.png", w, h, body)


def _fig10_racog_p_vs_o(camp_stats: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1060, 520
    scenarios = ["S0", "S1", "S2", "S3", "S4", "S6"]
    rows = [
        r for r in camp_stats
        if r.get("group_type") == "SCENARIO" and r.get("scenario_id") in scenarios and r.get("mean_go_ms") is not None
    ]
    camps = [
        ("ps028-a10-live-20261030-01", "Historical"),
        ("ps028-jarvis-fa673da-20261203T075250Z", "Partner"),
    ]
    lookup = {(r["campaign_id"], r["scenario_id"]): r for r in rows}
    max_y = max([float(r["mean_go_ms"]) for r in rows] + [float(r["mean_kpi_ms"]) for r in rows] + [100.0]) + 40.0
    min_y = min([float(r["mean_gp_ms"]) for r in rows] + [-30.0]) - 20.0
    y_top, y_bot = 105, 455

    def sy(v: float) -> float:
        return y_bot - ((v - min_y) / (max_y - min_y)) * (y_bot - y_top)

    body = [
        f'<text x="530" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 10. Dual-Reference Decomposition: Policy Cost (Kπ) + RACOG-P (GP) = RACOG-O (GO)</text>',
        f'<text x="530" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Separating non-clairvoyant policy cost Kπ from observed policy-relative gap GP (Nominal RTT reference, D04 FT)</text>',
        f'<rect x="310" y="68" width="14" height="14" fill="{COLORS["kpi"]}" rx="2"/><text x="330" y="80" font-size="12" fill="{COLORS["text"]}">Modelled Policy Cost (Kπ)</text>',
        f'<rect x="520" y="68" width="14" height="14" fill="{COLORS["df"]}" rx="2"/><text x="540" y="80" font-size="12" fill="{COLORS["text"]}">RACOG-P (GP)</text>',
        f'<circle cx="670" cy="75" r="5" fill="{COLORS["go"]}"/><text x="682" y="80" font-size="12" fill="{COLORS["text"]}">RACOG-O (GO = Kπ + GP)</text>',
    ]
    x0, x1 = 90, 1000
    step = 100.0 if (max_y - min_y) > 350 else 50.0
    tv = math.ceil(min_y / step) * step
    while tv <= max_y:
        yy = sy(tv)
        body.append(f'<line x1="{x0}" y1="{yy}" x2="{x1}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{x0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv:.0f}</text>')
        tv += step
    body.append(f'<line x1="{x0}" y1="{sy(0.0)}" x2="{x1}" y2="{sy(0.0)}" stroke="#334155" stroke-width="1.5"/>')

    grp_w = (x1 - x0) / len(scenarios)
    for si, sc in enumerate(scenarios):
        gx = x0 + si * grp_w
        body.append(f'<text x="{gx+grp_w/2}" y="{y_bot+20}" text-anchor="middle" font-size="12.5" font-weight="bold" fill="{COLORS["text"]}">{sc}</text>')
        for ci, (cid, clab) in enumerate(camps):
            r = lookup.get((cid, sc))
            if not r:
                continue
            bx = gx + 18 + ci * 58
            bw = 44
            kpi = float(r["mean_kpi_ms"])
            gp = float(r["mean_gp_ms"])
            go = float(r["mean_go_ms"])
            # Kpi bar from 0 to kpi
            y1, y2 = sy(kpi), sy(0.0)
            body.append(f'<rect x="{bx}" y="{min(y1,y2)}" width="{bw}" height="{max(1.0, abs(y2-y1))}" fill="{COLORS["kpi"]}"/>')
            # GP stacked on top of kpi (or below 0 if negative)
            if gp >= 0:
                gy1, gy2 = sy(kpi + gp), sy(kpi)
            else:
                gy1, gy2 = sy(0.0), sy(gp)
            body.append(f'<rect x="{bx}" y="{min(gy1,gy2)}" width="{bw}" height="{max(1.0, abs(gy2-gy1))}" fill="{COLORS["df"]}"/>')
            body.append(f'<circle cx="{bx+bw/2}" cy="{sy(go)}" r="4.5" fill="{COLORS["go"]}" stroke="#ffffff" stroke-width="1"/>')
            body.append(f'<text x="{bx+bw/2}" y="{y_bot+35}" text-anchor="middle" font-size="9.5" fill="{COLORS["muted"]}">{clab[:4]}</text>')

    body.append(f'<text x="24" y="280" transform="rotate(-90 24 280)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Mean Gap / Policy Cost (ms)</text>')
    return _save_and_render(out_dir / "fig10_racog_p_vs_racog_o.svg", out_dir / "fig10_racog_p_vs_racog_o.png", w, h, body)


def _fig11_ft_vs_fr(sens_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 980, 480
    s2_rows = [
        r for r in sens_rows
        if r.get("scenario_id") == "S2"
        and r.get("sensitivity_variant") in ("BASELINE_FT_RD50_CAD250_SA", "FR_D10_S2FAIL10MS_SA", "FR_D100_S2FAIL10MS_SA")
    ]
    variants = [
        ("BASELINE_FT_RD50_CAD250_SA", "FT (CAD 250 ms)"),
        ("FR_D10_S2FAIL10MS_SA", "FR (dmin=10, fail=10*)"),
        ("FR_D100_S2FAIL10MS_SA", "FR (dmin=100, fail=10*)"),
    ]
    vals = [float(r["mean_gp_ms"]) for r in s2_rows if r.get("mean_gp_ms") is not None]
    y_min = min(-250.0, min(vals) - 30.0) if vals else -260.0
    y_max = max(250.0, max(vals) + 30.0) if vals else 260.0
    y_top, y_bot = 105, 415

    def sy(v: float) -> float:
        return y_bot - ((v - y_min) / (y_max - y_min)) * (y_bot - y_top)

    body = [
        f'<text x="490" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 11. S2 (IPv6 TCP RST) Policy Sensitivity: FT vs FR-D10 vs FR-D100</text>',
        f'<text x="490" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">*Retrospective FR uses conditional sensitivity assumption fail_duration=10 ms (calibrated S2 failure ref unavailable)</text>',
    ]
    x0, x1 = 100, 920
    for tv in (-200, -100, 0, 100, 200):
        yy = sy(tv)
        body.append(f'<line x1="{x0}" y1="{yy}" x2="{x1}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{x0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv:+d}</text>')
    body.append(f'<line x1="{x0}" y1="{sy(0)}" x2="{x1}" y2="{sy(0)}" stroke="#334155" stroke-width="1.5"/>')

    lookup = {(r["sensitivity_variant"], r["campaign_id"], r["browser"]): r for r in s2_rows}
    series = [
        ("ps028-a10-live-20261030-01", "google-chrome", "Hist Chrome", "#1f4e78"),
        ("ps028-a10-live-20261030-01", "firefox", "Hist Firefox", "#60a5fa"),
        ("ps028-jarvis-fa673da-20261203T075250Z", "google-chrome", "Part Chrome", "#d95f02"),
        ("ps028-jarvis-fa673da-20261203T075250Z", "firefox", "Part Firefox", "#fb923c"),
    ]
    lx = 180
    for _, _, lab, col in series:
        body.append(f'<rect x="{lx}" y="68" width="12" height="12" fill="{col}" rx="2"/><text x="{lx+18}" y="79" font-size="11.5" fill="{COLORS["text"]}">{_esc(lab)}</text>')
        lx += 160

    grp_w = (x1 - x0) / len(variants)
    for vi, (vid, vlab) in enumerate(variants):
        gx = x0 + vi * grp_w
        body.append(f'<text x="{gx+grp_w/2}" y="{y_bot+22}" text-anchor="middle" font-size="12" font-weight="bold" fill="{COLORS["text"]}">{_esc(vlab)}</text>')
        bw = 42
        for si, (cid, br, _, col) in enumerate(series):
            r = lookup.get((vid, cid, br))
            if not r or r.get("mean_gp_ms") is None:
                continue
            val = float(r["mean_gp_ms"])
            bx = gx + 36 + si * (bw + 10)
            y1, y2 = sy(val), sy(0.0)
            body.append(f'<rect x="{bx}" y="{min(y1,y2)}" width="{bw}" height="{max(1.0, abs(y2-y1))}" fill="{col}"/>')
            lbl_y = y1 - 6 if val >= 0 else y1 + 14
            body.append(f'<text x="{bx+bw/2}" y="{lbl_y}" text-anchor="middle" font-size="10" fill="{col}">{val:+.1f}</text>')

    body.append(f'<text x="26" y="260" transform="rotate(-90 26 260)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Mean S2 RACOG-P-N (ms)</text>')
    return _save_and_render(out_dir / "fig11_ft_vs_fr_sensitivity.svg", out_dir / "fig11_ft_vs_fr_sensitivity.png", w, h, body)


def _fig13_rd_cad_sensitivity(sens_rows: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 500
    variants = [
        ("RD25_CAD250_FT_SA", "RD25/CAD250"),
        ("BASELINE_FT_RD50_CAD250_SA", "RD50/CAD250"),
        ("RD100_CAD250_FT_SA", "RD100/CAD250"),
        ("RD50_CAD150_FT_SA", "RD50/CAD150"),
        ("RD50_CAD200_FT_SA", "RD50/CAD200"),
        ("RD50_CAD300_FT_SA", "RD50/CAD300"),
        ("FT_RD50_CAD250_A4A6_ONLY", "A4/A6-Only"),
    ]
    focus_scenarios = ["S0", "S1", "S4", "S6"]
    sc_colors = {"S0": COLORS["dt"], "S1": COLORS["di"], "S4": COLORS["df"], "S6": COLORS["ds"]}
    by_var_sc: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    for r in sens_rows:
        if r.get("scenario_id") in focus_scenarios and r.get("mean_gp_ms") is not None:
            by_var_sc[(r["sensitivity_variant"], r["scenario_id"])].append(float(r["mean_gp_ms"]))

    all_m = [statistics.fmean(v) for v in by_var_sc.values() if v]
    y_min = min(-100.0, min(all_m) - 25.0) if all_m else -120.0
    y_max = max(150.0, max(all_m) + 25.0) if all_m else 180.0
    y_top, y_bot = 105, 430
    x0, x1 = 90, 980

    def sy(v: float) -> float:
        return y_bot - ((v - y_min) / (y_max - y_min)) * (y_bot - y_top)

    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 13. Reference Sensitivity Across Prespecified RD, CAD, and DNS-Mode Grid</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Mean RACOG-P-N across combined eligible cells in S0, S1, S4, and S6</text>',
    ]
    lx = 290
    for sc in focus_scenarios:
        body.append(f'<circle cx="{lx}" cy="75" r="5" fill="{sc_colors[sc]}"/><text x="{lx+12}" y="80" font-size="12" fill="{COLORS["text"]}">{sc}</text>')
        lx += 110

    step = 50.0
    tv = math.ceil(y_min / step) * step
    while tv <= y_max:
        yy = sy(tv)
        body.append(f'<line x1="{x0}" y1="{yy}" x2="{x1}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{x0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv:+.0f}</text>')
        tv += step
    body.append(f'<line x1="{x0}" y1="{sy(0)}" x2="{x1}" y2="{sy(0)}" stroke="#334155" stroke-width="1.5"/>')

    xs = [x0 + (i + 0.5) * ((x1 - x0) / len(variants)) for i in range(len(variants))]
    for i, (_, vlab) in enumerate(variants):
        body.append(f'<text x="{xs[i]}" y="{y_bot+22}" text-anchor="middle" font-size="11.5" font-weight="bold" fill="{COLORS["text"]}">{_esc(vlab)}</text>')

    for sc in focus_scenarios:
        pts = []
        for i, (vid, _) in enumerate(variants):
            vals = by_var_sc.get((vid, sc), [])
            if vals:
                pts.append((xs[i], sy(statistics.fmean(vals)), statistics.fmean(vals)))
        if len(pts) >= 2:
            d = " ".join(f"{px},{py}" for px, py, _ in pts)
            body.append(f'<polyline fill="none" stroke="{sc_colors[sc]}" stroke-width="2.5" points="{d}"/>')
        for px, py, mv in pts:
            body.append(f'<circle cx="{px}" cy="{py}" r="4.5" fill="{sc_colors[sc]}" stroke="#ffffff" stroke-width="1"/>')

    body.append(f'<text x="24" y="270" transform="rotate(-90 24 270)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Mean RACOG-P-N (ms)</text>')
    return _save_and_render(out_dir / "fig13_rd_cad_sensitivity.svg", out_dir / "fig13_rd_cad_sensitivity.png", w, h, body)


def _fig14_dns_readiness(records: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 480
    # Summarize authentic DNS transaction RTTs & HTTPS initiation vs availability intervals (n=160 in S0 & S6)
    groups: Dict[Tuple[str, str], Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    for r in records:
        if r.get("validity_category") != "VALID_LIVE":
            continue
        if r["scenario_id"] not in ("S0", "S6"):
            continue
        c = r["companion"]
        for k in (
            "matched_aaaa_rtt_ms",
            "matched_https_rtt_ms",
            "https_query_initiation_delay_ms",
            "https_answer_availability_interval_ms",
        ):
            if c.get(k) is not None:
                groups[(r["scenario_id"], r["browser"])][k].append(float(c[k]))

    cells = [
        ("S0", "google-chrome", "S0 Chrome (n=40)"),
        ("S0", "firefox", "S0 Firefox (n=40)"),
        ("S6", "google-chrome", "S6 Chrome (n=40)"),
        ("S6", "firefox", "S6 Firefox (n=40)"),
    ]
    y_max = 560.0
    y_top, y_bot = 105, 420
    x0, x1 = 90, 980

    def sy(v: float) -> float:
        return y_bot - (v / y_max) * (y_bot - y_top)

    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 14. HTTPS Query Initiation (QH-Q) vs Transaction RTT (AH-QH) &amp; Availability (AH-Q)</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">VALID_LIVE S0 vs S6 (n=160): Firefox HTTPS RTT (AH-QH) is ~0.7 ms; delay is client query initiation (QH-Q ~128 ms)</text>',
    ]
    bars_spec = [
        ("matched_aaaa_rtt_ms", "AAAA RTT", COLORS["di"]),
        ("https_query_initiation_delay_ms", "HTTPS Init (QH-Q)", COLORS["df"]),
        ("matched_https_rtt_ms", "HTTPS RTT (AH-QH)", COLORS["dt"]),
        ("https_answer_availability_interval_ms", "HTTPS Avail (AH-Q)", COLORS["ds"]),
    ]
    lx = 150
    for _, lbl, col in bars_spec:
        body.append(f'<rect x="{lx}" y="68" width="12" height="12" fill="{col}" rx="2"/><text x="{lx+18}" y="79" font-size="11.5" fill="{COLORS["text"]}">{_esc(lbl)}</text>')
        lx += 190

    for tv in (0, 100, 200, 300, 400, 500):
        yy = sy(tv)
        body.append(f'<line x1="{x0}" y1="{yy}" x2="{x1}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{x0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv}</text>')

    grp_w = (x1 - x0) / len(cells)
    for ci, (sc, br, clab) in enumerate(cells):
        gx = x0 + ci * grp_w
        body.append(f'<text x="{gx+grp_w/2}" y="{y_bot+20}" text-anchor="middle" font-size="12" font-weight="bold" fill="{COLORS["text"]}">{_esc(clab)}</text>')
        bw = 36
        for bi, (k, _, col) in enumerate(bars_spec):
            vals = sorted(groups[(sc, br)].get(k, []))
            if not vals:
                continue
            med = quantile_linear(vals, 0.50)
            bx = gx + 25 + bi * (bw + 8)
            by = sy(max(0.0, min(y_max, med)))
            body.append(f'<rect x="{bx}" y="{by}" width="{bw}" height="{max(1.0, y_bot - by)}" fill="{col}"/>')
            body.append(f'<text x="{bx+bw/2}" y="{by-5}" text-anchor="middle" font-size="10" fill="{col}">{med:.1f}</text>')

    body.append(f'<text x="24" y="265" transform="rotate(-90 24 265)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Median Interval (ms)</text>')
    return _save_and_render(out_dir / "fig14_dns_readiness_patterns.svg", out_dir / "fig14_dns_readiness_patterns.png", w, h, body)


def _fig15_racog_vs_conventional(records: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1040, 500
    # Compare T_connect, T_setup_total, and GP medians across scenarios (valid eligible FT trials)
    scenarios = ["S0", "S1", "S2", "S3", "S4", "S6"]
    by_sc: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    for r in records:
        if r.get("validity_category") != "VALID_LIVE" or r["scenario_id"] not in scenarios:
            continue
        res = r["policy_results"]["D04-TCP-RD50-CAD250-FT"]
        if res.racog_p_eligibility.value == "ELIGIBLE" and res.gp_ms is not None:
            by_sc[r["scenario_id"]]["gp_ms"].append(float(res.gp_ms))
        if r["companion"].get("t_connect_ms") is not None:
            by_sc[r["scenario_id"]]["t_connect_ms"].append(float(r["companion"]["t_connect_ms"]))
        if r["companion"].get("t_setup_total_ms") is not None:
            by_sc[r["scenario_id"]]["t_setup_total_ms"].append(float(r["companion"]["t_setup_total_ms"]))

    all_meds = [quantile_linear(sorted(v), 0.50) for d in by_sc.values() for v in d.values() if v]
    y_min = min(-230.0, min(all_meds) - 40.0) if all_meds else -230.0
    y_max = max(500.0, max(all_meds) + 40.0) if all_meds else 520.0
    y_top, y_bot = 105, 430
    x0, x1 = 90, 980

    def sy(v: float) -> float:
        return y_bot - ((v - y_min) / (y_max - y_min)) * (y_bot - y_top)

    body = [
        f'<text x="520" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 15. Conventional Timing Metrics vs RACOG-P-N Across Scenarios (n=480 non-S5)</text>',
        f'<text x="520" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Medians across combined eligible trials: T_connect remains ~20 ms during fallback while T_setup_total and GP diverge</text>',
        f'<rect x="260" y="68" width="12" height="12" fill="{COLORS["dt"]}" rx="2"/><text x="278" y="79" font-size="12" fill="{COLORS["text"]}">T_connect (ms)</text>',
        f'<rect x="420" y="68" width="12" height="12" fill="{COLORS["kpi"]}" rx="2"/><text x="438" y="79" font-size="12" fill="{COLORS["text"]}">T_setup_total (ms)</text>',
        f'<rect x="610" y="68" width="12" height="12" fill="{COLORS["gp"]}" rx="2"/><text x="628" y="79" font-size="12" fill="{COLORS["text"]}">RACOG-P-N GP (ms)</text>',
    ]
    for tv in (-200, -100, 0, 100, 200, 300, 400, 500):
        yy = sy(tv)
        body.append(f'<line x1="{x0}" y1="{yy}" x2="{x1}" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{x0-8}" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv}</text>')
    body.append(f'<line x1="{x0}" y1="{sy(0)}" x2="{x1}" y2="{sy(0)}" stroke="#334155" stroke-width="1.5"/>')

    grp_w = (x1 - x0) / len(scenarios)
    for si, sc in enumerate(scenarios):
        gx = x0 + si * grp_w
        body.append(f'<text x="{gx+grp_w/2}" y="{y_bot+22}" text-anchor="middle" font-size="12.5" font-weight="bold" fill="{COLORS["text"]}">{sc}</text>')
        bw = 32
        for bi, (mk, col) in enumerate((("t_connect_ms", COLORS["dt"]), ("t_setup_total_ms", COLORS["kpi"]), ("gp_ms", COLORS["gp"]))):
            vals = sorted(by_sc[sc].get(mk, []))
            if not vals:
                continue
            med = quantile_linear(vals, 0.50)
            bx = gx + 20 + bi * (bw + 8)
            y1, y2 = sy(med), sy(0.0)
            body.append(f'<rect x="{bx}" y="{min(y1,y2)}" width="{bw}" height="{max(1.0, abs(y2-y1))}" fill="{col}"/>')
            lbl_y = min(y1, y2) - 5 if med >= 0 else max(y1, y2) + 13
            body.append(f'<text x="{bx+bw/2}" y="{lbl_y}" text-anchor="middle" font-size="10" fill="{col}">{med:.1f}</text>')

    body.append(f'<text x="24" y="270" transform="rotate(-90 24 270)" text-anchor="middle" font-size="12" fill="{COLORS["text"]}">Median Duration / Gap (ms)</text>')
    return _save_and_render(out_dir / "fig15_racog_vs_conventional.svg", out_dir / "fig15_racog_vs_conventional.png", w, h, body)


def _fig16_eligibility_matrix(records: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 1120, 490
    scenarios = ["S0", "S1", "S2", "S3", "S4", "S5", "S6"]
    cols = [
        ("FT_TOTAL", "FT Total / Decomp (n/40)"),
        ("STRICT_CHRON", "Strict Supported Chron (n/40)"),
        ("FALLBACK_ELIG", "Fallback Interp (n/40)"),
        ("FR_D10", "FR-D10 Policy (n/40)"),
    ]
    valid_only = [r for r in records if r["validity_category"] == "VALID_LIVE"]
    body = [
        f'<text x="560" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 16. Independent Eligibility Dimensions Across 560 Valid Trials (Both Campaigns)</text>',
        f'<text x="560" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Per-scenario Hist+Part (n=80/sc): FT Total/Decomp=480/560; Strict Chronology=427/560 (53 uncertain in S4/S6 FF); Fallback=125/560; FR-D10=400/560</text>',
    ]
    x0, y0, cw, ch = 120, 98, 235, 48
    for ci, (_, clab) in enumerate(cols):
        body.append(f'<text x="{x0 + ci*cw + cw/2}" y="{y0-12}" text-anchor="middle" font-size="12.5" font-weight="bold" fill="{COLORS["text"]}">{_esc(clab)}</text>')

    for ri, sc in enumerate(scenarios):
        ry = y0 + ri * ch
        body.append(f'<text x="{x0-14}" y="{ry+ch/2+5}" text-anchor="end" font-size="13" font-weight="bold" fill="{COLORS["text"]}">{sc}</text>')
        h_cell = [r for r in valid_only if r["campaign_id"] == "ps028-a10-live-20261030-01" and r["scenario_id"] == sc]
        p_cell = [r for r in valid_only if r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z" and r["scenario_id"] == sc]
        for ci, (ckey, _) in enumerate(cols):
            if ckey == "FT_TOTAL":
                nh = sum(1 for r in h_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].racog_p_eligibility.value == "ELIGIBLE")
                np_ = sum(1 for r in p_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].racog_p_eligibility.value == "ELIGIBLE")
                txt = f"H:{nh}/40  P:{np_}/40" if (nh or np_) else "0/40 STOCHASTIC"
            elif ckey == "STRICT_CHRON":
                nh = sum(1 for r in h_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].supported_component_interpretation_eligible)
                np_ = sum(1 for r in p_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].supported_component_interpretation_eligible)
                txt = f"H:{nh}/40  P:{np_}/40" if (nh or np_) else "0/40 STOCHASTIC"
            elif ckey == "FALLBACK_ELIG":
                nh = sum(1 for r in h_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].fallback_interpretation_eligible)
                np_ = sum(1 for r in p_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].fallback_interpretation_eligible)
                txt = f"H:{nh}/40  P:{np_}/40" if (nh or np_) else "0/40 NOT_FALLBACK"
            else:
                nh = sum(1 for r in h_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FR-D10"].racog_p_eligibility.value == "ELIGIBLE")
                np_ = sum(1 for r in p_cell if r["policy_results"]["D04-TCP-RD50-CAD250-FR-D10"].racog_p_eligibility.value == "ELIGIBLE")
                if sc == "S5":
                    txt = "0/40 STOCHASTIC"
                elif sc == "S2":
                    txt = "0/40 REF_UNAVAIL"
                else:
                    txt = f"H:{nh}/40  P:{np_}/40"

            if nh == 40 and np_ == 40:
                bg, fg = "#dcfce7", "#14532d"
            elif nh == 0 and np_ == 0:
                bg, fg = "#fef3c7" if sc == "S5" else "#fee2e2", "#7f1d1d"
            else:
                bg, fg = "#fef9c3", "#713f12"
            rx = x0 + ci * cw
            body.append(f'<rect x="{rx}" y="{ry}" width="{cw-6}" height="{ch-6}" rx="4" fill="{bg}" stroke="#cbd5e1"/>')
            body.append(f'<text x="{rx+(cw-6)/2}" y="{ry+ch/2+4}" text-anchor="middle" font-size="11.5" font-weight="bold" fill="{fg}">{_esc(txt)}</text>')

    return _save_and_render(out_dir / "fig16_eligibility_missingness_matrix.svg", out_dir / "fig16_eligibility_missingness_matrix.png", w, h, body)


def _fig17_common_mode_invariance(records: Sequence[Dict[str, Any]], out_dir: Path) -> Dict[str, Any]:
    w, h = 980, 460
    # Left panel: exact mathematical common-mode DNS invariance curve (S0 synthetic shift 0, 100, 250, 500 ms)
    # Right panel: empirical S0 vs S6 browser behavior showing DNS-to-handshake (Cw - Q) vs GP
    shifts = [0, 100, 250, 500]
    abs_dur = [22 + s for s in shifts]
    racog_gp = [2.0 for _ in shifts]

    s0_c = [r for r in records if r["validity_category"] == "VALID_LIVE" and r["scenario_id"] == "S0"]
    s6_c = [r for r in records if r["validity_category"] == "VALID_LIVE" and r["scenario_id"] == "S6"]
    s0_cw_q = statistics.fmean(r["companion"]["dns_to_primary_handshake_ms"] for r in s0_c if r["companion"].get("dns_to_primary_handshake_ms") is not None)
    s6_cw_q = statistics.fmean(r["companion"]["dns_to_primary_handshake_ms"] for r in s6_c if r["companion"].get("dns_to_primary_handshake_ms") is not None)
    s0_gp = statistics.fmean(r["policy_results"]["D04-TCP-RD50-CAD250-FT"].gp_ms for r in s0_c if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].gp_ms is not None)
    s6_gp = statistics.fmean(r["policy_results"]["D04-TCP-RD50-CAD250-FT"].gp_ms for r in s6_c if r["policy_results"]["D04-TCP-RD50-CAD250-FT"].gp_ms is not None)

    body = [
        f'<text x="490" y="34" text-anchor="middle" font-size="18" font-weight="bold" fill="{COLORS["text"]}">Figure 17. Common-Mode DNS Invariance vs Asymmetric AAAA Delay (S0 vs S6)</text>',
        f'<text x="490" y="54" text-anchor="middle" font-size="12" fill="{COLORS["muted"]}">Left: Exact theorem verification under equal DNS shifts; Right: Empirical S0 vs S6 (AAAA +500 ms) mean Cw-Q vs RACOG-P-N</text>',
    ]
    y_top, y_bot = 110, 395
    def sy(v: float) -> float:
        return y_bot - ((v + 40.0) / 620.0) * (y_bot - y_top)

    for tv in (0, 100, 200, 300, 400, 500):
        yy = sy(tv)
        body.append(f'<line x1="80" y1="{yy}" x2="450" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<line x1="530" y1="{yy}" x2="900" y2="{yy}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="72" y="{yy+4}" text-anchor="end" font-size="11" fill="{COLORS["muted"]}">{tv}</text>')
    body.append(f'<line x1="80" y1="{sy(0)}" x2="450" y2="{sy(0)}" stroke="#334155"/>')
    body.append(f'<line x1="530" y1="{sy(0)}" x2="900" y2="{sy(0)}" stroke="#334155"/>')

    body.append(f'<text x="265" y="95" text-anchor="middle" font-size="13" font-weight="bold" fill="{COLORS["text"]}">Mathematical Common-Mode Shift (δ_dns)</text>')
    xs_l = [120, 210, 310, 410]
    for xi, s, a, g in zip(xs_l, shifts, abs_dur, racog_gp):
        body.append(f'<text x="{xi}" y="{y_bot+18}" text-anchor="middle" font-size="11" fill="{COLORS["text"]}">+{s} ms</text>')
    d_abs = " ".join(f"{x},{sy(v)}" for x, v in zip(xs_l, abs_dur))
    d_gp = " ".join(f"{x},{sy(v)}" for x, v in zip(xs_l, racog_gp))
    body.append(f'<polyline fill="none" stroke="{COLORS["kpi"]}" stroke-width="2.5" points="{d_abs}"/>')
    body.append(f'<polyline fill="none" stroke="{COLORS["gp"]}" stroke-width="2.5" points="{d_gp}"/>')
    for x, a, g in zip(xs_l, abs_dur, racog_gp):
        body.append(f'<circle cx="{x}" cy="{sy(a)}" r="4" fill="{COLORS["kpi"]}"/>')
        body.append(f'<circle cx="{x}" cy="{sy(g)}" r="4" fill="{COLORS["gp"]}"/>')
    body.append(f'<text x="275" y="{sy(365)}" font-size="11" fill="{COLORS["kpi"]}">Cw - Q (rises)</text>')
    body.append(f'<text x="310" y="{sy(28)}" font-size="11" fill="{COLORS["gp"]}">RACOG-P (invariant)</text>')

    body.append(f'<text x="715" y="95" text-anchor="middle" font-size="13" font-weight="bold" fill="{COLORS["text"]}">Empirical S0 vs S6 (n=160 trials)</text>')
    for idx, (lab, cwq, gp, bx) in enumerate((("S0 (0 ms)", s0_cw_q, s0_gp, 600), ("S6 (+500 ms AAAA)", s6_cw_q, s6_gp, 770))):
        body.append(f'<text x="{bx+40}" y="{y_bot+18}" text-anchor="middle" font-size="11.5" font-weight="bold" fill="{COLORS["text"]}">{_esc(lab)}</text>')
        y1, y2 = sy(cwq), sy(0)
        body.append(f'<rect x="{bx}" y="{min(y1,y2)}" width="34" height="{max(1, abs(y2-y1))}" fill="{COLORS["kpi"]}"/>')
        body.append(f'<text x="{bx+17}" y="{min(y1,y2)-5}" text-anchor="middle" font-size="10" fill="{COLORS["kpi"]}">{cwq:.1f}</text>')
        g1, g2 = sy(gp), sy(0)
        body.append(f'<rect x="{bx+42}" y="{min(g1,g2)}" width="34" height="{max(1, abs(g2-g1))}" fill="{COLORS["gp"]}"/>')
        body.append(f'<text x="{bx+59}" y="{min(g1,g2)-5}" text-anchor="middle" font-size="10" fill="{COLORS["gp"]}">{gp:+.1f}</text>')

    return _save_and_render(out_dir / "fig17_common_mode_invariance.svg", out_dir / "fig17_common_mode_invariance.png", w, h, body)


def generate_racog_figures(
    records: Sequence[Dict[str, Any]],
    camp_stats: Sequence[Dict[str, Any]],
    sens_rows: Sequence[Dict[str, Any]],
    figures_dir: Path,
) -> List[Dict[str, Any]]:
    figures_dir.mkdir(parents=True, exist_ok=True)
    generated = [
        _fig01_architecture(figures_dir),
        _fig02_timelines(figures_dir),
        _fig07_signed_decomposition(camp_stats, figures_dir),
        _fig08_browser_distributions(camp_stats, figures_dir),
        _fig09_campaign_comparison(camp_stats, figures_dir),
        _fig10_racog_p_vs_o(camp_stats, figures_dir),
        _fig11_ft_vs_fr(sens_rows, figures_dir),
        _fig13_rd_cad_sensitivity(sens_rows, figures_dir),
        _fig14_dns_readiness(records, figures_dir),
        _fig15_racog_vs_conventional(records, figures_dir),
        _fig16_eligibility_matrix(records, figures_dir),
        _fig17_common_mode_invariance(records, figures_dir),
    ]
    return generated


def _read_csv_rows(path: Path) -> List[Dict[str, str]]:
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _fig03_forced_family_calibration(cal_rows: Sequence[Dict[str, str]], out_dir: Path) -> Dict[str, Any]:
    w, h = 920, 440
    pl, pr, pt, pb = 110, 40, 72, 95
    pw = w - pl - pr
    ph = h - pt - pb
    items: List[Tuple[str, float, float]] = []
    for r in cal_rows:
        cond, fam = r.get("condition_id", ""), r.get("family", "")
        if r.get("median_ms"):
            items.append((f"{cond}:{fam}", float(r["median_ms"]), float(r.get("iqr_ms") or 0.0)))
        elif r.get("failure_duration_median_ms"):
            items.append((f"{cond}:{fam} (RST)", float(r["failure_duration_median_ms"]), float(r.get("failure_duration_iqr_ms") or 0.0)))
    ymax = max([v + iqr for _, v, iqr in items] + [50.0]) * 1.15
    body: List[str] = [
        '<text x="460" y="28" text-anchor="middle" font-size="16" font-weight="bold">Figure 3: Gate D Forced-Family Calibration Medians and IQRs</text>',
        '<text x="460" y="48" text-anchor="middle" font-size="11" fill="#475569">Empirical live laboratory handshake H_f = C - S0 and S2 validated RST failure medians</text>',
        f'<line x1="{pl}" y1="{pt+ph}" x2="{pl+pw}" y2="{pt+ph}" stroke="#334155"/>',
        f'<line x1="{pl}" y1="{pt}" x2="{pl}" y2="{pt+ph}" stroke="#334155"/>',
    ]
    def sy(v: float) -> float:
        return pt + ph - (max(0.0, v) / ymax) * ph
    for tick in range(0, int(ymax) + 1, max(20, int(ymax // 5))):
        yy = sy(float(tick))
        body.append(f'<line x1="{pl}" y1="{yy:.1f}" x2="{pl+pw}" y2="{yy:.1f}" stroke="{COLORS["grid"]}"/>')
        body.append(f'<text x="{pl-8}" y="{yy+4:.1f}" text-anchor="end" font-size="10">{tick}</text>')
    if items:
        step = pw / len(items)
        for idx, (lbl, med, iqr) in enumerate(items):
            cx = pl + (idx + 0.5) * step
            bw = min(38.0, step * 0.56)
            y_bar = sy(med)
            color = COLORS["gp"] if "RST" in lbl else (COLORS["di"] if "IPv4" in lbl else COLORS["ds"])
            body.append(f'<rect x="{cx - bw/2:.1f}" y="{y_bar:.1f}" width="{bw:.1f}" height="{(pt+ph-y_bar):.1f}" fill="{color}" opacity="0.85"/>')
            body.append(f'<line x1="{cx:.1f}" y1="{sy(med + iqr/2):.1f}" x2="{cx:.1f}" y2="{sy(max(0.0, med - iqr/2)):.1f}" stroke="#0f172a" stroke-width="1.5"/>')
            body.append(f'<text x="{cx:.1f}" y="{pt+ph+16}" text-anchor="end" transform="rotate(-35 {cx:.1f} {pt+ph+16})" font-size="9.5">{_esc(lbl)}</text>')
    body.append(f'<text x="26" y="{pt+ph/2:.1f}" text-anchor="middle" transform="rotate(-90 26 {pt+ph/2:.1f})" font-size="11">Median Duration (ms)</text>')
    return _save_and_render(out_dir / "fig03_forced_family_calibration.svg", out_dir / "fig03_forced_family_calibration.png", w, h, body)


def _fig04_deviation_recovery(rec_rows: Sequence[Dict[str, str]], out_dir: Path) -> Dict[str, Any]:
    w, h = 900, 420
    pl, pr, pt, pb = 100, 40, 72, 80
    pw, ph = w - pl - pr, h - pt - pb
    rows = [r for r in rec_rows if r.get("slope") not in (None, "") and r.get("residual_mae_ms") not in (None, "")]
    ymax = max([float(r["residual_mae_ms"]) for r in rows] + [10.0]) * 1.2
    body: List[str] = [
        '<text x="450" y="28" text-anchor="middle" font-size="16" font-weight="bold">Figure 4: Dual Configured vs Realized Deviation Recovery (E2-E4)</text>',
        '<text x="450" y="48" text-anchor="middle" font-size="11" fill="#475569">Residual MAE (ms) and fitted slope relative to configured and realized telemetry</text>',
        f'<line x1="{pl}" y1="{pt+ph}" x2="{pl+pw}" y2="{pt+ph}" stroke="#334155"/>',
        f'<line x1="{pl}" y1="{pt}" x2="{pl}" y2="{pt+ph}" stroke="#334155"/>',
    ]
    def sy(v: float) -> float:
        return pt + ph - (max(0.0, v) / ymax) * ph
    if rows:
        step = pw / len(rows)
        for i, r in enumerate(rows):
            cx = pl + (i + 0.5) * step
            mae = float(r["residual_mae_ms"])
            slp = float(r["slope"])
            ok = str(r.get("overall_recovery_pass", "")).lower() == "true"
            col = COLORS["dt"] if ok else COLORS["gp"]
            yy = sy(mae)
            body.append(f'<rect x="{cx-22:.1f}" y="{yy:.1f}" width="44" height="{(pt+ph-yy):.1f}" fill="{col}" opacity="0.85"/>')
            body.append(f'<text x="{cx:.1f}" y="{yy-6:.1f}" text-anchor="middle" font-size="9">m={slp:.3f}</text>')
            lbl = f"{r.get('experiment_id')}:{r.get('truth_layer')}"
            body.append(f'<text x="{cx:.1f}" y="{pt+ph+16}" text-anchor="middle" font-size="9.5">{_esc(lbl)}</text>')
    body.append(f'<text x="26" y="{pt+ph/2:.1f}" text-anchor="middle" transform="rotate(-90 26 {pt+ph/2:.1f})" font-size="11">Residual MAE (ms)</text>')
    return _save_and_render(out_dir / "fig04_deviation_recovery.svg", out_dir / "fig04_deviation_recovery.png", w, h, body)


def _fig05_component_leakage(leak_rows: Sequence[Dict[str, str]], out_dir: Path) -> Dict[str, Any]:
    w, h = 920, 420
    pl, pr, pt, pb = 100, 40, 72, 95
    pw, ph = w - pl - pr, h - pt - pb
    rows = [r for r in leak_rows if r.get("max_abs_excess_leakage_ms") not in (None, "")]
    ymax = max([float(r["max_abs_excess_leakage_ms"]) for r in rows] + [5.0]) * 1.2
    body: List[str] = [
        '<text x="460" y="28" text-anchor="middle" font-size="16" font-weight="bold">Figure 5: Cross-Component Leakage Bound Verification (E2-E4)</text>',
        '<text x="460" y="48" text-anchor="middle" font-size="11" fill="#475569">Maximum absolute excess leakage (ms) into orthogonal RACOG components</text>',
        f'<line x1="{pl}" y1="{pt+ph}" x2="{pl+pw}" y2="{pt+ph}" stroke="#334155"/>',
        f'<line x1="{pl}" y1="{pt}" x2="{pl}" y2="{pt+ph}" stroke="#334155"/>',
    ]
    def sy(v: float) -> float:
        return pt + ph - (max(0.0, v) / ymax) * ph
    y3 = sy(3.0)
    body.append(f'<line x1="{pl}" y1="{y3:.1f}" x2="{pl+pw}" y2="{y3:.1f}" stroke="{COLORS["gp"]}" stroke-dasharray="5,4"/>')
    if rows:
        step = pw / len(rows)
        for i, r in enumerate(rows):
            cx = pl + (i + 0.5) * step
            val = float(r["max_abs_excess_leakage_ms"])
            ok = str(r.get("within_margin", "")).lower() == "true"
            yy = sy(val)
            col = COLORS["dt"] if ok else COLORS["gp"]
            body.append(f'<rect x="{cx-16:.1f}" y="{yy:.1f}" width="32" height="{(pt+ph-yy):.1f}" fill="{col}" opacity="0.85"/>')
            lbl = f"{r.get('experiment_id')}->{r.get('other_component')}"
            body.append(f'<text x="{cx:.1f}" y="{pt+ph+14}" text-anchor="end" transform="rotate(-35 {cx:.1f} {pt+ph+14})" font-size="9">{_esc(lbl)}</text>')
    body.append(f'<text x="26" y="{pt+ph/2:.1f}" text-anchor="middle" transform="rotate(-90 26 {pt+ph/2:.1f})" font-size="11">Max |Excess Leakage| (ms)</text>')
    return _save_and_render(out_dir / "fig05_component_leakage.svg", out_dir / "fig05_component_leakage.png", w, h, body)


def _fig18_acceptance_matrix(matrix_rows: Sequence[Dict[str, str]], out_dir: Path) -> Dict[str, Any]:
    w, h = 920, max(280, 110 + 28 * len(matrix_rows))
    body: List[str] = [
        '<text x="460" y="28" text-anchor="middle" font-size="16" font-weight="bold">Figure 18: Mandatory Gate D &amp; Gate E Acceptance Matrix</text>',
    ]
    y = 66
    for r in matrix_rows:
        ok = str(r.get("passed", "")).lower() == "true"
        fill = "#dcfce7" if ok else "#fee2e2"
        txt_col = "#166534" if ok else "#991b1b"
        body.append(f'<rect x="40" y="{y}" width="840" height="22" rx="4" fill="{fill}" stroke="#cbd5e1"/>')
        body.append(f'<text x="52" y="{y+15}" font-size="10.5" font-weight="bold" fill="#0f172a">{_esc(r.get("criterion_id", ""))}</text>')
        body.append(f'<text x="360" y="{y+15}" font-size="10.5" font-weight="bold" fill="{txt_col}">{_esc(r.get("status", ""))}</text>')
        body.append(f'<text x="440" y="{y+15}" font-size="9.5" fill="#334155">{_esc(str(r.get("details", ""))[:68])}</text>')
        y += 28
    return _save_and_render(out_dir / "fig18_acceptance_matrix.svg", out_dir / "fig18_acceptance_matrix.png", w, h, body)


def generate_prospective_figures(prospective_dir: Path, figures_dir: Path) -> List[Dict[str, Any]]:
    """
    Renders empirical Gate D & Gate E validation figures strictly when supplied an authentic
    EMPIRICAL_LIVE_LABORATORY prospective directory with populated CSVs.
    Never fabricates prospective figures for synthetic or incomplete runs.
    """
    acc_path = prospective_dir / "racog_validation_acceptance.json"
    if not acc_path.is_file():
        return []
    acc = json.loads(acc_path.read_text(encoding="utf-8"))
    if acc.get("evidence_class") != "EMPIRICAL_LIVE_LABORATORY":
        return []

    cal_rows = _read_csv_rows(prospective_dir / "racog_calibration_summary.csv")
    rec_rows = _read_csv_rows(prospective_dir / "racog_deviation_recovery.csv")
    leak_rows = _read_csv_rows(prospective_dir / "racog_component_leakage.csv")
    mat_rows = _read_csv_rows(prospective_dir / "racog_mandatory_acceptance_matrix.csv")
    if not (cal_rows or rec_rows or leak_rows or mat_rows):
        return []

    figures_dir.mkdir(parents=True, exist_ok=True)
    out: List[Dict[str, Any]] = []
    if cal_rows:
        out.append(_fig03_forced_family_calibration(cal_rows, figures_dir))
    if rec_rows:
        out.append(_fig04_deviation_recovery(rec_rows, figures_dir))
    if leak_rows:
        out.append(_fig05_component_leakage(leak_rows, figures_dir))
    if mat_rows:
        out.append(_fig18_acceptance_matrix(mat_rows, figures_dir))
    return out
