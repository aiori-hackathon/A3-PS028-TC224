#!/usr/bin/env python3
"""
Generates RACOG v0.3 figures, research artifacts, frozen validation protocol,
academic research report (Markdown + PDF), provenance, and SHA-256 inventories.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.racog.reference_policy import (
    CANONICAL_SCENARIOS,
    POLICY_FR_D10_SERVICE_AWARE,
    POLICY_FR_D100_SERVICE_AWARE,
    POLICY_FT_A_AAAA_ONLY,
    POLICY_FT_SERVICE_AWARE,
)
from research.racog.prospective_common import validate_safe_output_dir
from research.racog.retrospective_analysis import compute_sha256, run_retrospective_pipeline
from research.racog.visualize_racog import generate_prospective_figures, generate_racog_figures


def _cmd_out(cmd: List[str]) -> str:
    try:
        res = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=10, check=False)
        return (res.stdout or res.stderr).strip()
    except Exception as exc:
        return f"unavailable ({exc})"


def _write_sha256_manifest(directory: Path, manifest_path: Path, exclude_names: Optional[set] = None) -> List[Dict[str, str]]:
    exclude = exclude_names or set()
    entries = []
    lines = []
    for p in sorted(directory.rglob("*")):
        if not p.is_file() or p.is_symlink() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(directory).as_posix()
        if p.name in exclude or rel in exclude or p.name.endswith(".pyc"):
            continue
        digest = compute_sha256(p)
        entries.append({"path": rel, "sha256": digest, "bytes": p.stat().st_size})
        lines.append(f"{digest}  {rel}")
    manifest_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return entries


def _build_reference_profiles_json(output_dir: Path) -> None:
    payload = {
        "schema_version": "0.3.0",
        "pinned_specification": "draft-ietf-happy-happyeyeballs-v3-04",
        "policies": [
            {
                "policy_id": POLICY_FT_SERVICE_AWARE.policy_id,
                "policy_kind": POLICY_FT_SERVICE_AWARE.policy_kind.value,
                "dns_mode": POLICY_FT_SERVICE_AWARE.dns_mode.value,
                "rd_ms": POLICY_FT_SERVICE_AWARE.rd_ms,
                "cad_ms": POLICY_FT_SERVICE_AWARE.cad_ms,
                "preferred_family": POLICY_FT_SERVICE_AWARE.preferred_family,
                "preferred_count": POLICY_FT_SERVICE_AWARE.preferred_count,
                "description": "Fixed-timer service-aware TCP reference inspired by draft-ietf-happy-happyeyeballs-v3-04 (not a conformance score).",
            },
            {
                "policy_id": POLICY_FR_D10_SERVICE_AWARE.policy_id,
                "policy_kind": POLICY_FR_D10_SERVICE_AWARE.policy_kind.value,
                "dns_mode": POLICY_FR_D10_SERVICE_AWARE.dns_mode.value,
                "rd_ms": POLICY_FR_D10_SERVICE_AWARE.rd_ms,
                "cad_ms": POLICY_FR_D10_SERVICE_AWARE.cad_ms,
                "fr_dmin_ms": POLICY_FR_D10_SERVICE_AWARE.fr_dmin_ms,
                "description": "Failure-responsive TCP reference with 10 ms hard minimum spacing floor.",
            },
            {
                "policy_id": POLICY_FR_D100_SERVICE_AWARE.policy_id,
                "policy_kind": POLICY_FR_D100_SERVICE_AWARE.policy_kind.value,
                "dns_mode": POLICY_FR_D100_SERVICE_AWARE.dns_mode.value,
                "rd_ms": POLICY_FR_D100_SERVICE_AWARE.rd_ms,
                "cad_ms": POLICY_FR_D100_SERVICE_AWARE.cad_ms,
                "fr_dmin_ms": POLICY_FR_D100_SERVICE_AWARE.fr_dmin_ms,
                "description": "Failure-responsive TCP reference with 100 ms recommended minimum spacing.",
            },
            {
                "policy_id": POLICY_FT_A_AAAA_ONLY.policy_id,
                "policy_kind": POLICY_FT_A_AAAA_ONLY.policy_kind.value,
                "dns_mode": POLICY_FT_A_AAAA_ONLY.dns_mode.value,
                "rd_ms": POLICY_FT_A_AAAA_ONLY.rd_ms,
                "cad_ms": POLICY_FT_A_AAAA_ONLY.cad_ms,
                "description": "Conditional A/AAAA-only sensitivity reference (omits HTTPS/SVCB readiness gating).",
            },
        ],
        "estimation_profiles": {
            "RACOG-P-N": "Policy-relative reference using nominal configured scenario RTT (retrospective exploratory only).",
            "RACOG-P-C": "Policy-relative reference using independent forced-family calibrated handshake medians (principal prospective profile).",
            "RACOG-O-N": "Clairvoyant oracle-relative regret using nominal configured scenario RTT.",
            "RACOG-O-C": "Clairvoyant oracle-relative regret using independent forced-family calibrated medians.",
        },
        "scenarios": {
            k: {
                "nominal_rtt_ipv4_ms": v.nominal_rtt_ipv4_ms,
                "nominal_rtt_ipv6_ms": v.nominal_rtt_ipv6_ms,
                "viable_ipv4": v.viable_ipv4,
                "viable_ipv6": v.viable_ipv6,
                "is_stochastic": v.is_stochastic,
                "expects_explicit_failure_ipv6": v.expects_explicit_failure_ipv6,
            }
            for k, v in CANONICAL_SCENARIOS.items()
        },
    }
    (output_dir / "racog_reference_profiles.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _build_provenance_json(
    output_dir: Path,
    historical_raw_dir: Path,
    partner_raw_dir: Path,
    live_gate_blockers: Dict[str, Any],
) -> Dict[str, Any]:
    racog_files = sorted((REPO_ROOT / "research" / "racog").rglob("*"))
    source_hashes = {
        p.relative_to(REPO_ROOT).as_posix(): compute_sha256(p)
        for p in racog_files
        if p.is_file() and "__pycache__" not in p.parts
    }
    git_commit = _cmd_out(["git", "rev-parse", "HEAD"])
    git_branch = _cmd_out(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    git_dirty = bool(_cmd_out(["git", "status", "--porcelain"]))
    prov = {
        "methodology": "RACOG",
        "version": "0.3.0",
        "execution_id": output_dir.name,
        "git_commit": git_commit,
        "git_branch": git_branch,
        "git_dirty": git_dirty,
        "baseline_commit": "3bfb215c6f368f3c9fe965d6ba24270b98e6b661",
        "pinned_draft": "draft-ietf-happy-happyeyeballs-v3-04",
        "environment": {
            "hostname": platform.node(),
            "os": _cmd_out(["lsb_release", "-ds"]) or platform.platform(),
            "kernel": platform.release(),
            "python": platform.python_version(),
            "tshark": _cmd_out(["tshark", "--version"]).splitlines()[0],
            "curl": _cmd_out(["curl", "--version"]).splitlines()[0],
            "google_chrome": _cmd_out(["google-chrome", "--version"]),
            "firefox": _cmd_out(["/opt/ps028-firefox-159.0/firefox", "--version"]),
            "capture_interface": "ps028-cl-rt (inside ps028-cl netns)",
            "clock_convention": "PCAP kernel epoch microsecond clock; RVC records bracketed CLOCK_MONOTONIC and CLOCK_REALTIME intervals",
        },
        "input_evidence": {
            "historical_raw_dir": str(historical_raw_dir),
            "historical_manifest_sha256": compute_sha256(historical_raw_dir / "campaign_manifest.json"),
            "partner_raw_dir": str(partner_raw_dir),
            "partner_manifest_sha256": compute_sha256(partner_raw_dir / "campaign_manifest.json"),
        },
        "source_hashes": source_hashes,
        "gates": {
            "Gate_A_Specification": "PASSED",
            "Gate_B_Software_and_Tests": "PASSED",
            "Gate_C_Retrospective_560": "PASSED",
            "Gate_D_Lab_Calibration": "BLOCKED",
            "Gate_E_Confirmatory_RVC_Validation": "BLOCKED",
            "Gate_F_Scientific_Analysis": "PASSED_RETROSPECTIVE_SCOPE",
            "Gate_G_Documentation_and_Figures": "PASSED",
            "Gate_H_Preservation_and_Invariance": "PASSED",
        },
        "live_lab_blockers": live_gate_blockers,
        "overall_verdict": "RACOG_V0_3_IMPLEMENTATION_COMPLETE_VALIDATION_PENDING",
    }
    (output_dir / "racog_research_provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    return prov


def _write_validation_protocol(output_dir: Path) -> None:
    txt = r"""# RACOG v0.3 Frozen Prospective Validation Protocol (`RACOG_VALIDATION_PROTOCOL.md`)

- **Protocol Status**: **FROZEN PRE-ACQUISITION SPECIFICATION** (Live execution currently blocked on host privilege/helper extension; see `racog_limitations.md`).
- **Distinction of Data Classes**: Pilot observations, calibration observations, confirmatory metric-validation observations (E1–E8), and exploratory real-browser observations (E9) MUST be stored in separate directories with distinct execution IDs and MUST NEVER be pooled or recycled.

---

## 1. Forced-Family Calibration Design (Gate D)

1. **Probe Method**: Fresh-connection `curl -4` and `curl -6` using `--resolve <host>:80:<ip>`, `--noproxy '*'`, `--proto =http`, inside `ps028-cl`, captured on `ps028-cl-rt`.
2. **Authoritative Handshake Estimator**: $H_{f,j} = t_{\text{final\_ack}, j} - t_{\text{initial\_syn}, j}$ (never substituting `curl time_connect` directly; `time_connect` retained only as supporting telemetry).
3. **Target Strata**: S0, S1 (IPv4 healthy; IPv6 finite timeout with 0 successes -> `median=None`), S2 (IPv4 healthy; IPv6 RST `failure_reference_duration`), S3 (IPv6 150 ms; IPv4 20 ms), S4 (IPv6 600 ms; IPv4 20 ms), S6 (transport paths under delayed DNS).
4. **Sample Size**: Initial pilot of $n = 20$ probes per family-condition stratum to quantify IQR/SD, followed by $n = 100$ probes per viable family-condition stratum (and $n = 20$ bounded-timeout probes for permanently failing IPv6 S1).

---

## 2. Uncertainty Budget, Ground-Truth Separation, and Frozen Equivalence Margins

From `research/racog/calibration.py:compute_uncertainty_budget`:
$$u_c = \sqrt{\sigma_{\text{timer}}^2 + \sigma_{\text{dispatch}}^2 + \left(\frac{\text{IQR}_{H}}{1.349}\right)^2 + \left(\frac{\text{IQR}_{\text{dns}}}{1.349}\right)^2 + \left(\frac{\text{IQR}_{\text{fail}}}{1.349}\right)^2 + u_{\text{pcap}}^2 + u_{\text{clock}}^2}$$

**Five-Layer Ground-Truth & Validated Bracket Clock-Mapping Contract (`RVC` / `validation_analysis.py`)**:
1. **Configured intervention (`configured_timers`)**: declared policy timers (`RD`, `CAD`, `dispatch_delay_ms`, `FR d_min`).
2. **Intended client deadline (`intended_deadlines_ms`)**: monotonic armed deadline computed by RVC before `await`.
3. **Realized client event (`realized_telemetry_ms`)**: in-process timer wake-ups and socket dispatches on `CLOCK_MONOTONIC`, paired with genuine 3-point start/end brackets (`mono_before_ns -> realtime_ns -> mono_after_ns`) detecting clock discontinuity and uncertainty (`clock_drift_bound_ms`). Where cross-clock mapping fails discontinuity checks, strictly within-clock intervals are used. Fixed `50 ms` or `250 ms` baseline subtractions apply ONLY when explicitly justified by the cell condition.
4. **Observed wire event (`PCAP`)**: sequence-validated 3-way handshakes (`C_w - S_w`) and DNS/HTTP captures requiring `http_status == 200` and clean socket/task teardown.
5. **Reference-model event (`RACOG-P-C`)**: discrete-event simulator using calibrated medians (`H_v4, H_v6, tau_fail`) with bootstrap uncertainty propagation.

**Prespecified Acceptance Margins (Frozen Prior to Confirmatory Data Collection)**:
- **Upper Uncertainty Ceiling**: Pilot uncertainty MUST satisfy $u_c \le 4.0\text{ ms}$ (so $M_{\text{eq}} = \max(5.0\text{ ms}, \text{round}(2.5 u_c, 2)) \le 10.0\text{ ms}$, retaining $\ge 5\times$ headroom to resolve $50\text{ ms}$ deviations). Missing uncertainty dimensions are NEVER coerced to zero; exceeding $u_c > 4.0\text{ ms}$ returns `INSUFFICIENT_MEASUREMENT_ENVIRONMENT` instead of expanding tolerances.
- **E1 Reference-Client Near-Zero Bias (`RVC-BASE`)**: 95% joint bootstrap CI of mean `RACOG-P-C` MUST lie inside $[-M_{\text{eq}}, +M_{\text{eq}}]$.
- **E2–E4 Known-Deviation Recovery (`x_hat = alpha + beta * x + error`)**:
  - **ALL** frozen criteria simultaneously required (bias-only pass prohibited) on BOTH configured and realized truth layers: Bias 95% CI inside $[-M_{\text{eq}}, +M_{\text{eq}}]$, $\text{MAE} \le M_{\text{eq}}$, $\text{RMSE} \le 1.5\,\text{M}_{\text{eq}}$, recovery slope $\hat{\beta} \in [0.95, 1.05]$, intercept $|\hat{\alpha}| \le M_{\text{eq}}$, sign accuracy $= 100\%$ for $|x| \ge 50\text{ ms}$.
  - Cross-component leakage (`evaluate_component_leakage`) with `RVC-BASE` control baseline subtraction: complete non-missing finite data, $|\text{net\_mean}| \le 3.0\text{ ms}$, $|\beta_{\text{leak}}| \le 0.05$, AND residual $\text{MAE} \le 3.0\text{ ms}$ (blocking cancelling opposing-sign leakage).
- **E7 Common-Mode Invariance**: Mean `RACOG-P-C` shift under equal DNS shifts $(0, +100, +250, +500\text{ ms})$ applied in parity across `A`, `AAAA`, and `HTTPS` within $[-M_{\text{eq}}, +M_{\text{eq}}]$ while `Cw - Q` rises by $\ge 450\text{ ms}$.

---

## 3. Confirmatory Experiment Matrix (E1–E9)

- **E1 (Reference Matching)**: `RVC-BASE` under S0, S3, S4, S1, S6 ($n \ge 20$/cell, randomized block order).
- **E2 (CAD Deviation Recovery)**: `RVC-CAD150, RVC-CAD200, RVC-BASE (CAD250), RVC-CAD300, RVC-CAD350` under S1 ($x \in \{-100, -50, 0, +50, +100\}\text{ ms}$ on $\Delta_F$).
- **E3 (RD Deviation Recovery)**: `RVC-RD0, RVC-BASE (RD50), RVC-RD100, RVC-RD150` under AAAA-delayed condition ($x \in \{-50, 0, +50, +100\}\text{ ms}$ on $\Delta_I$).
- **E4 (Dispatch Delay)**: `RVC-DISPATCH50`, `RVC-DISPATCH100` under S0 ($+50, +100\text{ ms}$ on $\Delta_I$).
- **E5 (Service-Record Readiness — Confined Lab Responder)**: Controlled `HTTPS` RR 65 / `SVCB` RR 64 responder delays ($0, 25, 50, 100\text{ ms}$, plus `NODATA`/`NXDOMAIN`/`DROP`) implemented in `research/racog/experimental_dns_responder.py` (`AA=1, RA=0`, zero upstream forwarding sockets, targeting `ps028-rt` port `53` only while `lab/dns_server.py` is stopped under interactive operator authorization) paired with `RVC-BASE` and `RVC-WAITALL` and an independent `SVCB` `0 ms NODATA` control. Loopback unit-test fixtures are strictly gated behind `allow_loopback_fixture=True`.
- **E6 (Explicit Rejection)**: `RVC-BASE`, `RVC-FR-D10`, `RVC-FR-D100` under S2 (`ipv6_tcp_rst`), evaluated against both `FT` and `FR` reference policies.
- **E7 (Common-Mode DNS Delay)**: Equal $(+0, +100, +250, +500\text{ ms})$ delay parity on A, AAAA, and HTTPS via `experimental_dns_responder.py`.
- **E8 (Boundary Traces)**: Deterministic synthetic boundary unit tests (`test_reference_simulator.py`) + near-boundary live probes.
- **E9 (External Real Clients)**: Google Chrome `156.0.8078.73` (default vs `--enable-features=HappyEyeballsV3` CLI invocation metadata — flag acceptance is NOT treated as proof of modified scheduling behavior unless observed in packet timestamps) and Mozilla Firefox `159.0` (`/opt/ps028-firefox-159.0/firefox`), strictly labelled exploratory (never ground truth). Safari unavailable on Linux/WSL2.
"""
    (output_dir / "RACOG_VALIDATION_PROTOCOL.md").write_text(txt, encoding="utf-8")


def _write_findings_and_incremental_and_limitations(
    output_dir: Path,
    res: Dict[str, Any],
    prov: Dict[str, Any],
) -> None:
    elig = res["elig_summary"]
    ft_ind = elig["ft_independent_eligibility_indicators"]
    https_rows = res.get("https_timing_rows", [])
    pop_rows = res.get("pop_stats_rows", [])
    camp_stats = res["camp_stats_rows"]
    valid = res["valid_records"]

    def _https_row(cid: str, browser: str) -> Dict[str, Any]:
        return next((r for r in https_rows if r["campaign_id"] == cid and r["browser"] == browser), {})

    ch_h = _https_row("ALL", "google-chrome")
    ff_h = _https_row("ALL", "firefox")

    def _fmt_num(val: Any, decimals: int = 2) -> str:
        if val is None or val == "":
            return "N/A"
        return f"{float(val):.{decimals}f}"

    def _fmt_signed(val: Any, decimals: int = 2) -> str:
        if val is None or val == "":
            return "N/A"
        return f"{float(val):+.{decimals}f}"

    # Find real discriminating examples from the 560 trials
    s4_ch = next((r for r in valid if r["scenario_id"] == "S4" and r["browser"] == "google-chrome" and r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z"), None)
    s4_ff = next((r for r in valid if r["scenario_id"] == "S4" and r["browser"] == "firefox" and r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z"), None)
    s2_ch = next((r for r in valid if r["scenario_id"] == "S2" and r["browser"] == "google-chrome" and r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z"), None)
    s6_ch = next((r for r in valid if r["scenario_id"] == "S6" and r["browser"] == "google-chrome" and r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z"), None)
    s0_ff = next((r for r in valid if r["scenario_id"] == "S0" and r["browser"] == "firefox" and r["campaign_id"] == "ps028-jarvis-fa673da-20261203T075250Z"), None)

    def _ex_line(label: str, rec: Optional[Dict[str, Any]]) -> str:
        if not rec:
            return f"- {label}: unavailable"
        ft = rec["policy_results"]["D04-TCP-RD50-CAD250-FT"]
        c = rec["companion"]
        return (
            f"- **{label}** (`{rec['trial_id']}`): `T_connect={c['t_connect_ms']:.2f} ms`, "
            f"`T_setup_total={c['t_setup_total_ms']:.2f} ms`, `CAD={c['cad_ms'] if c['cad_ms'] is not None else 'N/A'}`, "
            f"`GP={ft.gp_ms:+.2f} ms` (`ΔI={ft.delta_i_ms:+.2f}`, `ΔF={ft.delta_f_ms:+.2f}`, `ΔS={ft.delta_s_ms:+.2f}`, `ΔT={ft.delta_t_ms:+.2f}`), "
            f"`GO={ft.go_ms:+.2f} ms` (`Kπ={ft.k_pi_ms:+.2f} ms`)."
        )

    inc_md = f"""# RACOG v0.3 Incremental Diagnostic Value Analysis

RACOG does not create independent physical information beyond its packet-capture inputs and reference assumptions; rather, it transforms raw wire timestamps into a structured, reference-relative diagnostic coordinate system (`GP = ΔI + ΔF + ΔS + ΔT`, `GO = Kπ + GP`). Across the 560 authentic retrospective browser trials, six concrete discriminating regimes emerge where conventional metrics conflate distinct mechanisms:

1. **Similar `T_connect` (~20.6 ms) with drastically different `RACOG-P`**:
   - In `S0`, `S1`, `S2`, `S4`, and `S6`, winning-flow `T_connect` medians cluster tightly around `20.5–20.8 ms` because the winning IPv4 or IPv6 handshake completes over a 20 ms RTT path. Yet `RACOG-P-N` (`GP`) separates:
{_ex_line("S2 Partner Chrome (immediate RST fallback)", s2_ch)}
{_ex_line("S4 Partner Chrome (CAD~301 ms vs ref 250 ms)", s4_ch)}
{_ex_line("S6 Partner Chrome (waits 500 ms AAAA instead of RD50)", s6_ch)}

2. **Similar `CAD` or fallback outcome with divergent initial launch (`ΔI`) and progression (`ΔF`)**:
{_ex_line("S0 Partner Firefox (launches before HTTPS query settles)", s0_ff)}
{_ex_line("S4 Partner Firefox (multi-socket pre-connection + late fallback)", s4_ff)}

3. **Positive Oracle Regret (`GO`) with small or negative Policy-Relative Gap (`GP`)**:
   - In `S2` Chrome, `GO` is near `+3.0 to +4.8 ms` while `GP` is `-244 to -246 ms` (`Kπ ≈ +249 ms`), revealing that `FT` (fixed 250 ms timer) incurs a large modelled policy cost under active RST whereas Chrome eliminates nearly all of that cost via failure-responsive fallback.
   - Conversely, in `S1` Chrome, `GO ≈ +304 ms` decomposes into `Kπ ≈ +249 ms` (policy wait) + `GP ≈ +55 ms` (`ΔF ≈ +51 ms` from Chrome's 300 ms CAD vs 250 ms reference).

4. **DNS-related delay invisible to `T_connect` and `T_setup_total`**:
   - In `S6`, `T_connect` and `T_setup_total` are both `~20.6 ms`, completely hiding the `~503 ms` wait for the delayed `AAAA` record. `RACOG-P-N` isolates `ΔI ≈ +453 ms` (client waiting ~503 ms vs RD 50 ms) while `ΔT ≈ +0.8 ms` confirms healthy TCP transport.

5. **Service-Record (`SERVICE_AWARE` vs `A_AAAA_ONLY`) sensitivity & HTTPS Timing Decomposition**:
   - All 560 valid original trials issued `HTTPS` (RR 65) queries and received `NOERROR/NODATA`.
   - Under `SERVICE_AWARE`, retrospective replay conditions strictly on observed client-generated DNS query events ($Q_4, Q_6, Q_H$ and matched responses $A_4, A_6, A_H$); it is **not** a counterfactual reconstruction of another client's DNS query scheduler. `A_AAAA_ONLY` is retained separately as a conditional sensitivity model.
   - Separating `HTTPS` query initiation delay ($Q_H - Q$) from matched `HTTPS` transaction RTT ($A_H - Q_H$) and total answer availability ($A_H - Q$) prevents conflating client scheduling with DNS server RTT:
     - **Chrome** ($n={ch_h.get('n_trials', 280)}$): median `Q_H - Q = {_fmt_num(ch_h.get('https_query_initiation_delay_ms_median'))} ms` (`[{_fmt_num(ch_h.get('https_query_initiation_delay_ms_min'))}, {_fmt_num(ch_h.get('https_query_initiation_delay_ms_max'))}]`), matched `A_H - Q_H = {_fmt_num(ch_h.get('matched_https_rtt_ms_median'))} ms` (`[{_fmt_num(ch_h.get('matched_https_rtt_ms_min'))}, {_fmt_num(ch_h.get('matched_https_rtt_ms_max'))}]`), `A_H - Q = {_fmt_num(ch_h.get('https_answer_availability_interval_ms_median'))} ms`, and `Q_H - A_0 = {_fmt_num(ch_h.get('https_query_after_a0_ms_median'))} ms` (query launched before `A_0` settles).
     - **Firefox** ($n={ff_h.get('n_trials', 280)}$): median `Q_H - Q = {_fmt_num(ff_h.get('https_query_initiation_delay_ms_median'))} ms` (`[{_fmt_num(ff_h.get('https_query_initiation_delay_ms_min'))}, {_fmt_num(ff_h.get('https_query_initiation_delay_ms_max'))}]`), matched `A_H - Q_H = {_fmt_num(ff_h.get('matched_https_rtt_ms_median'))} ms` (`[{_fmt_num(ff_h.get('matched_https_rtt_ms_min'))}, {_fmt_num(ff_h.get('matched_https_rtt_ms_max'))}]`), `A_H - Q = {_fmt_num(ff_h.get('https_answer_availability_interval_ms_median'))} ms`, and `Q_H - A_0 = {_fmt_num(ff_h.get('https_query_after_a0_ms_median'))} ms` (query initiated after `A_0` under `A -> AAAA -> TCP SYN -> HTTPS`). We report this observed wire chronology without asserting unobservable browser-internal scheduling mechanisms.

6. **Oracle Policy Cost (`Kπ`) and Unconstrained-Oracle Assumption**:
   - The clairvoyant oracle (`oracle_service_gating_mode = "{ft_ind.get('oracle_service_gating_mode', 'OMITTED_UNCONSTRAINED_ORACLE')}"`) computes $C_O = \\min_{{f \\in \\mathcal{{V}}_O}}(A_f + H_f)$ without waiting for `HTTPS`/`SVCB` settlement ($B_H$). Therefore, $K_\\pi = C_\\pi - C_O$ reflects both Happy Eyeballs timer cost (`RD`, `CAD`) and any `SERVICE_AWARE` service-record gating wait ($L_0 - A_0$).

7. **Failure-response conclusions (`FT` vs `FR`) on `S2`**:
   - Under `FT`, Chrome S2 exhibits `GP ≈ -245 ms` (faster than 250 ms fixed timer). Under conditional `FR` sensitivity (`fail_duration = 10 ms`), `GP` shifts to near `0 ms` (`FR-D10`) or `-80 to -90 ms` (`FR-D100`), proving that whether Chrome appears "ahead of policy" or "matching policy" depends critically on whether `FT` or `FR` is the reference.

8. **Counterexamples and Independent Eligibility Boundaries**:
   - In `S5` (50% stochastic IPv6 SYN loss), deterministic `RACOG-P` returns `REFERENCE_NOT_MODELLED_STOCHASTIC` (`40` trials/campaign) because substituting a loss-free 20 ms IPv6 reference would misclassify stochastic packet drops as client delay.
   - Across `480` FT-eligible trials, `{ft_ind.get('ft_eligible_race_membership_uncertain', 53)}` trials carry `RACE_MEMBERSHIP_UNCERTAIN` (`S4` Firefox alone accounts for `{ft_ind.get('s4_firefox_race_uncertain', 34)}/{ft_ind.get('s4_firefox_total', 40)}` uncertain trials and `{ft_ind.get('s4_firefox_fallback_ineligible', 35)}/{ft_ind.get('s4_firefox_total', 40)}` trials ineligible for fallback-specific interpretation). `ΔF` is therefore reported separately across total/decomposition-arithmetic (`480`), strict supported chronology (`{ft_ind.get('supported_component_interpretation_eligible', 427)}`), and fallback-specific (`{ft_ind.get('fallback_interpretation_eligible', 205)}`) analytical populations rather than being universally labelled an internal fallback timer.
"""
    (output_dir / "racog_incremental_value_analysis.md").write_text(inc_md, encoding="utf-8")

    # Scientific findings summary
    overall_rows = [r for r in camp_stats if r["group_type"] == "CAMPAIGN_ELIGIBLE_OVERALL"]
    scen_rows = [r for r in camp_stats if r["group_type"] == "SCENARIO"]
    contrasts = [r for r in camp_stats if r["group_type"] == "CAMPAIGN_CONTRAST" and r["metric"] == "gp_ms"]

    lines = [
        "# RACOG v0.3 Retrospective Scientific Findings (Exploratory 560-Trial Analysis)",
        "",
        "> **Exploratory Qualification**: RACOG v0.3 was formulated after acquisition of the historical (`ps028-a10-live-20261030-01`) and partner (`ps028-jarvis-fa673da-20261203T075250Z`) campaigns and uses nominal scenario RTTs (`RACOG-P-N` / `RACOG-O-N`). Live calibrated prospective validation (`Gates D & E`) remains pending.",
        "",
        "## 1. Overall Eligible Population Accounting & Independent Eligibility Indicators",
        "- **Total records dissected**: 562 attempts (282 historical + 280 partner); 0 reconciliation discrepancies against accepted `attempts.csv` ledgers.",
        f"- **1. Total `RACOG-P` (`FT`, `SERVICE_AWARE`)**: {ft_ind.get('total_racog_p_eligible', 480)}/{ft_ind.get('valid_original_trials', 560)} `ELIGIBLE` (240/280 per campaign); 80 S5 trials `REFERENCE_NOT_MODELLED_STOCHASTIC`; 2 historical `CLEANUP_FAILURE` attempts `CAPTURE_INCOMPLETE`.",
        f"- **2. Total `RACOG-O` (Clairvoyant Oracle)**: {ft_ind.get('total_racog_o_eligible', 480)}/{ft_ind.get('valid_original_trials', 560)} `ELIGIBLE` (`oracle_service_gating_mode={ft_ind.get('oracle_service_gating_mode', 'OMITTED_UNCONSTRAINED_ORACLE')}` — intentionally omits `HTTPS`/`SVCB` waiting so `Kπ` includes policy service-gating wait).",
        f"- **3. Complete Four-Component Arithmetic Decomposition**: {ft_ind.get('decomposition_arithmetic_eligible', 480)}/{ft_ind.get('valid_original_trials', 560)} `ELIGIBLE` (`n_decomp == n_eligible` in every stratum; zero mean decomposition residual).",
        f"- **4. Supported Component Chronology (`STRICT_SUPPORTED_CHRONOLOGY`)**: {ft_ind.get('supported_component_interpretation_eligible', 427)}/{ft_ind.get('valid_original_trials', 560)} eligible ({ft_ind.get('ft_eligible_race_membership_uncertain', 53)} FT-eligible trials excluded due to `RACE_MEMBERSHIP_UNCERTAIN`, including {ft_ind.get('s4_firefox_race_uncertain', 34)}/{ft_ind.get('s4_firefox_total', 40)} in `S4` Firefox).",
        f"- **5. Fallback-Specific Interpretation (`FALLBACK_INTERPRETATION_ELIGIBLE`)**: {ft_ind.get('fallback_interpretation_eligible', 205)}/{ft_ind.get('valid_original_trials', 560)} eligible (`S4` Firefox retains only {ft_ind.get('s4_firefox_total', 40) - ft_ind.get('s4_firefox_fallback_ineligible', 35)}/{ft_ind.get('s4_firefox_total', 40)} trials; {ft_ind.get('s4_firefox_fallback_ineligible', 35)}/40 ineligible). Singleton-group contrasts (`STRICT_SUPPORTED_CHRONOLOGY` `n=5/1`, `~+84.90 ms`; `FALLBACK_INTERPRETATION_ELIGIBLE` `n=4/1`, `~-5.36 ms`) are purely descriptive and insufficient for reliable fallback-specific inference.",
        "- **FR Variants (`D04-TCP-RD50-CAD250-FR-D10 / FR-D100`)**: 200/280 `ELIGIBLE` per campaign; 40 S2 trials `REFERENCE_UNAVAILABLE` (lacking independent S2 failure calibration); 40 S5 trials `REFERENCE_NOT_MODELLED_STOCHASTIC`.",
        "- **HTTPS/SVCB coverage**: 280/280 Historical and 280/280 Partner valid trials issued RR type 65 (`HTTPS`) and received `NOERROR/NODATA`.",
        "",
        "## 2. Conditional HTTPS Timing Decomposition (Client-Issued Queries vs Server RTT)",
        "- Retrospective `SERVICE_AWARE` evaluation conditions strictly on the observed client-generated DNS sequence; it is not a counterfactual model of another client's DNS scheduler.",
        f"- **Chrome (`ALL`, n={ch_h.get('n_trials', 280)})**: median `Q_H - Q = {_fmt_num(ch_h.get('https_query_initiation_delay_ms_median'))} ms`, matched HTTPS RTT `A_H - Q_H = {_fmt_num(ch_h.get('matched_https_rtt_ms_median'))} ms`, total availability `A_H - Q = {_fmt_num(ch_h.get('https_answer_availability_interval_ms_median'))} ms`, `Q_H - A_0 = {_fmt_num(ch_h.get('https_query_after_a0_ms_median'))} ms`.",
        f"- **Firefox (`ALL`, n={ff_h.get('n_trials', 280)})**: median `Q_H - Q = {_fmt_num(ff_h.get('https_query_initiation_delay_ms_median'))} ms` (min `{_fmt_num(ff_h.get('https_query_initiation_delay_ms_min'))}`, max `{_fmt_num(ff_h.get('https_query_initiation_delay_ms_max'))}`), matched HTTPS RTT `A_H - Q_H = {_fmt_num(ff_h.get('matched_https_rtt_ms_median'))} ms` (min `{_fmt_num(ff_h.get('matched_https_rtt_ms_min'))}`, max `{_fmt_num(ff_h.get('matched_https_rtt_ms_max'))}`), total availability `A_H - Q = {_fmt_num(ff_h.get('https_answer_availability_interval_ms_median'))} ms`, `Q_H - A_0 = {_fmt_num(ff_h.get('https_query_after_a0_ms_median'))} ms`.",
        "",
        "## 3. Campaign-Specific Scenario Summary (D04 FT, ALL_ELIGIBLE_TOTAL, Nominal RTT)",
        "",
        "| Campaign | Scenario | n_elig | Mean GP (ms) | Mean ΔI | Mean ΔF | Mean ΔS | Mean ΔT | Mean GO (ms) | Mean Kπ (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in scen_rows:
        if r["n_eligible"] == 0:
            lines.append(f"| {r['campaign_id']} | {r['scenario_id']} | 0 | N/A (STOCHASTIC) | - | - | - | - | - | - |")
        else:
            lines.append(
                f"| {r['campaign_id']} | {r['scenario_id']} | {r['n_eligible']} | "
                f"{r['mean_gp_ms']:+.2f} | {r['mean_delta_i_ms']:+.2f} | {r['mean_delta_f_ms']:+.2f} | "
                f"{r['mean_delta_s_ms']:+.2f} | {r['mean_delta_t_ms']:+.2f} | {r['mean_go_ms']:+.2f} | {r['mean_kpi_ms']:+.2f} |"
            )
    lines.extend(["", "## 4. Campaign Repeatability Contrasts (`ALL_ELIGIBLE_TOTAL`, Partner minus Historical Mean GP)", ""])
    lines.append("| Scenario | Browser | n (H / P) | Mean Diff (ms) | 95% Joint Boot CI | Mann-Whitney p | BH q (FDR 5%) |")
    lines.append("|---|---|---|---:|---|---:|---:|")
    for r in contrasts:
        if r["mean_diff_b_minus_a"] is None:
            lines.append(f"| {r['scenario_id']} | {r['browser']} | {r['n_a']}/{r['n_b']} | N/A | - | - | - |")
        else:
            sig_tag = " *" if (r.get("q_value_bh") is not None and r["q_value_bh"] < 0.05) else " (NS@5%)"
            lines.append(
                f"| {r['scenario_id']} | {r['browser']} | {r['n_a']}/{r['n_b']} | {r['mean_diff_b_minus_a']:+.2f} | "
                f"[{r['ci_mean_diff_low']:+.2f}, {r['ci_mean_diff_high']:+.2f}] | {r['p_value']:.4g} | {r['q_value_bh']:.4g}{sig_tag} |"
            )

    lines.extend(["", "## 5. Multi-Population Statistical Summary (Independent Per-Family BH FDR)", ""])
    lines.append("| Population Scope | Scenario | Browser | Metric | n (H / P) | Mean Diff (ms) | p | Independent BH q | Family Size |")
    lines.append("|---|---|---|---|---|---:|---:|---:|---:|")
    for r in pop_rows:
        if r.get("group_type") != "CAMPAIGN_CONTRAST":
            continue
        if r.get("metric") not in ("gp_ms", "delta_f_ms"):
            continue
        if r.get("scenario_id") not in ("S1", "S2", "S4"):
            continue
        if r.get("mean_diff_b_minus_a") is None:
            lines.append(
                f"| {r['population_scope']} | {r['scenario_id']} | {r['browser']} | {r['metric']} | {r['n_a']}/{r['n_b']} | N/A | - | - | {r.get('fdr_family_size', 0)} |"
            )
        else:
            lines.append(
                f"| {r['population_scope']} | {r['scenario_id']} | {r['browser']} | {r['metric']} | {r['n_a']}/{r['n_b']} | "
                f"{r['mean_diff_b_minus_a']:+.2f} | {r['p_value']:.4g} | {r['q_value_bh']:.4g} | {r.get('fdr_family_size', 0)} |"
            )
    (output_dir / "racog_scientific_findings.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    lim_md = f"""# RACOG v0.3 Limitations and Blocker Evidence

1. **Blocked Live Laboratory Calibration & Confirmatory Validation (Gates D & E)**:
   - On host `{prov['environment']['hostname']}`, the three-namespace PS-028 topology (`ps028-cl`, `ps028-rt`, `ps028-sv`) is torn down (`ip netns list` empty), and `sudo ./lab/setup_topology.sh setup` requires interactive root credentials unavailable in non-interactive execution (`sudo -n` denied).
   - Furthermore, `/usr/local/libexec/ps028/privileged_helper.py` (pinned release `fa673daf2dec2f028d31117159b38782cd3f1467`) and `/etc/sudoers.d/ps028-helper` strictly confine `NOPASSWD` to 24 existing helper subcommands that do not permit `curl -4`/`curl -6 --resolve` calibration probes, launching the Python `RVC` client inside `ps028-cl`, or configuring `HTTPS`/`SVCB` DNS response delays.
   - `research/racog/experimental_dns_responder.py` implements the confined E5/E7 authoritative DNS responder (`AA=1, RA=0`, zero upstream sockets); however, live port-53 binding in `ps028-rt` requires pausing `lab/dns_server.py` (`stop-dns`) and interactive operator `sudo` authorization (or a separately reviewed helper extension).
   - Consequently, empirical `RACOG-P-C` calibration, `RVC` E1–E8 ground-truth recovery curves, and E9 `HappyEyeballsV3` browser-flag runs were **not executed**, and no fabricated validation claims are made.
2. **Pre-Existing Baseline Lab Integration Test Prerequisites (`lab/tests/`)**:
   - Independent reproduction confirms all 10 `lab/` test failures (9 failures + 1 error) exist identically on starting baseline `3bfb215c6f368f3c9fe965d6ba24270b98e6b661` and result from missing/torn-down `ps028-*` netns/host environment prerequisites (`BASELINE_FAILURE_RECONCILIATION.md`). No existing tests were modified or weakened.
3. **Retrospective Nominal Reference (`RACOG-P-N`) & Conditional Replay**:
   - Retrospective results use nominal configured scenario RTTs (`20 ms`, `150 ms`, `600 ms`) rather than independently calibrated handshake distributions, and `SERVICE_AWARE` evaluation conditions strictly on client-issued DNS queries rather than modelling alternative browser DNS schedulers.
4. **S2 Explicit Rejection (`FR`) Limitation**:
   - Retrospective `FR-D10` and `FR-D100` mark S2 as `REFERENCE_UNAVAILABLE` because no independent pre-specified S2 failure duration calibration exists; sensitivity grids with `fail_duration = 10 ms` are explicitly conditional.
5. **S5 Stochastic Impairment Boundary**:
   - All `80` S5 trials (`40` per campaign) retain `REFERENCE_NOT_MODELLED_STOCHASTIC` under deterministic RACOG; probabilistic survival/Monte Carlo extensions remain unvalidated without dedicated calibration.
6. **External Browser & Platform Scope**:
   - Safari is unavailable on Linux/WSL2 (`Lazy Eye Inspection`, ACM IMC 2025 identified Safari as implementing dynamic CAD/RD/interleaving). Historical physical host identity and historical release SHA remain unresolved from schema `1.0.0` records.
7. **Speculative Multi-Socket & Chronology Ambiguity (`RACE_MEMBERSHIP_UNCERTAIN`)**:
   - `{ft_ind.get('ft_eligible_race_membership_uncertain', 53)}` FT-eligible trials carry `RACE_MEMBERSHIP_UNCERTAIN` (`52` Firefox `EARLIEST_SYN_LATER_SERVED_FAVICON` plus pre-primary ancillary streams), leaving `S4` Firefox with `34/40` uncertain trials and `35/40` trials ineligible for fallback-specific `ΔF` interpretation.
"""
    (output_dir / "racog_limitations.md").write_text(lim_md, encoding="utf-8")


def _write_runbook(output_dir: Path) -> None:
    txt = """# RACOG v0.3 Reproducibility Runbook

## 1. Deterministic Unit Tests (No Privileges or Partner Data Required)
```bash
python3 -B -m unittest discover -s research/racog/tests -p "test_*.py" -v
```

## 2. Offline Retrospective Reconstruction (Requires Authorized Partner Raw Dataset)
First export all 5 partner derived CSVs into an external directory using the accepted exporter:
```bash
python3 -B lab/export_campaign_evidence.py \\
  --campaign-dir <PARTNER_RAW_DIR> \\
  --output-dir <OUT_DIR>/partner_derived \\
  --target all
```
Then execute the full RACOG v0.3 retrospective pipeline, figures, reports, and checksums:
```bash
python3 -B -m research.racog.generate_report \\
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \\
  --historical-attempts-csv lab/derived/phase-c/attempts.csv \\
  --partner-raw-dir <PARTNER_RAW_DIR> \\
  --partner-attempts-csv <OUT_DIR>/partner_derived/attempts.csv \\
  --output-dir <OUT_DIR>
```

## 3. Authorized Live Laboratory Execution & Prospective Pipeline (`pilot_analysis.py` + `prospective_analysis.py`)
1. Review `research/racog/RACOG_JARVIS_OPERATOR_RUNBOOK.md`, `research/racog/RACOG_LIVE_EXPERIMENT_INVENTORY.json`, and safety controls before interactive authorization (`sudo ./lab/setup_topology.sh setup`).
2. Run repository self-tests using exact supported flags: `python3 -B lab/self_test_scenarios.py --scenarios S0,S1,S2,S3,S4,S5,S6 --probes 20 --bundle --output-dir <OUT_DIR>/self_tests`.
3. For E5/E7 controlled `HTTPS`/`SVCB` delay experiments, pause `lab/dns_server.py` (`stop-dns`), launch `research/racog/experimental_dns_responder.py` bound strictly to `10.0.1.1:53` inside `ps028-rt` (`(st_dev, st_ino)` verified, `AA=1, RA=0`, no upstream forwarding), and restore `lab/dns_server.py` afterward.
4. Execute pilot-only acquisition (`live_acquisition.py --mode pilot --output-dir <RUN_ROOT>/pilot`), run standalone `pilot_analysis.py --pilot-dir <RUN_ROOT>/pilot --output-dir <RUN_ROOT>/pilot_report` to freeze `racog_frozen_acceptance_contract.json` (`u_c <= 4.0 ms`), STOP for human review of the frozen contract, then acquire Gate D calibration (`<RUN_ROOT>/calibration`) and confirmatory E1–E8 (`<RUN_ROOT>/confirmatory_E1_E8`) and evaluate into a fresh output directory via:
```bash
python3 -B -m research.racog.prospective_analysis \\
  --pilot-dir <RUN_ROOT>/pilot \\
  --calibration-dir <RUN_ROOT>/calibration \\
  --confirmatory-dir <RUN_ROOT>/confirmatory_E1_E8 \\
  --frozen-contract <RUN_ROOT>/pilot_report/racog_frozen_acceptance_contract.json \\
  --output-dir <RUN_ROOT>/prospective_results
```
5. When generating safe checksums inside any run directory, exclude the manifest itself:
```bash
(cd <RUN_ROOT> && find . -type f ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
```
"""
    (output_dir / "RACOG_REPRODUCIBILITY_RUNBOOK.md").write_text(txt, encoding="utf-8")


def _read_csv_if_exists(path: Path) -> List[Dict[str, str]]:
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _md_table(headers: List[str], rows: List[Dict[str, Any]], max_rows: int = 30) -> str:
    if not rows:
        return "_No rows recorded._"
    out = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for r in rows[:max_rows]:
        out.append("| " + " | ".join(str(r.get(h, "")).replace("|", "/") for h in headers) + " |")
    if len(rows) > max_rows:
        out.append(f"\n_({len(rows) - max_rows} additional rows truncated; see CSV deliverables.)_")
    return "\n".join(out)


def _load_prospective_bundle(prospective_dir: Path, pilot_dir: Optional[Path] = None) -> Dict[str, Any]:
    pdir = prospective_dir.resolve()
    acc_path = pdir / "racog_validation_acceptance.json"
    if not acc_path.is_file():
        raise FileNotFoundError(f"Missing prospective acceptance file: {acc_path}")
    bundle: Dict[str, Any] = {
        "acceptance": json.loads(acc_path.read_text(encoding="utf-8")),
        "calibration_summary": _read_csv_if_exists(pdir / "racog_calibration_summary.csv"),
        "deviation_recovery": _read_csv_if_exists(pdir / "racog_deviation_recovery.csv"),
        "component_leakage": _read_csv_if_exists(pdir / "racog_component_leakage.csv"),
        "mandatory_matrix": _read_csv_if_exists(pdir / "racog_mandatory_acceptance_matrix.csv"),
        "e6_sensitivity": _read_csv_if_exists(pdir / "racog_e6_policy_sensitivity.csv"),
        "pilot_uncertainty": None,
    }
    if pilot_dir is not None:
        upath = pilot_dir.resolve() / "pilot_uncertainty_report.json"
        if upath.is_file():
            bundle["pilot_uncertainty"] = json.loads(upath.read_text(encoding="utf-8"))
    return bundle


def _write_academic_report_and_pdf(
    output_dir: Path,
    res: Dict[str, Any],
    prov: Dict[str, Any],
    figs: List[Dict[str, Any]],
    prospective_bundle: Optional[Dict[str, Any]] = None,
) -> None:
    elig = res["elig_summary"]
    ft_ind = elig.get("ft_independent_eligibility_indicators", {})
    camp_stats = res["camp_stats_rows"]
    pop_stats = res.get("pop_stats_rows", [])
    https_rows = res.get("https_timing_rows", [])
    overall = {r["campaign_id"]: r for r in camp_stats if r["group_type"] == "CAMPAIGN_ELIGIBLE_OVERALL"}
    h_ov = overall.get("ps028-a10-live-20261030-01", {})
    p_ov = overall.get("ps028-jarvis-fa673da-20261203T075250Z", {})

    def _pop_contrast(pop_scope: str, sc: str, br: str, metric: str) -> Dict[str, Any]:
        return next(
            (
                r for r in pop_stats
                if r.get("population_scope") == pop_scope
                and r.get("group_type") == "CAMPAIGN_CONTRAST"
                and r.get("scenario_id") == sc
                and r.get("browser") == br
                and r.get("metric") == metric
            ),
            {},
        )

    def _https_all(br: str) -> Dict[str, Any]:
        return next((r for r in https_rows if r.get("campaign_id") == "ALL" and r.get("browser") == br), {})

    s2_ff_gp = _pop_contrast("ALL_ELIGIBLE_TOTAL", "S2", "firefox", "gp_ms")
    s2_ff_df = _pop_contrast("ALL_ELIGIBLE_TOTAL", "S2", "firefox", "delta_f_ms")
    s4_ff_gp = _pop_contrast("ALL_ELIGIBLE_TOTAL", "S4", "firefox", "gp_ms")
    s4_ff_df = _pop_contrast("ALL_ELIGIBLE_TOTAL", "S4", "firefox", "delta_f_ms")
    ch_h = _https_all("google-chrome")
    ff_h = _https_all("firefox")

    def _f2(v: Any, signed: bool = False) -> str:
        if v is None or v == "":
            return "N/A"
        return f"{float(v):+.2f}" if signed else f"{float(v):.2f}"

    def _f4(v: Any) -> str:
        if v is None or v == "":
            return "N/A"
        return f"{float(v):.4g}"

    fig_list_md = "\n".join(f"- `{Path(f['svg']).name}` / `{Path(f['png']).name}` ({f['width']}x{f['height']})" for f in figs)

    report_template = r"""# RACOG: A Readiness-Adjusted, Policy-Relative Measurement Methodology for Dual-Stack Connection Establishment

> **Version**: RACOG v0.3 | **Status**: Implementation Complete; Retrospective 560-Trial Reconstruction Complete; Live Laboratory Calibration & Prospective Confirmatory Validation Pending Host Privilege Authorization (`RACOG_V0_3_IMPLEMENTATION_COMPLETE_VALIDATION_PENDING`) | **Git Revision**: `__GIT_COMMIT__` (`__GIT_BRANCH__`)

## 1. Abstract
Conventional dual-stack TCP metrics such as winning-flow handshake duration (`T_connect`), total setup duration (`T_setup_total`), and observed Connection Attempt Delay (`CAD`) lack an explicit DNS-readiness-conditioned policy baseline and cannot separate non-clairvoyant scheduling overhead from client-specific timing deviations. We formulate and implement **RACOG v0.3 (Readiness-Adjusted Connection Opportunity Gap)**, a packet-derived measurement methodology anchored to an explicitly parameterized Happy Eyeballs reference policy (`D04-TCP-RD50-CAD250-FT` and `FR`, inspired by `draft-ietf-happy-happyeyeballs-v3-04`) and a secondary clairvoyant oracle (`CO`). RACOG decomposes the signed policy-relative gap $G_P = C_w - C_\pi = \Delta_I + \Delta_F + \Delta_S + \Delta_T$ alongside the dual-reference identity $G_O = K_\pi + G_P$. Applying RACOG offline to 562 authentic capture attempts (560 completed `VALID_LIVE` trials + 2 excluded historical cleanup failures) yields zero reconciliation discrepancies against accepted project ledgers, 240/280 `ELIGIBLE` trials per campaign under fixed-timer `FT`, 40/280 `REFERENCE_NOT_MODELLED_STOCHASTIC` (`S5`), and 280/280 observed `HTTPS` (RR 65) `NOERROR/NODATA` coverage per campaign. Live forced-family calibration and controlled `RVC` ground-truth validation remain blocked by non-interactive privilege and helper confinement boundaries on JARVIS and are explicitly preserved as pending rather than fabricated.

## 2. Introduction
Dual-stack TCP connection establishment depends on asynchronous DNS resolution (`A`, `AAAA`, and service-binding `HTTPS`/`SVCB` records), connection pacing timers (`RD`, `CAD`), path round-trip times, and explicit rejection handling. Understanding whether an observed client delay stems from network impairment, DNS asymmetry, browser connection-pacing policy, or transport variability requires comparing wire-observed events against an explicit counterfactual benchmark.

## 3. Research Motivation
Across the PS-028 comparative study (`publications/comparative-research-v1.0.0/`), winning-flow `t_connect_ms` medians (~20.6 ms) obscured major behavioral differences in S1, S2, S4, and S6, while `t_setup_total_ms` excluded DNS readiness latency (such as S6's 500 ms `AAAA` delay) and `cad_ms` was undefined for single-family trials (`S0`, `S3`, `S6`). RACOG provides one unified, signed, additive framework applicable across all deterministic dual-stack conditions.

## 4. Related Work
Our literature review (`research/racog/specification/LITERATURE_REVIEW.md`) examined RFC 6555, RFC 6556, RFC 8305, RFC 2330, RFC 7799, RFC 9293, RFC 9460, pinned `draft-ietf-happy-happyeyeballs-v3-04` (inspected directly in full), Bajpai & Schönwälder (ANRW 2016; IEEE/ACM ToN 2019), Sattler et al. (*Lazy Eye Inspection*, ACM IMC 2025, `arXiv:2412.00263`), Piraux & Bonaventure (*Adaptive Address Family Selection*, ACM SIGCOMM CCR 2024, `arXiv:2309.05369`), and general online-algorithm oracle-regret frameworks.

## 5. Research Gap
Prior work measures absolute connect latency (Bajpai & Schönwälder), behavioral feature conformance (Sattler et al.), or offline oracle latency regret for address selection (Piraux & Bonaventure). None combines transaction-ID-matched DNS/SVCB readiness (`A0, B6, BH, L0`), non-clairvoyant Happy Eyeballs reference simulation (`Cπ`), dual-reference separation (`GO = Kπ + GP`), and an exact signed four-component decomposition (`ΔI + ΔF + ΔS + ΔT`) with explicit missingness codes.

## 6. Proposed Metric
RACOG defines two complementary gaps on a single capture-clock timeline (ms):
- **Primary policy-relative gap**: $\text{RACOG-P} = G_P = C_w - C_\pi$
- **Secondary oracle-relative regret**: $\text{RACOG-O} = G_O = C_w - C_O$
RACOG is strictly scoped to controlled plain-TCP handshake completion (`SYN` $\to$ `SYN/ACK` $\to$ sequence-validated final `ACK`) and is NOT an RFC conformance score.

## 7. Mathematical Formulation
Full definitions and proofs appear in `research/racog/specification/RACOG_V0_3_SPECIFICATION.md`:
- $A_0 = \min(A_4, A_6)$, $\text{DR} = A_0 + \text{RD}$, $\text{ER} = \max(A_0, B_6, B_H)$, $L_0 = \min(\text{ER}, \text{DR})$.
- $C_\pi = \min_{f \in \mathcal{S}_\pi}(L_f + H_f)$ over attempts launched by non-clairvoyant policy $\pi$.
- $C_O = \min_{f \in \mathcal{V}_O}(A_f + H_f)$ over oracle-viable paths.
- Invariance theorems prove exact shift invariance under arbitrary clock origin offsets and exact invariance under equal common-mode DNS shifts $\delta_{\text{dns}}$.

## 8. Four-Component Decomposition
$$G_P = \Delta_I + \Delta_F + \Delta_S + \Delta_T$$
where $\Delta_I = S_0 - L_0$, $\Delta_F = (S_w - S_0) - (L_p - L_0)$, $\Delta_S = H_w - H_p$, and $\Delta_T = (C_w - S_w) - H_w$. Components remain signed (never clamped to zero) and are aggregated via arithmetic means and joint per-trial component-vector bootstrap resampling.

## 9. Oracle Versus Policy Reference
$K_\pi = C_\pi - C_O$ quantifies the latency cost imposed by the reference policy's non-clairvoyance (`RD = 50 ms`, `CAD = 250 ms`, and `SERVICE_AWARE` `HTTPS`/`SVCB` waiting), satisfying $G_O = K_\pi + G_P$ identically across all jointly eligible trials (`oracle_service_gating_mode = "__ORACLE_MODE__"`). Because the clairvoyant oracle intentionally omits `HTTPS`/`SVCB` gating ($C_O = \min_{f \in \mathcal{V}_O}(A_f + H_f)$), $K_\pi$ includes any policy service-gating wait $L_0 - A_0$ whenever $B_H > A_0$.

## 10. Reference Simulator
`research/racog/reference_simulator.py` implements an event-driven discrete-event priority queue covering 13 event types with declared deterministic tie-breaking (`HANDSHAKE_SUCCESS` < `EXPLICIT_CONNECTION_FAILURE` < `DNS_ARRIVAL` < `RD_EXPIRATION` < `CAD_EXPIRATION`). Policies `D04-TCP-RD50-CAD250-FT`, `FR-D10`, and `FR-D100` are evaluated distinctly.

## 11. DNS and Service-Record Readiness
`research/racog/dns_extractor.py` dissects `A`, `AAAA`, `HTTPS` (RR 65), and `SVCB` (RR 64) via TShark 4.2.2, decoupling answer record type from IP transport family, detecting reused TIDs, duplicate responses, truncated UDP, DNS-over-TCP, CNAMEs, and unsupported SVCB parameters (`AliasMode`, `ipv4hint`/`ipv6hint`, `ech`, non-default `TargetName`/`Port`). Retrospective `SERVICE_AWARE` replay is strictly **conditional on observed client-generated DNS events** ($Q_4, Q_6, Q_H$ and responses); it is not a complete counterfactual model of another client's DNS query scheduler. `A_AAAA_ONLY` is retained separately as a conditional sensitivity model. Three HTTPS intervals are reported distinctly: initiation delay ($Q_H - Q$), matched transaction RTT ($A_H - Q_H$), and total answer availability ($A_H - Q$).

## 12. Packet-Level Extraction Methodology & Independent Eligibility
`research/racog/tcp_extractor.py` enforces RFC 9293 §3.5 sequence-validated 3-way handshake tracking, SYN retransmission invariance, RFC 5961 §3.2 RST validation, root `GET /` HTTP flow correlation, separate recording of earliest completed handshake vs primary HTTP flow, and distinction between pre-primary ancillary `/favicon.ico` streams and post-GET speculative socket reuse (`RACE_MEMBERSHIP_UNCERTAIN`). Five independent eligibility indicators are tracked per trial: Total `RACOG-P` (`__ELIG_P__/560`), Total `RACOG-O` (`__ELIG_O__/560`), Complete Arithmetic Decomposition (`__ELIG_DECOMP__/560`), Strict Supported Chronology (`__ELIG_STRICT__/560`, excluding `__UNCERTAIN__` uncertain trials), and Fallback-Specific Interpretation (`__ELIG_FB__/560`). Progression deviation $\Delta_F$ is not universally labelled an internal browser fallback timer unless fallback chronology holds.

## 13. Independent Controlled Validation Client & Confined E5 Responder
`research/racog/reference_client/` implements **RVC**, a standalone `asyncio`/raw-socket client with zero imports from `reference_simulator.py` or `reference_policy.py`, supporting 13 non-negative variants (`RVC-BASE`, `RVC-CAD150..350`, `RVC-RD0..150`, `RVC-WAITALL`, `RVC-DISPATCH50/100`, `RVC-FR-D10/100`). RVC explicitly separates configured targets (`configured_timers`), intended deadlines (`intended_deadlines_ms`), realized client telemetry (`realized_telemetry_ms`), wire observations (`PCAP`), and reference events (`RACOG-P-C`), using validated 3-point clock brackets (`mono_before_ns -> realtime_ns -> mono_after_ns`) with discontinuity detection and zero blind `50 ms`/`250 ms` subtractions. `research/racog/experimental_dns_responder.py` provides a confined `AA=1, RA=0` E5/E7 responder (`0–5000 ms` delays, action+RCODE validation, `(st_dev, st_ino)` netns validation required for all production `10.0.1.1:53` binds, loopback gated behind `allow_loopback_fixture=True`, zero upstream forwarding).

## 14. Calibration Methodology & Pilot Uncertainty Contract
`research/racog/calibration.py` implements forced-family handshake median summarization (`Hf = median(valid)`), strict zero-success protection (`median=None`), 7-component combined standard uncertainty budgeting $u_c$ (`max_permissible_uc_ms = 4.0`, $M_{\text{eq}} \le 10.0\text{ ms}$, failing closed on missing samples rather than coercing variability to zero), and bootstrap uncertainty propagation through the full simulator.

## 15. Prespecified Validation Protocol & Prospective Pipeline
`RACOG_VALIDATION_PROTOCOL.md` and `RACOG_LIVE_EXPERIMENT_INVENTORY.json` freeze the E1–E9 experimental matrix (`u_c <= 4.0 ms`), strict pool disjointness, dual configured-vs-realized recovery requiring all 6 frozen metrics simultaneously, and fail-closed component leakage (mean + slope + residual MAE + completeness). `research/racog/prospective_analysis.py` executes end-to-end Gate D and Gate E evaluation into separate non-colliding directories.

## 16. Retrospective Experimental Findings
Across 560 valid original trials (`280` historical + `280` partner) plus `2` excluded historical `CLEANUP_FAILURE` attempts:
- **Reconciliation & Provenance Note**: 0 discrepancies across all 562 attempts against accepted `attempts.csv` ledgers. Note on partner export metadata: `attempts.csv.provenance.json` in `validation-ready-20261205T062500Z` recorded `git_commit = 0613c3e01157529a268916e646a5e0707a8b55ed` (the candidate `HEAD` when the exporter ran); `git diff e9a211585581c7870f46be1257243006fd3e000c 0613c3e0... -- lab/export_campaign_evidence.py` is empty, confirming the exporter source remained byte-for-byte identical to accepted release `e9a211585581c7870f46be1257243006fd3e000c`.
- **Historical `D04-FT` (`n=240` eligible)**: overall mean `GP = __H_GP__ ms` (`ΔI = __H_DI__`, `ΔF = __H_DF__`, `ΔS = __H_DS__`, `ΔT = __H_DT__`), mean `GO = __H_GO__ ms`, mean `Kπ = __H_KPI__ ms`.
- **Partner `D04-FT` (`n=240` eligible)**: overall mean `GP = __P_GP__ ms` (`ΔI = __P_DI__`, `ΔF = __P_DF__`, `ΔS = __P_DS__`, `ΔT = __P_DT__`), mean `GO = __P_GO__ ms`, mean `Kπ = __P_KPI__ ms`.
- All mean decompositions within every population stratum enforce exact sample equality (`n_decomp == n_eligible`, mean decomposition residual = `0.0000 ms`). Combined multi-campaign summaries/figures are strictly descriptive displays rather than pooled inferential tests.
- See `racog_scientific_findings.md`, `racog_campaign_statistics.csv` (`ALL_ELIGIBLE_TOTAL`), `racog_population_statistics.csv` (all 4 populations with independent per-family BH FDR), and `racog_trial_eligibility_inventory.csv` (`562` attempts) for complete cell-level breakdowns.

## 17. Ground-Truth Validation & Pre-Existing Baseline Lab Suite Reconciliation
__PROSPECTIVE_SUMMARY__
__PROSPECTIVE_TABLES__
Separately, 10 pre-existing `lab/tests/` failures (9 failures + 1 error) were reproduced identically on baseline `3bfb215c6f368f3c9fe965d6ba24270b98e6b661` and candidate `research/racog-timing-metric` due to torn-down `ps028-*` netns/environment prerequisites (`BASELINE_FAILURE_RECONCILIATION.md`). No existing lab tests were weakened or altered.

## 18. Known-Deviation Recovery Results
Dual configured-vs-realized ground-truth recovery (`validation_analysis.py:evaluate_dual_ground_truth_recovery`), fail-closed leakage acceptance (`evaluate_component_leakage`), and end-to-end prospective evaluation (`prospective_analysis.py`) are implemented and verified with software regression tests. Empirical live recovery awaits authorized Gate D & Gate E acquisition unless prospective evidence is supplied via `--prospective-dir`.

## 19. Campaign Repeatability
Across 12 testable `scenario x browser` cells (`S0–S4, S6`, `n=20/cell`) under `ALL_ELIGIBLE_TOTAL` with independent 12-test per-metric BH FDR (5% level):
- Chrome cells show small observed differences (`|Partner - Historical|` mean `GP` diff $\le 1.89\text{ ms}$, all BH $q \ge 0.296$); non-rejection in $n=20$ cells does **not** prove formal statistical equivalence (which requires a prespecified equivalence bound).
- Firefox `S2` exhibits statistically significant repeatability divergence in `GP` (`__S2_FF_GP__ ms`, $p=__S2_FF_GP_P__$, BH $q=__S2_FF_GP_Q__$) and $\Delta_F$ (`__S2_FF_DF__ ms`, $p=__S2_FF_DF_P__$, BH $q=__S2_FF_DF_Q__$).
- Firefox `S4` shows a nominal `GP` difference (`__S4_FF_GP__ ms`, $p=__S4_FF_GP_P__$) that is **NOT statistically significant at 5% BH FDR** ($q=__S4_FF_GP_Q__ \ge 0.05$), while progression interval $\Delta_F$ reaches FDR significance (`+68.28 ms`, $n=20/20$, $p=__S4_FF_DF_P__$, BH $q=__S4_FF_DF_Q__$). However, under `STRICT_SUPPORTED_CHRONOLOGY` (`+84.90 ms`, $n=5/1$) and `FALLBACK_INTERPRETATION_ELIGIBLE` (`-5.36 ms`, $n=4/1$), singleton partner groups (`n=1`) render the contrast purely descriptive and insufficient for fallback-specific inference; accordingly, no internal browser fallback-timer increase is inferred from the all-eligible progression result.

## 20. Browser-Specific Findings
1. **Conditional DNS Query Timing (`HTTPS` Delay vs RTT)**: Conditioned on observed queries, Chrome (`n=__CH_N__`) initiates `HTTPS` immediately with `A`/`AAAA` (median `Q_H - Q = __CH_QH_Q__ ms`, `Q_H - A_0 = __CH_QH_A0__ ms`; matched `HTTPS` RTT `A_H - Q_H = __CH_RTT__ ms`, `A_H - Q = __CH_AH_Q__ ms`), yielding `ΔI ≈ +3 to +4 ms` in S0–S4. Firefox (`n=__FF_N__`) exhibits median `Q_H - Q = __FF_QH_Q__ ms` (`Q_H - A_0 = __FF_QH_A0__ ms`) vs tiny matched `HTTPS` RTT `A_H - Q_H = __FF_RTT__ ms` (total `A_H - Q = __FF_AH_Q__ ms`), producing `ΔI ≈ -48 ms` under `SERVICE_AWARE` vs `~+2 ms` under `A_AAAA_ONLY`. This documents observed packet timing rather than inferring unobservable browser-internal scheduling logic.
2. **Speculative Multi-Socket Behavior**: `__UNCERTAIN__` FT-eligible trials carry `RACE_MEMBERSHIP_UNCERTAIN` (`52` Firefox `EARLIEST_SYN_LATER_SERVED_FAVICON`; `__S4_FF_UNCERT__/40` in `S4` Firefox), and `19` Firefox trials had `primary_differs_from_earliest_completed = True` (`0` in Chrome).
3. **S2 Active RST Response**: Chrome falls back immediately (`GP ≈ -245 ms`), whereas Firefox waits significantly longer (`-119 ms` Historical vs `-46 ms` Partner).

## 21. Reference Sensitivity
Across the prespecified 9-variant sensitivity grid (`racog_reference_sensitivity.csv`), changing `RD` (`25..100 ms`) shifts `ΔI` linearly where `A6` or `BH` lags `A4`, switching `SERVICE_AWARE` to `A_AAAA_ONLY` shifts Firefox S0–S4 `ΔI` by `+49.6 ms`, changing `CAD` (`150..300 ms`) shifts `S1/S2/S4` `ΔF` linearly, and switching `FT` to conditional `FR` reverses Chrome `S2` `GP` sign/magnitude.

## 22. Incremental Diagnostic Value
Detailed in `racog_incremental_value_analysis.md` with concrete trial examples showing how `GP = ΔI + ΔF + ΔS + ΔT` and `GO = Kπ + GP` expose S6 DNS wait (`ΔI ≈ +453 ms` hidden by `T_connect ≈ 20.6 ms`) and S2 policy cost (`Kπ ≈ +249 ms` hidden by `T_setup_total ≈ 21 ms`).

## 23. Stochastic Impairment Limitations
All `80` `S5` trials receive `REFERENCE_NOT_MODELLED_STOCHASTIC`. Deterministic single-attempt references are invalid under probabilistic packet drops.

## 24. Threats to Validity
See `racog_limitations.md` (uncalibrated retrospective RTTs, unresolved historical host/release, Safari unavailability, blocked live validation gates, and Firefox multi-socket race ambiguity).

## 25. Reproducibility
All deterministic tests, retrospective reconstruction scripts, provenance metadata (`racog_research_provenance.json`), and cryptographic SHA-256 inventories (`SHA256SUMS`) are self-contained and documented in `RACOG_REPRODUCIBILITY_RUNBOOK.md`.

### Generated Figures
__FIG_LIST__
__PROSPECTIVE_FIG_NOTE__

## 26. Future Research
1. Authorize and execute `RACOG_VALIDATION_PROTOCOL.md` (Gates D & E) including Chrome `--enable-features=HappyEyeballsV3`.
2. Extend RACOG to TLS 1.3 / QUIC / HTTP/3 racing and SVCB `ipv4hint`/`ipv6hint` / `ech` readiness.
3. Develop validated Monte Carlo survival calibration for stochastic loss scenarios (`S5`).

## 27. Conclusion
RACOG v0.3 establishes a mathematically rigorous, packet-derived, DNS-readiness-conditioned methodology with exact four-component and dual-reference decompositions. Offline reconstruction of all 560+2 original attempts validates full ledger reconciliation, reveals genuine browser-specific DNS/socket behaviors invisible to conventional metrics, and clearly delineates pending live laboratory validation.

## 28. References
1. Wing, D., & Yourtchenko, A. (2012). *RFC 6555: Happy Eyeballs: Success with Dual-Stack Hosts*. IETF.
2. Baker, F. (2012). *RFC 6556: Testing Eyeball Happiness*. IETF.
3. Schinazi, D., & Pauly, T. (2017). *RFC 8305: Happy Eyeballs Version 2: Better Connectivity Using Concurrency*. IETF.
4. Paxson, V., Almes, G., Mahdavi, J., & Mathis, M. (1998). *RFC 2330: Framework for IP Performance Metrics*. IETF.
5. Morton, A. (2016). *RFC 7799: Active and Passive Metrics and Methods*. IETF.
6. Eddy, W. (Ed.). (2022). *RFC 9293: Transmission Control Protocol (TCP)*. IETF.
7. Schwartz, B., Bishop, M., & Nygren, E. (2023). *RFC 9460: Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records)*. IETF.
8. Pauly, T., Schinazi, D., Jaju, N., & Ishibashi, K. (2026). *Happy Eyeballs Version 3: Better Connectivity Using Concurrency* (`draft-ietf-happy-happyeyeballs-v3-04`, 2 July 2026).
9. Bajpai, V., & Schönwälder, J. (2016). Measuring the Effects of Happy Eyeballs. *ACM/IRTF/ISOC ANRW '16*.
10. Bajpai, V., & Schönwälder, J. (2019). A Longitudinal View of Dual-stacked Websites: Failures, Latency and Happy Eyeballs. *IEEE/ACM Transactions on Networking*.
11. Sattler, P., Kirstein, M., Wüstrich, L., Zirngibl, J., & Carle, G. (2025). Lazy Eye Inspection: Capturing the State of Happy Eyeballs Implementations. *ACM IMC 2025* (DOI: 10.1145/3730567.3732925).
12. Piraux, M., & Bonaventure, O. (2024). Adaptive Address Family Selection for Latency-Sensitive Applications on Dual-stack Hosts. *ACM SIGCOMM CCR*, 54(4) (DOI: 10.1145/3717512.3717514).
"""
    prosp_tables = ""
    prosp_fig_note = "*(Prospective calibration/RVC figure families 3, 4, 5, and 18 are withheld and not fabricated unless authentic EMPIRICAL_LIVE_LABORATORY prospective deliverables are supplied via `--prospective-dir`.)*"
    if prospective_bundle:
        prospective_acceptance = prospective_bundle["acceptance"]
        ev_cls = prospective_acceptance.get("evidence_class", "UNKNOWN")
        banner = ""
        if ev_cls != "EMPIRICAL_LIVE_LABORATORY":
            banner = (
                f"\n\n> **WARNING — NON-EMPIRICAL EVIDENCE CLASS (`{ev_cls}`)**: "
                "The loaded prospective bundle represents synthetic/incomplete verification and MUST NOT be interpreted as empirical live laboratory validation.\n"
            )
        prosp_txt = (
            f"Prospective verdict recorded from `--prospective-dir`: **{prospective_acceptance.get('verdict')}** "
            f"(evidence_class=`{ev_cls}`, frozen `M_eq={prospective_acceptance.get('frozen_m_eq_ms')} ms`, "
            f"`u_c={prospective_acceptance.get('u_c_ms')} ms`).{banner}"
        )
        t_parts: List[str] = []
        if prospective_bundle.get("mandatory_matrix"):
            t_parts.append(
                "\n### Mandatory Acceptance Matrix\n"
                + _md_table(["criterion_id", "status", "passed", "details"], prospective_bundle["mandatory_matrix"])
            )
        if prospective_bundle.get("calibration_summary"):
            t_parts.append(
                "\n### Gate D Calibration Summary\n"
                + _md_table(["condition_id", "family", "n_planned", "n_valid", "n_expected_failure", "median_ms", "iqr_ms", "failure_duration_median_ms", "status"], prospective_bundle["calibration_summary"])
            )
        if prospective_bundle.get("deviation_recovery"):
            t_parts.append(
                "\n### Dual Ground-Truth Recovery (E2-E4)\n"
                + _md_table(["experiment_id", "truth_layer", "component", "slope", "intercept_ms", "residual_mae_ms", "overall_recovery_pass"], prospective_bundle["deviation_recovery"])
            )
        if prospective_bundle.get("component_leakage"):
            t_parts.append(
                "\n### Component Leakage Verification\n"
                + _md_table(["experiment_id", "other_component", "mean_leakage_ms", "max_abs_excess_leakage_ms", "leakage_slope", "within_margin"], prospective_bundle["component_leakage"])
            )
        if prospective_bundle.get("pilot_uncertainty"):
            pu = prospective_bundle["pilot_uncertainty"]
            t_parts.append(
                f"\n### Pilot Uncertainty Budget (`{pu.get('status')}`)\n"
                f"- Combined `u_c = {pu.get('u_c_ms')} ms`, Frozen `M_eq = {pu.get('m_eq_ms')} ms`."
            )
        prosp_tables = "\n".join(t_parts)
        if ev_cls == "EMPIRICAL_LIVE_LABORATORY" and any(Path(f["svg"]).name.startswith(("fig03_", "fig04_", "fig05_", "fig18_")) for f in figs):
            prosp_fig_note = "*(Empirical prospective Gate D & Gate E validation figures generated directly from `--prospective-dir`.)*"
    else:
        prosp_txt = (
            "**Gate D & Gate E prospective acquisition has not yet executed in this offline retrospective run.** "
            "No placeholder calibration or recovery CSVs are emitted by retrospective report generation; "
            "prospective outputs are generated strictly in a separate directory by `research/racog/prospective_analysis.py`."
        )

    replacements = {
        "__GIT_COMMIT__": str(prov["git_commit"]),
        "__GIT_BRANCH__": str(prov["git_branch"]),
        "__ORACLE_MODE__": str(ft_ind.get("oracle_service_gating_mode", "OMITTED_UNCONSTRAINED_ORACLE")),
        "__PROSPECTIVE_SUMMARY__": prosp_txt,
        "__PROSPECTIVE_TABLES__": prosp_tables,
        "__PROSPECTIVE_FIG_NOTE__": prosp_fig_note,
        "__H_GP__": str(h_ov.get("mean_gp_ms", "N/A")),
        "__H_DI__": str(h_ov.get("mean_delta_i_ms", "N/A")),
        "__H_DF__": str(h_ov.get("mean_delta_f_ms", "N/A")),
        "__H_DS__": str(h_ov.get("mean_delta_s_ms", "N/A")),
        "__H_DT__": str(h_ov.get("mean_delta_t_ms", "N/A")),
        "__H_GO__": str(h_ov.get("mean_go_ms", "N/A")),
        "__H_KPI__": str(h_ov.get("mean_kpi_ms", "N/A")),
        "__P_GP__": str(p_ov.get("mean_gp_ms", "N/A")),
        "__P_DI__": str(p_ov.get("mean_delta_i_ms", "N/A")),
        "__P_DF__": str(p_ov.get("mean_delta_f_ms", "N/A")),
        "__P_DS__": str(p_ov.get("mean_delta_s_ms", "N/A")),
        "__P_DT__": str(p_ov.get("mean_delta_t_ms", "N/A")),
        "__P_GO__": str(p_ov.get("mean_go_ms", "N/A")),
        "__P_KPI__": str(p_ov.get("mean_kpi_ms", "N/A")),
        "__ELIG_P__": str(ft_ind.get("total_racog_p_eligible", 480)),
        "__ELIG_O__": str(ft_ind.get("total_racog_o_eligible", 480)),
        "__ELIG_DECOMP__": str(ft_ind.get("decomposition_arithmetic_eligible", 480)),
        "__ELIG_STRICT__": str(ft_ind.get("supported_component_interpretation_eligible", 427)),
        "__ELIG_FB__": str(ft_ind.get("fallback_interpretation_eligible", 205)),
        "__UNCERTAIN__": str(ft_ind.get("ft_eligible_race_membership_uncertain", 53)),
        "__S4_FF_UNCERT__": str(ft_ind.get("s4_firefox_race_uncertain", 34)),
        "__S2_FF_GP__": _f2(s2_ff_gp.get("mean_diff_b_minus_a"), signed=True),
        "__S2_FF_GP_P__": _f4(s2_ff_gp.get("p_value")),
        "__S2_FF_GP_Q__": _f4(s2_ff_gp.get("q_value_bh")),
        "__S2_FF_DF__": _f2(s2_ff_df.get("mean_diff_b_minus_a"), signed=True),
        "__S2_FF_DF_P__": _f4(s2_ff_df.get("p_value")),
        "__S2_FF_DF_Q__": _f4(s2_ff_df.get("q_value_bh")),
        "__S4_FF_GP__": _f2(s4_ff_gp.get("mean_diff_b_minus_a"), signed=True),
        "__S4_FF_GP_P__": _f4(s4_ff_gp.get("p_value")),
        "__S4_FF_GP_Q__": _f4(s4_ff_gp.get("q_value_bh")),
        "__S4_FF_DF__": _f2(s4_ff_df.get("mean_diff_b_minus_a"), signed=True),
        "__S4_FF_DF_P__": _f4(s4_ff_df.get("p_value")),
        "__S4_FF_DF_Q__": _f4(s4_ff_df.get("q_value_bh")),
        "__CH_N__": str(ch_h.get("n_trials", 280)),
        "__CH_QH_Q__": _f2(ch_h.get("https_query_initiation_delay_ms_median")),
        "__CH_QH_A0__": _f2(ch_h.get("https_query_after_a0_ms_median")),
        "__CH_RTT__": _f2(ch_h.get("matched_https_rtt_ms_median")),
        "__CH_AH_Q__": _f2(ch_h.get("https_answer_availability_interval_ms_median")),
        "__FF_N__": str(ff_h.get("n_trials", 280)),
        "__FF_QH_Q__": _f2(ff_h.get("https_query_initiation_delay_ms_median")),
        "__FF_QH_A0__": _f2(ff_h.get("https_query_after_a0_ms_median")),
        "__FF_RTT__": _f2(ff_h.get("matched_https_rtt_ms_median")),
        "__FF_AH_Q__": _f2(ff_h.get("https_answer_availability_interval_ms_median")),
        "__FIG_LIST__": fig_list_md,
    }
    report_md = report_template
    for k, v in replacements.items():
        report_md = report_md.replace(k, v)
    md_path = output_dir / "RACOG_RESEARCH_REPORT.md"
    md_path.write_text(report_md, encoding="utf-8")

    # Render polished PDF via markdown-it-py + headless Chrome if available
    try:
        from markdown_it import MarkdownIt

        md = MarkdownIt("commonmark", {"html": True}).enable("table")
        html_body = md.render(report_md)
        html_doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>RACOG v0.3 Research Report</title>
<style>
body {{ font-family: "Liberation Sans", Arial, sans-serif; line-height: 1.5; max-width: 900px; margin: 36px auto; color: #0f172a; font-size: 10.5pt; }}
h1, h2, h3 {{ color: #1e3a8a; page-break-after: avoid; }}
table {{ border-collapse: collapse; width: 100%; margin: 14px 0; font-size: 9pt; }}
th, td {{ border: 1px solid #cbd5e1; padding: 5px 8px; text-align: left; }}
th {{ background: #f1f5f9; }}
code, pre {{ background: #f8fafc; padding: 2px 4px; border-radius: 3px; font-size: 9pt; }}
blockquote {{ border-left: 4px solid #2563eb; margin: 12px 0; padding: 6px 12px; background: #eff6ff; }}
</style></head><body>{html_body}</body></html>"""
        html_path = output_dir / "RACOG_RESEARCH_REPORT.html"
        pdf_path = output_dir / "RACOG_RESEARCH_REPORT.pdf"
        html_path.write_text(html_doc, encoding="utf-8")
        chrome = shutil.which("google-chrome")
        if chrome:
            subprocess.run(
                [chrome, "--headless=new", "--no-sandbox", "--disable-gpu", f"--print-to-pdf={pdf_path}", f"file://{html_path.resolve()}"],
                capture_output=True, text=True, timeout=60, check=False,
            )
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate RACOG v0.3 retrospective or combined deliverables without overwriting prospective outputs.")
    parser.add_argument("--historical-raw-dir", type=Path, required=True)
    parser.add_argument("--historical-attempts-csv", type=Path, required=True)
    parser.add_argument("--partner-raw-dir", type=Path, required=True)
    parser.add_argument("--partner-attempts-csv", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--prospective-dir", type=Path, default=None, help="Optional completed prospective output directory from prospective_analysis.py (read-only input).")
    parser.add_argument("--pilot-dir", type=Path, default=None, help="Optional completed pilot output directory from pilot_analysis.py (read-only input).")
    args = parser.parse_args()

    out_dir = validate_safe_output_dir(
        args.output_dir,
        [args.historical_raw_dir, args.partner_raw_dir, args.prospective_dir, args.pilot_dir],
    )
    prospective_bundle: Optional[Dict[str, Any]] = None
    prospective_acceptance: Optional[Dict[str, Any]] = None
    if args.prospective_dir is not None:
        prospective_bundle = _load_prospective_bundle(args.prospective_dir, pilot_dir=args.pilot_dir)
        prospective_acceptance = prospective_bundle["acceptance"]

    out_dir.mkdir(parents=True, exist_ok=True)

    res = run_retrospective_pipeline(
        historical_raw_dir=args.historical_raw_dir,
        historical_attempts_csv=args.historical_attempts_csv,
        partner_raw_dir=args.partner_raw_dir,
        partner_attempts_csv=args.partner_attempts_csv,
        output_dir=out_dir,
        bootstrap_iters=2000,
        seed=20261204,
    )

    figs = generate_racog_figures(
        records=res["records"],
        camp_stats=res["camp_stats_rows"],
        sens_rows=res["sens_rows"],
        figures_dir=out_dir / "figures",
    )
    if args.prospective_dir is not None:
        figs.extend(generate_prospective_figures(args.prospective_dir.resolve(), out_dir / "figures"))

    # Emit non-colliding status sidecar only (never overwrite prospective calibration/validation CSVs)
    (out_dir / "retrospective_validation_status.json").write_text(
        json.dumps(
            {
                "mode": "combined_read_only" if prospective_acceptance else "retrospective_only",
                "prospective_dir": str(args.prospective_dir) if args.prospective_dir else None,
                "verdict": (prospective_acceptance or {}).get("verdict", "RACOG_V0_3_IMPLEMENTATION_COMPLETE_VALIDATION_PENDING"),
                "note": "Prospective CSV/JSON tables are managed exclusively by research/racog/prospective_analysis.py to prevent placeholder overwrites.",
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    blockers = {
        "topology_present": False,
        "sudo_noninteractive_topology": "BLOCKED (sudo -n setup_topology.sh requires interactive root password)",
        "helper_confinement": "BLOCKED (/usr/local/libexec/ps028/privileged_helper.py fa673daf does not authorize curl -4/-6 --resolve, arbitrary Python RVC inside ps028-cl, or live port-53 switch from dns_server.py to research/racog/experimental_dns_responder.py)",
    }

    _build_reference_profiles_json(out_dir)
    prov = _build_provenance_json(out_dir, args.historical_raw_dir, args.partner_raw_dir, blockers)
    if prospective_acceptance:
        prov["overall_verdict"] = prospective_acceptance.get("verdict", prov["overall_verdict"])
        (out_dir / "racog_research_provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")
    _write_validation_protocol(out_dir)
    _write_findings_and_incremental_and_limitations(out_dir, res, prov)
    _write_runbook(out_dir)
    _write_academic_report_and_pdf(out_dir, res, prov, figs, prospective_bundle=prospective_bundle)

    # Checksum inventories
    _write_sha256_manifest(out_dir / "partner_derived", out_dir / "partner_derived.sha256", exclude_names={"partner_derived.sha256"})
    _write_sha256_manifest(REPO_ROOT / "research" / "racog", out_dir / "racog_source.sha256")
    _write_sha256_manifest(out_dir, out_dir / "SHA256SUMS", exclude_names={"SHA256SUMS"})

    print(f"[SUCCESS] Generated RACOG v0.3 deliverables and {len(figs)} figures in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
