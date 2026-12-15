# PS-028 Phase D to N3 Scientific Research Traceability Crosswalk

**High-Level Status:** **Phase D — Empirical Research Objectives Realized and Expanded through National-Round N3, with Partner Replication and Comparative Research Completed Separately.**

> [!NOTE]
> **Historical Clarification & Preservation:**
> During November 2026 regional-round delivery (`regional/ps028-phase-cd`, `regional/phase-e-demo-readiness`), Phase D live sweeps were formally paused by owner directive (`docs/phase-cd/phase-d-paused.md`) and produced **simulation-only** artifacts under `lab/derived/phase-d/` (`is_simulation=true`). Those historical simulation artifacts remain **preserved untouched** as historical modeling records and are never conflated with genuine measurements.
>
> Under subsequent national-round authorization (`N3.0–N3.7`), the empirical research objectives originally motivated by Phase D were resumed, methodologically refined, and executed as genuine controlled browser experiments (`1,020` eligible observations in `research/release-data/n3-v1.2/`), while D5 partner replication was completed separately via the December 2026 `JARVIS` campaign (`280` valid trials, `publications/comparative-research-v1.0.0/`).

---

## 1. Summary Crosswalk (D1–D5 & Beyond Phase D)

| Original Requirement | Original Phase D Scope (Nov 2026) | Subsequent Realization / Evidence | Status Classification | Unexecuted / Deferred Subrequirements |
|---|---|---|---|---|
| **D1 — Target IPv6 RTT Delay Sweeps** | Simulation-only RTT sweeps (`lab/run_research_sweep.py`, `lab/derived/phase-d/d1_rtt_sweep.csv`, 0–800 ms screening + 200–350 ms fine grid) | Realized via `N3.1-B` impairment engine, `N3.1-C` blocked runner, `N3.2-A` calibration, `N3.2-B` pilot, `N3.3` coarse sweep, and `N3.3` confirmatory RTT crossover (`540` eligible slots, `18` cells, `30`/cell; Chrome `157.0.8103.50`, Firefox `162.0`; `n3-v1.2`) | **REALIZED UNDER REVISED EXPERIMENTAL DESIGN** / **COMPLETED THROUGH N3**; `lab/derived/phase-d/` is **HISTORICAL SIMULATION ARTIFACT — PRESERVED** | Original `0–800 ms` full continuous simulation grid (`>600 ms` and `<200 ms` in N3.3) not executed as a live browser sweep; N3.3 used `200–600 ms` at `25 ms` steps (`200, 225, 250, 275, 300, 325, 350, 400, 425, 450, 500, 600` etc. across `9` RTT levels × `2` browsers = `18` cells). |
| **D2 — DNS Resolution-Delay Research** | Independent one-factor `A`-delay and `AAAA`-delay sweeps extending to `800 ms` (`d2_dns_sweep.csv`) | Expanded into `N3.4` 2D DNS–RTT interaction (`240` eligible slots, `12` cells, `20`/cell; IPv6 RTT `300, 450 ms` × `AAAA` delay `0, 100, 250 ms`; `n3-v1.2`) | **REALIZED UNDER REVISED EXPERIMENTAL DESIGN** / **COMPLETED THROUGH N3**; `lab/derived/phase-d/` is **HISTORICAL SIMULATION ARTIFACT — PRESERVED** | **ORIGINAL SUBREQUIREMENT NOT EXECUTED**: Separate one-factor `A`-delay sweeps and `AAAA`-delay sweeps extending to `800 ms` were not executed as live browser experiments. |
| **D3 — Statistical Modeling & Visualizations** | Simulation-watermarked plots (`lab/plot_research_sweeps.py`, `d1_rtt_crossover_curve.svg`) | Realized with genuine data (`N3.3–N3.7`): fallback probability curves, Wilson 95% CIs, discrete crossover brackets, linear interpolation, paired-block bootstrap CIs, `N3.4`/`N3.5` heatmaps, packet-vs-connection plots, ECDFs, histograms/box plots, representative packet timelines, `N3.6` synthesis, and interactive `/n3-explorer` (`n3-v1.2`) | **COMPLETED THROUGH N3**; `lab/derived/phase-d/` plots are **HISTORICAL SIMULATION ARTIFACT — PRESERVED** | None for empirical N3 scope; original simulation plots remain historical artifacts. |
| **D4 — Firefox Comparative Analysis** | Qualitative comparison between October Firefox `159.0` and published Firefox `132.0` (`docs/phase-cd/firefox_comparative_analysis.md`) | Preserved Firefox `132.0` vs `159.0` comparison and extended with December partner Firefox `159.0` (`280` trials) and N3 Firefox `162.0` observations (`n3-v1.2`), strictly qualified against environmental differences | **COMPLETED QUALITATIVE LITERATURE COMPARISON** | Formal cross-study equivalence or internal browser timer identification is excluded by design (external measurements only). |
| **D5 — Multi-Host Readiness & Partner Replication** | Offline partner manifest & runbook (`PENDING authentic evidence`) | Completed separately via December 2026 `JARVIS` partner replication (`280` valid trials, `1,402` raw checksums, campaign-agnostic export, R1–R5 comparative publication across `560` valid trials) | **COMPLETED THROUGH PARTNER REPLICATION** | **ORIGINAL SUBREQUIREMENT NOT EXECUTED**: Independent partner-host or native-Linux replication of the full N3 multidimensional matrix was not executed; October physical-host identity remains unresolved from schema `1.0.0` raw records. |
| **Beyond Phase D — N3.5 SYN-Loss Characterization** | Not in original Phase D protocol (expanded beyond S5 fixed-point) | `240` eligible slots (`242` physical attempts, `2` initial wrapper-provenance failures recovered on retry), `12` cells, IPv6 RTT `150, 300 ms` × SYN loss `0%, 50%, 100%`, router `nftables` counter conservation & retransmission attribution (`n3-v1.2`) | **COMPLETED THROUGH N3** | Joint nonzero `AAAA` delay × nonzero SYN loss explicitly labeled `UNMEASURED`. |
| **Amendment A6 (Uniform `tc netem` Qdisc)** | Nominal `0 ms` conditions must use explicit `tc netem` qdisc structure | Applied across `lab/impair.py` N3 parameterized impairment engine (`forward_ms + reverse_ms = rtt_ms` splitting) and baseline verification | **COMPLETED THROUGH N3** | N/A |
| **Amendment A11 / Req #17 (Live S5 Socket-Probe Validation)** | `n = 200` live IPv6 SYN probes with 99% Clopper–Pearson interval | Executed in `N1.3-B` (`200` initial IPv6 SYN probes, `85` observed drops = `42.5%`, 99% Clopper–Pearson CI `[33.5192%, 51.8467%]`; V5 `INCONCLUSIVE` preserved; V6 offline reanalysis `PASS_COMPATIBLE`) | **COMPLETED THROUGH N1.3-B** | N/A |

---

## 2. Detailed Empirical Findings vs. Historical Simulation Artifacts

### 2.1 D1 vs. N3.3 IPv6 RTT Crossover (`540` Eligible Slots, `18` Cells, `30`/Cell)
- **Historical Simulation (`lab/derived/phase-d/d1_rtt_sweep.csv`)**: Synthetic simulation model (`is_simulation=true`) — preserved untouched; **never** cited as empirical evidence.
- **Genuine N3.3 Confirmatory Evidence (`research/release-data/n3-v1.2/`)**:
  - **Google Chrome `157.0.8103.50`**: Observed discrete crossover bracket **`300–325 ms`** (`1/30` qualified fallback at `300 ms`, `29/30` at `325 ms`), linearly interpolated crossover **`312.50 ms`** (block-bootstrap 95% CI: **`311.11–313.89 ms`**).
  - **Mozilla Firefox `162.0`**: Observed discrete crossover bracket **`400–425 ms`** (`0/30` at `400 ms`, `17/30` at `425 ms`), linearly interpolated crossover **`422.06 ms`** (block-bootstrap 95% CI: **`417.05–430.26 ms`**).
  - **Paired Cross-Browser Difference (Firefox − Chrome)**: **`109.56 ms`** (paired-block bootstrap 95% CI: **`104.55–117.30 ms`**, `1,000` valid draws).

### 2.2 D2 vs. N3.4 DNS–RTT Interaction (`240` Eligible Slots, `12` Cells, `20`/Cell)
- **Genuine N3.4 Evidence (`research/release-data/n3-v1.2/`)**:
  - **At `300 ms` IPv6 RTT**: Chrome `0/20` qualified fallbacks across `0, 100, 250 ms` `AAAA` delays; Firefox `0/20` (`0 ms`), `3/20` (`100 ms`, `15.00%`, Wilson 95% CI `[0.05, 0.36]`), `20/20` (`250 ms`, `100.00%`, Wilson 95% CI `[0.84, 1.00]`).
  - **At `450 ms` IPv6 RTT**: Both Chrome and Firefox exhibited `20/20` (`100.00%`) qualified fallbacks across `0, 100, 250 ms` `AAAA` delays.
- **Explicit Scope Boundary**: The original D2 protocol's separate one-factor `A`-delay and `AAAA`-delay sweeps up to `800 ms` were **not** executed (`ORIGINAL SUBREQUIREMENT NOT EXECUTED`).

### 2.3 D5 vs. Partner Replication & Single-Host N3 Qualification
- **Partner Replication (`publications/comparative-research-v1.0.0/`)**: Completed on `JARVIS` (`280/280` valid trials, `1,402` raw-file checksums, combined `560` valid N2 trials). Historical October physical-host identity remains unresolved from schema `1.0.0` records.
- **N3 Confirmatory Scope**: Executed on a single controlled Ubuntu 24.04 LTS WSL2 host (`OBSERVED_RUNTIME_ELF` browser provenance); cross-host replication of the N3 multidimensional matrix was not executed and remains deferred beyond the Grand Finals scope.

### 2.4 Beyond Phase D: N3.5 SYN-Loss & N1.3-B Live S5 Probe
- **N3.5 (`240` Eligible Slots, `242` Attempts, `12` Cells)**: `0%` SYN loss (`0/20` fallbacks at `150` and `300 ms`), `100%` SYN loss (`20/20` fallbacks at `150` and `300 ms`), `50%` SYN loss (`150 ms`: Chrome `5/20`, Firefox `3/20`; `300 ms`: Chrome `3/20`, Firefox `11/20` with `22/41` = `53.66%` counted router SYN drops and verified `nftables` counter conservation).
- **N1.3-B Live S5 Socket Probe**: `200` initial IPv6 SYN probes, `85` observed drops (`42.5%`, 99% Clopper–Pearson `[33.5192%, 51.8467%]`); original V5 `INCONCLUSIVE` verdict preserved alongside corrected V6 offline reanalysis `PASS_COMPATIBLE`.
