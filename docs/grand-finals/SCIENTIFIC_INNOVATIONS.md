# PS-028 Scientific Innovations

## 1. Multidimensional Happy Eyeballs Phase-Space Instrumentation (`N3`)
- **Capture Telemetry v2 (`lab/capture_telemetry.py`)**: Records explicit `tcpdump` readiness, process-exit disposition, clock-domain semantics (`CLOCK_REALTIME` vs `CLOCK_MONOTONIC`), and distinguishes `capture_loss=false` from unavailable kernel drop counters without silent zero coercion.
- **Parameterized Impairment Engine (`lab/impair.py`)**: Independently parameterizes per-family IPv4/IPv6 RTT (`tc netem`), per-family DNS `A`/`AAAA` resolution delays (`lab/dns_server.py`, with Type 65 HTTPS `NODATA`), and deterministic `nftables` IPv6 SYN-loss injection with pre/post counter conservation checks (`syn_dropped + syn_not_dropped == syn_total`).
- **Randomized-Block Campaign Orchestration (`lab/n3_campaign.py`)**: Enforces immutable matrix/schedule binding, runtime ELF + Linux network-namespace (`ns_id`) provenance verification (`OBSERVED_RUNTIME_ELF`), bounded fail-closed retries, and orthogonal 2D phase-space characterization (`N3.3` RTT Crossover, `N3.4` DNS–RTT Interaction, `N3.5` SYN-Loss Characterization).

## 2. Readiness-Adjusted Connection Opportunity Gap (`RACOG v0.3`)
- **Problem Solved**: Conventional metrics (`Cw − Q`, DNS-to-first-payload) conflate upstream DNS delay with client scheduling efficiency. In `E7`, `+500 ms` common-mode DNS delay inflates `Cw − Q` from `22.31 ms` to `525.78 ms` (`+503.47 ms`), masking client behavior.
- **Policy-Relative & Oracle-Relative Framework (`research/racog/`)**:
  - `RACOG-P = Cw − Cπ` measures gap relative to a declared non-clairvoyant reference policy (`FT`, `FR-D10`, `FR-D100`, `RD50`, etc.).
  - `RACOG-O = Cw − Co` measures gap relative to an oracle baseline.
  - **Signed 4-Component Additive Decomposition**: `GP = ΔI + ΔF + ΔS + ΔT` (Information/DNS readiness, Friction/connection setup overhead, Safety/fallback margin, Timing/dispatch jitter).
  - **Independent Reference Validation Client (`RVC`) & Simulator**: Validates all 8 controlled experiments (`E1–E8`) against a frozen calibration uncertainty contract (`M_eq = 5.49 ms`, `u_c = 2.19 ms`).

## 3. Unified Static Research Observatory (`https://ps028-happy-eyeballs.vercel.app/`)
- Combines **Historical Evidence (`N2 v1.2`)**, **N3 Multidimensional Observatory (`n3-v1.1`)**, and **RACOG Research Studio (`racog-v0.3`)** into a single SHA-256-verified static Astro + React platform with site-wide `Light | Dark | System` themes, WCAG AA/AAA graphical contrast, and sanitized JSON/CSV/SVG/PDF exports.
