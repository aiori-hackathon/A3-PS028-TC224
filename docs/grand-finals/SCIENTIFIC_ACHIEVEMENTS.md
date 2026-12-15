# PS-028 Consolidated Scientific Achievements Ledger

Every quantitative figure in this ledger is anchored to committed release datasets, verified manifests, or accepted scientific reports in this repository. Distinct experimental populations are **strictly separated** and are never summed into a homogeneous dataset.

## 1. Experimental Populations Summary (Strictly Separate)

| Population / Program | Browser / Client Cohort | Valid / Eligible Observations | Physical Attempts / Acquisitions | Key Artifact |
|---|---|---:|---:|---|
| **October 2026 Historical Campaign** (`ps028-a10-live-20261030-01`) | Chrome `156.0.8078.73`, Firefox `159.0` | `280` valid trials (`2` preserved incomplete) | `282` | `lab/derived/phase-e/demo_bundle.json`, `n2-v1.2` |
| **December 2026 Partner Replication** (`ps028-jarvis-fa673da-20261203T075250Z`) | Chrome `156.0.8078.73`, Firefox `159.0` | `280` valid trials | `280` | `n2-v1.2`, `publications/comparative-research-v1.0.0/` |
| **Combined Comparative Population** | Chrome `156.0.8078.73`, Firefox `159.0` | `560` valid trials (`1,534` TCP streams, `57,170` timeline events) | `562` | `publications/comparative-research-v1.0.0/` |
| **N3 Confirmatory Multidimensional Campaigns** (`N3.3`, `N3.4`, `N3.5`) | Chrome `157.0.8103.50`, Firefox `162.0` (`OBSERVED_RUNTIME_ELF`) | `1,020` eligible observations (`42` cells, `70` blocks) | `1,022` (`2` retried N3.5 attempts recovered) | `research/release-data/n3-v1.1/` |
| **RACOG v0.3 Controlled Validation** (`E1–E8`) | `RVC-BASE`, `RVC-DISPATCH50`, `RVC-*`, `curl` probes | `2,350` mandatory acquisitions (`270` pilot + `1,120` cal + `960` conf, `38` conf cells) | `2,350` | `research/release-data/racog-v0.3/` |

*(Note: RACOG retrospective browser analysis reuses earlier browser traces without double-counting them as new acquisitions.)*

---

## 2. Original PS-028 Laboratory & Comparative Research (`S0–S6`, `N0–N2`)

- **Three-Namespace Linux Emulation**: Client (`ps028-cl`), Router/DNS (`ps028-rt`), and dual-stack Nginx Server (`ps028-sv`) connected with deterministic `tc netem` RTT/delay and `nftables` packet-level SYN drop, orchestrated by a fail-closed privileged helper with transactional installation and baseline restoration.
- **Seven Controlled Scenarios (`S0–S6`)**: Baseline dual-stack (`S0`), IPv6 blackhole (`S1`), IPv6 TCP RST (`S2`), `150 ms` IPv6 RTT (`S3`), `600 ms` IPv6 RTT with symmetric `300 ms` IPv6 directional delays / `20 ms` IPv4 RTT / `0 ms` DNS delay (`S4`), `50%` IPv6 SYN loss (`S5`), and DNS `AAAA` `+500 ms` delay (`S6`).
- **Comparative Reproducibility (`publications/comparative-research-v1.0.0/`)**:
  - Historical fallback: `126/280` (`45.00%`); Partner fallback: `125/280` (`44.64%`).
  - `12/14` scenario–browser cells exhibit identical observed fallback proportions; overall fallback difference `-0.36` percentage points (Newcombe-Wilson 95% CI `[-8.54, +7.83]` pp; Fisher exact `p = 1.0`).
  - **S4 Firefox timing difference**: `+85.10 ms` between campaigns; statistical non-significance is not interpreted as proof of equivalence, and physical-host independence remains qualified.
- **N0–N2 Refinements**: Transaction-correlated DNS extraction, handshake-completed vs unresolved TCP stream classification, `S5` packet-loss vs connection-fallback separation, `S4` observation-window sensitivity, `n2-v1.2` sanitized release (`584` files), and the dual-campaign Comparative Research Dashboard.

---

## 3. N3 Multidimensional Happy Eyeballs Findings (`n3-v1.2`)

Across `70` randomized blocks (`1,020` eligible observations, `1,022` physical attempts, `100%` valid PCAPs and `capture_loss=false`, `2` N3.5 initial attempts failed closed on transient wrapper provenance mismatch and recovered on attempt 2):

### 3.1 N3.3 IPv6 RTT Crossover (`540` eligible slots, `18` cells, `30` blocks)
- **Google Chrome `157.0.8103.50`**:
  - Observed discrete crossover bracket: **`300–325 ms`** (`1/30` qualified fallbacks at `300 ms`; `29/30` qualified fallbacks at `325 ms`).
  - Linearly interpolated crossover: **`312.50 ms`** (block-bootstrap 95% CI: **`311.11–313.89 ms`**).
- **Mozilla Firefox `162.0`**:
  - Observed discrete crossover bracket: **`400–425 ms`** (`0/30` qualified fallbacks at `400 ms`; `17/30` qualified fallbacks at `425 ms`).
  - Linearly interpolated crossover: **`422.06 ms`** (block-bootstrap 95% CI: **`417.05–430.26 ms`**).
- **Paired Cross-Browser Difference (Firefox − Chrome)**: **`109.56 ms`** (paired-block bootstrap 95% CI: **`104.55–117.30 ms`**, `1,000` valid draws).
- *(Interpolated crossover points and externally observed CAD are external network measurements, not direct measurements of browser-internal timer constants.)*

### 3.2 N3.4 DNS–RTT Interaction (`240` eligible slots, `12` cells, `20` blocks)
- **At `300 ms` IPv6 RTT**:
  - `0 ms` AAAA delay: Chrome `0/20`, Firefox `0/20` qualified fallbacks.
  - `100 ms` AAAA delay: Chrome `0/20`, Firefox `3/20` (`15.00%`, Wilson 95% CI `[0.05, 0.36]`).
  - `250 ms` AAAA delay: Chrome `0/20`, Firefox `20/20` (`100.00%`, Wilson 95% CI `[0.84, 1.00]`).
- **At `450 ms` IPv6 RTT**: Both Chrome and Firefox exhibited `20/20` (`100.00%`) qualified fallbacks across `0`, `100`, and `250 ms` AAAA delays.
- Where `0/20` or `20/20` boundary separation makes paired-block bootstrap intervals degenerate (`[0.0, 0.0]`), supplementary Newcombe 95% score intervals are reported.

### 3.3 N3.5 SYN-Loss Characterization (`240` eligible slots, `242` attempts, `12` cells, `20` blocks)
- **At `0%` SYN loss**: `0/20` qualified fallbacks for both browsers at `150 ms` and `300 ms`.
- **At `100%` SYN loss**: `20/20` (`100.00%`) qualified fallbacks for both browsers at `150 ms` and `300 ms`.
- **At `50%` SYN loss**:
  - `150 ms` IPv6 RTT: Chrome `5/20` (`25.00%`), Firefox `3/20` (`15.00%`).
  - `300 ms` IPv6 RTT: Chrome `3/20` (`15.00%`), Firefox `11/20` (`55.00%`, Wilson 95% CI `[34.21%, 74.18%]`, with `22/41` = `53.66%` counted IPv6 SYN packets dropped at router).
- Pre/post `nftables` SYN counter conservation (`syn_dropped + syn_not_dropped == syn_total`) held across all measured trials.

### 3.4 N3.6 Multidimensional Synthesis
- `N3.4` (`RTT × AAAA delay`) and `N3.5` (`RTT × SYN loss`) evaluate **orthogonal 2D parameter slices**. Joint nonzero AAAA delay × nonzero SYN loss is explicitly labeled **`UNMEASURED`**; no continuous 3D surface is fabricated.

---

## 4. RACOG v0.3 Scientific Contribution (`racog-v0.3`)

- **Core Innovation**: **Readiness-Adjusted Connection Opportunity Gap (RACOG)** replaces confounded absolute completion latencies (`Cw − Q`) with policy-relative (`RACOG-P = Cw − Cπ`) and oracle-relative (`RACOG-O = Cw − Co`) gaps decomposed into four signed additive components (`ΔI + ΔF + ΔS + ΔT = GP`).
- **Experimental Validation (`E1–E8`, `38` confirmatory cells, `2,350` acquisitions)**:
  - **Original Frozen Prospective Verdict**: `10/12` criteria passed (`RACOG_V0_3_VALIDATION_FAILED`, due to `E5`/`E6` post-completion delayed-AAAA and matching-policy accounting).
  - **Corrected Post-Confirmatory Reanalysis** (source commit `d632cc5d93323e12603104659b6a091b8d56a091`): **`12/12` criteria passed** (`RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED`, `8` CSV outputs reproduced byte-for-byte; frozen margin `M_eq = 5.49 ms`, combined uncertainty `u_c = 2.19 ms`).
- **E7 Flagship Common-Mode DNS Invariance (`n = 20` per condition)**:

| Common-Mode DNS Delay | Mean Absolute `Cw − Q` | Mean `RACOG-P-C` | 95% Bootstrap CI (`RACOG-P-C`) |
|---:|---:|---:|---|
| `0 ms` | `22.3104 ms` | `0.5782 ms` | `[0.4676, 0.6997] ms` |
| `100 ms` | `124.3405 ms` | `1.0540 ms` | `[0.9042, 1.2613] ms` |
| `250 ms` | `276.3973 ms` | `2.2110 ms` | `[1.9969, 2.4352] ms` |
| `500 ms` | `525.7792 ms` | `2.0443 ms` | `[1.7648, 2.3708] ms` |

At `+500 ms` common-mode DNS delay, mean absolute completion latency surged by **`+503.47 ms`** while mean readiness-adjusted `RACOG-P-C` remained **`2.04 ms`** (within the `±5.49 ms` equivalence margin).
