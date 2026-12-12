# Happy Eyeballs: IPv4/IPv6 Fallback Measurement

**Team AlgoRhythm** · **AIORI Hackathon 3** · **PS-028: Internet Measurement**

[![PS-028 CI](https://github.com/aiori-hackathon/A3-PS028-TC224/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/aiori-hackathon/A3-PS028-TC224/actions/workflows/ci.yml)
[![Live Demonstration](https://img.shields.io/badge/Demo-ps028--happy--eyeballs.vercel.app-097009?style=flat&logo=vercel)](https://ps028-happy-eyeballs.vercel.app/)
[![License: MPL 2.0](https://img.shields.io/badge/License-MPL_2.0-blue.svg)](LICENSE)
[![Frontend UI: MIT](https://img.shields.io/badge/UI_Components-MIT-green.svg)](LICENSES/MIT.txt)

---

## 1. Project Overview

Modern dual-stack hostnames routinely publish both IPv4 (`A`) and IPv6 (`AAAA`) DNS records. While IPv6 is preferred under standard address-selection policies ([RFC 6724](https://www.rfc-editor.org/rfc/rfc6724.html)), real-world IPv6 paths frequently experience routing blackholes, elevated latency, active resets, or stochastic packet loss. [Happy Eyeballs Version 2 (RFC 8305)](https://www.rfc-editor.org/rfc/rfc8305.html) mitigates multi-second sequential stalls by pacing dual-stack connection attempts using a **Connection Attempt Delay (CAD)** (recommended default `250 ms`, recommended range `100–2000 ms`, mandatory floor `10 ms`).

PS-028 constructs an isolated, three-namespace Linux measurement laboratory to empirically evaluate unmodified production browsers (**Google Chrome 156.0.8078.73** and **Mozilla Firefox 159.0**) across controlled impairments using client-side PCAP ground truth (`capture.pcap`), deterministic offline evidence export, and comparative two-campaign statistical analysis.

---

## 2. Problem Statement & Completed Deliverables

- **Three-namespace measurement testbed**: `ps028-cl` (client), `ps028-rt` (router with `tc netem` + `nftables`), and `ps028-sv` (dual-stack `nginx` + `dnsmasq`) with privileged helper isolation (`lab/privileged_helper.py`, `lab/deploy_privileged_helper.sh`).
- **Two completed 280-trial `VALID_LIVE` campaigns** (`560` completed trials total; `562` attempt records including `2` preserved historical `CLEANUP_FAILURE` attempts).
- **Campaign-agnostic deterministic evidence exporter**: [`lab/export_campaign_evidence.py`](lab/export_campaign_evidence.py) (`e9a211585581c7870f46be1257243006fd3e000c`, merged via PR #25 `4d271607c787d04e9261f71f09d3a6f5cdf8fdc1`).
- **Independent partner handover verification**: [`lab/verify_partner_handover.py`](lab/verify_partner_handover.py) passed against the December 2026 partner campaign.
- **Comparative R1–R5 scientific publication**: [`publications/comparative-research-v1.0.0/`](publications/comparative-research-v1.0.0/README.md) (`0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d`, merged via PR #26 `84432c69505f6d2e92abe6267376f1f51bba186b`).
- **Interactive web demonstration & analytics**: [https://ps028-happy-eyeballs.vercel.app/](https://ps028-happy-eyeballs.vercel.app/) (`setup/webtester/`).

---

## 3. Scientific & Technical Contributions

1. **Broadly consistent address-family outcomes across two 280-trial campaigns**: 12 of 14 `scenario × browser` cells exhibit identical observed fallback proportions across October and December 2026 campaigns.
2. **Browser-specific connection-racing variability despite identical fallback outcomes**: In `S4` (`600 ms` IPv6 RTT), Firefox median CAD shifted by `+85.10 ms` (`397.94 ms` vs `483.04 ms`, unadjusted `p = 0.006153`, BH-adjusted `q = 0.016408` across 8 testable CAD cells), whereas Chrome CAD remained nearly invariant (`300.81` vs `300.96 ms`).
3. **Trial-level vs. stream-level distinction under stochastic impairment (`S5`)**: Browser fallback (`17.5%` historical, `12.5%` partner) is substantially lower than the `50%` per-SYN drop probability; recorded IPv6 SYN retransmissions (`0/40` historical, `2/40` partner, both Firefox fallbacks) do not support retransmission recovery as the dominant observed mechanism.
4. **Separation of wire-level protocol latency from measurement-harness overhead**: Overall median `t_connect_ms` agrees within `+0.06 ms` (`20.60` vs `20.66 ms`), while `browser_harness_duration_ms` differs by `+2,131.60 ms` (`1,305.73` vs `3,437.33 ms`).
5. **Immutable, cryptographically verified acquisition and analysis evidence**: `705` historical checksums, `1,402` partner raw-file checksums, `10` verified export `.provenance.json` sidecars, and `SHA256SUMS` publication manifests.

---

## 4. Current Project Status

| Milestone | Authoritative Commit / Tag | Status |
|---|---|---|
| Partner Measurement Release | `fa673daf2dec2f028d31117159b38782cd3f1467` | Completed (280/280 `VALID_LIVE` trials, handover `PASS`) |
| Campaign-Agnostic Exporter (PR #25) | `e9a211585581c7870f46be1257243006fd3e000c` / `4d271607c787d04e9261f71f09d3a6f5cdf8fdc1` | Merged & Verified (byte-identical historical + partner exports) |
| Comparative Research R1–R5 (PR #26) | `0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d` / `84432c69505f6d2e92abe6267376f1f51bba186b` | Merged; CI #63 (`47123793919`) passed all 4 jobs including 12/12 research tests |
| Scientific Publication Package | [`publications/comparative-research-v1.0.0/`](publications/comparative-research-v1.0.0/README.md) | Integrated directly on `main` |

---

## 5. Quick-Access Resources

| Resource | Deliverable | Details |
|---|---|---|
| **Comparative Scientific Publication** | [`publications/comparative-research-v1.0.0/README.md`](publications/comparative-research-v1.0.0/README.md) | Approved v1.0.0 release (`38` artifacts, 9 SVG+PNG figures, 7 tables, `SHA256SUMS`) |
| **17-Section Comparative Report** | [`HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md`](publications/comparative-research-v1.0.0/HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md) | Full 560-trial scientific analysis & reproducibility report |
| **Live Interactive Web Application** | [ps028-happy-eyeballs.vercel.app](https://ps028-happy-eyeballs.vercel.app/) | Historical Evidence Explorer, Analytics Dashboard, & live WebTester |
| **Official Technical Report (PDF)** | [`PS028 Detailed Analysis & Report PDF.pdf`](PS028%20Detailed%20Analysis%20%26%20Report%20PDF.pdf) | Comprehensive technical report generated by `lab/build_technical_report_pdf.py` |
| **Official Presentation Deck (PDF)** | [`PS028_Hackathon_Submission_Presentation.pdf`](PS028_Hackathon_Submission_Presentation.pdf) | 11-slide Beamer presentation deck (`lab/build_submission_report.py`) |
| **National-Round Scientific Consolidation (N0–N1.5)** | [`docs/national-round/README.md`](docs/national-round/README.md) | Consolidated N1.1 DNS, N1.2-C TCP evidence, N1.3-B S5 validation, N1.4-B1/B2/B3 statistics, protocol traceability, & N2 data dictionary |
| **Central Documentation Index** | [`docs/README.md`](docs/README.md) | Index of current, archival, and upstream documentation |
| **Historical Campaign Evidence** | [`lab/campaigns/ps028-a10-live-20261030-01/`](lab/campaigns/ps028-a10-live-20261030-01) | 280 valid live PCAPs, JSON records, NetLogs, and `705`-entry manifest |
| **Final Demonstration Video** | [YouTube: Final Project Demonstration](https://youtu.be/LYngp7dzoRI?si=1mPrapHizazV41zB) | Demonstration of replay tooling and web dashboard |
| **Team Introduction Video** | [YouTube: Team Introduction](https://youtu.be/5LLxlW9f6r4?si=EQjgtt3bIgkQ4Nix) | Introduction to Team AlgoRhythm |

---

## 6. Controlled Experimental Topology

Three isolated Linux network namespaces connected via veth pairs:
- **`ps028-cl`** (`10.0.1.2/24`, `2001:db8:1::2/64`): Runs pinned Chromium/Firefox with ephemeral `--user-data-dir` / clean profile per trial and `tcpdump` capture on `ps028-cl-rt`.
- **`ps028-rt`** (`10.0.1.1`, `10.0.2.1`, `2001:db8:1::1`, `2001:db8:2::1`): Applies symmetric `tc netem` link delays (`10 ms` baseline per link end = `20 ms` RTT), `nftables` packet drops/resets, and `dnsmasq` DNS response delays.
- **`ps028-sv`** (`10.0.2.10`, `2001:db8:2::10`): Dual-stack `nginx` serving HTTP/1.1 `200 OK` on port 80.

---

## 7. Scenario Definitions (Canonical [`lab/scenarios.yaml`](lab/scenarios.yaml))

| ID | Name | Configured Impairment |
|---|---|---|
| **S0** | `healthy_baseline` | Healthy dual-stack baseline (`~20 ms` IPv4 & IPv6 RTT, `0 ms` DNS delay) |
| **S1** | `ipv6_syn_blackhole` | `nftables` drop on IPv6 TCP `SYN` packets (`SYN` blackhole) |
| **S2** | `ipv6_tcp_rst` | `nftables` `reject with tcp reset` on IPv6 TCP `SYN` packets |
| **S3** | `ipv6_rtt_150ms` | Symmetric `75 ms` delay per IPv6 link end (`~150 ms` IPv6 RTT; IPv4 `~20 ms`) |
| **S4** | `ipv6_rtt_600ms` | Symmetric `300 ms` delay per IPv6 link end (`~600 ms` IPv6 RTT; IPv4 `~20 ms`) |
| **S5** | `ipv6_syn_loss_50pct` | `nftables` `50%` probabilistic drop on client-to-server IPv6 TCP `SYN` packets |
| **S6** | `dns_aaaa_delay_500ms` | `500 ms` `AAAA` DNS resolution delay (`A` immediate at `0 ms`) |

---

## 8. Measurement Pipeline

1. **Privilege-separated execution**: Unprivileged orchestrator invokes deployed root-owned helper (`lab/privileged_helper.py`) via `sudo` to configure namespaces and impairments (`lab/impair.py`), run a single browser trial (`lab/run_trial.py`), capture PCAPs, and restore baseline (`lab/teardown.py`).
2. **Ground-truth PCAP dissection**: Dissects `capture.pcap` with `tshark` (`-o tcp.relative_sequence_numbers:FALSE`) to extract `t_connect_ms` (primary SYN to final ACK), `t_setup_total_ms` (earliest target SYN to primary final ACK), `syn_to_synack_ms` (RTT proxy, distinct from completed handshake), and `cad_ms` (IPv6-first fallback pacing; structurally inapplicable when single-family).
3. **Campaign-agnostic export**: [`lab/export_campaign_evidence.py`](lab/export_campaign_evidence.py) enforces per-trial stream reconciliation and writes deterministic CSVs with `.provenance.json` sidecars.

---

## 9. Original and Partner Campaign Results

| Metric | Historical (`ps028-a10-live-20261030-01`) | Partner (`ps028-jarvis-fa673da-20261203T075250Z`) | Combined |
|---|---|---|---|
| **Completed `VALID_LIVE` trials** | 280 | 280 | **560** |
| **Incomplete attempts preserved** | 2 (`CLEANUP_FAILURE`) | 0 | **2** |
| **Total attempt records (`attempts.csv`)** | 282 | 280 | **562** |
| **Observed TCP streams (`connection_attempts.csv`)** | 765 | 769 | **1,534** |
| **Observed S5 TCP streams (`s5_flow_dissection.csv`)** | 95 | 93 | **188** |
| **Timeline events (`trial_timeline.csv`)** | 28,330 | 28,840 | **57,170** |
| **HTTP `200 OK` on valid trials** | 280 / 280 (100%) | 280 / 280 (100%) | **560 / 560** |

---

## 10. Comparative Scientific Research (R1–R5 Highlights)

All historical v1.0.0 baseline values below are sourced from [`publications/comparative-research-v1.0.0/`](publications/comparative-research-v1.0.0/README.md); updated evidence-aware inference (suppressing heterogeneous pooled Mann–Whitney U tests and adding N1.1 DNS, N1.2-C TCP, and B3 distributional analyses) is documented in [`docs/national-round/`](docs/national-round/README.md):
- **Primary Address-Family Outcomes**: Historical `154/280` (`55.0%`) `DIRECT_IPV6` and `126/280` (`45.0%`) `IPV6_TO_IPV4_FALLBACK` vs. Partner `155/280` (`55.36%`) `DIRECT_IPV6` and `125/280` (`44.64%`) `IPV6_TO_IPV4_FALLBACK` (`diff = -0.36 pp`, 95% Newcombe-Wilson CI `[-8.54, +7.83] pp`, Fisher `p = 1.0`).
- **Cell-Level Consistency**: `12/14` `scenario × browser` cells have identical observed fallback proportions (`S0`/`S3`/`S6`: `0%`; `S1`/`S2`: `100%`; `S4` Chrome: `100%`; `S5` Chrome: `10%`).
- **Wire-Level Handshake & Setup Medians**:
  - `t_connect_ms` overall median: `20.60 ms` (historical) vs `20.66 ms` (partner), pooled diff `+0.06 ms` (heterogeneous pooled MWU suppressed in N1.4-B2).
  - `t_setup_total_ms` overall median: `150.52 ms` vs `150.51 ms`, pooled diff `-0.01 ms` (heterogeneous pooled MWU suppressed in N1.4-B2).
  - `cad_ms` overall eligible median: `300.92 ms` (`n = 131`) vs `301.14 ms` (`n = 130`), pooled diff `+0.22 ms` (equal-weight within-stratum diff `+35.6875 ms` across `8/8` eligible strata).
- **S4 Browser-Specific CAD Divergence**: In `S4`, Firefox median CAD shifted by `+85.10 ms` (`397.94 ms` [`n = 19`] vs `483.04 ms` [`n = 20`], cell-level Mann–Whitney `p = 0.006153`, per-metric BH-adjusted `q = 0.016408` across 8 eligible CAD cells), while Chrome CAD remained invariant (`300.81` vs `300.96 ms`).
- **S5 Stochastic Impairment**: Pooled trial fallback `17.5%` (`7/40`) historical vs `12.5%` (`5/40`) partner; `S6` primary IPv6 selection `100%` (`40/40`) in both campaigns.
- **Harness Overhead Separation**: Overall median `browser_harness_duration_ms` is `1,305.73 ms` (historical) vs `3,437.33 ms` (partner), pooled diff `+2,131.60 ms`, isolating host/process lifecycle overhead from network handshakes.

---

## 11. Scientific Publications & Figures

Full publication package: [`publications/comparative-research-v1.0.0/`](publications/comparative-research-v1.0.0/README.md)
- Report: [`HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md`](publications/comparative-research-v1.0.0/HAPPY_EYEBALLS_COMPARATIVE_ANALYSIS_REPORT.md)
- Findings Memo: [`scientific_findings_and_limitations.md`](publications/comparative-research-v1.0.0/scientific_findings_and_limitations.md)
- Captions & Tables: [`figure_captions.md`](publications/comparative-research-v1.0.0/figure_captions.md), [`r1_outcome_comparison.csv`](publications/comparative-research-v1.0.0/r1_outcome_comparison.csv), [`r2_timing_summary.csv`](publications/comparative-research-v1.0.0/r2_timing_summary.csv), [`r3_binary_statistical_comparison.csv`](publications/comparative-research-v1.0.0/r3_binary_statistical_comparison.csv), [`r3_timing_statistical_comparison.csv`](publications/comparative-research-v1.0.0/r3_timing_statistical_comparison.csv), [`s5_trial_level_comparison.csv`](publications/comparative-research-v1.0.0/s5_trial_level_comparison.csv), [`s5_stream_level_comparison.csv`](publications/comparative-research-v1.0.0/s5_stream_level_comparison.csv), [`s5_causal_mechanisms.csv`](publications/comparative-research-v1.0.0/s5_causal_mechanisms.csv)
- Provenance & Checksums: [`PUBLICATION_PROVENANCE.json`](publications/comparative-research-v1.0.0/PUBLICATION_PROVENANCE.json), [`SHA256SUMS`](publications/comparative-research-v1.0.0/SHA256SUMS)

![Scenario-Browser Fallback Comparison Heatmap](publications/comparative-research-v1.0.0/figures/fig01_fallback_heatmap.png)

![Fallback Proportion Differences Forest Plot](publications/comparative-research-v1.0.0/figures/fig02_proportion_diff_forest.png)

![CAD Empirical CDFs](publications/comparative-research-v1.0.0/figures/fig04_cad_ecdf.png)

---

## 12. Evidence Provenance

- **Partner measurement release**: `fa673daf2dec2f028d31117159b38782cd3f1467` (confirmed on JARVIS).
- **Historical acquisition provenance**: Schema `1.0.0` (`ps028-a10-live-20261030-01`); physical-host identity and acquisition release SHA remain unresolved from raw records.
- **Exporter commit**: `e9a211585581c7870f46be1257243006fd3e000c` (all `10` `.provenance.json` sidecars `VERIFIED`, `git_dirty=False`).
- **Research implementation commit**: `0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d`.

---

## 13. Reproducibility Instructions

See [`docs/PS028_REPRODUCIBILITY_RUNBOOK.md`](docs/PS028_REPRODUCIBILITY_RUNBOOK.md) and [`research/README.md`](research/README.md) for complete CLI instructions:
```bash
# 1. Verify historical & publication integrity
sha256sum -c lab/derived/phase-c/historical_integrity_before.sha256
(cd publications/comparative-research-v1.0.0 && sha256sum -c SHA256SUMS)

# 2. Run deterministic unit & research test suites
python3 -m unittest discover -s lab -p "test_*.py"
python3 -m unittest discover -s tests -p "test_*.py"
python3 -B -m unittest discover -s research -p "test_*.py" -v
```
*(The protected partner raw dataset is not embedded in this repository; full two-campaign regeneration requires separate authorized access to the partner raw archive.)*

---

## 14. Live Demonstration & Frontend Capabilities

Deployed at [https://ps028-happy-eyeballs.vercel.app/](https://ps028-happy-eyeballs.vercel.app/) via GitHub Actions `deploy-production` (`setup/webtester/`):
- **Interactive Historical Evidence Explorer (`/evidence`)** & **Analytics Dashboard (`/analytics`)**: Consumes the `280`-trial historical demonstration bundle (`765` flows) and summarizes the approved `560`-trial two-campaign comparative research.
- **Live Browser Diagnostic Tools (`/tests/*`)**: Client-side WebTester diagnostics (note: the Vercel static deployment does **not** execute the Linux network-namespace measurement laboratory).

---

## 15. Repository Structure

- `lab/`: Three-namespace measurement runner, privileged helper & deployment scripts, deterministic evidence exporter, handover verifier, and PDF builders.
- `research/`: Pure-Python R1–R5 statistical, visualization, and report generation pipeline (`research/README.md`).
- `research/racog/`: Experimental RACOG v0.3 research extension (`research/racog/README.md`, prospective live validation pending).
- `publications/comparative-research-v1.0.0/`: Approved comparative research publication bundle (`38` files).
- `docs/`: Technical reports, runbooks, metric contracts, compliance matrix, and archival phase records (`docs/README.md`).
- `setup/webtester/`: Astro + React + Tailwind frontend (`setup/webtester/README.md`).
- `tests/`: Cross-module Python integration tests.

---

## 16. CI & Automated Validation

Configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) across 4 jobs:
1. **`python-tests`**: Verifies `705` historical checksums, `publications/comparative-research-v1.0.0/SHA256SUMS` + SVG XML well-formedness, `lab/` unit tests, `tests/` integration tests, and `research/` unit tests (`12` tests).
2. **`frontend-validation`**: Runs frontend unit tests, Astro/TypeScript checks, production build, distribution smoke checks, and Playwright browser acceptance tests.
3. **`artifacts-validation`**: Builds and validates `PS028_Hackathon_Submission_Presentation.pdf` (`11` pages) and `PS028 Detailed Analysis & Report PDF.pdf` (`>= 18` pages, `>= 400 KB`).
4. **`deploy-production`**: Deploys `setup/webtester` to Vercel Production on `main` pushes after all validation jobs pass.

---

## 17. Operational Safety

The measurement laboratory requires isolated root privileges strictly confined to `lab/privileged_helper.py` via `lab/deploy_privileged_helper.sh` (non-blocking `O_NOFOLLOW`/`O_CLOEXEC` lock audits, strict command allowlists, and deterministic baseline teardown).

---

## 18. Scientific Limitations & Threats to Validity

1. **No formal equivalence claim**: `n = 20` valid trials per cell limits statistical power; non-significance is not proof of equivalence.
2. **Unresolved historical host & release**: Historical physical-host identity and acquisition release remain unresolved from raw schema `1.0.0` records.
3. **Browser version strings**: Identical recorded version strings do not establish identical executable binaries.
4. **DNS timeline intervals**: `trial_timeline.csv` DNS intervals (`earliest response - earliest query`) are not transaction-ID correlated.
5. **S5 packet-drop attribution**: Individual dropped-packet causal attribution remains unresolved from client-side PCAPs alone.

---

## 19. Team Contributions & Acknowledgments

**Team AlgoRhythm** — AIORI Hackathon 3 (PS-028: Internet Measurement).

---

## 20. Licensing & Upstream Attribution

- **Project Root, Measurement Lab, & Research**: Licensed under the **Mozilla Public License Version 2.0** ([`LICENSE`](LICENSE)).
- **Frontend UI Components**: Components under `setup/webtester/src/components/ui/` are adapted from [shadcn/ui](https://ui.shadcn.com/) under the **MIT License** ([`LICENSES/MIT.txt`](LICENSES/MIT.txt)).
- **Upstream Attribution**: The frontend WebTester framework is adapted from the [Happy Eyeballs WebTester](https://github.com/happy-eyeballs/he-webtester) (TUM, IMC '25: *Lazy Eye Inspection*, [DOI: 10.1145/3694834.3694850](https://doi.org/10.1145/3694834.3694850)). See [`UPSTREAM_README.md`](UPSTREAM_README.md).
