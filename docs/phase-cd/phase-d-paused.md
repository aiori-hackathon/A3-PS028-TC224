# PHASE D REMOVED FROM CURRENT DELIVERY PLAN BY OWNER DECISION

> [!NOTE]
> **Dated Supersession Notice (2026-12-15):**
> The pause and removal notice preserved below applied strictly to the **November 2026 regional-round delivery scope** (`regional/ps028-phase-cd`, `fix/phase-e-bundle-timeline-mapping`). Under subsequent **national-round authorization**, the Phase D empirical research objectives were resumed, refined, and realized through **N3 (`N3.1–N3.7`, `1,020` eligible observations in `research/release-data/n3-v1.2/`)**, and D5 partner replication was completed separately (`JARVIS`, `280` valid trials). All `lab/derived/phase-d/` files remain preserved as **simulation-only historical artifacts**. See [`docs/grand-finals/PHASE_D_TO_N3_RESEARCH_TRACEABILITY.md`](../grand-finals/PHASE_D_TO_N3_RESEARCH_TRACEABILITY.md).

- **Status**: **HISTORICAL REGIONAL-ROUND PAUSE (SUPERSEDED AT NATIONAL ROUND VIA N3 & PARTNER REPLICATION)** *(originally `REMOVED FROM CURRENT DELIVERY PLAN BY OWNER DECISION`)*
- **Effective Date**: 2026-11-12 (Reconfirmed 2026-11-15 for Final Submission Readiness)
- **Primary Project Focus**: Completion, Verification, and Submission of Core Phase C/E Deliverables on Authoritative Integration Branch `fix/phase-e-bundle-timeline-mapping`.

---

## 1. Executive Notice

Phase D empirical research live sweeps (D1 target IPv6 RTT sweeps, D2 one-factor DNS-delay sweeps, D3 empirical crossover sweeps, and D4 live Firefox comparisons) have been **EXPLICITLY AND PERMANENTLY REMOVED** from the current project delivery plan by owner decision.

There is **no planned Phase D resume task** or execution checklist in the hackathon submission schedule.

### Mandatory Scientific Data Disclosures
* **Zero Live Measurements**: No live network sweeps, browser trials, kernel impairments, network namespaces, or privileged commands were executed for Phase D.
* **Simulation-Only Modeling**: All data, figures, transition intervals, and regression curves residing under `lab/derived/phase-d/` are **purely synthetic simulation models** (`is_simulation=true`, `data_source="SIMULATION"`).
* **No Empirical Research Claims**: No crossover threshold, transition interval (e.g. $[300, 325]\text{ ms}$ for Chrome or $[400, 500]\text{ ms}$ for Firefox), or one-factor DNS sensitivity number represents an empirical or live network measurement. All such numbers represent offline statistical simulations and mathematical proofs based on historical CAD offsets.
* **Preservation as Archival Records**: Historical simulation datasets, analytical protocols, and models are preserved for archival reference only and must never be altered, rerun as live experiments, or conflated with authentic Phase C campaign evidence.

---

## 2. Compliance Status Affirmation (Requirements #16 and #17)

In strict accordance with scientific integrity and owner scope boundaries:

* **Requirement #16 (Amendment A.6 Uniform Netem Sweep)**: **PARTIAL**
  * The protocol design and simulation code are verified offline, but live empirical network sweeps with uniform netem queuing disciplines were excluded by owner decision.
* **Requirement #17 (Live S5 Exact Binomial Acceptance)**: **PARTIAL**
  * The pure-Python Clopper-Pearson 99% Exact Binomial confidence interval implementation ($n=200$) is fully verified in unit tests and simulation bundles, but the live network socket batch was excluded from the current plan by owner decision.

Requirements #16 and #17 must remain **PARTIAL**. They must not be marked MET merely because the automated offline unit tests, regression suites, or CI workflows pass.
