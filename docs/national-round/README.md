# PS-028 National-Round Scientific Documentation (N0–N3 Completed; N4–N9 Deferred)

**Team AlgoRhythm** · **AIORI Hackathon 3** · **PS-028: Internet Measurement**

This directory consolidates the accepted **N0–N3** scientific, statistical, instrumentation, protocol, and reproducibility improvements without modifying the immutable [`publications/comparative-research-v1.0.0/`](../../publications/comparative-research-v1.0.0/README.md) historical release or raw acquisition evidence. For the unified Grand Finals index (including `RACOG v0.3` and Erratum `E-N3-001`), see [`docs/grand-finals/README.md`](../grand-finals/README.md).

---

## 1. Document Index

| Document | Scope |
|---|---|
| [`evidence-provenance.md`](./evidence-provenance.md) | Authoritative October & December browser campaign inventory (`560` valid trials, `562` attempts, `1,534` TCP streams, `57,170` timeline events), incomplete attempts, provenance limits, and independent N1.3-B S5 socket-probe validation (`V5 INCONCLUSIVE` -> `V6 PASS_COMPATIBLE`). |
| [`measurement-methodology.md`](./measurement-methodology.md) | Three-namespace experimental topology, scenarios `S0–S6` ([`lab/scenarios.yaml`](../../lab/scenarios.yaml)), unified metric contract, N1.1 DNS transaction correlation, and N1.2-C evidence-aware TCP interpretation (`ps028-tcp-stream-evidence-v1`). |
| [`statistical-methodology.md`](./statistical-methodology.md) | Unified N1.4-A/B1/B2/B3 statistical methodology: missingness-aware equivalence, Agresti–Caffo & Newcombe CIs, fixed-stratum estimands, per-metric BH-FDR, ECDF semantics, cell-only order-statistic CIs, partial-identification bounds, and observation-window sensitivity. |
| [`scientific-findings.md`](./scientific-findings.md) | Consolidated empirical findings across browser fallback, S4 Firefox/Chrome CAD, S5 browser fallback & stream bounds, S6 N1.1 DNS timings, and S4/S5 observation-window selection effects. |
| [`protocol-traceability.md`](./protocol-traceability.md) | Official IETF/RFC Editor reconciliation (`RFC 6555`, `RFC 6556`, `RFC 8305`, `RFC 9293`, `draft-ietf-happy-happyeyeballs-v3-04` vs `-06`), specification-to-measurement matrix, and AIORI PS-028 problem statement traceability status. |
| [`reproducibility-guide.md`](./reproducibility-guide.md) | Portable offline CLI workflows for v1.0.0 publication, N1.1, N1.2-C, B1, B2, B3, and references to accepted live runbooks. |
| [`research-limitations.md`](./research-limitations.md) | Explicit scientific, statistical, instrumentation, and external-validity limitations. |
| [`future-acquisition-instrumentation.md`](./future-acquisition-instrumentation.md) | Future recorder & capture instrumentation specification required prior to N3/N4 live acquisitions (design specification only; not implemented). |
| [`frontend-data-dictionary.md`](./frontend-data-dictionary.md) | Data dictionary for future N2 Comparative Research Dashboard integration, sanitization exclusions, and outstanding N2 stale downloadable exporter task. |
| [`RELEASE_NOTES_N2.5.md`](./RELEASE_NOTES_N2.5.md) | Frozen N2.5 production release notes: approved `v1.2` dataset (`research/release-data/n2-v1.2/`), recorded browser versions, release build/CI contract, and deferred N3–N9 roadmap. |

---

## 2. Research Novelty & Scope Boundary (Completed vs. Proposed)

### Completed Scientific & Engineering Contributions (N0–N1.5)
- **Reproducible controlled dual-stack browser measurements**: Three-namespace Linux testbed (`ps028-cl`, `ps028-rt`, `ps028-sv`) with privilege-separated helper execution and host-network invariance checks.
- **Two-campaign comparative analysis (B1/B2)**: `560` valid `VALID_LIVE` trials (`280` October + `280` December), preserving `2` incomplete historical attempts, with missingness-aware equivalence (`8 REPLICATED`, `6 SYSTEMATIC_SHIFT` cohorts) and fixed-stratum inference.
- **Transaction-correlated DNS measurements (N1.1)**: `1,120` matched `A`/`AAAA` observations and `8` correlated metrics (`4,480` trial-metric rows) separating wire DNS timing from primary HTTP stream boundaries.
- **Evidence-aware TCP interpretation (N1.2 / N1.2-C)**: `1,534` streams classified under `ps028-tcp-stream-evidence-v1` (`989` verified handshakes, `219` directional RST/FIN without verified handshake, `326` unresolved at observation boundary).
- **Authentic multi-vantage S5 validation (N1.3-B)**: Independent `200`-probe socket experiment (`85` router drops, `115` forwarded SYNs, `42.5%` loss, 99% Clopper–Pearson `33.5192%–51.8467%`), strictly separated from browser campaigns.
- **Distributional, tail-uncertainty, and observation-window sensitivity (B3)**: Right-continuous ECDFs (`23,745` coordinate rows), exact cell-level order-statistic CIs with suppressed heterogeneous pooled intervals, S5 partial-identification bounds, and quantitative S4/S5 packet-span selection-effect diagnostics.

### Completed National-Round & Unified Release Contributions (`N2–N3` + `RACOG v0.3`)
- **N2 Comparative Research Platform (`research/release-data/n2-v1.2/`)**: Dual-campaign Historical Evidence Explorer (`/evidence`) and Comparative Research Dashboard (`/research`) backed by `584` SHA-256-verified sanitized assets.
- **N3 Empirical Multidimensional Fallback Phase Diagram (`N3.0–N3.7`, `research/release-data/n3-v1.1/`)**: Capture telemetry v2 (`lab/capture_telemetry.py`), parameterized `netem`/`nftables`/DNS impairment engine (`lab/impair.py`), randomized-block campaign runner (`lab/n3_campaign.py`), `1,020` eligible confirmatory observations (`1,022` physical attempts, `42` cells across `N3.3` RTT Crossover, `N3.4` DNS–RTT, `N3.5` SYN-Loss) with Chrome `157.0.8103.50` / Firefox `162.0`, and the interactive 3-mode `/n3-explorer` Observatory.
- **RACOG v0.3 Integration (`research/racog/`, `research/release-data/racog-v0.3/`)**: Partner's Readiness-Adjusted Connection Opportunity Gap framework (`2,350` mandatory acquisitions, `E1–E8`, corrected post-confirmatory reanalysis `12/12` pass at `d632cc5`) integrated into the unified `/racog` Research Studio.

### Future Proposed Research Roadmap (Deferred Beyond AIORI 3 Grand Finals)
- **N4**: Multi-vantage causal packet attribution.
- **N5**: Browser adaptive racing fingerprint.
- **N6**: Happy Eyeballs v3 (`QUIC`/`HTTP/3` + positive `SVCB`) customizable simulation laboratory.
- **N7**: Indian Internet measurement pilot.
- **N8–N9**: Deeper joint prospective `N3 × RACOG` investigation (distinct from the completed `N3 + RACOG` software & platform integration).

---

## 3. Documentation Reconciliation Summary

| Source File | Discrepancy Identified During N1.5 Audit | Resolution |
|---|---|---|
| [`README.md`](../../README.md) | Cited unstratified pooled Mann–Whitney `p`-values across heterogeneous strata (`t_connect_ms`, `t_setup_total_ms`, `cad_ms`, `browser_harness_duration_ms`) and omitted N1.1–N1.4-B3 updates. | Reconciled pooled inference note to match B2 suppression of heterogeneous pooled MWU and linked `docs/national-round/`. |
| [`docs/README.md`](../README.md) | Lacked index entry for `docs/national-round/`. | Added `docs/national-round/` to the active documentation index. |
| [`docs/phase-cd/ps028-compliance-matrix.md`](../phase-cd/ps028-compliance-matrix.md) | Internal contradiction between header/§1.1 (`18/18 MET`) and §1.1/§2 (`17 MET`, `1 PENDING` for #18); legacy note of `0` indeterminate streams before N1.2-C. | Reconciled #18 summary counts (`18/18 MET`) and cross-referenced N1.2-C `ps028-tcp-stream-evidence-v1` (`326` unresolved at boundary). |
| Historical `n14-b3-distributional` prose | Initial summary mixed `S0–S3, S6` for CAD inapplicability and emitted degenerate S5 bounds. | Corrected in N1.4-B3 closure (`n14-b3-closure-v2`): `S0, S3, S6` are stratum-inapplicable (`6/14` cells), `S1, S2, S4, S5` are eligible (`8/14` cells); S5 bounds separated into observed vs. underlying partial-identification intervals. |
