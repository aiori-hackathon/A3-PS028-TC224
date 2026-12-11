# RACOG v0.3 Research Package (`research/racog/`)

Implements **RACOG v0.3 (Readiness-Adjusted Connection Opportunity Gap)**, a packet-derived, DNS-readiness-conditioned, reference-relative, and mathematically decomposable measurement methodology for dual-stack TCP connection establishment.

## Structure

- `specification/` — Frozen formal mathematical contract, literature review & novelty matrix, reference-policy definitions (`D04-TCP-RD50-CAD250-FT`, `D04-TCP-RD50-CAD250-FR`), and eligibility/missingness contract.
- `schema.py` — Canonical data structures, 13 eligibility statuses, provenance records.
- `dns_extractor.py` — TShark-based DNS packet dissection with transaction correlation, TCP/UDP handling, duplicate/reused TID disambiguation, CNAME and HTTPS/SVCB RR 65/64 inspection.
- `tcp_extractor.py` — TShark-based TCP stream extraction with sequence-validated 3-way handshake, SYN retransmission invariance, RFC 5961/9293 RST validation, and primary HTTP vs earliest handshake tracking.
- `event_reconciliation.py` — Read-only reconciliation against accepted PS-028 derived ledgers (`attempts.csv`, `connection_attempts.csv`, `trial_timeline.csv`).
- `reference_policy.py` — Parameterized policy definitions (`FT`, `FR-D10`, `FR-D100`, `SERVICE_AWARE`, `A_AAAA_ONLY`, `NOMINAL`, `CALIBRATED`).
- `reference_simulator.py` — Discrete event-driven non-clairvoyant reference policy simulator.
- `oracle_reference.py` — Clairvoyant oracle (`CO` under explicit `OMITTED_UNCONSTRAINED_ORACLE`), `RACOG-O`, and modelled policy cost (`Kpi`).
- `experimental_dns_responder.py` — Confined E5/E7 lab authoritative DNS responder (`AA=1, RA=0`, `A`/`AAAA`/`HTTPS`/`SVCB`, `0–5000 ms` delays, action+RCODE validation, `(st_dev, st_ino)` netns validation required for all production `10.0.1.1:53` binds, zero upstream forwarding).
- `calibration.py` — Forced-family TCP handshake calibration analyzer, fail-closed 7-component uncertainty budget (`u_c <= 4.0 ms` ceiling), and bootstrap/Monte Carlo calibration uncertainty propagation.
- `compute_racog.py` — End-to-end single-trial RACOG computation, four-component decomposition (`ΔI, ΔF, ΔS, ΔT`), five independent eligibility indicators, HTTPS initiation/RTT metrics, and companion timing metrics.
- `retrospective_analysis.py` — Offline reconstruction across all 560 original trials (+ 2 excluded historical attempts), multi-population exports, and complete eligibility inventory.
- `prospective_common.py` — Shared fail-closed path confinement, output-directory collision checks, manifest schema/provenance/hash authentication, and planned-inventory expansion.
- `pilot_analysis.py` — Standalone Gate D pilot characterization (`pilot-only` execution) measuring within-condition handshake IQR, baseline DNS RTT IQR (excluding S6 delay), `RVC-BASE`/`RVC-DISPATCH50` wakeup & dispatch SDs, and freezing `racog_frozen_acceptance_contract.json`.
- `live_acquisition.py` — Operator-supervised reproducible live acquisition runner (`--mode {pilot,calibration,confirmatory,exploratory}`) with seeded schedules, helper capture wrapping, `setpriv` unprivileged drops, confined E5/E7 responder lifecycle, and baseline-halt safety.
- `prospective_analysis.py` — Executable fail-closed Gate D & Gate E1–E8 prospective validation pipeline requiring an authenticated frozen pilot contract and isolated non-colliding output directories.
- `validation_analysis.py` — Known-deviation recovery metrics (Bias, MAE, RMSE, OLS slope/intercept, sign accuracy, fail-closed cross-component leakage, equivalence testing, and dual configured-vs-realized ground-truth recovery).
- `RACOG_LIVE_EXPERIMENT_INVENTORY.json` & `RACOG_JARVIS_OPERATOR_RUNBOOK.md` — Authoritative synchronized Gate D/E experiment matrix (`2,710` planned executions) and operator live execution procedure.
- `sensitivity_analysis.py` — Reference parameter and profile sensitivity analysis.
- `statistics.py` — Campaign-specific descriptive statistics, separated analytical populations (`ALL_ELIGIBLE_TOTAL`, `COMPLETE_DECOMPOSITION`, `STRICT_SUPPORTED_CHRONOLOGY`, `FALLBACK_INTERPRETATION_ELIGIBLE`), joint component-vector stratified bootstrap, and independent per-family BH FDR comparisons reusing `research/stats_utils.py`.
- `visualize_racog.py` — XML-validated SVG and headless-Chrome PNG figure generator.
- `generate_report.py` — Scientific report, validation protocol, runbook, provenance, and SHA-256 inventory generator.
- `reference_client/` — Independent **RVC (RACOG Reference Validation Client)** for controlled ground-truth experiments (zero shared scheduling code with `reference_simulator.py`).
- `tests/` — Deterministic unit test suite covering mathematical, simulator, packet-extraction, statistical, and provenance invariants.

## Running Deterministic Unit Tests

```bash
python3 -B -m unittest discover -s research/racog/tests -p "test_*.py" -v
```
