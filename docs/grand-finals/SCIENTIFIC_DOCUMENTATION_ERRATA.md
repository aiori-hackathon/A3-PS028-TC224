# PS-028 Scientific Documentation Errata

## Erratum E-N3-001: Reconciliation of `n3_rfc_standards_assessment.json` Against Authoritative `n3-v1.1` Measured Results

- **Source Release Identity:** `research/release-data/n3-v1.1/` (`ps028-n37-public-dataset-v1.1`, `n3_manifest.json` SHA-256 `384a8c889aa07e3219926c44a8dd2cd879c8c1c3605b8592ac7d032c93b8fbc0`, `SHA256SUMS` digest `091c20b9cc2830da9c3017518b0f0c026e5b1651b546c0f5054695fc5e96a64a`).
- **Affected Immutable File:** `research/release-data/n3-v1.1/n3_rfc_standards_assessment.json` (and embedded `rfc_standards_assessment` object inside `n3_observatory_bundle.json`).
- **Preservation Guarantee:** The checksum-protected `n3-v1.1` release files and all underlying measured numerical datasets (`n3_observatory_bundle.json` cell counts, probabilities, crossover estimates, and `n3_cells.csv`) remain **byte-for-byte unchanged**.
- **Scope of Impact:** Qualitative prose and crossover CI citations in `n3_rfc_standards_assessment.json` (`RTT_CROSSOVER` mode assessment) only. No numerical cell data, charts, or statistical calculations in `n33_crossover` are affected.

### Itemized Corrections

| # | Original Statement in `n3_rfc_standards_assessment.json` | Corrected Statement | Authoritative Evidence (`n3_observatory_bundle.json` / `n3_cells.csv`) |
|---|---|---|---|
| 1 | Chrome `0% fallback <=300 ms` | Chrome observed **`1/30` (`3.33%`)** qualified fallback at `300 ms` IPv6 RTT (`0/30` at `200 ms` and `250 ms`). | `n33_crossover.cells`: `google-chrome` `300 ms` -> `qualified_fallback=1`, `eligible=30`, `fallback_prob=0.0333`. |
| 2 | Chrome `100% fallback >=325 ms` | Chrome observed **`29/30` (`96.67%`)** qualified fallback at `325 ms` IPv6 RTT, and `30/30` (`100%`) at `350–600 ms`. | `n33_crossover.cells`: `google-chrome` `325 ms` -> `qualified_fallback=29`, `eligible=30`, `fallback_prob=0.9667`. |
| 3 | Chrome `100% DIRECT_IPV6 at 200-300 ms IPv6 RTT` | Chrome observed `30/30` (`100%`) `DIRECT_IPV6` at `200–250 ms` and **`29/30` (`96.67%`)** `DIRECT_IPV6` at `300 ms`. | `n33_crossover.cells`: `google-chrome` `300 ms` -> `direct_ipv6=29`, `qualified_fallback=1`. |
| 4 | Chrome crossover `95% CI [306.85, 319.64] ms` | Chrome block-bootstrap 95% CI is **`[311.11, 313.89] ms`** (linear interp `312.50 ms`). | `n33_crossover.browsers["google-chrome"].block_bootstrap_95ci_ms` = `[311.11, 313.89]`. |
| 5 | Firefox crossover `95% CI [416.87, 428.74] ms` | Firefox block-bootstrap 95% CI is **`[417.05, 430.26] ms`** (linear interp `422.06 ms`). | `n33_crossover.browsers["firefox"].block_bootstrap_95ci_ms` = `[417.05, 430.26]`. |
| 6 | `"fall back deterministically"` | Both browsers exhibit a steep transition across their observed crossover brackets (`[300, 325] ms` Chrome, `[400, 425] ms` Firefox) with empirical non-0/1 transition proportions (`1/30`, `29/30`, `17/30`) rather than a step function. | `n33_crossover.cells` at `300 ms`, `325 ms`, `425 ms`. |
| 7 | Status labels `CONFORMANT`, `OBSERVED_CONFORMANT_WITH_HIGHER_CAD`, `CONFORMANT_FAST_RECOVERY`, `CONFORMANT_BOUNDED_SETUP`, `CONFORMANT_WITH_RETRANSMISSION_RACE` | Controlled black-box HTTP/1.1 TCP experiments observe **empirical behavior consistent with** RFC 8305 / 6724 / 6298 / 9293 mechanisms under the tested conditions; they do not establish exhaustive formal protocol conformance across all RFC sections or QUIC/HTTP3/SVCB transports (`NOT_ASSESSED`). | `docs/national-round/protocol-traceability.md` & `docs/grand-finals/PROBLEM_STATEMENT_TRACEABILITY.md`. |

- **Reason for Correction:** `build_rfc_standards_assessment()` in `research/export_n3_v11_public_data.py` summarized preliminary coarse-sweep figures and used strong conformance labels before final reconciliation against the confirmatory `n33-confirmation-scientific-acceptance` block-bootstrap CIs and `300 ms` / `325 ms` cell counts.
- **Confirmed Unchanged:** All 42 measured cell outcomes, timing arrays, and crossover calculations in `n3_observatory_bundle.json` and `n3_cells.csv` are accurate and unchanged.
