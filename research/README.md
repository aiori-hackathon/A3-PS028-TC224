# PS-028 Comparative Scientific Analysis (`research/`)

## 1. Research Objectives and Methodology
This directory implements the deterministic, pure-Python offline comparative scientific analysis (R1–R5) evaluating Happy Eyeballs v2 (RFC 8305) browser behavior across two 280-trial `VALID_LIVE` campaigns (560 completed trials total; 14 `scenario × browser` cells of `n = 20` trials each):

- **Historical baseline campaign**: `ps028-a10-live-20261030-01` (280 `VALID_LIVE` trials + 2 preserved `CLEANUP_FAILURE` attempts excluded from valid-trial statistics; 765 TCP streams; 95 S5 streams).
- **Independent partner replication campaign**: `ps028-jarvis-fa673da-20261203T075250Z` (280 `VALID_LIVE` trials; 769 TCP streams; 93 S5 streams).

Statistical methods (`research/stats_utils.py`) include Wilson score 95% CIs, Newcombe-Wilson 95% proportion-difference CIs, two-sided Fisher's exact tests, tie-corrected continuity-corrected Mann-Whitney U tests with log-space Mill's ratio tail stability, Cliff's delta, Hodges-Lehmann location shifts, fixed-seed (`--seed 20261203`, `--bootstrap-iters 2000`) stratified percentile bootstrap CIs, browser-stratified trial-cluster bootstrap CIs for S5 stream composition, and Benjamini-Hochberg FDR adjustment (`14` cells for binary fallback and non-CAD continuous metrics; `8` testable cells for continuous CAD).

## 2. Provenance Separation
- **Partner measurement release**: `fa673daf2dec2f028d31117159b38782cd3f1467` (historical acquisition release is unresolved from schema `1.0.0` raw records).
- **Evidence-export implementation**: `e9a211585581c7870f46be1257243006fd3e000c` (requires `VERIFIED`, `git_dirty=False` provenance sidecars for all 5 derived CSVs per campaign).
- **Research implementation**: Tracked dynamically at runtime via Git commit, branch, working-tree cleanliness, and SHA-256 hashes of `research/*.py`.

## 3. Software Dependencies
- **Analysis & tests**: Python 3.12 standard library only (zero third-party Python package dependencies).
- **R4 SVG-to-PNG rasterization**: `google-chrome` in headless mode (`--headless=new --screenshot`). All SVGs are validated for XML well-formedness via `xml.etree.ElementTree` prior to rasterization.

## 4. Data Availability & Input Requirements
The historical baseline campaign (`lab/campaigns/ps028-a10-live-20261030-01`) is committed in this repository, whereas **the private partner raw dataset is not embedded in the repository and cannot be recreated merely by cloning GitHub**. To reproduce the full two-campaign analysis after obtaining authorized access to the partner dataset and exporting both campaigns' clean-commit CSVs with `lab/export_campaign_evidence.py`:

- `<HIST_RAW_DIR>`: `lab/campaigns/ps028-a10-live-20261030-01`
- `<HIST_DERIVED_DIR>`: directory containing the 5 historical CSVs and `.provenance.json` sidecars
- `<PARTNER_RAW_DIR>`: relocated/extracted partner campaign directory containing `campaign_manifest.json` and `trials/`
- `<PARTNER_DERIVED_DIR>`: directory containing the 5 partner CSVs and `.provenance.json` sidecars

## 5. Supported CLI Commands
### Run Deterministic Unit Tests (CI & Local)
```bash
python3 -B -m unittest discover -s research -p "test_*.py" -v
```
> **Note**: Passing CI unit tests validates statistical primitives, eligibility accounting, XML validation, and synthetic reconciliation only; it is not a substitute for local execution against the authentic two-campaign datasets.

### Run Full R1–R5 Analysis, Figures, and Report Generation
```bash
python3 -B research/analyze_replication.py \
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-derived-dir <HIST_DERIVED_DIR> \
  --partner-raw-dir <PARTNER_RAW_DIR> \
  --partner-derived-dir <PARTNER_DERIVED_DIR> \
  --scenarios-yaml lab/scenarios.yaml \
  --output-dir <EXTERNAL_OUTPUT_DIR> \
  --bootstrap-iters 2000 \
  --seed 20261203
```
Optional flag: `--skip-figures` omits R4 SVG/PNG generation (tabular R1–R3 outputs and the R5 report are still produced).

### Verify Generated Output Checksums
```bash
(cd <EXTERNAL_OUTPUT_DIR> && sha256sum -c SHA256SUMS)
```

## 6. Scientific Qualifications and Limitations
- **No formal equivalence claim**: Failure to reject null hypotheses in `n = 20` cells is not proof of formal statistical equivalence.
- **Unresolved historical host & release**: Historical physical-host identity and historical measurement release identity remain unresolved from available raw records.
- **Browser version strings**: Identical recorded browser version strings (`Chrome 156.0.8078.73`, `Firefox 159.0`) do not establish executable binary identity.
- **No causal host attribution**: Observational differences cannot be attributed solely to host hardware, browser version, or software revision.
- **DNS timeline intervals**: Timeline-derived DNS intervals (`earliest DNS_RESPONSE - earliest DNS_QUERY`) are not necessarily transaction-ID-correlated DNS RTT.
- **Pooled comparisons**: Pooled outcome and timing estimates are exploratory summaries of the fixed 280-slot matrix.

---

## 7. Extended National-Round & Grand Finals Pipelines (`N2`, `N3`, `RACOG v0.3`)

In addition to `R1–R5` comparative analysis (`research/analyze_replication.py`), `research/` hosts the sanitized public-release pipelines for all three integrated production modules (kept strictly separate):

| Pipeline / Exporter | Output Release Directory | Scope | Verification Command |
|---|---|---|---|
| **N2 Comparative Data Pipeline** (`research/prepare_n2_data.py`) | `research/release-data/n2-v1.2/` (`584` files) | October + December `560`-trial comparative release | `(cd research/release-data/n2-v1.2 && sha256sum -c SHA256SUMS)` |
| **N3 Public Exporters** (`research/export_n3_public_data.py`, `research/export_n3_v11_public_data.py`) | `research/release-data/n3-v1.0/` (`18` files)<br>`research/release-data/n3-v1.1/` (`19` files) | `N3.3–N3.5` confirmatory (`1,020` eligible slots, `42` cells) + sanitized timing arrays, relative timelines & RFC errata/assessment | `(cd research/release-data/n3-v1.1 && sha256sum -c SHA256SUMS)` |
| **RACOG v0.3 Package & Exporter** (`research/racog/`, `research/export_racog_release.py`) | `research/release-data/racog-v0.3/` (`5` files) | `2,350` mandatory acquisitions, `E1–E8` (`38` cells), corrected reanalysis `12/12` pass (`d632cc5`) | `(cd research/release-data/racog-v0.3 && sha256sum -c SHA256SUMS)` |

> **Public/Private Boundary:** Deterministic exporter tests (`test_export_n3_public_data.py`, `test_export_n3_v11_public_data.py`) run privacy and schema checks unconditionally and skip private-checkpoint regeneration when private evidence directories are absent on public CI runners. See [`docs/grand-finals/README.md`](../docs/grand-finals/README.md) for full details.
- **S5 packet-drop attribution**: Recorded SYN retransmission evidence does not support retransmission recovery as the dominant observed explanation for low S5 fallback rates; multiple distinct IPv6 connection opportunities are consistent with direct IPv6 outcomes, while individual dropped-packet attribution remains unresolved.

## 7. Separate Research Extension: RACOG v0.3
- See [`racog/README.md`](racog/README.md) for the experimental **RACOG v0.3 (Readiness-Adjusted Connection Opportunity Gap)** methodology extension (separate from the accepted R1–R5 comparative publication; prospective live validation pending).
