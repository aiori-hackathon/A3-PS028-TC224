# PS-028 National-Round Release Notes (N2.5 Freeze)

**Status**: Development frozen at **N2.5** for production release on `main` (`https://ps028-happy-eyeballs.vercel.app/`).
**Deferred Research**: **N3–N9** (empirical phase diagram, multi-vantage attribution, adaptive racing fingerprint, HEv3 simulation, Indian Internet pilot, RACOG, joint release) remain future research and are **not implemented**.

---

## 1. Measurement Campaigns & Approved Sanitized Dataset (`v1.2`)

- **Approved Release Dataset**: [`research/release-data/n2-v1.2/`](../../research/release-data/n2-v1.2/SHA256SUMS) (`584` sanitized JSON data files + `SHA256SUMS`, `31.57 MB` total).
- **Trusted Manifest SHA-256**: `ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3` (`ps028-n2-sanitized-trial-bundle-v1.2`).
- **October Campaign (`2026-10-29 UTC`)**: `280` valid trials, `2` incomplete attempts, `765` TCP streams, `28,326` valid-trial events + `4` exclusion events = `28,330` multi-source timeline records, `126` fallback trials (`45.0%`).
- **December Campaign (`2026-12-03 UTC`)**: `280` valid trials, `0` incomplete attempts, `769` TCP streams, `28,840` valid-trial events, `125` fallback trials (`44.64%`).
- **Combined**: `560` valid browser trials (`562` recorded attempts), `1,534` TCP streams, `57,170` multi-source timeline records; independent non-pooled N1.3 S5 socket-probe experiment (`200` matched SYNs, `42.5%` router drop rate, 99% Clopper–Pearson `[33.5192%, 51.8467%]`).

### Recorded Browser Versions & Deferred `v1.3` Enrichment

- Authoritative `trials/*/result.json` records establish consistent recorded browser versions across both campaigns with **zero mixed-version cohorts**:
  - **Google Chrome**: `Google Chrome 156.0.8078.73` (`140` valid trials October, `140` valid trials December)
  - **Mozilla Firefox**: `Mozilla Firefox 159.0` (`140` valid trials October, `140` valid trials December)
- **Provenance Limitation**: Historical executable SHA-256 hashes are unavailable, and `v1.2` `campaign_registry.json` (`browsers: {}`) / `trial_detail.json` (`browser_version: "recorded"`) omit those strings. Similarly, recovered per-cohort ordering counts (`Both Families`, `Opp. SYN < Final ACK`, `Opp. SYN > Final ACK`) from `connection_attempts.csv` are documented separately and not present in `v1.2` `summary_bundle.json`. Both remain **deferred `v1.3` data enrichment**, not a release requirement.

---

## 2. Frontend Interfaces & Reproducibility

- **`/`** — Preserves all 4 entry points (`Historical Evidence Explorer`, `Scenario Analytics Dashboard`, `How to run your own tests?`, `Comparative Research Dashboard`).
- **`/evidence`** — Dual-campaign Historical Evidence Explorer (7 tabs, Cross-Checks `100% Chronologically Verified`, timeline `0.25x`–`2x` + `Follow Active Event`, WebCrypto SHA-256 provenance, multipage Trial PDFs).
- **`/analytics`** — Dual-campaign Scenario Analytics Dashboard (7 charts, 8 N1.1 DNS metrics, N1.2-C TCP evidence, 6-page PDF reports).
- **`/research`** — Comparative Research Dashboard (14-cell B1/B2 matrix, S4 racing analysis, non-interpolated lazy ECDFs, B3 tail uncertainty, S4 observation-window sensitivity `50..1000 ms`, S5 partial-identification bounds, non-pooled N1.3 validation, customizable Comparative PDFs).
- **`/procedure`** — Offline reproduction runbook and sanitized downloadable scripts (`setup/webtester/public/downloads/`).

---

## 3. Production Build & GitHub Actions Deployment Architecture

- **Release Build Command** (excludes legacy unsanitized `demo_bundle.json` and `.provenance.json`, fails closed on missing/untrusted/stale outputs):
  ```bash
  cd setup/webtester
  PS028_N2_DATA_DIR="$(pwd)/../../research/release-data/n2-v1.2" npm run build:release
  ```
- **CI/CD (`.github/workflows/ci.yml`)**: `deploy-production` runs exclusively on `push` to `refs/heads/main` after `python-tests`, `frontend-validation` (including `v1.2` checksum verification, N2 test suites, and `npm run build:release`), and `artifacts-validation` all pass.

---

## 4. Known Scientific Limitations

1. Controlled three-namespace Linux laboratory topology; findings do not represent Indian or global production Internet measurements.
2. October raw schema `1.0.0` lacks physical-host identity and acquisition release SHA.
3. Unverified socket-to-attempt pairing in S4 (`PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET`) and unknown exact recorder cutoff (`EXACT_RECORDER_CUTOFF_UNAVAILABLE`).
4. Nonsignificant differences or `REPLICATED` classifications do not establish identical internal browser algorithms.
