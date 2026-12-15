# PS-028 Reproducibility & Validation Guide

## 1. Five Distinct Reproduction Pathways

| Pathway | Purpose | Authoritative Commands | Requirements |
|---|---|---|---|
| **1. Public Repository & Dataset Verification** | Verify integrity of all committed public release datasets and historical manifests | `cd research/release-data/n2-v1.2 && sha256sum -c SHA256SUMS`<br>`cd research/release-data/racog-v0.3 && sha256sum -c SHA256SUMS`<br>`cd research/release-data/n3-v1.2 && sha256sum -c SHA256SUMS`<br>`sha256sum -c lab/derived/phase-c/historical_integrity_before.sha256` | `coreutils` (`sha256sum`) |
| **2. Offline Scientific Analysis Reproduction** | Run Python lab, integration, comparative research, N3 exporter, and RACOG deterministic tests | `python3 -m unittest discover -s lab -p "test_*.py"`<br>`python3 -m unittest discover -s tests -p "test_*.py"`<br>`env -u PYTHONPATH -u PYTHONHOME python3 -I -B -m unittest discover -s research -p "test_*.py"`<br>`env -u PYTHONPATH -u PYTHONHOME python3 -I -B -m unittest discover -s research/racog/tests -p "test_*.py"` | Python 3.12 (`requirements.lock`), TShark (`lab/system_packages.txt`) |
| **3. Public Integrated Frontend Reproduction** | Build and preview the unified `N2 + N3 + RACOG` static site locally | `cd setup/webtester`<br>`npm ci`<br>`npm run preview:integrated` *(or `npm run build:integrated`)* | Node.js 22, Chromium (for Playwright tests) |
| **4. Authorized Private-Evidence Regeneration** | Regenerate `n3-v1.1` from user-supplied private N3 acceptance checkpoints | `python3 research/export_n3_v11_public_data.py --priv-root <USER_PRIVATE_EVIDENCE_DIR> --output-dir <OUT_DIR>` | User-supplied N3 acceptance checkpoints |
| **5. Genuine Controlled Laboratory Acquisition** | Execute live 3-namespace measurements (`S0–S6` or `N3`) | See [`docs/PS028_REPRODUCIBILITY_RUNBOOK.md`](../PS028_REPRODUCIBILITY_RUNBOOK.md) & [`docs/national-round/reproducibility-guide.md`](../national-round/reproducibility-guide.md) | Ubuntu 24.04 LTS, `sudo` helper (`lab/deploy_privileged_helper.sh`), Chrome & Firefox |

*(Note: `npm run build` without `PS028_N2_DATA_DIR` builds the legacy local `demo_bundle.json` mode for `npm run test:browser`; production and integrated previews use `npm run build:integrated` / `npm run preview:integrated`.)*

## 2. CI/CD Four-Job Architecture (`.github/workflows/ci.yml`)

1. **`python-tests` (`Python Backend & Integration Tests`, 30-min timeout)**: Verifies pinned TShark, Python 3.12 (`requirements.lock`), RACOG isolated import-path security (`python3 -I -B` + `audit_runtime_sys_path`), historical checksums, `lab/`, `tests/`, `research/` (excluding private-evidence-dependent exporter tests when absent on CI), `research/racog/tests/`, and `publications/comparative-research-v1.0.0/`.
2. **`frontend-validation` (`Frontend WebTester Validation`, 15-min timeout)**: Runs `npm ci`, `npm test`, `npm run check`, legacy `npm run build` + `test:smoke` + `test:browser` + `test:reproducibility`, verifies `n2-v1.2`, `racog-v0.3`, `n3-v1.0`, `n3-v1.1`, `n3-v1.2` checksums, runs `n2-*` and `n3-metric-binding` tests, builds the integrated release (`PS028_N2_DATA_DIR`, `PS028_RACOG_DATA_DIR`, `PS028_N3_DATA_DIR=n3-v1.2`, `PS028_RELEASE_BUILD=1`), and runs `n2-release-browser.test.mjs`, `racog-browser.test.mjs`, `n3-observatory-browser.test.mjs`, and `racog-n3-visual-refinement.test.mjs`.
3. **`artifacts-validation` (`Submission Artifacts & PDF Validation`, 15-min timeout)**: Builds and validates `PS028_Hackathon_Submission_Presentation.pdf` (`11` slides) and `PS028 Detailed Analysis & Report PDF.pdf` (`>= 18` pages, `>= 400 KB`).
4. **`deploy-production` (`Vercel Production Deployment`, `main` push only)**: Re-verifies `n2-v1.2`, `racog-v0.3`, `n3-v1.1`, and `n3-v1.2` integrity, runs `vercel pull --yes --environment=production`, `vercel build --prod` (`PS028_RELEASE_BUILD=1`), and `vercel deploy --prebuilt --prod` using `VERCEL_TOKEN`, `VERCEL_ORG_ID`, and `VERCEL_PROJECT_ID`.

## 3. Dated Final-Release Test Inventory Snapshot (`2026-12-14`)

Historical milestones (`918` tests in `TEST_READY.md`, `1,380` tests in `docs/phase-cd/test-inventory-reconciliation.md`, `962` tests in Nov 15 validation) are preserved intact. Exact counts observed in the final pre-push verification run in this worktree (`2026-12-14`):

| Suite | Command | Observed Result |
|---|---|---|
| **Python Lab** | `python3 -m unittest discover -s lab -p "test_*.py"` | `1,697` tests (`OK`, `skipped=3`) |
| **Python Integration** | `python3 -m unittest discover -s tests -p "test_*.py"` | `93` tests (`OK`, `0` skipped) |
| **Python Research (incl. RACOG)** | `python3 -B -m unittest discover -s research -p "test_*.py"` | `122` tests (`OK`, `0` skipped) |
| **Python RACOG Isolated** | `python3 -B -m unittest discover -s research/racog/tests -p "test_*.py"` | `69` tests (`OK`, `0` skipped) |
| **Frontend Check** | `npm run check` (in `setup/webtester`) | `0` errors, `0` warnings across `117` files |
| **Frontend Unit Tests** | `npm test` (in `setup/webtester`) | `57` tests (`57` passed, `0` failed) |
| **Frontend Smoke Tests** | `npm run test:smoke` (in `setup/webtester`) | `12` tests (`12` passed, `0` failed) |
| **Frontend Browser & Reproducibility Suites** | `npm run test:browser`, `npm run test:reproducibility`, `n3-observatory-browser.test.mjs`, `racog-n3-visual-refinement.test.mjs` | All executed stages passed (`0` console/page errors) |
| **Submission PDFs** | `python3 lab/build_technical_report_pdf.py` & `python3 lab/build_submission_report.py` | Technical report: `23` pages (`965,083` bytes); Presentation: `11` pages (`207,273` bytes) |
| **Protected Integrity Manifests** | `historical_integrity_before.sha256`, `comparative-research-v1.0.0/SHA256SUMS`, `n2-v1.2`, `racog-v0.3`, `n3-v1.0`, `n3-v1.1` | All verified (`0` mismatches) |
