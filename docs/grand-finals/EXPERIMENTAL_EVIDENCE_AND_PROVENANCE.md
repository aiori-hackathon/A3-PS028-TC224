# PS-028 Experimental Evidence & Provenance

## 1. Protected Public Release Datasets (SHA-256 Anchored)

| Release Directory | Scope | Files | Trusted `SHA256SUMS` / Manifest Digest |
|---|---|---:|---|
| `research/release-data/n2-v1.2/` | October + December 2026 comparative campaigns (`560` valid trials, `562` attempts) | `584` | `SHA256SUMS`: `ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3` |
| `research/release-data/n3-v1.0/` | Initial N3 confirmatory summary bundle (`1,020` eligible observations, `42` cells) | `18` | Preserved unchanged (`SHA256SUMS` verified) |
| `research/release-data/n3-v1.1/` | Enhanced N3 bundle with sanitized per-cell timing arrays & relative timelines (`1,020` eligible, `42` cells) | `19` | `n3_manifest.json`: `384a8c889aa07e3219926c44a8dd2cd879c8c1c3605b8592ac7d032c93b8fbc0`<br>`SHA256SUMS`: `091c20b9cc2830da9c3017518b0f0c026e5b1651b546c0f5054695fc5e96a64a` |
| `research/release-data/racog-v0.3/` | RACOG v0.3 `E1–E8` validation (`2,350` acquisitions, `960` confirmatory trials, `E6`, retrospective traces) | `5` | `SHA256SUMS`: `792c100581c0080c92e0f448570d6a0e11591581d215a2f96c16563302b359db` |
| `publications/comparative-research-v1.0.0/` | Immutable `R1–R5` comparative publication (`9` SVG figures, markdown reports, `PUBLICATION_PROVENANCE.json`) | `22` | `SHA256SUMS` verified (`APPROVED_FOR_PUBLICATION`) |

## 2. Historical Campaign & Evidence Boundaries

- **October 2026 Campaign (`lab/campaigns/ps028-a10-live-20261030-01/`)**: Verified by `lab/derived/phase-c/historical_integrity_before.sha256` and staged into legacy local builds via `lab/derived/phase-e/demo_bundle.json`.
- **Production Release Exclusion Rule**: Production builds (`PS028_RELEASE_BUILD=1` / `npm run build:integrated`) stage `n2-v1.2`, `n3-v1.1`, and `racog-v0.3` simultaneously and **fail closed** if `demo_bundle.json` is present in `dist/data/`.
- **Public vs Private Evidence Boundary**:
  - **Public repository & Vercel site**: Sanitized aggregates, relative-time timelines, SVG figures, and SHA-256 manifests only. Zero raw PCAPs from N3/RACOG confirmatory runs, zero private filesystem paths, zero internal IPs, and zero operator credentials.
  - **Private acceptance checkpoints**: Preserved in the owner's private evidence vault outside Git, including raw N3 PCAPs and acceptance logs (`n33`–`n37`, `racog-n3-final-production-refinement-acceptance` = `baa2d78f4df7536a74b426b057c8390b9ee1c97aeee3a3785f420e58e2f0e0c6`).
  - **RACOG Confirmatory Timelines**: `racog_validation_trials.json` (`960` trials) contains authenticated interval summaries (`Cw − Q`, `GP`, `GO`, `Kπ`, `ΔI..ΔT`, matched DNS RTTs) without per-packet timestamps (`Q..Cπ`); raw confirmatory PCAPs reside on the partner's `JARVIS` host.
