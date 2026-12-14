# Team AlgoRhythm — Verified Contributions & Attribution

All contributions below are grounded in verified repository commit history, accepted workstream records, and preserved attribution headers.

## 1. Team Contributions
- **Promothesh Chatterjee (National-Round Lead, Measurement Architecture, N0–N3 & Unified Platform Integration)**:
  - Designed and hardened the 3-namespace Linux emulation laboratory (`lab/run_trial.py`, `lab/privileged_helper.py`, `lab/deploy_privileged_helper.sh`), campaign-agnostic evidence export, and `N0–N2` comparative research pipeline (`research/prepare_n2_data.py`, `publications/comparative-research-v1.0.0/`).
  - Led `N3.0–N3.7` multidimensional research: capture telemetry v2 (`lab/capture_telemetry.py`), parameterized `netem`/`nftables`/DNS impairments (`lab/impair.py`), randomized-block campaign runner (`lab/n3_campaign.py`), real-host calibration (`1,020` eligible confirmatory observations, `42` cells), deterministic `n3-v1.0` and `n3-v1.1` exporters (`research/export_n3_public_data.py`, `research/export_n3_v11_public_data.py`), and the interactive 3-mode N3 Research Observatory (`/n3-explorer`).
  - Integrated `N2 + N3 + RACOG` into the unified production frontend, implemented site-wide Dark Mode, resolved chart/timeline accessibility and interaction defects, extended CI/CD (`.github/workflows/ci.yml`), and managed Vercel production deployment (`https://ps028-happy-eyeballs.vercel.app/`).

- **Indrani Dutta (Chief Design Architect of the Dual-Stack Laboratory, UI/UX Designer & Frontend Developer, `JARVIS` Replication & RACOG v0.3 Framework)**:
  - Served as **Chief Design Architect of the Dual-Stack Laboratory** and led **UI/UX Designing and Frontend Development** of the PS-028 web application (`setup/webtester/`).
  - Executed the independent December 2026 `280`-trial replication campaign (`ps028-jarvis-fa673da-20261203T075250Z`) on `JARVIS`.
  - Conceived, specified, and implemented **RACOG v0.3** (`research/racog/`): readiness-adjusted policy-relative (`RACOG-P`) and oracle-relative (`RACOG-O`) metrics, signed 4-component decomposition (`ΔI, ΔF, ΔS, ΔT`), reference validation client (`RVC`), independent simulator, `2,350` controlled acquisitions across `E1–E8`, corrected post-confirmatory reanalysis (`d632cc5d93323e12603104659b6a091b8d56a091`), `racog-v0.3` exporter (`research/export_racog_release.py`), `/racog` Research Studio UI, and CI 30-minute Python timeout + isolated security checks (PR #28, PR #29).

## 2. Upstream & Licensing Attribution
- Built upon the open-source `dual-stack-test` WebTester foundation (`UPSTREAM_README.md`), licensed under the MIT License (`LICENSES/MIT.txt`). Original upstream contributors and copyright notices are preserved intact.
