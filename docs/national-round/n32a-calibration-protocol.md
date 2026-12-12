# PS-028 N3.2-A Real-Host Calibration and Deployment Protocol

## 1. Purpose and Scope

This document defines the real-host deployment, authorization, and calibration protocol for N3.2-A on Ubuntu 24.04 LTS (WSL2), incorporating the N3.2-A0.5 authorization and runtime-integrity hardening (`ps028-n3-calibration-readiness-v1.0`).

### Trust Boundary

Python-level safeguards in `lab/n3_campaign.py` and `lab/run_trial.py` prevent accidental, uncalibrated, or unsupported live N3 acquisition through all supported entrypoints. They do **not** prevent a privileged host owner from intentionally modifying source code or invoking system utilities directly.

## 2. Three-Mode Execution Contract

Every N3 entrypoint enforces one of three mutually exclusive execution modes (`ALLOWED_EXECUTION_MODES`):

1. `OFFLINE_PLANNING`:
   - Matrix validation, canonical condition ID generation, randomized-block schedule materialization, and manifest initialization only.
   - Never executes privileged networking operations, launches browsers, or produces genuine acquisition claims.
2. `HOST_CALIBRATION`:
   - Narrowly scoped, owner-authorized host calibration (`run_n3_host_calibration_trial`) that does not require a pre-existing completed `calibration_manifest` (preventing circular dependency).
   - Requires explicit `owner_authorized=True` and a `calibration_session_id`.
   - Never produces ordinary scientific pilot or research campaign records (`result["n3_execution_mode"] = "HOST_CALIBRATION"`).
3. `SCIENTIFIC_ACQUISITION`:
   - Genuine N3 browser campaign execution (`N3CampaignRunner(..., execution_mode="SCIENTIFIC_ACQUISITION", calibration_manifest=...)`).
   - Requires a valid `ps028-n3-calibration-readiness-v1.0` manifest verified by `validate_n3_calibration_manifest()` and `evaluate_n3_live_readiness()`.
   - Missing, malformed, or condition-mismatched calibration manifests fail closed (`N3SafetyHaltError`).
   - Direct `run_trial(n3_params=..., is_simulation=False)` without a valid `n3_execution_context` fails closed (`TrialExecutionError`).

## 3. Calibration Readiness Contract (`ps028-n3-calibration-readiness-v1.0`)

A valid `calibration_manifest` must bind and pass structural and checksum verification for:

- `schema_version`: `"ps028-n3-calibration-readiness-v1.0"`
- `source_provenance`: `git_commit`, `git_tree`, `is_clean` (must be `True` for scientific acquisition)
- `helper_provenance`: `release_sha`, `status` (`"VERIFIED"`), `manifest_sha256`
- `host_identity`: `os`, `kernel`
- `browser_cohort_provenance`: N3-specific cohort records (`get_n3_browser_cohort_provenance()`) with actual executable path, SHA-256, and version — separate from historical `strict_partner` pins (`Chrome 156.0.8078.73`, `Firefox 159.0`).
- `acquisition_protocol`: protocol identifier matching the campaign matrix.
- `calibrated_condition_ids`: list of canonical N3 condition IDs covered by calibration (must cover all conditions in the campaign matrix).
- `calibration_results`: verified RTT, DNS, and SYN-loss calibration records.
- `operational_acceptance`: host baseline, cleanup/invariance, and capture-telemetry verification.
- `evidence_files`: inventory of referenced evidence artifacts with SHA-256 digests (`verify_evidence_files=True` verifies actual file existence and SHA-256 match).
- `owner_approval`: explicit owner-approval metadata (non-empty `approved_by`, `approved_at_utc`). Note: SHA-256 manifests provide integrity verification, not cryptographic digital signatures.
- `unresolved_limitations`: explicit list of known limitations (e.g., unavailable Firefox runtime if absent, `raw_returncode` / `exact_cutoff` null semantics).

## 4. Staged Real-Host Calibration Matrix

### 4.1 Host Baseline & Browser Provenance

1. Verify WSL2 kernel capabilities, network namespaces (`ns-client`, `ns-router`, `ns-server`), `tc netem`, `nftables`, and host-network invariance before and after calibration.
2. Record actual running browser executable paths, SHA-256 digests, versions, and Snap status via `get_n3_browser_cohort_provenance()`. Do **not** treat launcher scripts as proof of the actual running binary without verifying the resolved executable. Unavailable required browser runtimes block `SCIENTIFIC_ACQUISITION`.

### 4.2 RTT Calibration (E4)

- Measure independent RTT (e.g., ICMP/TCP probes across `ns-client` <-> `ns-server`) for pilot conditions including `20`, `150`, `300`, and `800 ms`.
- Distinguish:
  - Configured directional delay (`forward_delay_ms`, `reverse_delay_ms`).
  - Configured total RTT (`ipv4_rtt_ms`, `ipv6_rtt_ms`).
  - Additional delay relative to baseline.
  - Independently measured RTT (mean, median, IQR, min/max across repeated probes).
- Do not add the historical `20 ms` baseline a second time when `ipv4_rtt_ms` / `ipv6_rtt_ms` already represent total configured RTT.

### 4.3 DNS Calibration (E5)

- Measure client-to-resolver DNS transaction latency directly between `ns-client` and the DNS resolver **without** adding the server-side `20 ms` RTT.
- Test `A` and `AAAA` delay configurations (`0`, `100`, `250 ms`) independently.
- Distinguish:
  - Configured DNS server response delay (`dns_a_delay_ms`, `dns_aaaa_delay_ms`).
  - Independently observed DNS transaction latency.
  - Browser-internal Resolution Delay (not directly measured by external packet capture).

### 4.4 IPv6 SYN-Loss & Counter Conservation Calibration (E6)

- Verify `0%` (absence of N3 drop chain/rules), `50%`, and `100%` loss with both counters enabled and disabled.
- Under quiescent controlled probe traffic, verify counter conservation:
  - `syn_total = syn_dropped + syn_not_dropped`
- Compute exact Clopper-Pearson binomial confidence intervals for observed drop proportions `(syn_dropped / syn_total)` against `ipv6_syn_packet_loss_pct / 100`.
- Distinguish:
  - Configured packet-loss probability (`ipv6_syn_packet_loss_pct`).
  - Eligible SYN packet count (`syn_total`, including retransmissions).
  - Observed rule drops (`syn_dropped`).
  - Browser-level fallback probability.
- Note on `counter_continuity`: `n3_counter_evidence` records `continuity_established: false` and `reset_history_verified: false` unless independent counter-handle and reset-history tracking is established; pre/post deltas include all eligible packets traversing the router forward chain between snapshots (including verification probes if any).

### 4.5 Combined-Condition & Operational Acceptance

- Calibrate combined RTT + DNS + SYN-loss conditions per canonical `condition_id` in the intended matrix.
- Operational acceptance checks N3.1-A capture telemetry while preserving truthful `null` semantics:
  - Optional interface drop counts remain `null` when unreported.
  - `raw_returncode` remains `null` when unavailable across the privileged-helper boundary.
  - `exact_cutoff` remains `null` (`continuous_capture_lower_bound_established = false`).

## 5. Deployment and Verification Commands (Owner-Executed)

Run **only** after committing N3.2-A0.5 so `TARGET_SHA` matches the immutable local commit:

```bash
# 1. Record exact committed SHA (replace <N32A05_COMMIT_SHA> with actual HEAD)
TARGET_SHA="$(git rev-parse HEAD)"

# 2. Dry-run installer check (unprivileged, non-mutating)
bash lab/deploy_privileged_helper.sh --dry-run --release-sha "$TARGET_SHA"

# 3. Install privileged helper (owner-executed with sudo)
sudo bash lab/deploy_privileged_helper.sh --release-sha "$TARGET_SHA"

# 4. Privileged helper integrity check (requires sudo to read installed manifest/helper)
sudo python3 -m lab.partner_preflight --check-helper-only

# 5. User-context preflight & N3 browser cohort inspection (unprivileged)
python3 -m lab.partner_preflight --json
```

Do not execute `SCIENTIFIC_ACQUISITION` until all calibration stages pass and the owner records an approved `ps028-n3-calibration-readiness-v1.0` manifest bound to `TARGET_SHA`.
