# N3.1-C Randomized-Block Campaign Runner & Scientific Outcome Accounting

**Status**: Implemented offline in `lab/n3_campaign.py`, `lab/n3_pilot_matrix.json`, `lab/run_trial.py`, `lab/impair.py`, and `lab/privileged_helper.py` (awaiting owner approval, helper deployment, and N3.2-A host calibration).

---

## 1. Contracts

- **Matrix (`ps028-n3-experimental-matrix-v1.0`)**: Validates unique canonical N3 conditions (`lab.impair.validate_n3_parameters`), unique supported browsers (`google-chrome`, `firefox`), `repetition_blocks` (`1..100`), integer `seed`, `randomization_algorithm` (`ps028-fisher-yates-block-v1`), `retry_policy` (`never_retry_valid_outcomes: true`), and `matrix_sha256`.
- **Materialized Schedule (`ps028-n3-schedule-v1.0`)**: Shuffles all `(condition, browser)` pairs jointly per block (`random.Random(seed)`), persisting the complete schedule and `schedule_sha256` in `n3_schedule.json` so resume never depends on re-running the RNG.
- **Pilot Plan (`lab/n3_pilot_matrix.json`)**: `6` conditions × `2` browsers × `5` blocks = `60` slots (`planning_status: PILOT_PLANNING_ONLY_NOT_ACQUIRED_EVIDENCE`, seed `20261211`, `matrix_sha256: 3365d22e0b53e3f1a90299b4d03b30785cd26a0535c81c2894012411c26b4608`, `schedule_sha256: c2f9c41044a8759aad52436ff45f34c5a0960182a2702e16cb62cee6d8c4201c`).
- **Outcome Accounting (`ps028-n3-outcome-v1.0`)**:
  - Mutually exclusive eligible partition: `IPV6_SUCCESS`, `IPV4_SUCCESS` (with `fallback_occurred` tracked separately), `VALID_UNSUCCESSFUL_CONNECTION`, `UNRESOLVED_OUTCOME`.
  - Non-eligible categories: `INSTRUMENTATION_INVALID`, `SAFETY_OR_CLEANUP_FAILURE`, `INTERRUPTED`.
  - `select_slot_attempt()` selects the **first** scientifically eligible attempt in ordinal order; retries are permitted only for `INSTRUMENTATION_INVALID` / `INTERRUPTED`, never to displace a valid unsuccessful connection.
- **Zero-Loss Absence Correction**: `verify_n3_nftables_absent()` parses `nft -j list tables` and fails closed on command/permission/JSON errors or unexpected table presence.
- **Private Evidence Boundary**: Live N3 campaigns write under `~/ps028-private-evidence/national-round-6SFBEti4/n3-campaigns/<campaign_id>`, outside Git and `setup/webtester/public/`.
- **Resumption Integrity & Locking**: `N3CampaignRunner` acquires an exclusive `.n3_campaign.lock` (`fcntl.flock`), verifies `matrix_sha256`, `schedule_sha256`, `source_provenance` (`commit_sha`, `tree_sha`), `result_json_sha256`, `pcap_sha256`, sequential `attempt_ordinal`, and rejects orphaned attempt directories.
- **Pre/Post Counter Snapshots**: `run_trial()` captures `pre_browser` and `post_browser` router SYN counters and computes `counter_deltas` only when both snapshots are valid and non-decreasing (`INTERVAL_BETWEEN_PRE_AND_POST_BROWSER_SNAPSHOTS_IN_ISOLATED_NETNS`).
- **Live Acquisition Readiness Gate**: `evaluate_n3_live_readiness()` (`ps028-n3-calibration-readiness-v1.0`) fails closed unless installed helper, browsers, and optional calibration manifest match the active source commit/tree and matrix conditions.
- **Installed Helper Tree**: `lab/n3_campaign.py` is an orchestration-layer module not imported by `privileged_helper.py`, `impair.py`, or `run_trial.py` in `OFFLINE_PLANNING` / `HOST_CALIBRATION` (and imported lazily in `run_trial.py` only when `n3_execution_context["mode"] == "SCIENTIFIC_ACQUISITION"`); the canonical 14-file installed helper manifest requires **no new files**.

## N3.2-A0.5 Authorization and Runtime Integrity Hardening

- **Three-Mode Contract**: `N3CampaignRunner` and `run_trial` enforce `ALLOWED_EXECUTION_MODES` (`OFFLINE_PLANNING`, `HOST_CALIBRATION`, `SCIENTIFIC_ACQUISITION`). `OFFLINE_PLANNING` cannot execute live trials; `HOST_CALIBRATION` uses `run_n3_host_calibration_trial()` with explicit `owner_authorized=True` and `calibration_session_id`; `SCIENTIFIC_ACQUISITION` requires a verified `ps028-n3-calibration-readiness-v1.0` `calibration_manifest`.
- **No Readiness Bypass**: `require_live_readiness=False` has been removed from `N3CampaignRunner`. Missing, malformed, or condition-mismatched calibration manifests fail closed (`N3SafetyHaltError`).
- **Direct `run_trial` Guard**: Live `run_trial(n3_params=..., is_simulation=False)` requires a valid `n3_execution_context` binding the authorized mode, `condition_id`, and calibration/session provenance; missing or invalid contexts raise `TrialExecutionError`.
- **Resume-Time Runtime Identity**: `N3CampaignRunner` persists and verifies `source_provenance`, `helper_provenance`, `calibration_manifest_sha256`, and `browser_cohort_provenance` (via `get_n3_browser_cohort_provenance()`, independent of historical `strict_partner` pins). Incompatible changes fail closed on resume.
- **Counter Continuity Semantics**: `n3_counter_evidence` records `counter_continuity` (`continuity_established=False`, `reset_history_verified=False`, scope note) alongside `pre_browser`, `post_browser`, and `counter_deltas`. See `docs/national-round/n32a-calibration-protocol.md` for full N3.2-A calibration requirements.
