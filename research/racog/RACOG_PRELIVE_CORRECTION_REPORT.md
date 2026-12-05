# RACOG v0.3 — Pre-Live Correction & Readiness Report

- **Branch**: `research/racog-timing-metric`
- **Accepted Retrospective Verdict**: Retrospective 2,248 policy-trial rows and 560+2 attempts preserved untouched and validated (`racog-v0.3-validation-ready-20261205T062500Z`, `PS028-RACOG-v0.3-Validation-Ready-Acceptance.zip`).
- **Pre-Live Target State**: `RACOG_V0_3_IMPLEMENTATION_COMPLETE_VALIDATION_PENDING` — awaiting human operator review and interactive authorization before executing live Gate D and Gate E acquisition on `JARVIS`.

---

## 1. Resolved Pre-Live Software & Protocol Defects

1. **Component Leakage Acceptance Defect (`research/racog/validation_analysis.py:evaluate_component_leakage`)**:
   - Previously checked only `|mean_leakage_ms| <= leakage_margin_ms`, letting injected `[-100, -50, 0, 50, 100]` vs linear leakage `[-100, -50, 0, 50, 100]` pass (`mean = 0`, `slope = 1.0`, `within_margin = True`).
   - Now enforces fail-closed multi-condition pass requiring: zero missing/nonfinite observations, `|net_mean_leakage_ms| <= 3.0 ms` (with baseline control subtraction via `control_components`), `|leakage_slope| <= 0.05`, and residual `MAE <= 3.0 ms` (blocking cancelling opposing-signed non-linear leakage).
   - `evaluate_deviation_recovery` now computes `overall_recovery_pass` requiring all 6 frozen metrics simultaneously (`bias CI`, `MAE`, `RMSE`, `OLS slope`, `OLS intercept`, `100% sign accuracy` for `|x| >= 50 ms`).

2. **Prospective Validation Pipeline (`research/racog/prospective_analysis.py`)**:
   - Implemented complete fail-closed executable entry point authenticating input manifests & SHA-256 hashes, enforcing disjoint pilot/calibration/confirmatory pools, extracting forced-family wire handshakes and explicit S2 RST failure durations, propagating calibration uncertainty, checking all 8 mandatory experiment groups (`E1–E8`) plus `E5 SVCB` control & responder-authenticated `CONTROLLED_DROP`, and computing aggregate verdict without ever inferring path non-viability from missing calibration.
   - Removed misleading `--skip-retrospective` flag and placeholder CSV overwrites from `research/racog/generate_report.py`; prospective tables now reside strictly in separate `--output-dir` paths managed by `prospective_analysis.py`. Fixed `_write_sha256_manifest` to skip `__pycache__/`.

3. **Bracketed Clock Mapping, Realized Truth, & HTTP/Cleanup Enforcement (`research/racog/reference_client/client.py`)**:
   - Replaced sequential two-timestamp calls with 3-point brackets (`mono_before_ns -> realtime_ns -> mono_after_ns`) at trial start and end, computing bracket width, midpoint offset, uncertainty half-width, and clock-discontinuity fallback (`WITHIN_CLOCK_INTERVALS_ONLY_CLOCK_DISCONTINUITY`).
   - Removed blind `50 ms` and `250 ms` subtractions where unjustified by the active condition; explicitly enforces `http_status == 200` (`INVALID_HTTP_OUTCOME` otherwise) and socket/task teardown (`CLEANUP_FAILED` if incomplete).

4. **Confined Experimental DNS Responder (`research/racog/experimental_dns_responder.py`)**:
   - Enforces `(st_dev, st_ino)` validation against `/run/netns/ps028-rt` and `/proc/self/ns/net` on all production `10.0.1.1:53` binds, rejects `expected_netns=None` and `allow_loopback_fixture=True` on production IPs, enforces `(action, rcode)` consistency, emits structured `event_log_jsonl` distinguishing `CONTROLLED_DROP` from missing capture evidence, and cancels pending UDP tasks cleanly on `stop()`.

5. **Pilot Uncertainty Ceiling (`research/racog/calibration.py`)**:
   - Refuses to treat missing pilot variability dimensions as `0.0` (`MISSING_UNCERTAINTY_SAMPLES`) and enforces upper ceiling `u_c <= 4.0 ms` (`M_eq <= 10.0 ms`), failing closed as `INSUFFICIENT_MEASUREMENT_ENVIRONMENT` rather than expanding tolerances.

6. **Synchronized Inventory, Runbook & Scientific Qualifications**:
   - Updated authoritative [RACOG_LIVE_EXPERIMENT_INVENTORY.json](RACOG_LIVE_EXPERIMENT_INVENTORY.json) (`2,710` executions including E5 `220` trials with independent `SVCB` control & E7 `HTTPS` parity) and [RACOG_JARVIS_OPERATOR_RUNBOOK.md](RACOG_JARVIS_OPERATOR_RUNBOOK.md) with exact verified repository CLI flags (`--scenarios ... --bundle --output-dir ...`, `-m research.racog.generate_report`, `-m research.racog.prospective_analysis`, safe `SHA256SUMS` exclusion).
   - Clarified S4 Firefox singleton contrasts (`+84.90 ms`, `n=5/1` in `STRICT_SUPPORTED_CHRONOLOGY`; `-5.36 ms`, `n=4/1` in `FALLBACK_INTERPRETATION_ELIGIBLE`) as descriptive only, distinguished combined figures from pooled inferential tests, and documented that partner export provenance commit `0613c3e01157529a268916e646a5e0707a8b55ed` ran an unmodified copy of accepted exporter release `e9a211585581c7870f46be1257243006fd3e000c`.

---

## 2. Operator Authorization Required Before Live Gate D & Gate E

Prior to running any `sudo` or namespace provisioning commands in `RACOG_JARVIS_OPERATOR_RUNBOOK.md`:
1. Confirm review of the complete source diff (`3bfb215c6f368f3c9fe965d6ba24270b98e6b661..HEAD`) and this report.
2. Authorize interactive `sudo` execution of `setup_topology.sh setup`, `privileged_helper.py` (`stop-dns` / `start-dns` during E5/E7), `setpriv`-dropped client probes/RVC in `ps028-cl`, confined `experimental_dns_responder.py` in `ps028-rt`, and final `teardown.sh` + host-network invariance verification.
