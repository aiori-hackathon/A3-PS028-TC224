# N3.1-A Capture Lifecycle Instrumentation & Runtime Provenance (`ps028-capture-telemetry-v2.0`)

**Status**: Implemented offline in `lab/capture_telemetry.py`, `lab/privileged_helper.py`, and `lab/run_trial.py` (awaiting owner approval, privileged helper deployment, and live-host verification before N3.2 acquisition).

---

## 1. Versioned Capture Telemetry Contract (`ps028-capture-telemetry-v2.0`)

Each `result.json` emitted by `lab/run_trial.py` retains `schema_version: "1.1.0"` and existing top-level fields (`timestamps`, `capture_metadata`, `evidence_provenance`, `metrics`, `network_observations`, `classification`) for full backward compatibility, and adds:

- `capture_telemetry_version`: `"ps028-capture-telemetry-v2.0"`
- `capture_telemetry`: structured object containing `clock_domain`, `runtime_provenance`, `recorders`, and `quality_dimensions`.

### Lifecycle Events & Observation Types

Every lifecycle event records `monotonic_ns`, `utc_ns`, and an explicit `observation_type`:
- `DIRECT_MEASUREMENT` / `DIRECT_MEASUREMENT_AFTER_POPEN` / `DIRECT_MEASUREMENT_AFTER_PCAP_VALIDATION`: sampled directly by the harness or helper around the boundary.
- `POLLING_OBSERVATION_LOG_MESSAGE`: observed via 50 ms polling of `tcpdump.log` for `"listening on"` (not the exact microsecond packet-socket activation instant).
- `POLLING_OBSERVATION_PIDFD_OR_PROC`: observed via `pidfd` / `/proc` polling (not the exact kernel exit instant).

### Exact-Cutoff & Observation-Interval Semantics

- `exact_cutoff.exact_cutoff_monotonic_ns` and `exact_cutoff.exact_cutoff_utc_ns` remain `null` (`EXACT_PACKET_ACQUISITION_CUTOFF_UNAVAILABLE_FROM_USERLAND_TCPDUMP`).
- Neither last observed packet timestamp, stop-request timestamp, process-exit observation, nor PCAP validation time is equated to exact packet-acquisition cutoff.
- `bounded_observation.observed_readiness_to_stop_request_ms` records the harness-level elapsed interval between observed readiness and the stop request. It is **not** a guaranteed lower bound on continuous packet acquisition (a recorder could exit early or stall, and an observed exit timestamp may differ from the actual exit instant). `continuous_capture_lower_bound_established` remains `false` unless genuinely independent supporting evidence establishes continuous acquisition.

---

## 2. Truthful Exit-Status & Drop-Counter Semantics

- **Exit Status**: `stop_capture_process_pinned()` decodes `os.waitpid(pid, os.WNOHANG)` via `os.waitstatus_to_exitcode()` when `pid` is a reapable child. When `stop-capture` runs in a separate helper invocation where `tcpdump` is not a child of the stopping process, `raw_returncode` remains `null` (`RAW_EXIT_STATUS_UNAVAILABLE` or `FORCED_TERMINATION` / `ALREADY_EXITED`), never fabricated as `0`.
- **Drop Counters (`parse_tcpdump_drop_statistics_v2`)**:
  - `packets_captured`, `packets_received_by_filter`, `packets_dropped_by_kernel`, `packets_dropped_by_interface` remain `null` (`MISSING_STATISTIC`, `MALFORMED_STATISTIC`, `UNSUPPORTED_STATISTIC`, or `RECORDER_OUTPUT_UNAVAILABLE`) when absent or invalid.
  - Omitted interface-drop lines never coerce to `0` and never imply lack of interface support.
  - Explicit `0` kernel drops includes the note `ZERO_KERNEL_DROPS_DOES_NOT_ESTABLISH_COMPLETE_END_TO_END_CAPTURE`.
  - Legacy `parse_tcpdump_drop_statistics()` and `capture_metadata.packets_dropped_by_kernel` / `capture_metadata.packets_dropped_by_interface` are retained strictly as **non-authoritative legacy compatibility fields** for `1.0.0`/`1.1.0` readers; all new scientific quality decisions must use `capture_telemetry.recorders.<id>.drop_statistics` and `capture_telemetry.quality_dimensions`.

---

## 3. Clock-Domain & Runtime Provenance

- **Bracketed Clock Anchors**: `sample_clock_anchor()` captures `(monotonic_before_ns, utc_epoch_ns, monotonic_after_ns)` using `CLOCK_MONOTONIC` (`time.monotonic_ns()`) and `CLOCK_REALTIME` (`time.time_ns()`), preserving `bracket_width_ns` and `clock_resolution_ns` (`NANOSECOND_REPRESENTATION_NOT_NANOSECOND_ACCURACY`).
- **Discontinuity Detection**: `evaluate_clock_correlation()` compares monotonic vs. UTC elapsed intervals across start and end anchors to flag wall-clock jumps (`DISCONTINUITY_DETECTED`).
- **Timestamp Source**: `inspect_capture_timestamp_support()` queries `tcpdump -J -i <iface>` when accessible; a capability listing (`CAPABILITY_LISTED_ACTUAL_SELECTED_CLOCK_UNVERIFIED`) is **not** treated as proof of the actual selected capture clock source, so `clock_domain_verified` remains `false` unless independently verified.
- **Runtime Provenance**: `collect_runtime_provenance()` replaces static `"4.2.2"` / `"4.99.4"` strings with live `--version` queries, resolved paths, cached stat-invalidated SHA-256 digests (`hash_file_sha256_cached`), wrapper-vs-ELF distinction (`WRAPPER_SCRIPT_ONLY` vs `ELF_BINARY_VERIFIED` vs `SNAP_CONFINED_PENDING_N3_2`), and Git commit/tree/dirty status.

---

## 4. Remaining Real-Host Verification Requirements

1. Owner review and approval of N3.1-A changes.
2. Deployment of updated `lab/privileged_helper.py` via `sudo lab/deploy_privileged_helper.sh` after clean commit.
3. Live-host verification of `start-capture` / `stop-capture` telemetry, `tcpdump -J` timestamp support inside `ps028-cl`, and browser binary identity prior to N3.2 pilot acquisition.
