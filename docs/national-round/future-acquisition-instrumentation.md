# Future Recorder & Capture Instrumentation Requirements (N3/N4 Specification)

> [!NOTE]
> **Historical Design Specification (N1.5) -> Implemented in N3.1-A**: This document originally specified the future acquisition instrumentation required to eliminate `EXACT_RECORDER_CUTOFF_UNAVAILABLE` and unavailable interface-drop limitations identified in N1.2-C, N1.3-B, and N1.4-B3. That instrumentation was subsequently implemented in `lab/capture_telemetry.py` and `lab/privileged_helper.py` for the completed N3 multidimensional campaigns (`research/release-data/n3-v1.1/`, `1,020` eligible observations). See [`docs/grand-finals/EXPERIMENTAL_EVIDENCE_AND_PROVENANCE.md`](../grand-finals/EXPERIMENTAL_EVIDENCE_AND_PROVENANCE.md) for the Grand Finals provenance record.
>
> **Instrumentation Scope Guard**: Recording timestamps alone does **not** guarantee uninterrupted or loss-free packet capture; kernel/driver drop counters and post-closure PCAP integrity verification are equally required.

## Required Telemetry Fields per Capture Recorder

| Category | Required Field / Artifact | Scientific Purpose |
|---|---|---|
| **Recorder Identity** | `recorder_id`, `recorder_binary_path`, `recorder_version`, `capture_filter` | Distinguish ingress vs. egress vs. client captures and verify filter equivalence. |
| **Initialization & Readiness** | `launch_monotonic_ns`, `launch_utc_ns`, `readiness_ack_monotonic_ns`, `readiness_ack_utc_ns` | Prove capture readiness preceded first probe/browser packet without clock ambiguity. |
| **Capture Interface & Clock** | `interface_name`, `netns_name`, `pcap_clock_source` (e.g., `PCAP_TSTAMP_HOST_HIPREC`), `timestamp_resolution_ns` | Document hardware/kernel timestamp precision and domain. |
| **Clock Relationship** | Paired `(monotonic_ns, utc_epoch_ns)` samples at start and stop + NTP/chrony sync status | Bound clock drift between host harness markers and PCAP frame timestamps. |
| **Shutdown Lifecycle** | `stop_request_monotonic_ns`, `stop_request_utc_ns`, `termination_ack_utc_ns`, `exit_status`, `pcap_file_closed_utc_ns` | Establish exact recorder observation cutoff $T_{\text{cutoff}}$ independent of the last observed packet! |
| **Drop Counters** | `kernel_packets_received`, `kernel_packets_dropped`, `kernel_if_dropped` (explicitly `null` if driver unsupported, never coerced to `0`) | Distinguish true zero drops from unsupported driver counters (`N1.3-B` lesson). |
| **Observation Horizon Provenance** | `guaranteed_observation_span_ms = T_cutoff - T_initial_syn` | Enables unbiased right-censoring / common-horizon survival analysis without packet-span selection bias. |
| **Capture Integrity** | Pre-teardown `sha256` of closed PCAP + `capinfos` packet count & truncation check | Guarantees immutable provenance before namespace teardown. |
