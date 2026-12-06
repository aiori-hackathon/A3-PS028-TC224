# Scientific & Methodological Limitations

1. **Two Campaigns Only**: Comparative findings reflect two 280-trial acquisitions (October and December 2026), not continuous longitudinal or multi-ISP monitoring.
2. **Small Cell Sample Size ($n = 20$) & Tail Support**: With $20$ repetitions per `scenario × browser` cell, $P(\max X_i > Q_{0.95}) = 1 - 0.95^{20} \approx 64.15\%$. Consequently, `p99` is unsupported (`INSUFFICIENT_SUPPORT_N_LE_20`) and `p95` lacks a finite 95% upper order-statistic confidence limit (`UNBOUNDED_UPPER`).
3. **Unavailable Exact Historical Recorder Cutoff**: In `trial_capture_windows.jsonl`, `recorder_cutoff_epoch_ns` is `null` (`EXACT_RECORDER_CUTOFF_UNAVAILABLE`), requiring observation-window sensitivity to use `pcap_span_ms - initial_syn.capture_offset_ms` as a retrospective observed packet-span proxy rather than exact capture duration.
4. **Historical Host & Binary Provenance**: October schema `1.0.0` records lack executable binary hashes and physical-host identifiers (`UNRESOLVED_FROM_RAW_RECORDS`); matching browser version strings do not prove identical binaries or independent physical hosts.
5. **Potential Sequential Dependence**: Trials execute sequentially within a campaign; strict i.i.d. independence across consecutive trials is not established.
6. **Controlled HTTP/1.1 Laboratory Environment**: Traffic uses local `nginx` HTTP/1.1 over TCP with `NOERROR`/`NODATA` Type 65 responses; HTTP/2, HTTP/3/QUIC, and `SVCB`/`HTTPS` racing are not exercised.
7. **Exploratory Multiple Comparisons**: Per-metric BH-FDR controls false discovery proportion within each 14-cell metric family under independence/PRDS, not study-wide FDR across all 18 metrics.
8. **No National Internet Representativeness or HEv3 Certification**: Controlled namespace impairments test specific failure modes and do not represent production Indian ISP routing or certify Happy Eyeballs v3 conformance.
9. **MCAR Not Established**: Continuous latency missingness is not imputed, and Missing Completely At Random (MCAR) has not been established.
