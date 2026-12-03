# Happy Eyeballs Under Controlled Network Impairments: A Comparative Analysis of 560 Live Browser Trials

> **Document status**: Research Draft | **Research code provenance**: `CLEAN_COMMIT` (`commit=0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d`, `dirty=False`)

## 1. Abstract
We present a comparative analysis of 560 completed `VALID_LIVE` browser trials across two 280-trial Happy Eyeballs measurement campaigns: `ps028-a10-live-20261030-01` and `ps028-jarvis-fa673da-20261203T075250Z`. Across 14 scenario x browser cells, address-family fallback outcomes are identical in 12/14 cells, with overall IPv4 fallback rates of 45.0% (126/280) vs 44.64% (125/280) (diff = -0.36 pp, 95% Newcombe-Wilson CI [-8.54, 7.83] pp, Fisher exact p=1.0). Winning-flow `t_connect_ms` medians (20.6 vs 20.66 ms) and DNS S6 AAAA intervals (503.4815 vs 503.0034 ms) closely track configured network impairments, while S4 Firefox CAD diverges (397.94 vs 483.04 ms, diff=85.1 ms, unadjusted p=0.006153, BH q=0.016408).

## 2. Research Motivation and PS-028 Objectives
Empirical evaluation of RFC 8305 (Happy Eyeballs v2) in real browsers requires isolating dual-stack network impairments from host-level and harness-level artifacts. PS-028 establishes an immutable packet-capture and manifest-reconciled testbed to evaluate qualitative and quantitative reproducibility across independent execution campaigns.

## 3. Relevant Happy Eyeballs Protocol Background
RFC 8305 specifies asynchronous DNS resolution (A and AAAA), a recommended 50 ms Resolution Delay when A arrives before AAAA, and Connection Attempt Delay (CAD, 10 ms mandatory floor, 100-2000 ms recommended range, 250 ms default) to pace fallback attempts without flooding the network.

## 4. Experimental Topology and Scenario Definitions
The testbed isolates client (`ps028-cl`), router (`ps028-rt`), and server (`ps028-sv`) network namespaces with baseline 20 ms RTT (`10 ms` symmetric netem per link end). Authoritative scenario definitions from `lab/scenarios.yaml`:
- **S0 (`healthy_baseline`)**: Healthy baseline: 10ms netem delay on each server link (~20ms RTT), immediate DNS responses (0ms delay), no packet loss or drops
- **S1 (`ipv6_syn_blackhole`)**: IPv6 TCP SYN blackhole: IPv6 TCP SYN packets are silently discarded without response (triggers client SYN timeout and Happy Eyeballs fallback to IPv4)
- **S2 (`ipv6_tcp_rst`)**: IPv6 TCP RST rejection: IPv6 TCP SYN packets are actively rejected with TCP RST (triggers immediate client reset and Happy Eyeballs fallback without waiting for timeout)
- **S3 (`ipv6_rtt_150ms`)**: IPv6 RTT 150ms: Symmetric 75ms delay on each IPv6 link end, increasing IPv6 round-trip time from 20ms baseline to 150ms while IPv4 remains at 20ms
- **S4 (`ipv6_rtt_600ms`)**: IPv6 RTT 600ms: Symmetric 300ms delay on each IPv6 link end, increasing IPv6 round-trip time from 20ms baseline to 600ms while IPv4 remains at 20ms
- **S5 (`ipv6_syn_loss_50pct`)**: Approximately 50% IPv6 SYN loss in the client-to-server direction only: Client-to-server IPv6 TCP SYN packets are dropped with 50% probability; server-to-client traffic and non-SYN packets are unaffected
- **S6 (`delay_aaaa_500ms`)**: Delay AAAA DNS responses by 500ms while A remains immediate: Tests Happy Eyeballs behavior when AAAA record resolution is delayed relative to A record resolution

## 5. Measurement and Packet-Dissection Methodology
Both derived datasets were exported using the deterministic `e9a2115` pipeline (`tshark 4.2.2`, `tcpdump 4.99.4`, `-o tcp.relative_sequence_numbers:FALSE`). Timing metrics distinguish `t_connect_ms` (SYN to final ACK), `syn_to_synack_ms` (RTT proxy), `t_setup_total_ms` (earliest SYN across any family to winning final ACK), `cad_ms` (IPv6-first fallback pacing), and timeline-derived DNS intervals (`earliest DNS_RESPONSE - earliest DNS_QUERY`). Independent reconciliation against `connection_attempts.csv` confirmed max discrepancy <= 0.005 ms across all 560 valid trials.

## 6. Measurement Validity and Evidence Preservation
- Historical (`ps028-a10-live-20261030-01`): 280 `VALID_LIVE` trials + 2 `CLEANUP_FAILURE` attempts preserved separately in `attempts.csv` (282 rows) and excluded from valid-trial statistics; `765` TCP streams; `95` S5 streams.
- Partner (`ps028-jarvis-fa673da-20261203T075250Z`): 280 `VALID_LIVE` trials, 0 incomplete attempts; `769` TCP streams; `93` S5 streams.
- All 705 historical integrity checksums and 1,402 partner raw-file checksums remain unmodified and verified.

## 7. Original and Repeated Campaign Provenance
- Historical: schema `1.0.0`, executed `2026-10-29T20:54:25.625291+00:00` to `2026-10-29T22:57:12.728189+00:00`, recorded browser versions `firefox :: Mozilla Firefox 159.0, google-chrome :: Google Chrome 156.0.8078.73`. Physical host identity and acquisition release SHA remain unresolved from available raw records.
- Partner: schema `1.1.0`, executed `2026-12-03T07:52:55.768170+00:00` to `2026-12-03T09:19:03.360099+00:00`, acquisition release `fa673daf2dec2f028d31117159b38782cd3f1467`, confirmed on JARVIS, recorded browser versions `firefox :: Mozilla Firefox 159.0, google-chrome :: Google Chrome 156.0.8078.73` (identical version strings do not prove identical executable binaries).
- Exporter commit: `e9a211585581c7870f46be1257243006fd3e000c`; research pipeline commit: `0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d` (`dirty=False`).

## 8. Statistical Methodology
- **Unit & stratification**: VALID_LIVE experimental trial (280 per campaign; 2 historical CLEANUP_FAILURE attempts excluded from valid-trial statistics and preserved separately). Pooled continuous bootstrap CIs preserve all 14 `scenario x browser` strata (`seed=20261203`, `B=2000`).
- **Methods**: Wilson score (single proportion), Newcombe-Wilson (proportion diff), fixed-seed stratified percentile bootstrap (median/mean diff), stratified trial-cluster bootstrap (S5 streams); Two-sided continuity-corrected normal approximation with tie correction and log-space Mill's ratio tail for |z| > 25; Per-metric Benjamini-Hochberg FDR across testable scenario x browser cells: 14 cells for binary fallback and non-CAD continuous metrics; 8 testable cells (S1, S2, S4, S5 x Chrome/Firefox) for continuous CAD (unadjusted p and adjusted q reported separately).
- **Scope**: Exploratory comparative analysis across fixed 280-slot matrix; failure to reject null hypotheses is not proof of equivalence.

## 9. Scenario-Browser Outcome Comparisons
- 12/14 scenario-browser cells show identical fallback rates (`S0`/`S3`/`S6`: 0.0% fallback; `S1`/`S2`: 100.0% fallback; `S4` Chrome: 100.0% fallback; `S5` Chrome: 10.0% fallback).
- `S4` Firefox: 95.0% vs 100.0% (diff=5.0 pp, 95% CI [-11.63, 23.61], Fisher p=1.0, BH q=1.0).
- `S5` Firefox: 25.0% vs 15.0% (diff=-10.0 pp, 95% CI [-33.95, 15.17], Fisher p=0.694765, BH q=1.0).

## 10. Connection Timing and DNS Findings
- Overall `t_connect_ms`: 20.6 vs 20.66 ms (stratified med diff=0.06 ms, CI [0.0, 0.15], p=0.105932).
- Overall `t_setup_total_ms`: 150.52 vs 150.51 ms (stratified med diff=-0.01 ms, p=0.655350).
- Overall `syn_to_synack_ms`: 20.505 vs 20.55 ms.
- Overall `cad_ms` (eligible multi-family trials only, n=131 vs 130): 300.92 vs 301.14 ms.
- S6 timeline-derived DNS AAAA interval: 503.4815 vs 503.0034 ms (med diff=-0.4781 ms, p=0.089438).

## 11. S4 Browser-Specific Connection-Racing Differences
In S4 (600 ms IPv6 RTT), pooled CAD medians differ by 36.78 ms (305.1 vs 341.88 ms, n=39 vs 40). Stratifying by browser reveals that Chrome CAD is nearly invariant (300.805 vs 300.955 ms, diff=0.15 ms, p=0.357683, BH q=0.476910), whereas Firefox CAD shifted by 85.1 ms (397.94 vs 483.04 ms, boot 95% CI [27.13, 97.1916], unadjusted p=0.006153, BH q=0.016408).

## 12. S5 Stochastic Impairment Findings
- Trial-level pooled S5 fallback: 7/40 (17.5%) vs 5/40 (12.5%) (diff=-5.0 pp, 95% CI [-21.07, 11.18], Fisher p=0.755453).
- Recorded SYN retransmission evidence does not support retransmission recovery as the dominant observed explanation for low S5 fallback rates (0/40 historical trials and 2/40 partner trials recorded `retransmitted_syn_count > 0` on IPv6, both resulting in IPv4 fallback). Multiple distinct IPv6 connection opportunities are consistent with the observed direct IPv6 outcomes, but individual dropped-packet attribution and causal contribution remain unresolved.
- Stream-level composition (95 historical vs 93 partner streams) is evaluated with browser-stratified, whole-trial cluster bootstrap CIs in `s5_stream_level_comparison.csv`.

## 13. Network-Layer Latency Versus Browser-Harness Duration
While network handshake latency (`t_connect_ms`) agrees within fractions of a millisecond overall, `browser_harness_duration_ms` (`BROWSER_LAUNCH` to `BROWSER_EXIT`) is 2131.602 ms longer in the partner campaign (1305.7289 vs 3437.331 ms, Cliff's delta=0.9703, p=7.718e-88, log10(p)=-87.112), demonstrating clean separation between wire-level protocol timing and host/harness process lifecycle overhead.

## 14. Reproducibility Achievements
All 560 completed trials, 1,534 connection streams, and 10 provenance-verified CSV ledgers reconcile deterministically across two independent execution campaigns with full cryptographic checksum verification.

## 15. Confounders and Limitations
- Historical physical-host identity and acquisition release SHA are unresolved from raw records; independent physical-host replication is NOT claimed.
- Matching recorded browser version strings do not prove identical executable binaries.
- Cell size n=20 limits statistical power; non-significance is not formal equivalence.
- Timeline-derived DNS intervals are not transaction-ID correlated.

## 16. Reproduction Instructions
See `RESEARCH_EXECUTION.md` for exact CLI commands, Python 3.12 stdlib dependencies, fixed seed (`20261203`), and unit test invocation (`python3 -m unittest research.test_replication_analysis -v`).

## 17. References and Artifact Inventory
- RFC 8305 (Happy Eyeballs Version 2); PS-028 `lab/scenarios.yaml`.
- Complete cryptographic SHA-256 inventory of all generated CSVs, JSONs, reports, and R4 SVG/PNG figures is recorded in `SHA256SUMS`.
