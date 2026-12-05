# Experimental Architecture, Scenarios, Metrics, DNS & TCP Contracts

## 1. Three-Namespace Experimental Topology

All browser and socket-probe acquisitions execute inside three isolated Linux network namespaces managed by a privilege-separated helper ([`lab/privileged_helper.py`](../../lab/privileged_helper.py)) with signal-safe teardown and host-network invariance verification:
- **Client namespace (`ps028-cl`)**: `10.0.1.2/24`, `2001:db8:1::2/64`. Runs pinned **Google Chrome 156.0.8078.73** or **Mozilla Firefox 159.0** with an ephemeral clean profile per trial and `tcpdump` capture on `ps028-cl-rt`.
- **Router namespace (`ps028-rt`)**: `10.0.1.1/24`, `10.0.2.1/24`, `2001:db8:1::1/64`, `2001:db8:2::1/64`. Applies symmetric `tc netem` link delays (`10 ms` baseline per link end ≈ `20 ms` RTT), `nftables` packet drops/resets (`lab/impair.py`), and hosts the controlled UDP DNS responder (`lab/dns_server.py`, `*.he.test.`, immediate `NOERROR`/`NODATA` for HTTPS Type 65).
- **Server namespace (`ps028-sv`)**: `10.0.2.10/24`, `2001:db8:2::10/64`. Dual-stack `nginx` serving HTTP/1.1 `200 OK` on port `80`.

---

## 2. Scenario Definitions ([`lab/scenarios.yaml`](../../lab/scenarios.yaml))

| ID | Name | Configured Impairment | Domain | Happy Eyeballs Significance |
|---|---|---|---|---|
| **S0** | `healthy_baseline` | `10 ms` per server link end (`~20 ms` IPv4 & IPv6 RTT); `0 ms` DNS delay | Baseline | Verifies IPv6 preference when both families are healthy. |
| **S1** | `ipv6_syn_blackhole` | `nftables` drop on IPv6 TCP `SYN` packets | Transport | Tests fallback timing when IPv6 packets silently vanish. |
| **S2** | `ipv6_tcp_rst` | `nftables` `reject with tcp reset` on IPv6 TCP `SYN` | Transport | Tests immediate vs. paced IPv4 fallback on explicit refusal. |
| **S3** | `ipv6_rtt_150ms` | Symmetric `75 ms` delay per IPv6 link end (`~150 ms` IPv6 RTT; IPv4 `~20 ms`) | Transport | Tests whether moderate IPv6 delay stays within browser CAD patience. |
| **S4** | `ipv6_rtt_600ms` | Symmetric `300 ms` delay per IPv6 link end (`~600 ms` IPv6 RTT; IPv4 `~20 ms`) | Transport | Exercises CAD racing when IPv6 RTT exceeds typical CAD (~300 ms). |
| **S5** | `ipv6_syn_loss_50pct` | `nftables` `50%` stochastic drop on client-to-server IPv6 `SYN` | Transport | Evaluates stochastic loss, retransmission, and fallback behavior. |
| **S6** | `dns_aaaa_delay_500ms` | `500 ms` `AAAA` DNS delay (`A` immediate at `0 ms`) | DNS timing | Evaluates Resolution Delay / DNS pacing when `A` arrives before `AAAA`. |

> [!IMPORTANT]
> **One-way delay vs. RTT**: `S3` configures `75 ms` and `S4` configures `300 ms` per IPv6 link end (`150 ms` and `600 ms` configured RTT, respectively). Configured values are nominal `netem`/`nftables` parameters, distinct from experimentally measured timings.

---

## 3. Unified Measurement Metric Contract

Binding upstream definitions reside in [`docs/phase-c-metric-contract.md`](../phase-c-metric-contract.md) and [`research/analyze_replication.py`](../../research/analyze_replication.py). Missing or inapplicable values are **never** coerced to `0`.

| Field Name | Units | Start -> End Event | Unit / Source | Applicability & Missingness | Neg? |
|---|---|---|---|---|---|
| `t_connect_ms` | `ms` | Primary winning TCP `SYN` -> final `ACK` | Trial / `attempts.csv` | Requires `hs_completed=True`; null if unverified/reset. | No |
| `t_setup_total_ms` | `ms` | Earliest target `SYN` (any family) -> primary final `ACK` | Trial / `attempts.csv` | Excludes DNS timing; requires verified primary handshake. | No |
| `syn_to_synack_ms` | `ms` | Primary winning `SYN` -> `SYN/ACK` | Trial / `attempts.csv` | Network RTT proxy; **never** equated with full handshake. | No |
| `cad_ms` | `ms` | First `SYN` (initial family) -> first `SYN` (fallback family) | Trial / `attempts.csv` | `STRUCTURALLY_INAPPLICABLE` on single-family trials (`S0, S3, S6` all trials; `S5` non-fallback trials). | No |
| `dns_a_latency_ms` *(legacy)* | `ms` | Earliest PCAP `DNS_QUERY(A)` -> earliest `DNS_RESPONSE(A)` | Trial / `trial_timeline.csv` | Legacy timeline metric; distinct from N1.1 transaction metrics. | No |
| `dns_aaaa_latency_ms` *(legacy)* | `ms` | Earliest PCAP `DNS_QUERY(AAAA)` -> earliest `DNS_RESPONSE(AAAA)` | Trial / `trial_timeline.csv` | Legacy timeline metric. | No |
| `dns_resolution_window_ms` *(legacy)* | `ms` | Earliest PCAP `DNS_QUERY(A/AAAA)` -> latest `DNS_RESPONSE(A/AAAA)` | Trial / `trial_timeline.csv` | Legacy timeline span. | No |
| `dns_query_to_first_payload_ms` *(legacy)* | `ms` | Earliest PCAP `DNS_QUERY(A/AAAA)` -> earliest `TCP_FIRST_PAYLOAD` | Trial / `trial_timeline.csv` | Legacy timeline metric; distinct from HTTP first byte. | No |
| `dns_resp_to_first_payload_ms` *(legacy)* | `ms` | Latest PCAP `DNS_RESPONSE(A/AAAA)` -> earliest `TCP_FIRST_PAYLOAD` | Trial / `trial_timeline.csv` | Negative permitted if TCP payload precedes latest DNS response. | **Yes** |
| `browser_harness_duration_ms` | `ms` | `HARNESS BROWSER_LAUNCH` -> `HARNESS BROWSER_EXIT` | Trial / host UTC clock | **Operational process lifecycle**, not network connection latency. | No |
| `dns_a_transaction_latency_ms` *(N1.1)* | `ms` | Matched DNS `A` query -> matched `A` response | Trial / `ps028-n1.1-dns-v1` | Requires uniquely matched `A` transaction. | No |
| `dns_aaaa_transaction_latency_ms` *(N1.1)* | `ms` | Matched DNS `AAAA` query -> matched `AAAA` response | Trial / `ps028-n1.1-dns-v1` | Requires uniquely matched `AAAA` transaction. | No |
| `dns_aaaa_minus_a_response_gap_ms` *(N1.1)* | `ms` | Matched `A` response -> matched `AAAA` response | Trial / `ps028-n1.1-dns-v1` | Negative permitted when `AAAA` responds before `A`. | **Yes** |
| `dns_matched_observation_window_ms` *(N1.1)* | `ms` | Earliest matched query -> latest matched response | Trial / `ps028-n1.1-dns-v1` | Requires matched DNS transactions. | No |
| `dns_answer_to_primary_syn_ms` *(N1.1)* | `ms` | Matched DNS answer -> primary HTTP `SYN` | Trial / `ps028-n1.1-dns-v1` | `NO_PRIMARY_HTTP_STREAM` if missing; negative permitted if `SYN` precedes answer. | **Yes** |
| `dns_answer_to_primary_request_ms` *(N1.1)* | `ms` | Matched DNS answer -> primary HTTP `GET /` request | Trial / `ps028-n1.1-dns-v1` | Requires matched primary HTTP request. | No |
| `dns_answer_to_primary_response_first_byte_ms` *(N1.1)* | `ms` | Matched DNS answer -> primary HTTP response first byte | Trial / `ps028-n1.1-dns-v1` | DNS-to-first-byte from answer. | No |
| `dns_query_to_primary_response_first_byte_ms` *(N1.1)* | `ms` | Matched DNS query -> primary HTTP response first byte | Trial / `ps028-n1.1-dns-v1` | DNS-to-first-byte from query. | No |

- **Winning family & fallback classifications**: `DIRECT_IPV6` (primary winning HTTP stream uses IPv6 without prior IPv4 fallback) vs. `IPV6_TO_IPV4_FALLBACK` (IPv6 attempted first, primary winning HTTP stream uses IPv4).

---

## 4. N1.1 DNS Transaction Correlation

Implemented in [`lab/dns_correlation.py`](../../lab/dns_correlation.py) and [`research/derive_correlated_dns.py`](../../research/derive_correlated_dns.py) (`ps028-n1.1-dns-v1`):
- **Correlation**: Pairs client DNS queries and responses by `(transport, 5-tuple endpoints, transaction ID, qname, qtype)` (`A` vs. `AAAA`), handling ambiguous/retransmitted transactions explicitly rather than silently taking earliest/latest packet timestamps, and linking to the primary HTTP stream (`NO_PRIMARY_HTTP_STREAM` when unavailable, distinct from `STRUCTURALLY_INAPPLICABLE`).
- **Accepted Totals**: `560` valid browser trials, `1,120` matched `A`/`AAAA` transaction observations, `8` correlated metrics, `4,480` trial-metric rows (`trial_dns_metrics.csv`), `352` summary rows (`scenario_browser_dns_summary.csv`).
- **S6 Representative Medians (`ALL` browsers)**:
  - `dns_a_transaction_latency_ms`: October `2.0345 ms`; December `1.775 ms`.
  - `dns_aaaa_transaction_latency_ms`: October `503.4815 ms`; December `503.0035 ms`.
  - `dns_answer_to_primary_syn_ms`: October `1.335 ms`; December `1.76 ms`.
- **Interpretation guard**: An IPv6 winner under `500 ms` delayed `AAAA` (`S6`, `40/40` in both campaigns) does not independently establish a specific browser-internal Resolution Delay timer or waiting algorithm.

---

## 5. N1.2-C Evidence-Aware TCP Interpretation (`ps028-tcp-stream-evidence-v1`)

Defined in [`docs/tcp-stream-evidence-v1.schema.json`](../tcp-stream-evidence-v1.schema.json) and derived by [`research/derive_tcp_stream_evidence.py`](../../research/derive_tcp_stream_evidence.py):
- Separates **initial `SYN`**, **matching `SYN/ACK`**, **verified final `ACK` (`VERIFIED` handshake)**, **retransmission**, **directional `RST`**, **directional `FIN`**, **unresolved follow-up (`UNRESOLVED_AT_OBSERVATION_BOUNDARY`)**, and **indeterminate observations**.
- **Accepted Accounting (`1,534` total streams: `765` historical + `769` partner)**:
  - **`989`** verified handshakes (`485` historical + `504` partner).
  - **`219`** streams without verified handshake completion but with directional `RST`/`FIN` evidence (`84` historical + `135` partner).
  - **`326`** unresolved follow-up observations at the capture boundary (`196` historical + `130` partner).
- **Interpretation guards**: Neither the `219` directional `RST`/`FIN` streams nor the `326` unresolved streams are classified as confirmed connection failures. S4 forensic analysis (`ps028-n12-s4-investigation`) established that unequal packet-capture observation horizons provide a supported partial explanation for cross-campaign stream follow-up differences, without proving complete causation or browser intent.
