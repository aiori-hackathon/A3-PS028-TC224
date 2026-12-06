# Consolidated Scientific Findings (N0–N1.4)

All numerical values below are verified against the accepted `n14-b2-closure-v2`, `n14-b3-closure-v2`, `ps028-n11-results`, `ps028-n12c-final`, and `ps028-n13-s5-TM73W7LY-reanalysis-v6` artifacts.

---

## 1. Overall Browser Fallback Agreement
- **October (`ps028-a10-live-20261030-01`)**: `126 / 280` (`45.0%`) `IPV6_TO_IPV4_FALLBACK`, `154 / 280` (`55.0%`) `DIRECT_IPV6`.
- **December (`ps028-jarvis-fa673da-20261203T075250Z`)**: `125 / 280` (`44.64%`) `IPV6_TO_IPV4_FALLBACK`, `155 / 280` (`55.36%`) `DIRECT_IPV6`.
- **Interpretation**: Descriptive agreement across two controlled laboratory campaigns (`12/14` `scenario × browser` cells identical); this does **not** establish national Internet representativeness.

---

## 2. S4 Connection Attempt Delay (`cad_ms`)
- **S4 Firefox CAD**:
  - October (`n = 19/19` applicable; `1` trial structurally inapplicable): `p50 = 397.94 ms`, `p95 = 483.34 ms` (one-sided lower order-stat 95% CI `[456.92, null]`, `UNBOUNDED_UPPER`).
  - December (`n = 20/20`): `p50 = 483.04 ms`, `p95 = 529.533 ms`.
  - Observed median difference: **`+85.10 ms`** (`p = 0.006153`, per-metric BH-adjusted `q = 0.01640805` across `8` eligible CAD cells); `p95` difference `+46.193 ms` (exploratory `n <= 20` tail). Because physical-host provenance and binary hashes are incomplete for October, this difference cannot be attributed exclusively to browser implementation changes.
- **S4 Chrome CAD**:
  - October (`n = 20/20`): `p50 = 300.805 ms`, `p95 = 304.834 ms`.
  - December (`n = 20/20`): `p50 = 300.955 ms`, `p95 = 304.4595 ms`.
  - Observed median difference: **`+0.15 ms`**.
- **S4 Aggregate CAD Estimands**: Pooled-mixture median difference `+36.78 ms`; equal-weight within-stratum median difference `+42.625 ms`.

---

## 3. S5 Browser Fallback & Stream Partial-Identification Bounds
- **S5 Browser Trial Fallback**: October `7 / 40` (`17.5%`) vs. December `5 / 40` (`12.5%`). Kept strictly separate from the independent N1.3-B socket-probe experiment (`85/200 = 42.5%` initial `SYN` loss, 99% Clopper–Pearson `33.5192%–51.8467%`).
- **S5 Stream-Level Handshake Sensitivity (`n = 95` October, `n = 93` December)**:
  - **Observed verified handshakes** (`s5_stream_observed_verified_handshake_pct`): October `58 / 95` (`61.05%`); December `63 / 93` (`67.74%`).
  - **Conservative partial-identification bounds on underlying handshake outcome** (`s5_stream_underlying_handshake_outcome_bounds_pct`): October **`61.05%–100.0%`** (`37` unresolved at observation boundary); December **`67.74%–100.0%`** (`30` unresolved at observation boundary). These are partial-identification bounds, **not** confidence intervals.

---

## 4. S4 Observation-Window Selection Effects (`H = 400 ms`)
Using `followup_bound_ms = pcap_span_ms - initial_syn.capture_offset_ms` as a **retrospective observed packet-span follow-up proxy** (not exact recorder duration):
- **October (`159` applicable streams)**: `74 / 159` satisfy `followup_bound_ms >= 400 ms`; `0 / 74` (`0.0%`) have verified handshakes within `H = 400 ms` (`no_verified_hs_within_horizon = 74`, `unresolved_within_horizon = 74`). Meanwhile, **`59 / 85` (`69.41%`)** of the *excluded* short-window streams had verified handshakes in the full capture.
- **December (`161` applicable streams)**: `160 / 161` satisfy `followup_bound_ms >= 400 ms`; `60 / 160` (`37.5%`) have verified handshakes within `H = 400 ms` (`no_verified_hs_within_horizon = 100`, `unresolved_within_horizon = 100`), and `1 / 1` (`100.0%`) of excluded had a verified handshake in full capture.
- **Mechanism**: Conditioning on observed packet-span length induces strong selection effects because fast IPv4-completing trials end their packet activity earlier (shorter `pcap_span_ms`), whereas streams awaiting `600 ms` IPv6 RTT remain open longer. Selected stream subsets are therefore **not** unbiased estimates of population handshake-completion probabilities.

---

## 5. S6 Correlated DNS & Operational Harness Separation
- **S6 N1.1 DNS (`n = 40` per campaign)**: `dns_a_transaction_latency_ms` median `2.0345 ms` vs. `1.775 ms`; `dns_aaaa_transaction_latency_ms` median `503.4815 ms` vs. `503.0035 ms`; `dns_answer_to_primary_syn_ms` median `1.335 ms` vs. `1.76 ms`.
- **Operational vs. Network Latency**: Overall `t_connect_ms` median `20.60 ms` vs. `20.66 ms` (`+0.06 ms`), whereas `browser_harness_duration_ms` median is `1,305.73 ms` vs. `3,437.33 ms`, confirming harness process overhead is isolated from wire-level TCP handshakes.
