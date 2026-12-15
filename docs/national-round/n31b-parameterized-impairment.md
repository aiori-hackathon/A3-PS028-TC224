# N3.1-B Parameterized Multidimensional Impairment Engine (`ps028-n3-impairment-v1.0`)

**Status**: Implemented in `lab/impair.py` and `lab/privileged_helper.py`; subsequently calibrated on live host (`N3.2-A`) and executed across `N3.2-B` and `N3.3–N3.5` confirmatory campaigns (`research/release-data/n3-v1.2/`). *(Originally authored offline prior to `N3.2-A` calibration.)*

---

## 1. Versioned Parameter Contract (`ps028-n3-impairment-v1.0`)

All N3 conditions are validated by `lab.impair.validate_n3_parameters()` and independently re-validated inside `lab.privileged_helper.apply_n3_impairment_privileged()`:

| Parameter | Type | Engineering Bounds | Notes |
|---|---|---|---|
| `ipv4_rtt_ms` | exact `int` | `20`–`200` | Configured total IPv4 RTT (not measured RTT) |
| `ipv6_rtt_ms` | exact `int` | `20`–`1000` | Configured total IPv6 RTT (not measured RTT) |
| `dns_a_delay_ms` | exact `int` | `0`–`2000` | Authoritative `A` response delay |
| `dns_aaaa_delay_ms` | exact `int` | `0`–`2000` | Authoritative `AAAA` response delay |
| `ipv6_syn_packet_loss_pct` | exact `int` | `0`–`100` | Per-eligible-SYN-packet drop probability |

- Booleans, floats (`NaN`, `inf`), strings, missing keys, and unknown keys are rejected.
- Canonical condition ID: `N3-v1-v4rtt<ms>-v6rtt<ms>-da<ms>-daaaa<ms>-synloss<pct>` + SHA-256 of sorted compact JSON.
- Historical `S0`–`S6` scenarios and `strict_partner` mode remain completely separate and unmodified.

---

## 2. RTT & Directional Delay Semantics

- `compute_n3_directional_delays()` splits `rtt_ms` across forward (`ps028-rt-sv4` / `ps028-rt-sv6`) and reverse (`ps028-sv-rt4` / `ps028-sv-rt6`) qdiscs:
  - `forward_ms = rtt_ms // 2`, `reverse_ms = rtt_ms - forward_ms`.
  - Odd integer RTTs (e.g., `21 ms`) yield `10 ms` + `11 ms` = `21 ms` with zero truncation drift.
- Never adds the `20 ms` baseline a second time.
- Distinguishes `planned_directional_delays`, `configured_total_rtt_ms`, `additional_delay_vs_baseline_ms` (`rtt_ms - 20`), and `measured_calibration` (`null`, `DEFERRED_TO_LIVE_CALIBRATION_N3_2A`).

---

## 3. IPv6 SYN Packet-Loss Model (`ipv6_syn_packet_loss_pct`)

- Constructed in `build_n3_nftables_script()` inside `inet ps028_impair` (`forward` hook in `ps028-rt`):
  - Exact match: `oifname "ps028-rt-sv6" ip6 saddr 2001:db8:1::2 ip6 daddr 2001:db8:2::10 tcp dport 80 tcp flags syn / syn,ack`.
  - Matches all eligible client-to-server IPv6 SYNs (including retransmitted SYNs); excludes SYN-ACK, established packets, IPv4, DNS, and host traffic.
  - `0%`: no drop rule (`ZERO_PCT_NO_DROP` / `NONE_ZERO_PCT`).
  - `100%`: unconditional `drop` (`UNCONDITIONAL_100_PCT_DROP`).
  - `1..99%`: `numgen random mod 100 < pct` with atomic `syn_total`, `syn_dropped`, `syn_not_dropped` counters.
- `setup_s5_counters_privileged()` refuses to flush `inet ps028_impair` when an active `N3_PARAMETERIZED` state is recorded.

---

## 4. Transactional Composition, Readback & Rollback

1. Acquire `.lab.lock` (`coordinate_lock`).
2. Reset to clean baseline (`restore_baseline_privileged`); fail-closed if reset fails.
3. Apply `tc netem` directional delays + read back `tc qdisc show dev <iface>`.
4. Apply `nft -f -` script (rules + counters atomically) + read back `nft -j list table inet ps028_impair` and validate via `verify_n3_nftables_readback()` (table family/name, base chain `filter/forward/prio 0/accept`, exact 5-part SYN predicate, `numgen random mod 100 < pct`, drop action, rule ordering, and named counters; ignoring mutable `packets`/`bytes`/`handle`). For `0%` with counters disabled, verify table absence.
5. Apply DNS `A`/`AAAA` delays (`SIGHUP` + log confirmation + active query verification) + read back `dns_config.json`.
6. On any stage failure or readback mismatch, immediately execute `restore_baseline_privileged()` and fail closed. Note: a Python `finally:` block cannot guarantee cleanup after `SIGKILL` or host failure; N3.1-C must verify baseline restoration before subsequent trial execution.
7. Installed helper manifest (`14` canonical files in `lab/deploy_privileged_helper.sh`) requires **no new files** because all N3.1-B logic resides in `lab/impair.py` and `lab/privileged_helper.py`.
