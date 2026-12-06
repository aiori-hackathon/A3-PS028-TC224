# Authoritative Evidence Inventory & N1.3-B Validation

## 1. Browser Measurement Campaigns

| Attribute | October Baseline Campaign | December Partner Campaign | Combined |
|---|---|---|---|
| **Campaign ID** | `ps028-a10-live-20261030-01` | `ps028-jarvis-fa673da-20261203T075250Z` | — |
| **Acquisition Window (UTC)** | `2026-10-29T20:54:25Z` – `2026-10-29T22:57:12Z` | `2026-12-03T07:52:55Z` – `2026-12-03T09:18:48Z` | — |
| **Raw Schema / Release** | Schema `1.0.0`; acquisition release SHA `UNRESOLVED_FROM_RAW_RECORDS` | Partner release `fa673daf2dec2f028d31117159b38782cd3f1467` | — |
| **Planned Slots** | `280` (`7` scenarios × `2` browsers × `20` reps) | `280` (`7` scenarios × `2` browsers × `20` reps) | `560` |
| **Completed `VALID_LIVE` Trials** | `280` | `280` | **`560`** |
| **Incomplete Attempts Preserved** | `2` (`CLEANUP_FAILURE`: `trial-20261029205442-aba6193c` S0 Firefox, `trial-20261029210226-944fcfaa` S6 Chrome) | `0` | **`2`** |
| **Total Attempt Records (`attempts.csv`)** | `282` | `280` | **`562`** |
| **Observed TCP Streams (`connection_attempts.csv`)** | `765` | `769` | **`1,534`** |
| **Observed S5 TCP Streams (`s5_flow_dissection.csv`)** | `95` | `93` | **`188`** |
| **Timeline Event Records (`trial_timeline.csv`)** | `28,330` | `28,840` | **`57,170`** |

> [!NOTE]
> Campaign ID `ps028-a10-live-20261030-01` carries a `20261030` identifier string, whereas its UTC acquisition timestamps fall on `2026-10-29`. Both campaigns recorded browser version strings (`Google Chrome 156.0.8078.73`, `Mozilla Firefox 159.0`), but executable binary hashes were not recorded in schema `1.0.0`, and physical-host identity for the October acquisition is unresolved from raw records. Matching version strings do not prove identical binaries or independent physical hosts.

### Evidence Layer Separation
1. **Raw Acquisition Evidence**: Immutable per-trial PCAPs, `result.json`, browser logs, and manifests (`complete_evidence_sha256_manifest.txt`: `1,411/1,411 OK`; `raw-campaign.sha256`: `1,402/1,402 OK`).
2. **Offline-Derived Evidence**: Deterministic `e9a21158` CSV exports (`attempts.csv`, `connection_attempts.csv`, `s5_flow_dissection.csv`, `trial_timeline.csv`, `rfc8305_assessment.csv`), N1.1 DNS bundle (`ps028-n1.1-dns-v1`), and N1.2-C TCP stream bundle (`ps028-tcp-stream-evidence-v1`).
3. **Statistical & Distributional Analysis**: B1 (`lab/compare_campaigns.py`), B2 (`research/analyze_replication.py`), and B3 (`--distributional`).
4. **Synthetic Regression Fixtures**: Unit-test fixtures in `tests/`, `lab/test_*.py`, and `research/test_replication_analysis.py`; never mixed with live experimental findings.

---

## 2. Independent N1.3-B S5 Socket-Probe Validation

The N1.3-B experiment (`ps028-n13-s5-TM73W7LY`) is a standalone multi-vantage socket-probe validation conducted in the genuine Ubuntu namespace topology. **It is never pooled with browser latency or browser fallback statistics.**

### Experimental Design & Observed Results
- **Design**: `200` initial IPv6 TCP `SYN` probes across `10` workers, `0.4 s` socket timeout, configured `nftables` `SYN`-drop probability `0.50`, simultaneous router ingress (`ps028-cl-rt`) and egress (`ps028-rt-sv`) `tcpdump` captures, independent router impairment counters, and per-probe socket outcomes.
- **Observed Results**:
  - `200` uniquely reconciled initial `SYN`s (`545` ingress packets, `460` egress packets, `0` kernel capture drops, `0` retransmissions).
  - `85` verified router drops; `115` verified forwarded initial `SYN`s.
  - `115` `CONNECTED` socket outcomes; `85` `TIMEOUT` socket outcomes.
  - Interface-drop statistics (`ethtool`/netns counters): **unavailable** (preserved as `null`, never coerced to `0`).
  - Recorder shutdown, topology teardown, namespace/lock cleanup, and host-network invariance: **PASS**.
- **Statistical Summary**:
  - Observed initial `SYN` loss: **`42.5%`** (`85/200`).
  - Two-sided 99% Clopper–Pearson interval: **`33.5192%–51.8467%`**.
  - Original compatibility range: `82–118` drops (observed: `85`).

### Complete Analysis History (V5 vs. V6 Amendment)
- **Original V5 Analysis (`ps028-n13-s5-TM73W7LY/analysis.json`)**: Returned **`INCONCLUSIVE`** (exit `1`) due to two offline reconciliation implementation defects discovered during post-acquisition forensic investigation (`ps028-n13-s5-TM73W7LY-forensics`). The original V5 record is preserved unchanged.
- **Amended V6 Offline Reanalysis (`ps028-n13-s5-TM73W7LY-reanalysis-v6`)**: Corrected the two offline reconciliation defects under a documented post-acquisition amendment (not preregistered prior to acquisition) and returned **`PASS_COMPATIBLE`**.
- **Non-conflation rule**: Router initial-`SYN` drop probability (`42.5%` observed, `50%` configured), single-SYN socket timeout (`0.4 s`), and multi-attempt browser fallback (`7/40` historical, `5/40` partner in `S5`) measure distinct quantities and must not be equated. Nor do these observations prove exact equality with `0.50` or strict i.i.d. independence.
