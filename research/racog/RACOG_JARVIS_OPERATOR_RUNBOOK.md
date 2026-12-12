# RACOG v0.3 — JARVIS Authoritative Live Execution Runbook

- **Target Host**: `JARVIS` (`Ubuntu 24.04.5 LTS`, `6.18.58.1-microsoft-standard-WSL2`)
- **Authoritative Inventory**: `research/racog/RACOG_LIVE_EXPERIMENT_INVENTORY.json` (`2,710` planned total executions: `270` Pilot, `1,120` Calibration, `960` Confirmatory E1–E8 including E5 `220` trials + E7 HTTPS parity, `360` Optional Exploratory E9)
- **Installed Helper**: `/usr/local/libexec/ps028/privileged_helper.py` (`release_sha`: `fa673daf2dec2f028d31117159b38782cd3f1467`) — **unmodified**
- **Helper State-Transition Contract**: `verify-baseline` validates ONLY an unimpaired baseline (`state=None`, DNS delays `0 ms`, no nftables table, 10 ms netem); `live_acquisition.py` calls `restore-baseline -> verify-baseline` BEFORE `apply-scenario`/`apply-dns` and verifies active impaired scenarios exclusively via helper `probe-tcp-connect` and `probe-dns`. Both `start-capture` and `stop-capture` validate `--owner-user` against the invoking username (`pwd`), never numeric UID.
- **Prerequisite Gate**: Human operator MUST review the candidate commit, exact delta patch, `source_hashes`, regression logs, and all `[INTERACTIVE SUDO]` commands below BEFORE executing any privileged step.

> **Password Hygiene & Privilege Restraint**: Never store or pass the operator's `sudo` password in scripts, files, or logs. Never run mutable research Python directly as unrestricted root in place of the targeted `setpriv` unprivileged drop. Every client probe and RVC execution runs inside `ps028-cl` with `--reuid=$(id -u) --regid=$(id -g) --init-groups --no-new-privs --inh-caps=-all`.

---

## 1. Initial Host Network Baseline Capture & Pre-Check `[UNPRIVILEGED]`

```bash
export REPO_ROOT="$(pwd)"
git rev-parse HEAD
git status --short
ip netns list   # Expected: empty

export RUN_ROOT="$HOME/ps028-racog-live-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${RUN_ROOT}/self_tests"
# NOTE: Leave smoke, pilot, pilot_report, calibration, confirmatory_E1_E8, exploratory_E9,
# prospective_results, and final_report uncreated so fail-closed collision checks verify fresh dirs.
./lab/setup_topology.sh snapshot-host "${RUN_ROOT}/host-baseline-pre.txt"
./lab/setup_topology.sh check-host-invariance "$HOME/.local/state/ps028/host-network-baseline-JARVIS.txt"
```

---

## 2. Interactive Operator Authorization & Helper Integrity Checks `[INTERACTIVE SUDO]`

```bash
sudo -v
cat /usr/local/libexec/ps028/deployment_manifest.json
sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py check-auth
sudo /usr/bin/python3 -B lab/partner_preflight.py --json --output-file "${RUN_ROOT}/partner_preflight_elevated.json"
```

---

## 3. Verified Topology Setup & Service Startup `[INTERACTIVE SUDO]`

```bash
sudo ./lab/setup_topology.sh setup
sudo ./lab/setup_topology.sh verify

sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py start-nginx
sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py start-dns
sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py status-nginx
sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py status-dns
sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py verify-baseline
```

---

## 4. Exact Canonical Scenario Self-Tests & `HTTPS`/`SVCB` Verification `[HYBRID]`

```bash
python3 -B lab/self_test_scenarios.py \
  --scenarios S0,S1,S2,S3,S4,S5,S6 \
  --probes 20 \
  --bundle \
  --output-dir "${RUN_ROOT}/self_tests"

sudo ip netns exec ps028-cl /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs --inh-caps=-all \
  /usr/bin/dig @10.0.1.1 -p 53 he.test HTTPS +tries=1 +time=2
sudo ip netns exec ps028-cl /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs --inh-caps=-all \
  /usr/bin/dig @10.0.1.1 -p 53 he.test SVCB +tries=1 +time=2
# Verify effective/permitted/inheritable/ambient/bounding capabilities inside setpriv wrapper:
sudo ip netns exec ps028-cl /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs --inh-caps=-all \
  /usr/bin/grep -E '^(Uid|Gid|Cap)' /proc/self/status
```

---

## 4b. Segregated Operational Smoke Session (`${RUN_ROOT}/smoke`) `[INTERACTIVE SUDO]`

Execute 8 representative smoke trials (`S0 v4`, `S0 v6`, `S0 RVC-BASE`, `S1`, `S2`, `S6 + post-completion DNS wait`, `1x E5`, `1x E7`) into a separate `${RUN_ROOT}/smoke` directory before running the 270-execution pilot (never pooled into pilot or confirmatory statistics):
```bash
python3 -B -m research.racog.live_acquisition \
  --mode smoke \
  --output-dir "${RUN_ROOT}/smoke" \
  --seed 20261205
```
Verify every smoke PCAP (`capinfos`), ownership (`$(id -un):$(id -gn)`), `packets_dropped_by_kernel == 0`, RVC telemetry (`dispatch_ready_ms`, `socket_connect_invoke_ms`, `socket_dispatch_overhead_ms`), and clean baseline restoration (`verify-baseline`) before proceeding.

---

## 5. Gate D Pilot Characterization & Frozen Margin Gate (`${RUN_ROOT}/pilot`) `[INTERACTIVE SUDO]`

1. Execute `270` pilot runs (`240` forced-family `curl -4`/`-6 --resolve` probes across `S0, S1, S2, S3, S4, S6` + `18` `RVC-BASE` + `12` `RVC-DISPATCH50`) strictly inside `${RUN_ROOT}/pilot/` via `live_acquisition.py` (recording genuine PCAP format, `capinfos` timestamp resolution distinct from clock accuracy, tool identity, and within-clock socket dispatch telemetry):
```bash
python3 -B -m research.racog.live_acquisition \
  --mode pilot \
  --output-dir "${RUN_ROOT}/pilot" \
  --seed 20261205
```
2. Run standalone `pilot_analysis.py` using ONLY `${RUN_ROOT}/pilot` (prior to any calibration/confirmatory execution) into fresh `${RUN_ROOT}/pilot_report`:
```bash
python3 -B -m research.racog.pilot_analysis \
  --pilot-dir "${RUN_ROOT}/pilot" \
  --output-dir "${RUN_ROOT}/pilot_report"
```
   - Inspect `${RUN_ROOT}/pilot_report/pilot_uncertainty_report.md` and `${RUN_ROOT}/pilot_report/racog_frozen_acceptance_contract.json`.
   - Required upper ceiling: `u_c <= 4.0 ms` (`M_eq <= 10.0 ms`). If `u_c > 4.0 ms` or any dimension is missing, **HALT** with `INSUFFICIENT_MEASUREMENT_ENVIRONMENT` — do NOT expand `M_eq`.
   - **OPERATOR GATE**: Independently review, approve, and record the SHA-256 of `${RUN_ROOT}/pilot_report/racog_frozen_acceptance_contract.json` BEFORE starting Step 6 or Step 7.

---

## 6. Independent Forced-Family Calibration (`${RUN_ROOT}/calibration`) `[INTERACTIVE SUDO]`

- Acquire `1,120` probes (`1,000` viable probes `n=100` across `S0 v4/v6, S1 v4, S2 v4, S3 v4/v6, S4 v4/v6, S6 v4/v6`, `20` `S1:IPv6` bounded blackhole probes, and `100` `S2:IPv6` RST probes) strictly inside fresh `${RUN_ROOT}/calibration`, binding the approved frozen contract SHA-256 into `calibration/manifest.json`:
```bash
python3 -B -m research.racog.live_acquisition \
  --mode calibration \
  --frozen-contract "${RUN_ROOT}/pilot_report/racog_frozen_acceptance_contract.json" \
  --pilot-dir "${RUN_ROOT}/pilot" \
  --output-dir "${RUN_ROOT}/calibration" \
  --seed 20261205
```

---

## 7. Confirmatory E1–E8 Execution & Evaluation (`${RUN_ROOT}/confirmatory_E1_E8`) `[INTERACTIVE SUDO]`

1. Execute the reproducible confirmatory E1–E8 schedule (`960` trials, binding the approved frozen contract SHA-256 into `confirmatory_E1_E8/manifest.json`, managing least-privilege `setpriv` inside `ps028-cl` and confined `experimental_dns_responder.py` lifecycle in `ps028-rt` with `(st_dev, st_ino)` + `stop-dns`/`start-dns` restoration automatically):
```bash
python3 -B -m research.racog.live_acquisition \
  --mode confirmatory \
  --frozen-contract "${RUN_ROOT}/pilot_report/racog_frozen_acceptance_contract.json" \
  --pilot-dir "${RUN_ROOT}/pilot" \
  --output-dir "${RUN_ROOT}/confirmatory_E1_E8" \
  --seed 20261205
```
2. Execute offline fail-closed prospective acceptance evaluation into fresh non-colliding `${RUN_ROOT}/prospective_results` referencing the frozen pilot contract:
```bash
python3 -B -m research.racog.prospective_analysis \
  --pilot-dir "${RUN_ROOT}/pilot" \
  --calibration-dir "${RUN_ROOT}/calibration" \
  --confirmatory-dir "${RUN_ROOT}/confirmatory_E1_E8" \
  --frozen-contract "${RUN_ROOT}/pilot_report/racog_frozen_acceptance_contract.json" \
  --output-dir "${RUN_ROOT}/prospective_results"
```
3. Generate combined retrospective + empirical prospective report & figures into fresh `${RUN_ROOT}/final_report`:
```bash
python3 -B -m research.racog.generate_report \
  --historical-raw-dir lab/campaigns/ps028-a10-live-20261030-01 \
  --historical-attempts-csv lab/derived/phase-c/attempts.csv \
  --partner-raw-dir <PARTNER_RAW_DIR> \
  --partner-attempts-csv <PARTNER_ATTEMPTS_CSV> \
  --pilot-dir "${RUN_ROOT}/pilot_report" \
  --prospective-dir "${RUN_ROOT}/prospective_results" \
  --output-dir "${RUN_ROOT}/final_report"
```

---

## 8. Exploratory E9 Real Browsers (`${RUN_ROOT}/exploratory_E9`, Optional) `[INTERACTIVE / HELPER]`

- Strictly labelled **EXPLORATORY** (never ground truth). Note that accepting `--enable-features=HappyEyeballsV3` on Chrome CLI is invocation metadata only and does not prove modified packet-level scheduling unless observed in PCAP timestamps:
```bash
python3 -B -m research.racog.live_acquisition \
  --mode exploratory \
  --output-dir "${RUN_ROOT}/exploratory_E9" \
  --seed 20261205
```

---

## 9. Checksums, Teardown & Host-Network Invariance Verification `[INTERACTIVE SUDO]`

```bash
# Safe checksum generation excluding SHA256SUMS itself:
(cd "${RUN_ROOT}" && find . -type f ! -name 'SHA256SUMS' -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
(cd "${RUN_ROOT}" && sha256sum -c SHA256SUMS)

sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py restore-baseline
sudo ./lab/teardown.sh

ip netns list   # Expected: empty
./lab/setup_topology.sh check-host-invariance "$HOME/.local/state/ps028/host-network-baseline-JARVIS.txt"
./lab/setup_topology.sh check-host-invariance "${RUN_ROOT}/host-baseline-pre.txt"
```
