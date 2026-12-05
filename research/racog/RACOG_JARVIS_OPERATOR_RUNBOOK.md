# RACOG v0.3 — JARVIS Authoritative Live Execution Runbook

- **Target Host**: `JARVIS` (`Ubuntu 24.04.5 LTS`, `6.18.58.1-microsoft-standard-WSL2`)
- **Authoritative Inventory**: `research/racog/RACOG_LIVE_EXPERIMENT_INVENTORY.json` (`2,710` planned total executions: `270` Pilot, `1,120` Calibration, `960` Confirmatory E1–E8 including E5 `220` trials + E7 HTTPS parity, `360` Optional Exploratory E9)
- **Installed Helper**: `/usr/local/libexec/ps028/privileged_helper.py` (`release_sha`: `fa673daf2dec2f028d31117159b38782cd3f1467`) — **unmodified**
- **Prerequisite Gate**: Human operator MUST review `RACOG_PRELIVE_CORRECTION_REPORT.md`, the final source diff against `3bfb215c6f368f3c9fe965d6ba24270b98e6b661`, and all `[INTERACTIVE SUDO]` commands below BEFORE executing any privileged step.

> **Password Hygiene & Privilege Restraint**: Never store or pass the operator's `sudo` password in scripts, files, or logs. Never run mutable research Python directly as unrestricted root in place of the targeted `setpriv` unprivileged drop. Every client probe and RVC execution runs inside `ps028-cl` with `--reuid=$(id -u) --regid=$(id -g) --init-groups --no-new-privs --inh-caps=-all`.

---

## 1. Initial Host Network Baseline Capture & Pre-Check `[UNPRIVILEGED]`

```bash
export REPO_ROOT="$(pwd)"
git rev-parse HEAD
git status --short
ip netns list   # Expected: empty

export RUN_ROOT="$HOME/ps028-racog-live-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${RUN_ROOT}"/{pilot,calibration,confirmatory_E1_E8,exploratory_E9,prospective_results,self_tests}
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
```

---

## 5. Gate D Pilot Characterization & Frozen Margin Gate (`${RUN_ROOT}/pilot`) `[INTERACTIVE SUDO]`

1. Execute `240` forced-family `curl -4` / `curl -6 --resolve` pilot probes across `S0, S1, S2, S3, S4, S6` (`n=20`/cell) and `30` `RVC-BASE` pilot runs (`n=5`/scenario) strictly inside `${RUN_ROOT}/pilot/`:
```bash
sudo ip netns exec ps028-cl /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs --inh-caps=-all \
  /usr/bin/env -i PATH=/usr/bin:/bin \
  /usr/bin/curl -4 -q --noproxy '*' --max-redirs 0 --proto =http --globoff \
  --resolve "pilot-v4-01.he.test:80:10.0.2.10" --connect-timeout 3 -m 5 \
  -s -S -o /dev/null -w "%{http_code} %{remote_ip} %{time_connect}\n" \
  "http://pilot-v4-01.he.test/"
```
2. Verify all 7 telemetry dimensions in `calibration.py:compute_uncertainty_budget(..., require_failure_iqr=True)`:
   - Required upper ceiling: `u_c <= 4.0 ms` (`M_eq <= 10.0 ms`). If `u_c > 4.0 ms` or any dimension is missing, **HALT** with `INSUFFICIENT_MEASUREMENT_ENVIRONMENT` — do NOT expand `M_eq`.
   - Freeze `racog_frozen_margins.json` before starting Step 6 or Step 7.

---

## 6. Independent Forced-Family Calibration (`${RUN_ROOT}/calibration`) `[INTERACTIVE SUDO]`

- Acquire `1,000` viable forced-family probes (`n=100` across `S0 v4/v6, S1 v4, S2 v4, S3 v4/v6, S4 v4/v6, S6 v4/v6`), `20` `S1:IPv6` bounded timeout probes (confirming `0/20` completions), and `100` `S2:IPv6` RST probes (extracting wire `t_rst - t_syn`), wrapped cleanly in `start-capture` / `stop-capture` (`packets_dropped_by_kernel == 0`).

---

## 7. Confirmatory E1–E8 Execution (`${RUN_ROOT}/confirmatory_E1_E8`) `[INTERACTIVE SUDO]`

- Single unprivileged `RVC` client invocation inside `ps028-cl`:
```bash
sudo ip netns exec ps028-cl /usr/bin/setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --no-new-privs --inh-caps=-all \
  /usr/bin/env -i PATH=/usr/bin:/bin HOME="$HOME" \
  /usr/bin/python3 -I "${REPO_ROOT}/research/racog/reference_client/client.py" \
  --variant RVC-BASE --hostname trial-e1-001.he.test --dns-server 10.0.1.1 \
  --dns-port 53 --http-port 80 --timeout 10.0 --seed 1 \
  --output-json "${RUN_ROOT}/confirmatory_E1_E8/trial-e1-001/rvc.json"
```
- **E5 (`HTTPS` 0/25/50/100 ms & controlled DROP + `SVCB` 0ms control) & E7 (`A`, `AAAA`, `HTTPS` common-mode delay parity)**:
  1. Pause baseline DNS: `sudo -n /usr/bin/python3 -I /usr/local/libexec/ps028/privileged_helper.py stop-dns`
  2. Launch confined `experimental_dns_responder.py` inside `ps028-rt` with `(st_dev, st_ino)` namespace verification, `--bind 10.0.1.1 --port 53 --expected-netns ps028-rt`, recording `--event-log-jsonl "${RUN_ROOT}/confirmatory_E1_E8/<trial>/dns_responder.jsonl"`.
  3. Stop responder cleanly (`SIGTERM`), restart baseline DNS (`start-dns`), and verify (`status-dns` + `verify-baseline`).
- Execute offline fail-closed prospective acceptance evaluation into non-colliding `${RUN_ROOT}/prospective_results`:
```bash
python3 -B -m research.racog.prospective_analysis \
  --pilot-dir "${RUN_ROOT}/pilot" \
  --calibration-dir "${RUN_ROOT}/calibration" \
  --confirmatory-dir "${RUN_ROOT}/confirmatory_E1_E8" \
  --output-dir "${RUN_ROOT}/prospective_results"
```

---

## 8. Exploratory E9 Real Browsers (`${RUN_ROOT}/exploratory_E9`, Optional) `[INTERACTIVE / HELPER]`

- Strictly labelled **EXPLORATORY** (never ground truth). Note that accepting `--enable-features=HappyEyeballsV3` on Chrome CLI is invocation metadata only and does not prove modified packet-level scheduling unless observed in PCAP timestamps.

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
