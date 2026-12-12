# RACOG v0.3 Reference Policies and Simulation Conventions

- **Document ID**: `RACOG-SPEC-POLICIES-0.3`
- **Pinned Protocol Inspiration**: `draft-ietf-happy-happyeyeballs-v3-04` (2 July 2026)
- **Disclaimer**: These are explicitly parameterized research reference policies inspired by `draft-ietf-happy-happyeyeballs-v3-04`. They are **NOT** complete implementations of HEv3, and `RACOG` is **NOT** an RFC conformance score.

---

## 1. Mandatory Policy Variants

### 1.1 Fixed-Timer Policy: `D04-TCP-RD50-CAD250-FT`
- **Resolution Delay (`RD`)**: `50.0 ms`
- **Connection Attempt Delay (`CAD`)**: `250.0 ms`
- **Preferred Address Family**: `IPv6` (`Preferred Address Family Count = 1`)
- **Controlled Topology Scope**: One controlled IPv6 endpoint and one controlled IPv4 endpoint per trial
- **Transport Scope**: Plain TCP / HTTP/1.x only (no TLS race, no QUIC race)
- **Excluded Optimizations**: No address reuse, no connection reuse, no historical RTT adaptation, no unsupported SVCB parameters (aliases, IP hints, non-default target names, ECH, DNSSEC-gated delays)
- **Failure Handling**: Non-clairvoyant; ignores explicit RST/error signals for timer acceleration and relies strictly on `CAD` timer pacing.

### 1.2 Failure-Responsive Policy: `D04-TCP-RD50-CAD250-FR`
Shares all baseline settings with `FT`, except upon an explicit rejection (`RST` or modelled connection failure) of the first launched attempt at modelled failure timestamp $F_1$:
$$L_2 = \max\!\left(A_{\text{alt}},\; L_1 + d_{\min},\; \min(L_1 + \text{CAD},\; F_1)\right)$$
where $F_1 = L_1 + \tau_{\text{fail}}$ uses an **independently calibrated event-relative failure reference duration** $\tau_{\text{fail}}$ (never reusing an observed raw absolute RST timestamp after shifting $L_1$).

Two distinct spacing sub-variants are evaluated and **MUST NEVER be described as equivalent**:
- **`D04-TCP-RD50-CAD250-FR-D10`**: $d_{\min} = 10.0\text{ ms}$ (HEv3 §6 / §9 absolute floor: a subsequent connection MUST NOT start within 10 ms).
- **`D04-TCP-RD50-CAD250-FR-D100`**: $d_{\min} = 100.0\text{ ms}$ (HEv3 §6 / §9 recommended minimum connection attempt delay).

If no valid calibrated or scenario-justified failure reference $\tau_{\text{fail}}$ is available, `FR` MUST be flagged as unavailable or explicitly labelled conditional on a sensitivity assumption.

---

## 2. DNS Readiness Mode Labels

Policy evaluation is always tagged with its DNS readiness model:
1. **`SERVICE_AWARE`**: Uses `A0`, `B6`, and `BH` (`L0 = min(max(A0, B6, BH), A0 + RD)`). Preferred headline reference when `HTTPS`/`SVCB` query/response evidence is observable or controlled. Retrospective evaluation conditions strictly on client-issued DNS queries ($Q_4, Q_6, Q_H$) and their matched responses; it does **not** reconstruct how another client's DNS scheduler would have timed queries.
2. **`A_AAAA_ONLY`**: Uses `A0` and `B6` only (`L0 = min(max(A0, B6), A0 + RD)`). Retained separately as an explicit conditional sensitivity analysis model.
3. **Oracle Assumption (`OMITTED_UNCONSTRAINED_ORACLE`)**: `CO = min(A_f + H_f)` intentionally omits `HTTPS`/`SVCB` waiting (`B_H`); consequently `K_pi = C_pi - C_O` includes both non-clairvoyant Happy Eyeballs timers (`RD`, `CAD`) and policy service-gating wait ($L_0 - A_0$).

---

## 3. Event-Driven Reference Simulator Rules

### 3.1 Required Event Types
The discrete-event reference simulator (`reference_simulator.py`) processes ordered priority-queue events:
1. `DNS_QUERY`
2. `DNS_POSITIVE_RESPONSE` (`A` or `AAAA` carrying valid target address)
3. `DNS_NEGATIVE_RESPONSE` (`NODATA` or `NXDOMAIN` for queried family)
4. `SERVICE_RECORD_READY` (`HTTPS`/`SVCB` settled under supported no-alias/no-hint/no-security-gating model)
5. `RD_EXPIRATION` ($A_0 + \text{RD}$)
6. `CONNECTION_LAUNCH` ($L_f$)
7. `EXPLICIT_CONNECTION_FAILURE` ($F_f = L_f + \tau_{\text{fail}, f}$)
8. `CAD_EXPIRATION` ($L_1 + \text{CAD}$)
9. `HANDSHAKE_SUCCESS` ($L_f + H_f$ on viable path)
10. `LATE_CANDIDATE_AVAILABILITY` (arrival of alternate family after first launch)
11. `CANDIDATE_SUPPRESSION` (suppression of unlaunched or in-flight attempts once success is established)
12. `OBSERVATION_DEADLINE` (finite capture/experiment horizon)
13. `CANCELLATION`

### 3.2 Scheduling Conventions
- **IPv6-First Fixed-Timer**: When IPv6 launches at $L_6$, if IPv6 has not succeeded before or at the scheduled fallback instant, $L_4 = \max(A_4, L_6 + \text{CAD})$.
- **IPv4-First Late-AAAA Convention**: If `RD` expires or `B6` settles negatively before $A_6$ arrives, IPv4 launches first at $L_4 = L_0$. If $A_6$ later arrives while the race is unresolved, $L_6 = \max(A_6, L_4 + \text{CAD})$. *(Explicitly documented as a chosen RACOG modelling convention, not uniquely mandated by RFC 8305 / HEv3.)*
- **FR Late-AAAA / Rejected IPv4**: Analogous failure-responsive acceleration applies if the first launched attempt fails explicitly at $F_1$: $L_2 = \max(A_2, L_1 + d_{\min}, \min(L_1 + \text{CAD}, F_1))$.

### 3.3 Deterministic Simultaneous-Event Ordering
When multiple events share the exact same timestamp $t$ (within floating-point tolerance $\epsilon = 10^{-9}\text{ ms}$, or exact equality in deterministic traces), events are processed in the following declared deterministic priority order:

1. **`HANDSHAKE_SUCCESS`** (highest priority: establishes completion and immediately suppresses unnecessary pending launches or timer expirations at the same instant $t$).
2. **`DNS_POSITIVE_RESPONSE` / `DNS_NEGATIVE_RESPONSE` / `SERVICE_RECORD_READY`** (DNS arrivals at exact boundary $t$ update available candidate state before timers at $t$ fire, e.g., if `AAAA` arrives at exact $t = A_4 + \text{RD}$, IPv6 becomes available before `RD_EXPIRATION` launches IPv4).
3. **`EXPLICIT_CONNECTION_FAILURE`** (explicit rejection processed before `CAD_EXPIRATION` so failure-responsive bounds evaluate accurately).
4. **`RD_EXPIRATION`** (fires if readiness was not already triggered by step 2).
5. **`CAD_EXPIRATION`** (fires if `HANDSHAKE_SUCCESS` did not already resolve the race in step 1).
6. **`LATE_CANDIDATE_AVAILABILITY` / `CANDIDATE_SUPPRESSION` / `CANCELLATION` / `OBSERVATION_DEADLINE`**.

This convention ensures:
- If `HANDSHAKE_SUCCESS` occurs at the exact same instant $t$ as `CAD_EXPIRATION`, the secondary connection is **suppressed** (no unnecessary attempt).
- If `AAAA` arrives at the exact instant $t = A_4 + \text{RD}$, IPv6 is **selected** as the first launch at $L_0 = t$.

---

## 4. Reference Estimation Profiles

Policy scheduling and handshake duration estimation are orthogonal dimensions forming four reference profiles:

| Profile ID | Reference Benchmark | Handshake Reference $H_f$ | Intended Scope |
|---|---|---|---|
| `RACOG-P-N` | Policy (`Cπ`) | Nominal configured path RTT (`20 ms` for S0/S1/S2/S5/S6; `150 ms` IPv6 S3; `600 ms` IPv6 S4) | Exploratory retrospective analysis; approximate reference ONLY (NOT measured handshake duration). |
| `RACOG-P-C` | Policy (`Cπ`) | Calibrated median of independent forced-family handshakes (`Hf = median(valid_calibration_handshakes)`) | Principal prospective validation profile; retrospective use requires explicit transportability assumption. |
| `RACOG-O-N` | Oracle (`CO`) | Nominal configured path RTT | Exploratory oracle-regret sensitivity. |
| `RACOG-O-C` | Oracle (`CO`) | Calibrated forced-family median | Principal prospective oracle-regret profile. |
