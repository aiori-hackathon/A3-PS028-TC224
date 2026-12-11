# RACOG v0.3 Formal Mathematical Specification

- **Metric Name**: Readiness-Adjusted Connection Opportunity Gap (`RACOG`)
- **Specification Version**: `0.3.0` (Frozen Mathematical Contract)
- **Authoritative Spec Pin**: `draft-ietf-happy-happyeyeballs-v3-04` (2 July 2026)
- **Scope**: Controlled Dual-Stack Plain-TCP Connection Establishment (`HTTP/1.x` over IPv4/IPv6)

---

## 1. Scope and Clock Convention

All timestamps are expressed in **milliseconds (`ms`)** on a single monotonically consistent client-side packet-capture clock (`ps028-cl` / `ps028-cl-rt` vantage point). Let $t_{\text{raw}}$ denote raw PCAP epoch seconds; every interval depends only on timestamp differences, or on shifted capture-relative milliseconds $t = (t_{\text{raw}} - t_{\text{origin}}) \times 1000$.

**Explicit Non-Interchangeability Contract**:
RACOG v0.3 models and evaluates **packet-level TCP three-way handshake completion** (`SYN` $\to$ `SYN/ACK` $\to$ sequence-validated final `ACK` per RFC 9293 §3.5). Observed TCP handshake completion $C_w$ is **NOT** interchangeable with:
1. Kernel socket `connect()` return / socket readiness,
2. Browser-internal connection pool readiness,
3. TLS handshake completion,
4. QUIC handshake readiness,
5. HTTP response completion (`HTTP 200`), or
6. User-perceived page load / First Contentful Paint.

---

## 2. Observed Event Definitions

For a single trial captured in a verified PCAP:

| Symbol | Formal Definition |
|---|---|
| $Q_4, Q_6, Q_H$ | Timestamp of earliest relevant DNS query for target hostname (`A`, `AAAA`, `HTTPS`/`SVCB`). |
| $Q$ | Earliest relevant DNS query timestamp: $Q = \min(Q_4, Q_6, Q_H)$ over observed relevant queries. |
| $A_4$ | Timestamp of first qualifying **positive** observable IPv4 address availability (transaction-correlated `NOERROR` `A` response carrying target IPv4 address `10.0.2.10` in controlled lab). Undefined/infinite if no qualifying positive A answer arrives. |
| $A_6$ | Timestamp of first qualifying **positive** observable IPv6 address availability (`NOERROR` `AAAA` response carrying target IPv6 address `2001:db8:2::10`). Undefined/infinite if no qualifying positive AAAA answer arrives. |
| $A_H$ | Timestamp of qualifying `HTTPS` (RR 65) or `SVCB` (RR 64) response (`NOERROR` positive or definitive negative `NODATA`/`NXDOMAIN`). Three intervals are reported distinctly: initiation delay ($Q_H - Q$), matched HTTPS transaction RTT ($A_H - Q_H$), and total answer availability ($A_H - Q$). |
| $B_6$ | Timestamp of earliest qualifying **positive or definitive negative** resolution result for the preferred IPv6 family (`AAAA` response with address, or `NOERROR`/`NODATA` / `NXDOMAIN` confirming absence). |
| $B_H$ | Observable completion timestamp of service-record (`HTTPS`/`SVCB`) resolution under the supported reference model. Undefined if dependency cannot be observed or uses unsupported parameters. |
| $A_0$ | Earliest positive eligible address availability: $A_0 = \min(A_4, A_6)$ over positive address arrivals. |
| $S_0$ | Timestamp of earliest eligible target-service initial TCP `SYN` across `{IPv4, IPv6}` (excluding retransmissions and non-target ancillary traffic). |
| $S_w$ | Timestamp of initial TCP `SYN` of the actual observed primary connection (`main_http_flow`, or earliest completed handshake if HTTP correlation unavailable per contract). |
| $C_w$ | Timestamp of sequence-validated client final `ACK` of the actual observed primary connection. |
| $w \in \{\text{IPv4}, \text{IPv6}\}$ | Observed primary winning address family. |
| $H_f$ | Declared reference handshake duration (ms) for family $f \in \{\text{IPv4}, \text{IPv6}\}$ under the active estimation profile (Nominal RTT or Calibrated median). |
| $L_0$ | First connection launch timestamp in the event-driven reference policy simulation $\pi$. |
| $L_f$ | Launch timestamp of family $f$ in the reference policy simulation $\pi$ (if launched). |
| $L_p$ | Launch timestamp of the reference-winning connection in simulation $\pi$. |
| $p \in \{\text{IPv4}, \text{IPv6}\}$ | Reference-winning address family in simulation $\pi$. |
| $C_\pi$ | Reference-policy connection completion timestamp: $C_\pi = \min_{f \in \mathcal{S}_\pi}(L_f + H_f)$, where $\mathcal{S}_\pi$ is the set of viable attempts genuinely permitted and launched by $\pi$ before race resolution. |
| $C_O$ | Clairvoyant oracle connection completion timestamp: $C_O = \min_{f \in \mathcal{V}_O}(A_f + H_f)$, where $\mathcal{V}_O$ is the set of viable paths with positive DNS arrival under the declared oracle model. |

*Note on primary flow vs earliest completed handshake*: Both the primary HTTP flow (`Cw_http`, `Sw_http`) and the earliest completed target-service TCP handshake (`Cw_first`, `Sw_first`) MUST be recorded when both exist; they are not silently assumed identical.

---

## 3. Service-Record-Aware First Launch ($L_0$)

Under the supported one-endpoint-per-family, no-alias, no-hint, no-security-gating model (inspired by `draft-ietf-happy-happyeyeballs-v3-04` §4.2):

1. **Service-Aware TCP Reference** (when `HTTPS`/`SVCB` readiness is explicitly resolved or controlled; retrospective analysis is strictly conditional on observed client-generated DNS events and does not model another client's DNS query scheduler):
   $$\text{DR} = A_0 + \text{RD}$$
   $$\text{ER} = \max(A_0, B_6, B_H)$$
   $$L_0 = \min(\text{ER}, \text{DR})$$
   (If $B_6$ or $B_H$ never settles within the capture window, $\text{ER} = +\infty$, so $L_0 = \text{DR} = A_0 + \text{RD}$.)
   At $L_0$, if IPv6 is positively available ($A_6 \le L_0$), launch IPv6 first ($L_6 = L_0$). Otherwise, launch IPv4 first ($L_4 = L_0$) with late-AAAA scheduling for IPv6.

2. **A/AAAA-Only Simplified Reference** (explicitly labelled conditional sensitivity model):
   $$\text{ER}_{A/AAAA} = \max(A_0, B_6), \qquad L_0^{(A/AAAA)} = \min(\text{ER}_{A/AAAA}, A_0 + \text{RD})$$
   Used only as explicit sensitivity analysis when `HTTPS`/`SVCB` queries are absent or unobserved, never silently conflated with the service-aware reference.

Missing DNS responses are **never** coerced to immediate `NODATA`. Absence of an observed `HTTPS`/`SVCB` query is recorded distinctly from an observed `NOERROR/NODATA` response.

---

## 4. Dual-Reference RACOG Formulation

### 4.1 Primary Policy-Relative Gap (`RACOG-P`)
$$G_P = \text{RACOG-P} = C_w - C_\pi$$
The reference simulation $\pi$ **is strictly non-clairvoyant**: it must not know in advance whether IPv6 will blackhole or reset; it discovers failure only through its modelled event sequence (timeout / no completion, or explicit modelled failure event $F_6$ under FR).

### 4.2 Secondary Oracle-Relative Regret (`RACOG-O`)
$$G_O = \text{RACOG-O} = C_w - C_O$$
where $C_O = \min_{f \in \mathcal{V}_O}(A_f + H_f)$ over paths that are viable in the experimental condition (e.g., excluding a blackholed/reset IPv6 path in S1/S2). Under `oracle_service_gating_mode = "OMITTED_UNCONSTRAINED_ORACLE"`, $C_O$ intentionally omits `HTTPS`/`SVCB` waiting ($B_H$). RACOG-O is explicitly an **estimated oracle-regret gap**, not an observed real-world counterfactual.

### 4.3 Modelled Policy Cost ($K_\pi$) and Dual-Reference Identity
$$K_\pi = C_\pi - C_O$$

**Theorem 1 (Dual-Reference Identity)**: For every trial eligible for both `RACOG-P` and `RACOG-O` under matching path-reference assumptions $(H_4, H_6)$:
$$G_O = C_w - C_O = (C_\pi - C_O) + (C_w - C_\pi) = K_\pi + G_P$$
*Interpretation warning*: Because `CO` omits service-record gating while `SERVICE_AWARE` policy $\pi$ waits up to $\text{DR}$ for $B_H$, $K_\pi$ includes both Happy Eyeballs timer cost (`RD`, `CAD`) and policy service-gating wait $L_0 - A_0$. $K_\pi \ge 0$ is **not** necessarily avoidable real-world delay without sacrificing IPv6 preference, SVCB readiness, or congestion safety.

---

## 5. Four-Component Policy-Relative Decomposition

Define the four signed components:

1. **Initial Launch Deviation**:
   $$\Delta_I = S_0 - L_0$$
   *(Wire-referenced: encompasses stub-resolver delivery, browser DNS processing, timer wake-up, client/OS scheduling, and socket dispatch. NOT a direct observation of browser internal timers.)*

2. **Connection Progression Deviation**:
   $$\Delta_F = (S_w - S_0) - (L_p - L_0)$$
   *(Measures observed progression between earliest eligible SYN and winning SYN relative to reference progression. Only labelled a "fallback-specific deviation" when both actual and reference races satisfy valid fallback chronology; when $S_0$ is speculative/ancillary or uncertain, explicitly qualified.)*

3. **Selected-Path Reference Difference**:
   $$\Delta_S = H_w - H_p$$
   *(Difference in declared reference handshake cost between actual winning family $w$ and reference-winning family $p$; identically $0$ when $w = p$.)*

4. **Transport Residual**:
   $$\Delta_T = (C_w - S_w) - H_w$$
   *(Signed deviation of observed winning handshake duration $C_w - S_w$ from its declared reference $H_w$.)*

### Theorem 2 (Exact Algebraic Decomposition Identity)
For every trial with finite $L_0, L_p, H_p, H_w, S_0, S_w, C_w$ where $C_\pi = L_p + H_p$:
$$\Delta_I + \Delta_F + \Delta_S + \Delta_T = (S_0 - L_0) + \big((S_w - S_0) - (L_p - L_0)\big) + (H_w - H_p) + \big((C_w - S_w) - H_w\big)$$
Rearranging terms by cancellation of $S_0, L_0, S_w, H_w$:
$$\Delta_I + \Delta_F + \Delta_S + \Delta_T = C_w - (L_p + H_p) = C_w - C_\pi = G_P \quad \blacksquare$$

**Sign and Aggregation Rules**:
- All components are strictly **signed** and **never clamped to zero**.
- Negative values (e.g., client launching before $L_0$, tighter CAD than 250 ms, or faster-than-reference handshake) are scientifically meaningful and preserved.
- Because components may have opposite signs, components MUST NOT be converted into percentages of $G_P$.
- Over any stratum of $n$ jointly eligible trials, linearity of expectation yields the exact **mean decomposition identity** using an identical denominator across $G_P$ and all four components (`n_decomp == n_eligible`):
  $$\overline{G_P} = \overline{\Delta_I} + \overline{\Delta_F} + \overline{\Delta_S} + \overline{\Delta_T}$$
  Component medians MUST NOT be summed to estimate $\text{median}(G_P)$. Joint per-trial component vectors MUST be resampled together in bootstrap CIs.
- Five independent eligibility indicators (`racog_p_eligibility`, `racog_o_eligibility`, `decomposition_arithmetic_eligible`, `supported_component_interpretation_eligible`, `fallback_interpretation_eligible`) and four separated analytical populations (`ALL_ELIGIBLE_TOTAL`, `COMPLETE_DECOMPOSITION`, `STRICT_SUPPORTED_CHRONOLOGY`, `FALLBACK_INTERPRETATION_ELIGIBLE`) are reported cleanly without cross-population BH FDR q-value copying.
- This identity is purely **mathematical**, not a causal attribution theorem.

---

## 6. Mathematical Invariance Properties

### Theorem 3 (Time-Origin Shift Invariance)
Adding any constant clock offset $\delta_0 \in \mathbb{R}$ to all observed PCAP timestamps $(Q, A_4, A_6, B_6, B_H, S_0, S_w, C_w)$ shifts $L_0, L_p, C_\pi, C_O$ by exactly $+\delta_0$, leaving $\Delta_I, \Delta_F, \Delta_S, \Delta_T, G_P, G_O, K_\pi$ **strictly invariant**. $\blacksquare$

### Theorem 4 (Common-Mode DNS Delay Invariance)
If every qualifying DNS availability event $(A_4, A_6, B_6, B_H)$ shifts equally by $+\delta_{\text{dns}}$ and client connection timestamps $(S_0, S_w, C_w)$ shift equally by $+\delta_{\text{dns}}$ (preserving all relative intra-trial intervals), then $A_0, \text{DR}, \text{ER}, L_0, L_p, C_\pi, C_O$ all shift by $+\delta_{\text{dns}}$, leaving $G_P, G_O, K_\pi, \Delta_I, \Delta_F, \Delta_S, \Delta_T$ **strictly invariant**, even as absolute DNS-to-connection duration ($C_w - Q$) increases by $+\delta_{\text{dns}}$. $\blacksquare$
*(Implication: RACOG measures readiness-adjusted scheduling/transport opportunity gap and is complementary to—never a replacement for—absolute connection latency.)*
