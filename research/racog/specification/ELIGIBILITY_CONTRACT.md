# RACOG v0.3 Eligibility, Missingness, and Stochastic Boundary Contract

- **Document ID**: `RACOG-SPEC-ELIG-0.3`
- **Governing Principles**: Rule R4 (Unavailable $\ne$ Zero), Rule R5 (Fail Closed), Preservation of All Original Trials

---

## 1. Canonical Eligibility Status Codes

Every trial and policy profile is assigned an explicit status code without discarding original trial identities:

| Status Code | Meaning & Trigger Condition |
|---|---|
| `ELIGIBLE` | All required DNS, TCP, reference, and chronology preconditions hold for the target metric/policy. |
| `DNS_READINESS_UNOBSERVABLE` | Target `A` or `AAAA` query/response pair is missing, unanswered when required, or lacks positive address availability (`A0` undefined). |
| `DNS_TRANSACTION_AMBIGUOUS` | Multiple conflicting or unpairable DNS transactions for the target hostname prevent unambiguous `A4`, `A6`, `B6`, or `BH` assignment. |
| `SERVICE_RECORD_DEPENDENCY_UNOBSERVABLE` | Under `SERVICE_AWARE` mode, the `HTTPS`/`SVCB` query was unobserved or unanswered before `DR` without safe identifiability, or query presence/resolution cannot be verified. |
| `UNSUPPORTED_SERVICE_PARAMETERS` | Observed `HTTPS`/`SVCB` record contains `AliasMode`, `ipv4hint`/`ipv6hint`, non-`.` `TargetName`, `ech`, multiple service priorities, or security-gated upgrade parameters outside RACOG v0.3 scope. |
| `HANDSHAKE_INCOMPLETE` | Observed primary TCP connection did not complete a sequence-validated three-way handshake (`SYN` $\to$ `SYN/ACK` $\to$ final `ACK`). |
| `PRIMARY_FLOW_UNRESOLVED` | Primary HTTP navigation stream (`main_http_flow`) could not be resolved or correlated in packet capture. |
| `RACE_MEMBERSHIP_UNCERTAIN` | Earliest target-service `SYN` ($S_0$) has ambiguous race membership (e.g., speculative preconnect/ancillary socket or disconnected stream timing) — qualifies $\Delta_I$ and $\Delta_F$ interpretation. |
| `REFERENCE_UNAVAILABLE` | Required path handshake reference ($H_f$) or calibrated failure reference ($\tau_{\text{fail}}$ for `FR`) is unavailable for the condition/profile. |
| `REFERENCE_NOT_MODELLED_STOCHASTIC` | Scenario applies stochastic packet loss (e.g., `S5` 50% IPv6 SYN loss) where deterministic single-attempt handshake reference is scientifically invalid as primary `RACOG-P-C`/`RACOG-P-N`. |
| `CONNECTION_FAILED` | Neither actual client nor reference simulation established a valid connection (e.g., all paths dead or observation deadline reached). |
| `CAPTURE_INCOMPLETE` | PCAP missing, corrupted, zero-packet, checksum mismatch, or non-zero packet drop reported. |
| `INVALID_EVENT_CHRONOLOGY` | Observed event timestamps violate causal/clock monotonicity (e.g., $C_w < S_w$, $S_w < S_0$, negative intervals, or $S_0$ preceding any observable address availability when no cached/literal exception is valid). |

---

## 2. Independent Component-Level Eligibility

Eligibility is evaluated **independently** for:
1. **`RACOG-P` (`GP`)**: Requires `ELIGIBLE` primary observed handshake ($S_0, S_w, C_w, w$), valid DNS readiness (`L0`), valid non-stochastic policy simulation ($C_\pi$), and valid $H_p, H_w$.
2. **`RACOG-O` (`GO`)**: Requires valid observed ($C_w$), valid DNS arrival (`A_f`), and valid oracle-viable path reference ($C_O$). Note: `RACOG-O` may remain computable even if a specific policy variant (e.g., `FR` without $\tau_{\text{fail}}$) has `REFERENCE_UNAVAILABLE`.
3. **Four-Component Decomposition ($\Delta_I, \Delta_F, \Delta_S, \Delta_T$)**:
   - $\Delta_I$ requires valid $S_0$ and $L_0$ (and records `RACE_MEMBERSHIP_UNCERTAIN` as a separate diagnostic flag if $S_0$ is on a non-primary/speculative stream).
   - $\Delta_F$ requires valid $S_0, S_w, L_0, L_p$; labelled "fallback-specific" ONLY when $S_w \neq S_0$ and $w \neq \text{first\_family}$ and chronology matches valid fallback.
   - $\Delta_S$ requires valid $H_w, H_p$.
   - $\Delta_T$ requires valid $S_w, C_w, H_w$ (note: $\Delta_T$ can sometimes be computed for transport diagnostics even when DNS readiness was unobservable, though excluded from joint `GP` sum unless all 4 components are jointly eligible).
4. **Reference Policy Variants (`FT`, `FR-D10`, `FR-D100`)** and **DNS Modes (`SERVICE_AWARE`, `A_AAAA_ONLY`)**: Evaluated independently per variant.

---

## 3. Non-Coercion and Original Trial Preservation

- All `560` valid original browser trials (`280` historical + `280` partner) and the `2` excluded historical `CLEANUP_FAILURE` attempts MUST remain preserved as explicit rows in retrospective ledgers.
- Missing or ineligible values MUST remain `null` / empty string `""` in CSV exports and `None` in JSON, NEVER coerced to `0.0`.
- Unfavorable valid RACOG values (including large positive or negative values) MUST NEVER be filtered out post-hoc.

---

## 4. Scenario-Specific Rules

### 4.1 S5 Stochastic Impairment (`ipv6_syn_loss_50pct`)
- Under primary deterministic reference evaluation (`D04-TCP-RD50-CAD250-FT` / `FR`), all S5 trials receive `REFERENCE_NOT_MODELLED_STOCHASTIC` rather than substituting a loss-free `20 ms` handshake reference.
- Conventional PS-028 metrics (`T_connect`, `T_setup_total`, `CAD`, stream counts) remain preserved alongside S5 trials.
- Any optional stochastic survival/Monte Carlo extension (`P(Cpi > t)`) MUST explicitly check retransmission, dependence, finite observation horizon, and calibration support before making any claim; if unsupported, S5 retains `REFERENCE_NOT_MODELLED_STOCHASTIC`.

### 4.2 S2 Explicit Rejection (`ipv6_tcp_rst`)
- Under `FT`, S2 is modelled deterministically using `CAD = 250 ms` (IPv6 does not complete; IPv4 launches at `L0 + 250 ms`).
- Under `FR` (`D10` and `D100`), S2 requires an independently calibrated event-relative failure duration $\tau_{\text{fail}, 6}$ (`F6 = L6 + failure_reference_duration`).
- In retrospective offline analysis where no independent pre-specified S2 failure calibration exists, `FR` MUST either be marked `REFERENCE_UNAVAILABLE` or reported strictly as an explicitly tagged sensitivity estimate (never misrepresented as independent prospective calibration).
