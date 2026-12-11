# RACOG v0.3 Literature Review and Novelty Assessment

- **Document ID**: `RACOG-SPEC-LIT-0.3`
- **Status**: Frozen Specification Baseline (Pre-Confirmatory)
- **Repository Pin**: `draft-ietf-happy-happyeyeballs-v3-04` (published 2 July 2026; immutable baseline pin)

---

## 1. Primary Sources Reviewed

All bibliographic identities, publication dates, section structures, and URLs below were verified against primary IETF specifications, RFC Editor metadata, or verified scholarly abstracts/preprints during this research phase. Where a closed-access full proceeding PDF was not retrieved, only verified bibliographic records and public abstracts/arXiv preprints are cited and explicitly noted.

1. **RFC 6555 — *Happy Eyeballs: Success with Dual-Stack Hosts***
   - Authors: D. Wing, A. Yourtchenko (April 2012)
   - URL: https://www.rfc-editor.org/rfc/rfc6555.html
   - Key Sections: §4 (Algorithm Requirements), §5 (Example Algorithm — 300 ms connection attempt delay heuristic).
   - Relevance: Established dual-stack connection racing to bound IPv6 failure impact while maintaining IPv6 preference.

2. **RFC 6556 — *Testing Eyeball Happiness***
   - Author: F. Baker (April 2012)
   - URL: https://www.rfc-editor.org/rfc/rfc6556.html
   - Key Sections: §2 (Test Environment), §3 (Test Methodology), §4 (Metrics — pass/fail and timing measurement concepts for dual-stack testbeds).
   - Relevance: Early operational testbed metrics for dual-stack connection setup, without a policy-relative DNS-readiness-conditioned timing decomposition.

3. **RFC 8305 — *Happy Eyeballs Version 2: Better Connectivity Using Concurrency***
   - Authors: D. Schinazi, T. Pauly (December 2017)
   - URL: https://www.rfc-editor.org/rfc/rfc8305.html
   - Key Sections: §3 (Overview of Operations), §4 (Resolving Hostnames — asynchronous A/AAAA queries, 50 ms Resolution Delay), §5 (Sorting Addresses), §6 (Connection Attempts), §7 (Delaying Connection Attempts — 250 ms default CAD, 10 ms minimum, 100 ms recommended minimum, 2 s maximum), §8 (Success and Cancellation).
   - Relevance: Canonical v2 dual-stack algorithm motivating the PS-028 comparative baseline and timing parameters.

4. **RFC 2330 — *Framework for IP Performance Metrics***
   - Authors: V. Paxson, G. Almes, J. Mahdavi, M. Mathis (May 1998)
   - URL: https://www.rfc-editor.org/rfc/rfc2330.html
   - Key Sections: §3 (Model for IP Quantitative Assessment), §4 (Populations, Streams, Samples), §5 (Metrics and Empirical Statistics), §7 (Generic Methodologies — wire-time observability, clock uncertainty).
   - Relevance: Grounds RACOG's strict separation between packet-capture wire intervals and unobservable browser-internal states, explicit null/undefined handling, and uncertainty budgeting.

5. **RFC 7799 — *Active and Passive Metrics and Methods (with Hybrid Types In-Between)***
   - Author: A. Morton (May 2016)
   - URL: https://www.rfc-editor.org/rfc/rfc7799.html
   - Key Sections: §3 (Definitions of Active, Passive, and Hybrid Metrics).
   - Relevance: Classifies RACOG's controlled laboratory probes as active/hybrid measurements and retrospective browser PCAP dissection as passive wire observation coupled to a synthetic reference simulation.

6. **RFC 9293 — *Transmission Control Protocol (TCP)***
   - Editor: W. Eddy (August 2022)
   - URL: https://www.rfc-editor.org/rfc/rfc9293.html
   - Key Sections: §3.5 (Establishing a Connection — 3-way handshake, sequence/ACK validation, RST handling).
   - Relevance: Governs RACOG's sequence-validated final ACK completion definition (`Cw`) and RST acceptance semantics (alongside RFC 5961 §3.2 exact `RCV.NXT` validation).

7. **RFC 9460 — *Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records)***
   - Authors: B. Schwartz, M. Bishop, E. Nygren (November 2023)
   - URL: https://www.rfc-editor.org/rfc/rfc9460.html
   - Key Sections: §2.4–2.5 (AliasMode and ServiceMode), §3 (SVCB RR type 64), §4 (HTTPS RR type 65), §5 (SvcParams including `ipv4hint`, `ipv6hint`, `ech`), §6 (Client Processing).
   - Relevance: Establishes why DNS readiness cannot be reduced to A/AAAA alone when clients issue HTTPS/SVCB queries or rely on service parameters.

8. **Pinned `draft-ietf-happy-happyeyeballs-v3-04` — *Happy Eyeballs Version 3: Better Connectivity Using Concurrency***
   - Authors: T. Pauly, D. Schinazi, N. Jaju, K. Ishibashi (2 July 2026; Work in Progress)
   - URL: https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-04 (plain text archived and directly inspected in full).
   - Key Sections Inspected Directly: §4.1 (Sending DNS Queries: HTTPS/SVCB, AAAA, A order), §4.2 (Handling DNS Answers Asynchronously — readiness disjunction: positive address + preferred family settled + SVCB/HTTPS settled, OR positive address + 50 ms Resolution Delay expiration), §4.2.1 (SVCB/HTTPS Aliases and Targets), §5 (Grouping and Sorting Endpoints; Preferred Address Family Count = 1 recommended), §6 (Connection Attempts: 250 ms default CAD, 10 ms hard minimum, 100 ms recommended minimum, 2 s maximum; §6.1 TCP-only vs TLS/QUIC success criteria; §6.3 pending TLS on SVCB/ECH), §9 (Summary of Configurable Values).
   - Relevance: Authoritative specification anchor for RACOG's `D04-TCP-RD50-CAD250-FT` and `D04-TCP-RD50-CAD250-FR` reference policies. Note: Subsequent working-group drafts (e.g., `-05`) are excluded from the frozen baseline pin per Amendment A10.

9. **Bajpai & Schönwälder (2016) — *"Measuring the Effects of Happy Eyeballs"***
   - Authors: V. Bajpai, J. Schönwälder (ACM/IRTF/ISOC ANRW '16, July 2016)
   - URL: https://www.rfc-editor.org/info/ (ANRW '16 / `vaibhavbajpai.com` public preprint summary verified via web search)
   - Scope Note: Inspected via public abstract/summary; full ACM proceeding PDF not retrieved locally.
   - Contribution: Measured absolute IPv6 vs IPv4 TCP connect times across 80 SamKnows probes (2013–2016), showing 300 ms HE timers locked onto slightly slower IPv6 paths ~90% of the time and proposing a 150 ms timer evaluation. Did not introduce DNS-readiness-adjusted policy simulation or signed four-component decomposition.

10. **Bajpai & Schönwälder (2019) — *"A Longitudinal View of Dual-stacked Websites: Failures, Latency and Happy Eyeballs"***
    - Authors: V. Bajpai, J. Schönwälder (*IEEE/ACM Transactions on Networking*, 2019)
    - Scope Note: Inspected via public abstract/summary; full IEEE/ACM ToN PDF not retrieved locally.
    - Contribution: Multi-year active measurement of dual-stack failure rates and connect latencies, comparing IPv6 vs IPv4 absolute connect times and heuristic timer thresholds.

11. **Sattler, Kirstein, Wüstrich, Zirngibl & Carle (2025) — *"Lazy Eye Inspection: Capturing the State of Happy Eyeballs Implementations"***
    - Venue: ACM IMC 2025 (DOI: `10.1145/3730567.3732925`, preprint `arXiv:2412.00263`)
    - Scope Note: Inspected via public arXiv metadata and abstract; full proceedings PDF not retrieved locally.
    - Contribution: Evaluated real-world Happy Eyeballs implementations across browsers and resolvers, observing that Safari implemented dynamic CAD, resolution delay, and interleaving while Chrome/Firefox exhibited sensitivity to delayed A lookups. Focuses on behavioral feature inspection and testbed probing rather than a mathematically decomposable policy/oracle latency gap.

12. **Piraux & Bonaventure (2024) — *"Adaptive Address Family Selection for Latency-Sensitive Applications on Dual-stack Hosts"***
    - Venue: *ACM SIGCOMM Computer Communication Review* (CCR), Vol. 54, No. 4, 2024 (DOI: `10.1145/3717512.3717514`, preprint `arXiv:2309.05369`)
    - Scope Note: Inspected via public arXiv/metadata summary; full CCR PDF not retrieved locally.
    - Contribution: Formulates dual-stack address selection as latency-sensitive decision-making benchmarked against an offline latency **oracle** (oracle regret) across dual-stack measurements. Demonstrates prior art for **oracle regret** in dual-stack connection latency.

13. **Online-Algorithm & Competitive-Analysis / Oracle-Regret Literature**
    - General foundational methodology (e.g., online bandits / competitive ratio against an offline clairvoyant adversary) compares online scheduling decisions against an optimal clairvoyant offline policy.
    - Relevance: Establishes that comparing an algorithm's realized cost against a clairvoyant offline oracle (`RACOG-O = Cw - CO`) is an established concept (oracle regret), NOT an original invention of RACOG.

14. **Existing Reference-Relative Connection Performance Metrics**
    - Conventional dual-stack metrics compare observed `T_connect`, `T_setup_total`, `CAD`, or `min(RTT_v4, RTT_v6)` differences, or RFC 6556 pass/fail thresholds.
    - Gap: Conventional `T_connect` captures only the winning handshake (omitting failed-family delay and DNS-readiness wait); `T_setup_total` captures only SYN-to-ACK without DNS readiness or reference policy; `CAD` is undefined when only one family is attempted (`DIRECT_IPV6`/`DIRECT_IPV4`).

15. **DNS-Readiness & Connection-Scheduling Measurement Research**
    - Prior DNS/SVCB/HE studies (RFC 9460, `draft-ietf-happy-happyeyeballs-v3-04`, Sattler et al. 2025) examine how asynchronous `A`, `AAAA`, and `HTTPS`/`SVCB` arrival orders trigger Resolution Delay or block TLS/QUIC launch, motivating explicit transaction-ID-matched DNS readiness (`A0`, `B6`, `BH`, `L0`) rather than raw `DNS_RESPONSE - DNS_QUERY` intervals.

---

## 2. Literature Comparison Matrix

| Methodology / Study | DNS-Readiness Conditioned Benchmark | Explicit HE Policy-Relative Opportunity Gap (`GP`) | Clairvoyant Oracle Regret (`GO`) | 4-Component Signed Decomposition (`GP = ΔI+ΔF+ΔS+ΔT`) | Controlled RD/CAD Deviation Recovery Validation | Dual-Reference Separation (`GO = Kπ + GP`) |
|---|---|---|---|---|---|---|
| RFC 6556 (Baker, 2012) | No | No | No | No | No | No |
| RFC 8305 / HEv3-04 Specifications | Prescriptive algorithm (not metric) | No | No | No | No | No |
| Bajpai & Schönwälder (2016, 2019) | No (active TCP connect only) | Timer-threshold comparison only | Implicit best-family connect | No | No | No |
| Piraux & Bonaventure (2024, CCR) | No (address-family selection) | No explicit HEv3 policy simulation | **Yes** (oracle latency regret) | No | No | No |
| Sattler et al. (2025, IMC) | Behavioral DNS-delay probing | Behavioral conformance inspection | No | No | Behavioral probe only | No |
| PS-028 R1–R5 Comparative Baseline | Earliest-to-earliest DNS interval | No (`T_connect`, `T_setup_total`, `CAD` only) | No | No | No | No |
| **RACOG v0.3 (This Work)** | **Yes (`A0, B6, BH, L0`)** | **Yes (`RACOG-P = Cw - Cπ`)** | **Yes (`RACOG-O = Cw - CO`)** | **Yes (exact algebraic identity)** | **Yes (designed via RVC; live run gated)** | **Yes (`GO = Kπ + GP`)** |

---

## 3. Novelty Assessment and Claim Boundaries

1. **What is NOT claimed as novel**:
   - Measuring TCP handshake duration (`SYN` to final `ACK`) is standard (RFC 9293 / PS-028 Phase C).
   - Comparing observed latency to a clairvoyant offline best-path oracle (**oracle regret**) is well-established in online algorithms and applied to dual-stack address selection by Piraux & Bonaventure (2024).
   - Comparing observed client timers (e.g., Resolution Delay, Connection Attempt Delay) against RFC defaults is established in Bajpai & Schönwälder (2016) and Sattler et al. (2025).
2. **What IS the proposed methodological contribution of RACOG v0.3**:
   - Integrating **packet-derived, transaction-ID-correlated DNS readiness** (including `HTTPS`/`SVCB` service-record readiness states under HEv3-04 §4.2) with an **event-driven Happy Eyeballs reference policy simulator** (`Cπ`) and a **secondary clairvoyant oracle** (`CO`) on a single capture-clock timeline.
   - Separating **irreducible modelled policy cost** (`Kπ = Cπ - CO`) from **observed policy-relative deviation** (`GP = Cw - Cπ`) via the exact identity `GO = Kπ + GP`.
   - Providing an exact **signed four-component decomposition** (`GP = ΔI + ΔF + ΔS + ΔT`) with explicit missingness/eligibility contracts (`13` status codes) and a falsifiable independent-client deviation-recovery validation design.
3. **External-review caveat**: Worldwide novelty and general validity remain subject to external peer review and full confirmatory laboratory execution (currently blocked on host privilege/helper extension).
