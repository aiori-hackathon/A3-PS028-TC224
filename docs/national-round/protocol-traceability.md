# Protocol Specification Reconciliation & Problem Statement Traceability

## 1. Official IETF & RFC Editor Status (Verified 2026-12-05)

| Specification | Current Status & Verified Dates | Project Role & Notes |
|---|---|---|
| [**RFC 8305**](https://www.rfc-editor.org/info/rfc8305/) (*Happy Eyeballs Version 2*) | **Standards Track** (Dec 2017; obsoletes RFC 6555) | Baseline dual-stack CAD & Resolution Delay concepts (`250 ms` recommended CAD, `100–2000 ms` range, `10 ms` floor). |
| [**RFC 6555**](https://www.rfc-editor.org/info/rfc6555/) (*Happy Eyeballs*) | **Obsoleted** by RFC 8305 | Historical context only. |
| [**RFC 6556**](https://www.rfc-editor.org/info/rfc6556/) (*Testing Eyeball Happiness*) | **Informational** (Apr 2012) | Informational black-box dual-stack testing concepts; not Standards Track. |
| [**RFC 9293**](https://www.rfc-editor.org/info/rfc9293/) (*Transmission Control Protocol*) | **Standards Track / STD 7** (Aug 2022; obsoletes RFC 793) | Normative TCP three-way handshake (`SYN`, `SYN/ACK`, `ACK`) and `RST`/`FIN` semantics used by N1.2-C. |
| [**`draft-ietf-happy-happyeyeballs-v3-04`**](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-04) | **Historical Pinned Draft** (Document publication date: **July 2, 2026**) | Pinned acquisition specification baseline (Amendment A10); preserved without retroactive replacement. |
| [**`draft-ietf-happy-happyeyeballs-v3-06`**](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06) | **Active Internet-Draft in WG Last Call** (Datatracker revision: **November 26, 2026**; Document publication date: **November 27, 2026**; [datatracker](https://datatracker.ietf.org/doc/draft-ietf-happy-happyeyeballs-v3/)) | Latest active revision; expands concurrency to QUIC/TCP and `SVCB`/`HTTPS` DNS records. **Not yet a published RFC.** |

> [!NOTE]
> PS-028 tests HTTP/1.1 over TCP with `NOERROR`/`NODATA` responses for HTTPS Type 65; `SVCB`/`HTTPS` and `QUIC`/TCP features were **not** experimentally assessed by the existing HTTP/1.1 browser campaigns, and PS-028 does **not** certify Happy Eyeballs v3 compliance.

---

## 2. Specification-to-Measurement Traceability Matrix

| Specification Reference | Relevant Requirement / Recommendation | Scenario(s) | Available Experimental Evidence | Assessment Status | Limitations |
|---|---|---|---|---|---|
| **RFC 8305 §5** | Asynchronous IPv4/IPv6 racing using Connection Attempt Delay (`100–2000 ms`, `10 ms` floor) | `S1, S2, S4, S5` | `cad_ms` across `131` historical & `130` partner dual-family trials (`S4` Chrome `~301 ms`, Firefox `397.94` / `483.04 ms`). | `OBSERVED_CONSISTENT` | Observed wire timing only; internal browser timers not directly instrumented. |
| **RFC 8305 §3–4** | Address sorting & DNS resolution handling when `AAAA` is delayed | `S6` | `40/40` `DIRECT_IPV6` in both campaigns under `500 ms` `AAAA` delay (`dns_aaaa_transaction_latency_ms` `~503 ms`). | `OBSERVED_CONSISTENT` | Does not uniquely identify browser-internal Resolution Delay algorithm. |
| **RFC 6556 §3–4** | Empirical black-box dual-stack fallback measurement | `S0–S6` | `560` `VALID_LIVE` trials across `2` campaigns (`126/280` vs. `125/280` fallback). | `OBSERVED_CONSISTENT` | Controlled HTTP/1.1 lab; not national Internet measurement. |
| **RFC 9293 §3.5** | TCP `SYN`/`SYN-ACK`/`ACK` connection establishment & `RST`/`FIN` termination | `S0–S6` (`N1.2-C`) | `1,534` streams: `989` verified handshakes, `219` directional `RST`/`FIN` without verified HS, `326` unresolved. | `OBSERVED_CONSISTENT` | Exact recorder cutoff unavailable; `326` streams unresolved at boundary (never classified as confirmed failures). |
| **`draft-ietf-happy-happyeyeballs-v3-04/-06`** | `SVCB`/`HTTPS` records, QUIC/HTTP3 racing, updated backoff/concurrency | — | Lab serves HTTP/1.1 over TCP (`nginx`) with Type 65 `NODATA`. | `NOT_ASSESSED` | `SVCB`/`HTTPS` and `QUIC`/TCP features are unassessed by existing HTTP/1.1 campaigns. |
| **RFC 8305 §5 (S4 cross-campaign)** | Consistent CAD pacing across runs | `S4` Firefox | Firefox median CAD shifted `+85.10 ms` (`397.94` vs. `483.04 ms`, `q = 0.016408`). | `OBSERVED_DIFFERENCE` | Unresolved October host/binary provenance prevents single-cause attribution. |

---

## 3. Official AIORI PS-028 Problem Statement Traceability

- **Document Reference**: *"PS-028: Happy Eyeballs IPv4/IPv6 Fallback Measurement"* (Category: Internet Measurement; 2 pages; owner-supplied authoritative PDF `AIORI PS-028 Happy Eyeballs(8).pdf`).
- **Local Verification Status**: The original PDF file is **not** present on this host filesystem (`LOCAL_PDF_UNAVAILABLE_ON_THIS_HOST`) and remains strictly external to the Git repository. The mappings below trace the owner-supplied requirements (10 key requirements, 9 expected outcomes, 3 principal deliverables), which are kept strictly distinct from the repository's internal 18-point checklist in [`docs/phase-cd/ps028-compliance-matrix.md`](../phase-cd/ps028-compliance-matrix.md).

### 3.1 Official Key Requirements (1–10)

| Ref | Official Key Requirement (Source-Derived) | Implementation & Artifacts | Authentic Evidence & Assessment | Limitations / Remaining Verification |
|---|---|---|---|---|
| **KR-1** | Use two client implementations or versions | `lab/run_trial.py`, `lab/scenarios.yaml` (Google Chrome `156.0.8078.73`, Mozilla Firefox `159.0`) | `280` Chrome + `280` Firefox valid trials across 2 campaigns (**`VERIFIED_IMPLEMENTED`**) | Binary hashes not recorded in October schema `1.0.0`. |
| **KR-2** | Test six controlled dual-stack failure/delay scenarios | `lab/scenarios.yaml`, `lab/impair.py` (`S1–S6` failure/delay + `S0` healthy baseline) | `40` valid trials per scenario per campaign (`7 × 40 = 280` each; **`VERIFIED_IMPLEMENTED`**) | Controlled HTTP/1.1 lab only. |
| **KR-3** | Use controlled DNS and a pinned specification revision | `lab/dns_server.py`, `docs/phase-cd/ps028-compliance-matrix.md` | Wildcard `*.he.test.`, Type 65 `NODATA`, pinned `draft-ietf-happy-happyeyeballs-v3-04` (**`VERIFIED_IMPLEMENTED`**) | Latest `-06` draft features not tested. |
| **KR-4** | Capture connection timelines for each test | `lab/export_campaign_evidence.py`, `trial_timeline.csv` | `28,330` historical + `28,840` partner = `57,170` timeline events (**`VERIFIED_IMPLEMENTED`**) | Historical exact recorder cutoff unavailable. |
| **KR-5** | Record the winning address family and failed connection attempts | `lab/analyze.py`, `attempts.csv`, `n12c_stream_evidence_summary.csv` | `562` attempts (`2` incomplete preserved); `1,534` streams (`989` verified, `219` directional `RST`/`FIN`, `326` unresolved; **`VERIFIED_WITH_LIMITATIONS`**) | Directional `RST`/`FIN` & unresolved streams not classified as confirmed failures. |
| **KR-6** | Perform at least twenty repetitions per scenario | `lab/run_campaign.py`, `attempts.csv` | `20` reps × `2` browsers = `40` trials/scenario/campaign (**`VERIFIED_IMPLEMENTED`**) | $n=20$ cells limit upper-tail (`p95`/`p99`) inference. |
| **KR-7** | Measure connection setup time and fallback behaviour | `lab/run_trial.py`, `docs/phase-c-metric-contract.md`, `research/analyze_replication.py` | `t_connect_ms`, `t_setup_total_ms`, `cad_ms`, N1.1 DNS, `126/280` vs `125/280` fallback (**`VERIFIED_IMPLEMENTED`**) | `t_setup_total_ms` excludes DNS; operational harness duration separated. |
| **KR-8** | Use packet captures to validate observed connection attempts | `capture.pcap` per trial, `tshark`, `ps028-n12c-final`, `ps028-n13-s5-TM73W7LY` | `280/280` Oct PCAPs + `280/280` Dec PCAPs verified; `0` kernel drops (**`VERIFIED_IMPLEMENTED`**) | Interface-drop stats unavailable in N1.3-B (`null`). |
| **KR-9** | Treat Happy Eyeballs v3 as a pinned draft unless publication status confirmed | `docs/national-round/protocol-traceability.md` | `-04` (Jul 2, 2026) preserved; `-06` (Nov 27, 2026) confirmed in WG Last Call, not RFC (**`VERIFIED_IMPLEMENTED`**) | None. |
| **KR-10** | Avoid new browser stacks and conformance claims based on undocumented client internals | `lab/scenarios.yaml`, `rfc8305_assessment.csv`, `research/analyze_replication.py` | Unmodified Chrome & Firefox only; neutral observational schema (**`VERIFIED_IMPLEMENTED`**) | Internal browser timers not inferred from wire packets. |

### 3.2 Official Expected Outcomes (1–9) & Principal Deliverables (1–3)

| Ref | Expected Outcome / Principal Deliverable (Source-Derived) | Implementation & Evidence | Assessment & Remaining Verification |
|---|---|---|---|
| **EO-1** | Controlled dual-stack scenario runner | `lab/run_campaign.py`, `lab/run_trial.py`, `lab/privileged_helper.py` | **`VERIFIED_IMPLEMENTED`** (`560` valid trials executed). |
| **EO-2** | Two tested client configurations | Chrome `156.0.8078.73` + Firefox `159.0` | **`VERIFIED_IMPLEMENTED`** (`140 + 140` trials per campaign). |
| **EO-3** | Six failure/delay scenarios | `S1–S6` (`lab/scenarios.yaml`) + `S0` healthy baseline | **`VERIFIED_IMPLEMENTED`** (`40` trials/scenario/campaign). |
| **EO-4** | Connection timeline collector | `lab/export_campaign_evidence.py`, `trial_timeline.csv` | **`VERIFIED_IMPLEMENTED`** (`57,170` timeline events). |
| **EO-5** | Packet captures | Per-trial `capture.pcap` (`1,411` Oct + `1,402` Dec manifest checks) | **`VERIFIED_IMPLEMENTED`** (all manifests `OK`). |
| **EO-6** | Per-scenario measurement dataset | `attempts.csv`, `connection_attempts.csv`, `n11`, `n12c`, `n14-b3-closure-v2` | **`VERIFIED_IMPLEMENTED`** (deterministic CSV/JSON exports). |
| **EO-7** | IPv4/IPv6 winning-path & failed-attempt analysis | `r1_outcome_comparison.csv`, `r3_binary_statistical_comparison.csv`, `n12c` | **`VERIFIED_WITH_LIMITATIONS`** (`326` streams unresolved at boundary). |
| **EO-8** | Connection setup-time comparison | `r3_timing_statistical_comparison.csv`, `tail_uncertainty.csv` | **`VERIFIED_IMPLEMENTED`** (B1/B2/B3 verified). |
| **EO-9** | Technical report and demonstration | `docs/PS028_FINAL_EXPERIMENTAL_REPORT.md`, `PS028 Detailed Analysis & Report PDF.pdf`, `lab/demo_replay.py`, `setup/webtester/` | **`VERIFIED_IMPLEMENTED`** (live demo & PDF build verified). |
| **PD-1** | GitHub collaboration, repo setup, ownership transfer, team naming | `aiori-hackathon/A3-PS028-TC224` | **`PENDING_ADMINISTRATIVE_VERIFICATION`** (external GitHub collaborator/team history not re-audited locally in N1.5). |
| **PD-2** | PDF uploaded to GitHub following `Proposed-structure-hackathon.pdf` | `lab/build_submission_report.py`, `PS028_Hackathon_Submission_Presentation.pdf` (11 pages) | **`PENDING_ADMINISTRATIVE_VERIFICATION`** (local 11-page PDF verified; full template/upload audit external). |
| **PD-3** | Prototype demonstration with pseudocode snippet to mentor | `lab/demo_replay.py --pseudocode` | **`PENDING_ADMINISTRATIVE_VERIFICATION`** (CLI/pseudocode output verified; live mentor delivery external). |
