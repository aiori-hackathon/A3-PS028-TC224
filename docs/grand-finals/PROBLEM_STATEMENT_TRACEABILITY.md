# PS-028 Problem Statement & IETF Standards Traceability

## 1. Problem Statement Traceability Qualification
- The original hackathon problem statement PDF is not stored as a separate source text file in the repository; therefore, requirement wording in [`docs/phase-cd/ps028-compliance-matrix.md`](../phase-cd/ps028-compliance-matrix.md) reflects **repository-transcribed PS-028 requirements** reconciled against the implementation.
- **Reconciled Compliance Status**:
  - **Regional Round Baseline (`ps028-a10-live-20261030-01`)**: `15/15` core PS-028 requirements met (`16 MET, 3 PARTIAL, 1 PENDING` in the historical 20-item matrix prior to national-round extensions).
  - **Grand Finals Unified Platform (`N0–N3 + RACOG v0.3`)**:
    - Parameterized RTT, DNS delay, and SYN-loss multidimensional characterization (`N3`): **COMPLETED**.
    - Independent replication & comparative statistics (`N2 v1.2`, `publications/comparative-research-v1.0.0/`): **COMPLETED**.
    - Readiness-adjusted connection timing (`RACOG v0.3`, `E1–E8`): **COMPLETED** (with confirmatory interval-summary export disclosed; raw packet timestamps remain in partner `JARVIS` archive).
    - HTTP/3 / QUIC / `SVCB`/`HTTPS` positive-record racing (`N4+`): **OUT OF SCOPE / DEFERRED** for the current HTTP/1.1 TCP confirmatory matrix (`NOT_ASSESSED`).

## 2. IETF Standards & Internet-Draft Traceability

| Specification | Status & Date | Scope in PS-028 | Observed / Assessed Coverage |
|---|---|---|---|
| **RFC 8305** | Published RFC (Proposed Standard) | Happy Eyeballs v2 (`AAAA`/`A` concurrency, Resolution Delay, Connection Attempt Delay) | Controlled TCP/HTTP1.1 timing & CAD/fallback characterization in `N2`, `N3`, and `RACOG` (`E1–E8`). |
| **RFC 6724** | Published RFC (Proposed Standard) | Default IPv6 address preference | Verified IPv6-first selection under healthy baseline (`S0`, low-RTT `N3.3` cells). |
| **RFC 6555 / RFC 6556** | Published RFCs (Obsolete / Informational) | Happy Eyeballs v1 & testing methodology | Experimental dual-stack testbed design and comparative metrics. |
| **RFC 6298 / RFC 9293** | Published RFCs (Proposed / Internet Standard) | TCP SYN retransmission timer (`~1.0 s` initial RTO) & 3-way handshake | `N3.5` 100% SYN-loss fast fallback (`~325–430 ms`) before `1000 ms` RTO; 50% SYN-loss retransmission racing. |
| **RFC 2119 / RFC 8174** | Published BCPs | Normative requirement keywords | Applied in specification and errata documentation. |
| **`draft-ietf-happy-happyeyeballs-v3-04`** | Historical Pinned Internet-Draft (`2026-07-02`, **NOT a published RFC**) | Immutable acquisition baseline of record (Amendment A10) | Preserved as historical reference for October/December 2026 campaigns. |
| **`draft-ietf-happy-happyeyeballs-v3-06`** | Active Internet-Draft in WG Last Call (`2026-11-26` / `2026-11-27`, **NOT a published RFC**) | Latest working-group draft adding `SVCB`/`HTTPS` and `QUIC`/HTTP3 concurrency | `RACOG E5` tests `HTTPS`/`SVCB` DNS-record readiness controls; `QUIC`/HTTP3 racing is **`NOT_ASSESSED`**. |

*(Note: Controlled black-box HTTP/1.1 TCP experiments observe behavior consistent with Happy Eyeballs mechanisms under emulated impairments and do not claim exhaustive formal RFC conformance. See [`SCIENTIFIC_DOCUMENTATION_ERRATA.md`](./SCIENTIFIC_DOCUMENTATION_ERRATA.md) for Erratum E-N3-001.)*
