# PS-028 — Comparative Happy Eyeballs Research v1.0.0

**Release Tag (Proposed):** `research-replication-v1.0.0`  
**Status:** Approved comparative scientific research release (`research-replication-v1.0.0`, integrated directly into `main`).

## Overview
This package contains the aggregate tables, statistical comparisons, publication-quality figures (`SVG` and `PNG`), and comparative research report for 560 completed `VALID_LIVE` browser trials across two 280-trial Happy Eyeballs v2 (RFC 8305) campaigns (`ps028-a10-live-20261030-01` and `ps028-jarvis-fa673da-20261203T075250Z`).

## Key Findings (Preserved)
- **Outcomes:** 154/280 historical vs 155/280 partner `DIRECT_IPV6`; 126/280 vs 125/280 `IPV6_TO_IPV4_FALLBACK`; 12/14 scenario-browser cells have identical fallback proportions.
- **S4 Firefox CAD:** Median difference `+85.10 ms` (`397.94` vs `483.04 ms`, unadjusted Mann-Whitney `p = 0.006153`, BH-adjusted `q = 0.016408`).
- **Overall `T_connect`:** Median difference `+0.06 ms` (`20.60` vs `20.66 ms`).
- **Overall Browser Harness Duration:** Median difference `+2,131.60 ms` (`1,305.73` vs `3,437.33 ms`).

## Reproduction
See `RESEARCH_EXECUTION.md` and the repository `research/README.md` (commit `84432c69505f6d2e92abe6267376f1f51bba186b`). Raw partner captures are not included and require separate authorized access.

## Integrity Verification
```bash
sha256sum -c SHA256SUMS
```
