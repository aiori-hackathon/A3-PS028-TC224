# PS-028 Independent Replication Scientific Findings and Limitations

> **Research code provenance**: CLEAN_COMMIT (`commit=0d4070fc6dfd5db74dbe9d00a5197eeaaaf5ee1d`, `branch=research/independent-replication-analysis`, `dirty=False`)

## 1. Dataset & Provenance Summary
- Historical (`ps028-a10-live-20261030-01`, schema `1.0.0`): 280 VALID_LIVE trials, 2 incomplete attempts preserved separately.
- Partner (`ps028-jarvis-fa673da-20261203T075250Z`, schema `1.1.0`): 280 VALID_LIVE trials, 0 incomplete attempts.
- Recorded browser versions: firefox :: Mozilla Firefox 159.0, google-chrome :: Google Chrome 156.0.8078.73 (executable binary hashes not recorded in schema `1.0.0`).
- Host provenance: Raw result.json records schema 1.0.0 and lacks a hostname field; historical physical host identity and acquisition release remain unresolved from available raw records.

## 2. R1 Outcome & R2/R3 Timing Findings
- Overall fallback: Historical 126/280 (45.0%) vs Partner 125/280 (44.64%) (diff=-0.36 pp; 12/14 cells identical).
- **S4 CAD**: 305.1 ms (historical, n=39) vs 341.88 ms (partner, n=40), median diff = 36.78 ms (stratified boot 95% CI [35.16, 52.095] ms).
- **S4 Firefox CAD**: 397.94 ms (n=19) vs 483.04 ms (n=20), diff=85.1 ms, unadjusted p=0.006153, BH q=0.016408.
- `browser_harness_duration_ms`: 1305.7289 vs 3437.331 ms (Mann-Whitney p=7.718e-88, log10(p)=-87.112), reflecting process lifecycle overhead outside network handshakes.

## 3. Dedicated S5 Findings (F4)
- Pooled S5 fallback: 7/40 (17.5%) vs 5/40 (12.5%) (diff=-5.0 pp, 95% Newcombe CI [-21.07, 11.18], Fisher p=0.755453).
- Recorded SYN retransmission evidence (0/40 historical, 2/40 partner) does not support retransmission recovery as the dominant observed explanation for low S5 fallback rates. Multiple distinct IPv6 connection opportunities are consistent with the observed direct IPv6 outcomes, but individual dropped-packet attribution and causal contribution remain unresolved.

## 4. Statistical Design & Limitations
- Exploratory comparative analysis across 14 cells; non-significance is NOT proof of equivalence.
- Missing/inapplicable CAD is never coerced to zero.
