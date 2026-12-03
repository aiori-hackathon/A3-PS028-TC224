# PS-028 R4 Publication-Quality Figure Captions

## FIG01: Scenario-browser fallback comparison heatmap
Heatmap of IPv4 fallback proportions across all 14 scenario x browser cells (n=20/cell, 280 VALID_LIVE trials per campaign; 2 historical CLEANUP_FAILURE attempts excluded).
- Files: `figures/fig01_fallback_heatmap.svg`, `figures/fig01_fallback_heatmap.png` (980x480 @ 2x DPI)

## FIG02: Proportion-difference forest plot with Newcombe-Wilson 95% CIs
Newcombe-Wilson 95% confidence intervals for partner minus historical fallback proportion differences (percentage points) across all 14 cells, pooled S5 (n=40), and overall matrix (n=280).
- Files: `figures/fig02_proportion_diff_forest.svg`, `figures/fig02_proportion_diff_forest.png` (1020x620 @ 2x DPI)

## FIG03: T_connect distributions by campaign, browser, and scenario
Winning-flow TCP handshake duration (SYN to final ACK) across S0-S6 by browser and campaign; medians track configured RTTs (~20 ms baseline, ~150 ms in S3).
- Files: `figures/fig03_t_connect_distributions.svg`, `figures/fig03_t_connect_distributions.png` (1120x560 @ 2x DPI)

## FIG04: CAD empirical cumulative distribution functions for eligible trials
Empirical CDFs of Connection Attempt Delay (CAD) for eligible multi-family trials in S1, S2, S4, and S5; structurally inapplicable single-family trials are excluded and never coerced to zero. The 10 ms dashed line is a reference threshold, not a standalone protocol-conformance verdict.
- Files: `figures/fig04_cad_ecdf.svg`, `figures/fig04_cad_ecdf.png` (1040x560 @ 2x DPI)

## FIG05: T_setup_total distributions by campaign, browser, and scenario
Total connection setup duration from earliest TCP SYN across any family to winning primary handshake completion across S0-S6.
- Files: `figures/fig05_t_setup_total_distributions.svg`, `figures/fig05_t_setup_total_distributions.png` (1120x560 @ 2x DPI)

## FIG06: Timeline-derived DNS A and AAAA intervals highlighting S6
Timeline-derived DNS intervals (earliest DNS_RESPONSE minus earliest DNS_QUERY by record type from trial_timeline.csv; not transaction-ID correlated), highlighting the ~500 ms AAAA delay in S6.
- Files: `figures/fig06_dns_latency_comparison.svg`, `figures/fig06_dns_latency_comparison.png` (1040x520 @ 2x DPI)

## FIG07: S5 trial-level fallback comparison and stream-category composition
Panel A shows trial-level IPv4 fallback proportions in S5 (n=20/browser, 40 pooled). Panel B shows S5 stream-category composition (95 historical vs 93 partner streams). Recorded SYN retransmission evidence does not support retransmission recovery as the dominant observed explanation; multiple distinct IPv6 connection opportunities are consistent with direct IPv6 outcomes, while dropped-packet causal attribution remains unresolved.
- Files: `figures/fig07_s5_trial_and_stream_composition.svg`, `figures/fig07_s5_trial_and_stream_composition.png` (1080x500 @ 2x DPI)

## FIG08: Browser harness lifecycle duration comparison
Host wall-clock duration between HARNESS BROWSER_LAUNCH and BROWSER_EXIT markers (n=140/browser/campaign), illustrating process lifecycle overhead distinct from network handshake latency.
- Files: `figures/fig08_browser_harness_duration.svg`, `figures/fig08_browser_harness_duration.png` (920x480 @ 2x DPI)

## FIG09: Metric eligibility and missingness matrix
Per-scenario metric eligibility and availability matrix (n_available / n_eligible), distinguishing structurally inapplicable observations (e.g., single-family CAD) from eligible-but-unavailable observations.
- Files: `figures/fig09_metric_eligibility_missingness.svg`, `figures/fig09_metric_eligibility_missingness.png` (1080x580 @ 2x DPI)
