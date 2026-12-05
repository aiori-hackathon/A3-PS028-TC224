# Unified Statistical Methodology (N1.4-A / B1 / B2 / B3)

## 1. N1.4-B1: Campaign Comparison ([`lab/compare_campaigns.py`](../../lab/compare_campaigns.py))
- **Proportions & Equivalence**: Agresti–Caffo 95% confidence intervals (and boundary-safe handling) for fallback proportions; TOST-style 90% intervals evaluated against **strict** interior equivalence bounds (`lo > -margin and hi < margin`) using operational equivalence margins (`±10 pp` fallback, `±15 ms` latency). Operational margins do not independently establish confirmatory population equivalence.
- **Missingness-aware equivalence**: Missing latency observations never yield `REPLICATED` equivalence; behavioral divergence is preserved even when latency is missing.
- **Bootstrap**: Linear quantile interpolation ([`quantile_linear`](../../research/stats_utils.py), Type 7) for bootstrap intervals.
- **Classification**: Five-category cohort classification (`REPLICATED`, `EQUIVALENT_WITH_VARIANCE`, `INCONCLUSIVE`, `SYSTEMATIC_SHIFT`, `BEHAVIORAL_DIVERGENCE`). Authentic B1 result: **`8` `REPLICATED`**, **`6` `SYSTEMATIC_SHIFT`** cohorts, and **`OVERALL` `SYSTEMATIC_SHIFT`**.

---

## 2. N1.4-B2: Evidence-Aware Comparative Statistics ([`research/analyze_replication.py`](../../research/analyze_replication.py))
- **Observational Units & Pairing**: Unpaired campaigns; trial-level resampling (`280` valid trials/campaign) for trial metrics, and whole-trial cluster bootstrap (`cluster_bootstrap_proportion_diff_ci`) for stream-level composition.
- **Pooled vs. Stratified Estimands**:
  - **Heterogeneous pooled Mann–Whitney U is suppressed** (`mann_whitney_p = null`, `SUPPRESSED_HETEROGENEOUS_POOLING`) on `SCENARIO`, `BROWSER`, and `OVERALL` rows.
  - Reports **pooled-mixture median difference** (stratified bootstrap over the `14` scenario × browser cells) separately from **equal-weight within-stratum median difference** (`weighted_stratum_diff_ci(..., allow_partial=False)`), returning `null` if any contractually eligible stratum is empty rather than silently renormalizing weights.
- **Cell-Level Rank Inference & Multiple Comparisons**:
  - Cell-level Mann–Whitney U is interpreted strictly as a rank-based distributional comparison, **not** a general test of median equality or proof of stochastic dominance.
  - Benjamini–Hochberg FDR (`benjamini_hochberg`) is applied **per-metric** across each planned `14`-cell family, explicitly distinguishing `planned_family_size=14` from `structurally_inapplicable_hypotheses`, `eligible_hypotheses`, `performed_tests_count`, and the actual adjustment denominator `adjustment_hypotheses_count` (for example, `cad_ms` has `14` planned cells, `6` structurally inapplicable cells `S0, S3, S6`, and `8` eligible cells used as the adjustment denominator, keeping observed boundary proportions `0/20` and `20/20` eligible). Per-metric BH-FDR does **not** establish a study-wide FDR guarantee across all metrics, and statistical nonsignificance never establishes equivalence.

---

## 3. N1.4-B3: Distributional Research & Sensitivity (`--distributional`)
- **ECDF Semantics ([`ecdf_coordinates`](../../research/stats_utils.py))**: Right-continuous step function $\hat{F}_n(x) = \text{count}(X \le x)/n$ at distinct sorted usable observations, preserving ties, genuine zeros, and contract-permitted negative values without smoothing or parametric fitting.
- **Quantiles & Tail Support**: `p50`, `p75`, `p90`, `p95` via Type-7 linear interpolation; `observed_max` is explicitly a sample maximum, never a population upper bound. For $n=20$ cohorts, `p99` is `INSUFFICIENT_SUPPORT_N_LE_20`, and $P(\max_{1\le i\le 20} X_i > Q_{0.95}) = 1 - 0.95^{20} \approx 64.15\%$.
- **Order-Statistic Confidence Intervals ([`order_statistic_quantile_ci`](../../research/stats_utils.py))**:
  - Computed **only** at the homogeneous `CELL` level under i.i.d. common-distribution sampling assumptions; **suppressed** (`SUPPRESSED_HETEROGENEOUS_STRATA`) on `SCENARIO`, `BROWSER`, and `OVERALL` pooled mixtures.
  - Distinguishes `EQUAL_TAILED` (`BOUNDED`), `ONE_SIDED_LOWER_ONLY` (`UNBOUNDED_UPPER`, upper limit `null` when finite 95% coverage is mathematically unavailable, e.g. `n=20, q=0.95`), `ONE_SIDED_UPPER_ONLY`, and `UNAVAILABLE`, reporting exact achieved binomial coverage $\sum_{k=r}^{s-1} \binom{n}{k} q^k (1-q)^{n-k}$ under those assumptions (not overstated where i.i.d. assumptions are unestablished). Conditional/one-sided constructions are never described as unconditional exact two-sided coverage.
- **Bootstrap Stability Diagnostics**: Fixed-seed (`seed=20261203`) diagnostics at `B=2,000` and `B=10,000` check both endpoints and interval width (`mc_width_diff_abs`); stable bootstrap width quantifies Monte Carlo stability, **not** population-tail coverage.
- **Observation-Window Sensitivity**: Uses `followup_bound_ms = pcap_span_ms - initial_syn.capture_offset_ms` as an **observed packet-span follow-up proxy** (not exact recorder duration) across `H in [50, 100, 200, 300, 400, 600, 750, 1000] ms` with strict no-lookahead (`event_rel_ms <= H`), keeping `no_verified_hs_within_horizon` distinct from `unresolved_within_horizon` and labelling full-capture comparisons as retrospective conditioned selection diagnostics.
- **Missingness & Partial-Identification Bounds**: Preserves `STRUCTURALLY_INAPPLICABLE` vs. `NO_PRIMARY_HTTP_STREAM` without fabricating latency values or claiming MCAR has been established. For `S5` streams, separates observed verified-handshake proportions from partial-identification bounds on underlying connection outcomes (without treating directional `RST`/`FIN` as confirmed failure).
