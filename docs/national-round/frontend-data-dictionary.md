# Frontend Scientific Data Dictionary (N2 Dashboard Specification)

> [!NOTE]
> **Specification Only**: No frontend code or datasets are modified in N1.5. Future N2 Comparative Research Dashboard development must consume sanitized aggregate/distributional derivatives conforming to this contract.

---

## 1. Authoritative Source Schemas & Tables

| Dashboard View | Source Schema / Artifact | Key Fields |
|---|---|---|
| **Campaign & Trial Inventory** | `dataset_inventory_provenance.json`, `r1_outcome_comparison.csv` | `campaign_id`, `valid_trials`, `incomplete_attempts_count`, `hist_fallback_ipv4_count`, `part_fallback_ipv4_count`, `diff_fallback_ipv4_pp`. |
| **Statistical Comparison** | `evidence_aware_comparative_results.json` (`ps028-comparative-evidence-aware-v2`), `r3_timing_statistical_comparison.csv`, `n11_dns_statistical_comparison.csv` | `metric_id`, `group_type`, `scenario_id`, `browser`, `mann_whitney_p` (`number \| null`), `bh_fdr_q_within_cells` (`number \| null`), `planned_family_size`, `eligible_hypotheses`, `estimand_coverage`, `within_stratum_eq_weight_median_diff`. |
| **ECDF Explorer** | `ecdf_points.csv` (`ps028-b3-ecdf-v1`) | `campaign`, `metric_id`, `metric_category`, `units`, `group_type`, `scenario_id`, `browser`, `usable_n`, `eligible_count`, `x_ms`, `ecdf_y`, `empirical_only`. |
| **Quantiles & Tail Uncertainty** | `distribution_summary.csv`, `tail_uncertainty.csv` (`ps028-b3-dist-v1`) | `observed_min`, `p50`, `p75`, `p90`, `p95`, `observed_max`, `p99_support_status`, `order_stat_ci_low/high` (`null` if `SUPPRESSED_HETEROGENEOUS_STRATA` or `UNBOUNDED_UPPER`), `order_stat_interval_type`, `boot_primary_ci_low/high`, `mc_width_diff_abs`, `inferential_eligibility`. |
| **CAD Applicability** | `cad_applicability.csv` (`ps028-b3-dist-v1`) | `planned_valid_trials`, `structurally_applicable_trials`, `structurally_inapplicable_trials`, `usable_cad_measurements`, `all_planned_strata`, `contractually_eligible_strata`, `observed_applicable_strata`, `stratum_eligibility_status`. |
| **Observation-Window Sensitivity** | `observation_window_sensitivity.csv` (`ps028-b3-obs-window-v1`) | `horizon_ms`, `eligible_horizon_streams`, `excluded_short_window_streams`, `verified_handshake_within_horizon`, `no_verified_hs_within_horizon`, `unresolved_within_horizon`, `followup_metric_semantics`, `selection_effect_scope`, `recorder_cutoff_known`. |
| **Missingness & Partial Bounds** | `missingness_sensitivity.csv` (`ps028-b3-missingness-v1`) | `complete_case_n`, `applicable_denominator`, `structurally_inapplicable_count`, `missingness_reason_codes`, `worst_case_low`, `worst_case_high`, `sensitivity_status`. |
| **Stream Evidence** | `n12c_stream_evidence_summary.csv` (`ps028-tcp-stream-evidence-v1`) | `total_streams`, `handshake_verified`, `followup_directional_rst_or_fin`, `followup_unresolved_at_boundary`. |

---

## 2. Sanitization & Privacy Publication Rules

### Safe for Sanitized Public Dashboard Export
- Aggregate scenario/browser/overall statistics, ECDF coordinates (`x_ms`, `ecdf_y`), quantile summaries, `cad_applicability`, `observation_window_sensitivity`, `missingness_sensitivity`, and anonymized/sanitized comparative trial summaries.
- All numerical missing/suppressed/unbounded values must serialize as JSON `null` (never `"NaN"`, `"Infinity"`, or explanatory strings in numeric fields).

### Strictly Excluded from Public / Frontend Exports
- Original private partner `trial_id`s, raw partner PCAPs (`capture.pcap`), original per-trial SHA-256 digests, private network addresses/endpoints, operator/institution identities, private filesystem paths (`/home/...`), and raw operational logs (`tcpdump.log`, `browser.log`, `netlog.json`).

---

## 3. Outstanding N2 Engineering Task
- **Stale downloadable exporter remediation**: [`setup/webtester/src/pages/procedure.astro`](../../setup/webtester/src/pages/procedure.astro) links to static `/downloads/export_campaign_evidence.py` inside `setup/webtester/public/downloads/`. Synchronizing/updating this static downloadable resource (while preserving existing frontend design and *"How to run your own tests?"*) is logged as an outstanding **N2** task.
