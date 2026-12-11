/**
 * RACOG v0.3 TypeScript Data Contracts & Fail-Closed Schema Validators.
 *
 * Defines versioned public release schemas for:
 *   - RACOG Public Summary (ps028-racog-public-summary-v1)
 *   - Confirmatory Validation Trials (ps028-racog-validation-trials-v1)
 *   - Calibration Trials (ps028-racog-calibration-trials-v1)
 *   - E6 Policy Sensitivity Matrix Rows (ps028-racog-e6-sensitivity-v1)
 *   - Retrospective Browser Dataset (ps028-racog-retrospective-browser-v1)
 *
 * Preserves signed numerical precision and explicit null values (never coerced to 0).
 */

export const RACOG_PUBLIC_SUMMARY_SCHEMA = 'ps028-racog-public-summary-v1';
export const RACOG_VALIDATION_TRIALS_SCHEMA = 'ps028-racog-validation-trials-v1';
export const RACOG_CALIBRATION_TRIALS_SCHEMA = 'ps028-racog-calibration-trials-v1';
export const RACOG_E6_SENSITIVITY_SCHEMA = 'ps028-racog-e6-sensitivity-v1';
export const RACOG_RETROSPECTIVE_BROWSER_SCHEMA = 'ps028-racog-retrospective-browser-v1';

export const TRUSTED_RACOG_MANIFEST_SHA256 =
  '792c100581c0080c92e0f448570d6a0e11591581d215a2f96c16563302b359db';

export type RacogExperimentId = 'E1' | 'E2' | 'E3' | 'E4' | 'E5' | 'E6' | 'E7' | 'E8';

export type RacogPolicyId =
  | 'D04-TCP-RD50-CAD250-FT'
  | 'D04-TCP-RD50-CAD250-FR-D10'
  | 'D04-TCP-RD50-CAD250-FR-D100';

export interface MandatoryAcceptanceCriterion {
  criterion_id: string;
  passed: boolean;
  status: 'PASS' | 'FAIL' | string;
  details: string;
}

export interface RacogCalibrationSummaryRow {
  condition_id: string;
  family: 'IPv4' | 'IPv6' | string;
  n_planned: number;
  n_executed: number;
  n_valid: number;
  n_expected_failure: number;
  n_unexpected_failure: number;
  n_missing: number;
  median_ms: number | null;
  iqr_ms: number | null;
  failure_duration_median_ms: number | null;
  failure_duration_iqr_ms: number | null;
  status: string;
}

export interface RacogCellAccountingRow {
  cell_key: string;
  n_planned: number;
  n_executed: number;
  n_valid_ok: number;
  n_non_ok: number;
  n_missing: number;
  count_matches_planned: boolean;
}

export interface RacogDeviationRecoveryRow {
  experiment_id: RacogExperimentId | string;
  truth_layer: 'configured' | 'realized' | string;
  component: 'delta_i' | 'delta_f' | string;
  n: number;
  bias_ms: number;
  bias_ci_low_ms: number;
  bias_ci_high_ms: number;
  mae_ms: number;
  rmse_ms: number;
  alpha_ms: number;
  alpha_ci_low_ms: number;
  alpha_ci_high_ms: number;
  beta: number;
  beta_ci_low: number;
  beta_ci_high: number;
  sign_accuracy: number;
  sign_accuracy_ge50: number;
  equivalence_margin_ms: number;
  bias_equivalence_pass: boolean;
  mae_pass: boolean;
  rmse_pass: boolean;
  slope_pass: boolean;
  intercept_pass: boolean;
  sign_accuracy_pass: boolean;
  overall_recovery_pass: boolean;
}

export interface RacogComponentLeakageRow {
  experiment_id: RacogExperimentId | string;
  injected_component: string;
  observed_component: string;
  n: number;
  n_expected: number;
  n_missing_or_nonfinite: number;
  baseline_offset_ms: number;
  raw_mean_leakage_ms: number;
  mean_leakage_ms: number;
  residual_mae_ms: number;
  max_abs_leakage_ms: number;
  leakage_slope: number;
  mean_within_margin: boolean;
  slope_within_margin: boolean;
  mae_within_margin: boolean;
  within_margin: boolean;
  status: string;
}

export interface RacogE1MatchingRow {
  scenario_id: string;
  n: number;
  mean_gp_ms: number;
  ci_low_ms: number | null;
  ci_high_ms: number | null;
  mean_delta_i_ms: number;
  mean_delta_f_ms: number;
  mean_delta_s_ms: number;
  mean_delta_t_ms: number;
  mean_cw_minus_q_ms: number;
  within_margin: boolean;
}

export interface RacogE5CellRow {
  dns_rule: string;
  variant_id: string;
  https_delay_ms: number | null;
  category: 'ORDINARY' | 'DROP_CONTROL' | 'SVCB_CONTROL' | string;
  n: number;
  ok_count: number;
  dns_timeout_count: number;
  eligible_count: number;
  mean_gp_ms: number | null;
  ci_low_ms: number | null;
  ci_high_ms: number | null;
  mean_cw_minus_q_ms: number | null;
  drop_verified_count: number;
  svcb_matched_count: number;
}

export interface RacogE6MatrixCell {
  variant_id: string;
  reference_policy_id: RacogPolicyId | string;
  is_matching_diagonal: boolean;
  n: number;
  mean_gp_ms: number;
  ci_low_ms: number | null;
  ci_high_ms: number | null;
  mean_delta_f_ms: number;
  within_margin: boolean;
}

export interface RacogE7ConditionRow {
  delay_ms: number;
  condition_label: string;
  n: number;
  mean_cw_minus_q_ms: number;
  cw_minus_q_ci_low_ms: number | null;
  cw_minus_q_ci_high_ms: number | null;
  increase_vs_baseline_ms: number;
  mean_gp_ms: number;
  gp_ci_low_ms: number | null;
  gp_ci_high_ms: number | null;
  mean_delta_i_ms: number;
  mean_delta_t_ms: number;
  mean_a_rtt_ms: number;
  mean_aaaa_rtt_ms: number;
  mean_https_rtt_ms: number;
  within_margin: boolean;
}

export interface RacogE8BoundaryGroup {
  nominal_aaaa_delay_ms: number;
  condition_label: string;
  n: number;
  first_syn_ipv6_count: number;
  first_syn_ipv4_count: number;
  boundary_excluded_count: number;
  outside_boundary_count: number;
  outside_boundary_ipv6_count: number;
  outside_boundary_ipv4_count: number;
  missing_b6_minus_a0_count: number;
  b6_minus_a0_min_ms: number | null;
  b6_minus_a0_max_ms: number | null;
  mean_gp_ms: number | null;
  ci_low_ms: number | null;
  ci_high_ms: number | null;
}

export interface RacogPublicSummary {
  schema_version: typeof RACOG_PUBLIC_SUMMARY_SCHEMA;
  racog_version: string;
  pinned_draft: string;
  populations: {
    total_mandatory_acquisitions: number;
    pilot_observations: number;
    calibration_observations: number;
    confirmatory_observations: number;
    confirmatory_cells: number;
    controlled_experiments: number;
    exploratory_e9_status: string;
  };
  contract: {
    frozen_m_eq_ms: number;
    u_c_ms: number;
    frozen_contract_sha256: string;
    bootstrap_iters: number;
    per_analysis_bootstrap_cap: number;
    seed: number;
  };
  evaluations: {
    original_frozen: {
      verdict: string;
      passed_count: number;
      total_count: number;
      source_commit: string;
      source_tree: string;
      mandatory_acceptance_matrix: MandatoryAcceptanceCriterion[];
    };
    corrected_reanalysis: {
      verdict: string;
      evidence_class: string;
      is_synthetic_software_verification: boolean;
      passed_count: number;
      total_count: number;
      source_commit: string;
      source_tree: string;
      mandatory_acceptance_matrix: MandatoryAcceptanceCriterion[];
    };
    remediation_notes: Array<{
      id: string;
      area: string;
      summary: string;
    }>;
  };
  calibration_summary: RacogCalibrationSummaryRow[];
  cell_accounting: RacogCellAccountingRow[];
  deviation_recovery: RacogDeviationRecoveryRow[];
  component_leakage: RacogComponentLeakageRow[];
  experiments: {
    e1_matching: RacogE1MatchingRow[];
    e5_service_record: {
      cells: RacogE5CellRow[];
      waitall_minus_base_100ms_ms: number;
    };
    e6_policy_sensitivity: RacogE6MatrixCell[];
    e7_common_mode: RacogE7ConditionRow[];
    e8_boundary: RacogE8BoundaryGroup[];
  };
  has_retrospective_browser_data: boolean;
  provenance: {
    accepted_commit: string;
    accepted_tree: string;
    original_commit: string;
    original_tree: string;
    archive_sha256: string;
    frozen_contract_sha256: string;
    inventory_sha256: string;
    original_manifests_sha256: Record<string, string>;
    original_pool_sha256sums_sha256: Record<string, string>;
    original_acceptance_json_sha256: string;
    original_sha256sums_sha256: string;
    authoritative_reanalysis_sha256s: Record<string, string>;
    repeatability: {
      verified: boolean;
      csv_files_byte_identical: number;
      total_csv_files: number;
    };
    runtime_environment: {
      python_version: string;
      tshark_version: string;
      tshark_sha256: string;
      packages: Record<string, { version: string; module_sha256: string }>;
    };
    disclosures: string[];
  };
}

export interface RacogValidationTrial {
  public_trial_id: string;
  experiment_id: RacogExperimentId | string;
  variant_id: string;
  condition_id: string;
  condition_label: string;
  status: string;
  rvc_status: string;
  racog_p_eligibility: string;
  racog_o_eligibility: string;
  decomposition_arithmetic_eligible: boolean | null;
  gp_ms: number | null;
  go_ms: number | null;
  k_pi_ms: number | null;
  delta_i_ms: number | null;
  delta_f_ms: number | null;
  delta_s_ms: number | null;
  delta_t_ms: number | null;
  cw_minus_q_ms: number | null;
  first_syn_family: 'IPv4' | 'IPv6' | string | null;
  b6_minus_a0_ms: number | null;
  c_pi_ci_low_ms: number | null;
  c_pi_ci_high_ms: number | null;
  configured_x: number | null;
  realized_x: number | null;
  recovered_x_hat: number | null;
  target_component: string | null;
  responder_https_matched: boolean | null;
  responder_svcb_matched: boolean | null;
  responder_drop_verified: boolean | null;
  wire_has_https: boolean | null;
  wire_has_https_query: boolean | null;
  wire_has_https_any_response: boolean | null;
  wire_has_svcb_matched: boolean | null;
  matched_a_rtt_ms: number | null;
  matched_aaaa_rtt_ms: number | null;
  matched_https_rtt_ms: number | null;
  dns_service_state: string | null;
}

export interface RacogValidationTrialsDataset {
  schema_version: typeof RACOG_VALIDATION_TRIALS_SCHEMA;
  evidence_class: string;
  total_trials: number;
  trials: RacogValidationTrial[];
}

export interface RacogE6SensitivityRow {
  trial_id: string;
  variant_id: string;
  reference_policy_id: RacogPolicyId | string;
  eligibility: string;
  gp_ms: number | null;
  delta_f_ms: number | null;
  note: string;
}

export interface RacogE6SensitivityDataset {
  schema_version: typeof RACOG_E6_SENSITIVITY_SCHEMA;
  total_rows: number;
  rows: RacogE6SensitivityRow[];
}

export interface RacogRetrospectiveTimelineEvent {
  t_ms: number;
  event_type: string;
  family: 'IPv4' | 'IPv6' | null;
  details: Record<string, unknown>;
}

export interface RacogRetrospectiveTrial {
  public_retro_id: string;
  campaign_id: 'october' | 'december' | string;
  scenario_id: string;
  browser: 'google-chrome' | 'firefox' | string;
  repetition: number;
  validity_category: string;
  policy_id: string;
  racog_p_eligibility: string;
  racog_p_reason: string;
  racog_o_eligibility: string;
  supported_component_interpretation_eligible: boolean | null;
  fallback_interpretation_eligible: boolean | null;
  gp_ms: number | null;
  go_ms: number | null;
  k_pi_ms: number | null;
  delta_i_ms: number | null;
  delta_f_ms: number | null;
  delta_s_ms: number | null;
  delta_t_ms: number | null;
  actual_first_family: string | null;
  actual_primary_family: string | null;
  reference_first_family: string | null;
  reference_primary_family: string | null;
  oracle_family: string | null;
  t_connect_ms: number | null;
  t_setup_total_ms: number | null;
  cad_ms: number | null;
  timeline: {
    time_origin: string;
    q_ms: number | null;
    qh_ms: number | null;
    a4_ms: number | null;
    a6_ms: number | null;
    bh_ms: number | null;
    s0_ms: number | null;
    sw_ms: number | null;
    cw_ms: number | null;
    l0_ms: number | null;
    lp_ms: number | null;
    c_pi_ms: number | null;
    c_o_ms: number | null;
    reference_events: RacogRetrospectiveTimelineEvent[];
  };
}

export interface RacogRetrospectiveBrowserDataset {
  schema_version: typeof RACOG_RETROSPECTIVE_BROWSER_SCHEMA;
  source_commit: string;
  disclaimer: string;
  total_attempts: number;
  population_statistics: Array<{
    population_scope: string;
    campaign_id: string;
    group_type: string;
    scenario_id: string;
    browser: string;
    n_original: number;
    n_eligible: number;
    n_ineligible: number;
    mean_gp_ms: number | null;
    median_gp_ms: number | null;
    iqr_gp_ms: number | null;
    mean_go_ms: number | null;
    mean_k_pi_ms: number | null;
    mean_delta_i_ms: number | null;
    mean_delta_f_ms: number | null;
    mean_delta_s_ms: number | null;
    mean_delta_t_ms: number | null;
    ci_mean_gp_low_ms: number | null;
    ci_mean_gp_high_ms: number | null;
  }>;
  browser_comparisons: Array<{
    population_scope: string;
    campaign_id: string;
    scenario_id: string;
    contrast: string;
    metric: string;
    n_a: number;
    n_b: number;
    mean_a: number | null;
    mean_b: number | null;
    mean_diff_b_minus_a: number | null;
    ci_mean_diff_low: number | null;
    ci_mean_diff_high: number | null;
    cliffs_delta: number | null;
    p_value: number | null;
    q_value_bh: number | null;
  }>;
  trials: RacogRetrospectiveTrial[];
}

export function assertFiniteOrNullRacogMetrics(record: Record<string, unknown>): void {
  const numericFields = [
    'gp_ms',
    'go_ms',
    'k_pi_ms',
    'delta_i_ms',
    'delta_f_ms',
    'delta_s_ms',
    'delta_t_ms',
    'cw_minus_q_ms',
    'b6_minus_a0_ms',
    'c_pi_ci_low_ms',
    'c_pi_ci_high_ms',
    'configured_x',
    'realized_x',
    'recovered_x_hat',
    'matched_a_rtt_ms',
    'matched_aaaa_rtt_ms',
    'matched_https_rtt_ms',
  ];
  for (const field of numericFields) {
    if (!(field in record)) continue;
    const val = record[field];
    if (val === null || val === undefined) continue;
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      throw new Error(`Invalid RACOG metric value for ${field}: expected finite number or null, got ${String(val)}`);
    }
  }
}

export function assertRacogSummarySchema(data: unknown): asserts data is RacogPublicSummary {
  if (!data || typeof data !== 'object') {
    throw new Error('RACOG summary payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== RACOG_PUBLIC_SUMMARY_SCHEMA) {
    throw new Error(`Unsupported RACOG summary schema_version: ${String(rec.schema_version)}`);
  }
  const pop = rec.populations as Record<string, unknown> | undefined;
  if (
    !pop ||
    pop.total_mandatory_acquisitions !== 2350 ||
    pop.pilot_observations !== 270 ||
    pop.calibration_observations !== 1120 ||
    pop.confirmatory_observations !== 960 ||
    pop.confirmatory_cells !== 38
  ) {
    throw new Error('RACOG summary population counts failed mandatory invariant check');
  }
  if (!Array.isArray(rec.cell_accounting) || rec.cell_accounting.length !== 38) {
    throw new Error('RACOG summary must contain exactly 38 cell accounting rows');
  }
}

export function assertRacogValidationTrialsSchema(data: unknown): asserts data is RacogValidationTrialsDataset {
  if (!data || typeof data !== 'object') {
    throw new Error('RACOG validation trials payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== RACOG_VALIDATION_TRIALS_SCHEMA) {
    throw new Error(`Unsupported RACOG validation trials schema_version: ${String(rec.schema_version)}`);
  }
  if (!Array.isArray(rec.trials) || rec.trials.length !== 960) {
    throw new Error(`RACOG validation trials must contain 960 records, got ${Array.isArray(rec.trials) ? rec.trials.length : 'non-array'}`);
  }
  const seen = new Set<string>();
  for (const t of rec.trials as Array<Record<string, unknown>>) {
    const id = t.public_trial_id;
    if (typeof id !== 'string' || !id) {
      throw new Error('RACOG validation trial missing public_trial_id');
    }
    if (seen.has(id)) {
      throw new Error(`Duplicate public_trial_id in RACOG validation trials: ${id}`);
    }
    seen.add(id);
    const variant = String(t.variant_id || '');
    if (/chrome|firefox/i.test(variant)) {
      throw new Error(`Browser label ${variant} must never appear on controlled RVC trial ${id}`);
    }
    assertFiniteOrNullRacogMetrics(t);
  }
}

export function assertRacogE6SensitivitySchema(data: unknown): asserts data is RacogE6SensitivityDataset {
  if (!data || typeof data !== 'object') {
    throw new Error('RACOG E6 sensitivity payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== RACOG_E6_SENSITIVITY_SCHEMA) {
    throw new Error(`Unsupported RACOG E6 sensitivity schema_version: ${String(rec.schema_version)}`);
  }
  if (!Array.isArray(rec.rows) || rec.rows.length !== 270) {
    throw new Error(`RACOG E6 sensitivity must contain 270 rows, got ${Array.isArray(rec.rows) ? rec.rows.length : 'non-array'}`);
  }
  for (const r of rec.rows as Array<Record<string, unknown>>) {
    assertFiniteOrNullRacogMetrics(r);
  }
}

export function assertRacogRetrospectiveSchema(data: unknown): asserts data is RacogRetrospectiveBrowserDataset {
  if (!data || typeof data !== 'object') {
    throw new Error('RACOG retrospective payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== RACOG_RETROSPECTIVE_BROWSER_SCHEMA) {
    throw new Error(`Unsupported RACOG retrospective schema_version: ${String(rec.schema_version)}`);
  }
  if (!Array.isArray(rec.trials) || rec.trials.length !== 562) {
    throw new Error(`RACOG retrospective dataset must contain 562 attempt rows, got ${Array.isArray(rec.trials) ? rec.trials.length : 'non-array'}`);
  }
}
