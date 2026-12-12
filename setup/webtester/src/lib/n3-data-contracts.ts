export interface N3TimingSummary {
  n: number;
  median: number;
  iqr: number;
  q10: number;
  q90: number;
  min: number;
  max: number;
}

export interface N3RouterCounters {
  trials_with_counters: number;
  syn_total_sum: number;
  syn_dropped_sum: number;
  syn_not_dropped_sum: number;
  empirical_packet_drop_prop: number | null;
  conserved_all_trials: boolean;
}

export interface N3TrialSeries {
  t_connect_ms: number[];
  t_setup_total_ms: number[];
  cad_ms: number[];
  dns_to_payload_ms: number[];
  dns_a_ms: number[];
  dns_aaaa_ms: number[];
  a_to_aaaa_gap_ms: number[];
  retrans_v6: number[];
}

export interface N3TimelineEvent {
  t_ms: number;
  event_type: string;
  family: string;
  detail: string;
}

export interface N3RepresentativeTimeline {
  selection_basis: string;
  classification: string;
  winning_family: string;
  cad_ms: number | null;
  t_connect_ms: number | null;
  t_setup_total_ms: number | null;
  dns_to_payload_ms: number | null;
  retrans_v6: number;
  events: N3TimelineEvent[];
}

export interface N3Cell {
  campaign: 'N3.3' | 'N3.4' | 'N3.5';
  browser: 'google-chrome' | 'firefox';
  ipv6_rtt_ms: number;
  dns_aaaa_delay_ms: number;
  ipv6_syn_loss_pct: number;
  planned: number;
  attempted: number;
  resolved: number;
  eligible: number;
  direct_ipv6: number;
  direct_ipv4: number;
  qualified_fallback: number;
  other_valid: number;
  ipv4_count: number;
  ipv4_prob: number | null;
  ipv4_wilson_95ci: [number | null, number | null];
  ipv4_sensitivity_bounds: [number, number];
  fallback_prob: number | null;
  fallback_wilson_95ci: [number | null, number | null];
  fallback_sensitivity_bounds: [number, number];
  cad_ms: N3TimingSummary | null;
  t_connect_ms: N3TimingSummary | null;
  t_setup_total_ms: N3TimingSummary | null;
  dns_to_payload_ms: N3TimingSummary | null;
  dns_a_ms?: N3TimingSummary | null;
  dns_aaaa_ms?: N3TimingSummary | null;
  a_to_aaaa_gap_ms?: N3TimingSummary | null;
  retrans_v6?: N3TimingSummary | null;
  router_counters?: N3RouterCounters;
  trial_series?: N3TrialSeries;
  representative_timelines?: N3RepresentativeTimeline[];
}

export interface N3DnsContrast {
  browser: 'google-chrome' | 'firefox';
  ipv6_rtt_ms: number;
  dns_aaaa_delay_ms: number;
  diff_prob: number;
  paired_block_bootstrap_95ci: [number, number];
  bootstrap_degenerate: boolean;
  supplementary_newcombe_95ci: [number, number];
  uncertainty_note: string;
}

export interface N3ModeRfcAssessment {
  standard: string;
  aspect: string;
  chrome_observation: string;
  firefox_observation: string;
  status: string;
  note: string;
}

export interface N3RfcStandardsAssessment {
  schema_version: string;
  normative_keywords_standard: string;
  ietf_draft_status_policy: string;
  standards_catalog: Array<{
    id: string;
    title: string;
    status: string;
    key_requirements: string[];
  }>;
  mode_assessments: {
    RTT_CROSSOVER: N3ModeRfcAssessment[];
    DNS_RTT_INTERACTION: N3ModeRfcAssessment[];
    SYN_LOSS_CHARACTERIZATION: N3ModeRfcAssessment[];
  };
}

export interface N3SynthesisCoverageItem {
  axis_pair: string;
  campaign: string;
  state: 'MEASURED' | 'INTERPOLATED' | 'UNMEASURED' | 'UNAVAILABLE';
  cells: number;
  slots: number;
}

export interface N3SynthesisSection {
  schema_version: string;
  campaigns_kept_separate: boolean;
  n33_crossover_difference_firefox_minus_chrome_ms: {
    point_estimate_ms: number;
    paired_block_bootstrap_95ci_ms: [number, number];
    valid_draws: number;
  };
  n34_within_browser_dns_contrasts: Record<
    string,
    { diff_prob: number; block_bootstrap_95ci: [number, number] }
  >;
  multidimensional_phase_boundaries: Record<string, string>;
  parameter_space_coverage: N3SynthesisCoverageItem[];
}

export interface N3ObservatoryBundle {
  schema_version: string;
  dataset_id: string;
  campaigns_kept_separate: boolean;
  summary: {
    total_planned_slots: number;
    total_eligible_slots: number;
    total_physical_attempts: number;
    total_measured_cells: number;
    campaigns: Record<
      'N3.3' | 'N3.4' | 'N3.5',
      {
        planned: number;
        eligible: number;
        attempts: number;
        retried_slots: number;
        recovered_retries?: number;
        retry_note?: string;
        cells: number;
        blocks: number;
      }
    >;
  };
  provenance_and_observability: {
    browser_cohort: Array<{ browser: string; runtime_identity_status: string; version: string }>;
    capture_observability: {
      pcap_valid_rate: string;
      recorder_termination_confirmed_rate: string;
      capture_loss_false_rate: string;
      unavailable_drop_stats_disclosure: string;
    };
    limitations: string[];
  };
  n33_crossover: {
    browsers: Record<
      'google-chrome' | 'firefox',
      {
        observed_discrete_bracket_ms: [number, number];
        linear_interp_crossover_ms: number;
        block_bootstrap_95ci_ms: [number, number];
      }
    >;
    paired_block_difference_firefox_minus_chrome: {
      point_estimate_ms: number;
      paired_block_bootstrap_95ci_ms: [number, number];
      valid_draws: number;
    };
    cells: N3Cell[];
  };
  n34_dns_rtt: {
    rtts_ms: number[];
    aaaa_delays_ms: number[];
    within_browser_contrasts: N3DnsContrast[];
    cells: N3Cell[];
  };
  n35_syn_loss: {
    rtts_ms: number[];
    syn_losses_pct: number[];
    attribution_disclosure: string;
    cells: N3Cell[];
  };
  n36_synthesis?: N3SynthesisSection;
  rfc_standards_assessment?: N3RfcStandardsAssessment;
  multidimensional_phase_states: {
    measured_slices: string[];
    unmeasured_state_label: string;
    interpolated_state_label: string;
    modelled_state_label: string;
  };
}

export interface N3Manifest {
  schema_version: string;
  dataset_id: string;
  file_count: number;
  files: Record<string, string>;
}
