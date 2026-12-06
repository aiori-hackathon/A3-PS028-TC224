/**
 * N2.1 TypeScript Data Contracts & Non-Visual Loaders
 *
 * Defines versioned schemas and fail-closed validation helpers for:
 *   - Campaign Registry (ps028-n2-campaign-registry-v1)
 *   - Sanitized Campaign Summary & Lazy Trial Detail (ps028-n2-sanitized-trial-bundle-v1)
 *   - Campaign-Specific Analytics (ps028-n2-campaign-analytics-v1)
 *   - Comparative Research Dashboard & Lazy ECDFs (ps028-n2-comparative-research-v1)
 *
 * Preserves existing historical-evidence.ts and analytics-types.ts contracts unchanged.
 */

export type PublicCampaignId = 'october' | 'december';

export interface CampaignRegistryEntry {
  campaign_id: PublicCampaignId | string;
  label: string;
  acquisition_period_utc: string;
  evidence_class: string;
  schema_version: string;
  valid_trial_count: number;
  recorded_attempt_count: number;
  incomplete_attempt_count: number;
  browsers: Record<string, string>;
  scenarios: string[];
  stream_count: number;
  packet_event_count: number;
  bundle_summary_path: string;
  analytics_path: string;
  capabilities: {
    evidence_explorer: boolean;
    scenario_analytics: boolean;
    n11_correlated_dns: boolean;
    n12c_stream_evidence: boolean;
    b3_distributional: boolean;
  };
  provenance_limitations: string[];
}

export const SUPPORTED_TRIAL_BUNDLE_SCHEMAS = new Set<string>([
  'ps028-n2-sanitized-trial-bundle-v1',
  'ps028-n2-sanitized-trial-bundle-v1.1',
  'ps028-n2-sanitized-trial-bundle-v1.2',
]);

export const APPROVED_PUBLIC_RELEASE_SCHEMAS = new Set<string>([
  'ps028-n2-sanitized-trial-bundle-v1.2',
]);

export const TRUSTED_V12_MANIFEST_SHA256 =
  'ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3';

export type TrialBundleSchemaVersion =
  | 'ps028-n2-sanitized-trial-bundle-v1'
  | 'ps028-n2-sanitized-trial-bundle-v1.1'
  | 'ps028-n2-sanitized-trial-bundle-v1.2';

export interface CampaignRegistry {
  schema_version: 'ps028-n2-campaign-registry-v1';
  predecessor_manifest_sha256?: string;
  comparative_research_path: string;
  campaigns: CampaignRegistryEntry[];
}

export interface SanitizedStreamEvidence {
  stream_id: string;
  family: 'IPv4' | 'IPv6' | string;
  role: string;
  is_primary: boolean;
  handshake: 'VERIFIED' | 'NOT_OBSERVED' | 'INDETERMINATE' | string;
  matching_synack_observed: boolean;
  pre_establishment_followup: string;
  observed_syn_retransmission_count: number;
  termination_kinds: string[];
  legacy_classification: string;
  initial_syn_offset_ms: number | null;
  stream_packet_span_ms: number | null;
}

export interface SanitizedTimelineEvent {
  event_index: number;
  relative_ms: number | null;
  source: string;
  event_type: string;
  family: string | null;
  stream_id: string | null;
  frame_number: number | null;
  details: string;
}

export interface SanitizedTrialSummary {
  public_trial_id: string;
  campaign_id: PublicCampaignId | string;
  scenario_id: string;
  browser: string;
  repetition: number;
  validity_category: 'VALID_LIVE' | string;
  classification: string;
  metrics: Record<string, number | null>;
  null_reasons: Record<string, string>;
  stream_count: number;
  event_count: number;
  detail_path: string;
}

export interface SanitizedTrialDetail {
  schema_version: TrialBundleSchemaVersion;
  public_trial_id: string;
  campaign_id: PublicCampaignId | string;
  scenario_id: string;
  browser: string;
  browser_version: string;
  repetition: number;
  validity_category: 'VALID_LIVE' | string;
  classification: string;
  http_status_code: number;
  time_origin?: 'TRIAL_FIRST_EVENT' | 'UNAVAILABLE' | string;
  relative_ms_unit?: 'ms' | string;
  metrics: Record<string, number | null>;
  null_reasons: Record<string, string>;
  observation_window: {
    pcap_span_ms: number | null;
    packet_count: number | null;
    recorder_cutoff_known: boolean;
    limitations: string[];
  };
  streams: SanitizedStreamEvidence[];
  timeline_events: SanitizedTrialDetailEvent[];
}

export type SanitizedTrialDetailEvent = SanitizedTimelineEvent;

export interface SanitizedCampaignSummaryBundle {
  schema_version: TrialBundleSchemaVersion;
  campaign_id: PublicCampaignId | string;
  label: string;
  acquisition_period_utc: string;
  valid_trials_count: number;
  incomplete_attempts_count: number;
  recorded_attempts_count: number;
  stream_count: number;
  packet_event_count: number;
  trials: SanitizedTrialSummary[];
  incomplete_attempts: Array<{
    public_trial_id: string;
    campaign_id: string;
    scenario_id: string;
    browser: string;
    validity_category: string;
    status: string;
    event_count: number;
  }>;
}

export interface CampaignAnalyticsDataset {
  schema_version: 'ps028-n2-campaign-analytics-v1';
  campaign_id: PublicCampaignId | string;
  label: string;
  valid_trials_denominator: number;
  r1_outcomes: Array<Record<string, unknown>>;
  distributions: Array<Record<string, unknown>>;
  cad_applicability: Array<Record<string, unknown>>;
  n11_dns_summary: Array<Record<string, unknown>>;
  n12c_stream_summary: Array<Record<string, unknown>>;
}

export interface ComparativeResearchDataset {
  schema_version: 'ps028-n2-comparative-research-v1';
  campaigns: string[];
  methodology: Record<string, unknown>;
  b1_campaign_comparison: Record<string, unknown>;
  r1_outcomes: Array<Record<string, unknown>>;
  r3_binary: Array<Record<string, unknown>>;
  r3_continuous: Array<Record<string, unknown>>;
  n11_dns_comparison: Array<Record<string, unknown>>;
  n12c_stream_summary: Array<Record<string, unknown>>;
  n12c_observation_windows: Array<Record<string, unknown>>;
  cad_applicability: Array<Record<string, unknown>>;
  tail_uncertainty: Array<Record<string, unknown>>;
  observation_window_sensitivity: Array<Record<string, unknown>>;
  missingness_sensitivity: Array<Record<string, unknown>>;
  ecdf_index: Record<string, string>;
  n13_socket_probe_validation: {
    experiment_id: string;
    pooled_with_browser_campaigns: false;
    initial_syn_probes: number;
    verified_router_drops: number;
    verified_forwarded_syns: number;
    retransmissions: number;
    observed_initial_syn_loss_pct: number;
    clopper_pearson_99_ci_pct: [number, number];
    original_v5_status: string;
    amended_v6_status: string;
    interface_drops: null;
    limitations: string[];
  };
}

export interface EmpiricalCdfPoint {
  campaign_id: PublicCampaignId | string;
  group_type: string;
  scenario_id: string;
  browser: string;
  usable_n: number;
  eligible_count: number;
  x_ms: number;
  ecdf_y: number;
}

export interface EmpiricalCdfDataset {
  schema_version: 'ps028-n2-ecdf-bundle-v1';
  metric_id: string;
  empirical_only: boolean;
  points: EmpiricalCdfPoint[];
}

export function assertComparativeResearchSchema(data: unknown): asserts data is ComparativeResearchDataset {
  if (!data || typeof data !== 'object') {
    throw new Error('Comparative research payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== 'ps028-n2-comparative-research-v1') {
    throw new Error(`Unsupported comparative research schema: ${String(rec.schema_version)}`);
  }
  if (!Array.isArray(rec.campaigns) || !rec.campaigns.includes('october') || !rec.campaigns.includes('december')) {
    throw new Error('Comparative research payload must include both october and december campaigns');
  }
  const n13 = rec.n13_socket_probe_validation as Record<string, unknown> | undefined;
  if (!n13 || n13.pooled_with_browser_campaigns !== false) {
    throw new Error('N1.3 socket probe experiment must remain strictly non-pooled (pooled_with_browser_campaigns === false)');
  }
}

export function assertEcdfSchema(data: unknown): asserts data is EmpiricalCdfDataset {
  if (!data || typeof data !== 'object') {
    throw new Error('ECDF payload must be a JSON object');
  }
  const rec = data as Record<string, unknown>;
  if (rec.schema_version !== 'ps028-n2-ecdf-bundle-v1') {
    throw new Error(`Unsupported ECDF schema: ${String(rec.schema_version)}`);
  }
  if (rec.empirical_only !== true || !Array.isArray(rec.points)) {
    throw new Error('ECDF payload must mark empirical_only === true with a points array');
  }
}

export function resolveCampaignEntry(registry: CampaignRegistry, campaignId: string): CampaignRegistryEntry {
  if (registry.schema_version !== 'ps028-n2-campaign-registry-v1') {
    throw new Error(`Unsupported campaign registry schema: ${String(registry.schema_version)}`);
  }
  const seen = new Set<string>();
  for (const entry of registry.campaigns) {
    if (seen.has(entry.campaign_id)) {
      throw new Error(`Duplicate campaign_id in registry: ${entry.campaign_id}`);
    }
    seen.add(entry.campaign_id);
  }
  const match = registry.campaigns.find((c) => c.campaign_id === campaignId);
  if (!match) {
    // Fail closed: never silently fall back to October when December or another campaign is requested
    throw new Error(`Unknown campaign_id requested: ${campaignId}`);
  }
  return match;
}

export function assertFiniteOrNullMetrics(metrics: Record<string, unknown>): void {
  for (const [key, val] of Object.entries(metrics)) {
    if (val === null) continue;
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      throw new Error(`Invalid metric value for ${key}: expected finite number or null, got ${String(val)}`);
    }
  }
}
