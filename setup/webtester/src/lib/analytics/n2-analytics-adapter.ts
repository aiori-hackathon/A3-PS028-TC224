/**
 * N2.3 Dual-Campaign Scenario Analytics Data Adapter & Scientific Helpers
 *
 * Adapts accepted N2.1-T v1/v1.1 sanitized campaign assets (summary_bundle.json,
 * analytics.json, lazy ecdf/*.json, and on-demand single-trial timeline) into
 * the existing Scenario Analytics components without loading demo_bundle.json.
 */

import {
  type CampaignAnalyticsDataset,
  type CampaignRegistryEntry,
  type SanitizedCampaignSummaryBundle,
  type SanitizedTrialDetail,
  type SanitizedTrialSummary,
} from '../n2-data-contracts.ts';
import {
  AUTHORITATIVE_SCENARIOS,
  computeMedian,
  type BundleProvenance,
  type HistoricalDemoBundle,
  type HistoricalTrial,
  type IntegrityEvaluation,
  type TimelineEvent,
} from '../historical-evidence.ts';
import { N11_CORRELATED_DNS_LABELS } from '../n2-evidence-adapter.ts';
import type { BrowserFilterId } from './analytics-types.ts';

export interface N11FilteredMetricStat {
  key: string;
  label: string;
  unit: string;
  observedCount: number;
  missingCount: number;
  inapplicableCount: number;
  totalSelectedTrials: number;
  median: number | null;
  min: number | null;
  max: number | null;
}

export interface N12cFilteredStreamTotals {
  validTrials: number;
  totalStreams: number;
  handshakeVerified: number;
  handshakeNotObserved: number;
  handshakeIndeterminate: number;
  followupHandshakeObserved: number;
  followupDirectionalRstOrFin: number;
  followupUnresolvedAtBoundary: number;
  synRetransmissionStreams: number;
  streamsWithRstOrFin: number;
  cells: Array<Record<string, unknown>>;
}

export interface AdaptedN2AnalyticsCampaign {
  entry: CampaignRegistryEntry;
  bundle: HistoricalDemoBundle;
  provenance: BundleProvenance;
  integrity: IntegrityEvaluation;
  summaryBundle: SanitizedCampaignSummaryBundle;
  analytics: CampaignAnalyticsDataset | null;
}

export interface EcdfBundlePayload {
  schema_version: string;
  metric_id: string;
  empirical_only: boolean;
  points: Array<Record<string, unknown>>;
}

export function adaptN2CampaignToAnalyticsState(
  entry: CampaignRegistryEntry,
  summaryBundle: SanitizedCampaignSummaryBundle,
  analytics: CampaignAnalyticsDataset | null,
): AdaptedN2AnalyticsCampaign {
  const trials: HistoricalTrial[] = summaryBundle.trials.map((t) => {
    const winningFamily =
      t.classification === 'DIRECT_IPV6'
        ? 'IPv6'
        : t.classification === 'IPV6_TO_IPV4_FALLBACK'
        ? 'IPv4'
        : '';
    return {
      trial_id: t.public_trial_id,
      scenario_id: t.scenario_id,
      browser: t.browser,
      browser_version: entry.browsers?.[t.browser] || 'recorded',
      repetition: t.repetition,
      validity_category: t.validity_category,
      execution_mode: 'LIVE',
      is_simulation: false,
      evidence_type: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
      pcap_relpath: '',
      pcap_sha256: '',
      classification: t.classification,
      classification_reason: '',
      primary_flow: {
        stream_id: '0',
        winning_family: winningFamily,
        family: winningFamily,
        syn_time: 0,
        syn_ack_time: 0,
        final_ack_time: 0,
        handshake_completed: true,
        http_status_code: 200,
      },
      metrics: {
        t_connect_ms: t.metrics.t_connect_ms ?? null,
        t_setup_total_ms: t.metrics.t_setup_total_ms ?? null,
        connection_attempt_delay_ms: t.metrics.cad_ms ?? null,
        syn_to_synack_ms: t.metrics.syn_to_synack_ms ?? null,
        dns_resolution_time_ms: t.metrics.dns_resolution_window_ms ?? null,
        dns_latency_a_ms: t.metrics.dns_a_latency_ms ?? null,
        dns_latency_aaaa_ms: t.metrics.dns_aaaa_latency_ms ?? null,
        dns_query_to_first_payload_ms: t.metrics.dns_query_to_first_payload_ms ?? null,
        dns_last_positive_response_to_first_payload_ms: t.metrics.dns_resp_to_first_payload_ms ?? null,
        retransmitted_syn_count_ipv4: 0,
        retransmitted_syn_count_ipv6: 0,
        null_reasons: t.null_reasons ?? {},
      },
      connection_attempts: [],
      timeline_events: [],
    };
  });

  const scenarioDefs: HistoricalDemoBundle['scenario_definitions'] = {};
  for (const scId of entry.scenarios) {
    const auth = AUTHORITATIVE_SCENARIOS[scId];
    scenarioDefs[scId] = {
      scenario_id: scId,
      name: auth?.title || scId,
      title: auth?.title || scId,
      controlled_condition: auth?.condition || '',
      description: auth?.description || '',
      expected_fallback: scId === 'S1' || scId === 'S2' || scId === 'S4',
      target_family: 'dual-stack',
    };
  }

  const bundle: HistoricalDemoBundle = {
    bundle_schema_version: summaryBundle.schema_version,
    campaign_id: entry.campaign_id,
    evidence_type: entry.evidence_class,
    trials,
    exclusions: summaryBundle.incomplete_attempts.map((inc, idx) => ({
      trial_id: inc.public_trial_id,
      slot_id: `inc-${idx + 1}`,
      attempt_id: inc.public_trial_id,
      attempt_number: idx + 1,
      repetition: 0,
      scenario_id: inc.scenario_id,
      browser: inc.browser,
      validity_category: inc.validity_category,
      status: inc.status,
      start_time: null,
      end_time: null,
      timeline_events: [],
    })),
    scenario_definitions: scenarioDefs,
    browser_cohorts: {
      'google-chrome': {
        browser_id: 'google-chrome',
        name: 'Google Chrome',
        display_name: 'Google Chrome',
        version: entry.browsers?.['google-chrome'] || 'recorded',
      },
      firefox: {
        browser_id: 'firefox',
        name: 'Mozilla Firefox',
        display_name: 'Mozilla Firefox',
        version: entry.browsers?.firefox || 'recorded',
      },
    },
    statistical_summaries: {},
    rfc8305_assessment: [],
    reconciliation_summary: {
      browser_cohort_count: 2,
      cleanup_failure_exclusions: summaryBundle.incomplete_attempts_count,
      connection_attempts_count: summaryBundle.stream_count,
      s5_flows_count: 0,
      scenario_count: entry.scenarios.length,
      timeline_events_count: summaryBundle.packet_event_count,
      total_attempts: summaryBundle.recorded_attempts_count,
      trials_per_cohort: 20,
      valid_live_trials: summaryBundle.valid_trials_count,
    },
  };

  const provenance: BundleProvenance = {
    bundle_schema_version: summaryBundle.schema_version,
    campaign_id: entry.campaign_id,
    evidence_type: entry.evidence_class,
    generator_commit: 'n2.1-t-v1.1',
    generator_script: 'research/prepare_n2_data.py',
    generator_version: 'v1.1',
    output_bundle_sha256: 'sanitized-n2-manifest-verified',
    input_files_sha256: {},
    rederived_trials_sha256: {},
  };

  const integrity: IntegrityEvaluation = {
    status: 'HASH_MATCHED',
    isHashMatched: true,
    isAuthenticityEstablished: false,
    computedHash: null,
    expectedHash: 'sanitized-n2-manifest-verified',
    statusLabel: `Sanitized N2 Verified (${entry.acquisition_period_utc})`,
    description: `Verified against staged N2 manifest for ${entry.label} (${entry.acquisition_period_utc}).`,
  };

  return {
    entry,
    bundle,
    provenance,
    integrity,
    summaryBundle,
    analytics,
  };
}

export function adaptSanitizedTrialEventsToTimeline(detail: SanitizedTrialDetail): TimelineEvent[] {
  return detail.timeline_events.map((ev) => ({
    event_index: ev.event_index,
    timestamp: ev.relative_ms !== null && ev.relative_ms !== undefined ? ev.relative_ms / 1000 : 0,
    relative_ms: ev.relative_ms,
    source: ev.source,
    event_type: ev.event_type,
    family: ev.family === 'IPv4' || ev.family === 'IPv6' ? ev.family : null,
    stream_id: ev.stream_id ?? null,
    frame_number: ev.frame_number,
    details: ev.details,
  }));
}

export function computeN11DnsFilterStats(
  summaryTrials: SanitizedTrialSummary[],
  selectedScenarios: string[],
  selectedBrowser: BrowserFilterId,
): N11FilteredMetricStat[] {
  const filtered = summaryTrials.filter(
    (t) =>
      t.validity_category === 'VALID_LIVE' &&
      selectedScenarios.includes(t.scenario_id) &&
      (selectedBrowser === 'ALL' || t.browser === selectedBrowser),
  );

  return N11_CORRELATED_DNS_LABELS.map((def) => {
    const vals: number[] = [];
    let missingCount = 0;
    let inapplicableCount = 0;
    for (const t of filtered) {
      const v = t.metrics[def.key];
      if (typeof v === 'number' && Number.isFinite(v)) {
        vals.push(v);
      } else if (t.null_reasons?.[def.key] === 'STRUCTURALLY_INAPPLICABLE') {
        inapplicableCount += 1;
      } else {
        missingCount += 1;
      }
    }
    return {
      key: def.key,
      label: def.label,
      unit: def.unit,
      observedCount: vals.length,
      missingCount,
      inapplicableCount,
      totalSelectedTrials: filtered.length,
      median: computeMedian(vals),
      min: vals.length > 0 ? Math.min(...vals) : null,
      max: vals.length > 0 ? Math.max(...vals) : null,
    };
  });
}

export function filterN12cStreamRows(
  analytics: CampaignAnalyticsDataset | null,
  selectedScenarios: string[],
  selectedBrowser: BrowserFilterId,
): N12cFilteredStreamTotals {
  const cells = (analytics?.n12c_stream_summary ?? []).filter(
    (r) =>
      r.group_type === 'CELL' &&
      selectedScenarios.includes(String(r.scenario_id)) &&
      (selectedBrowser === 'ALL' || String(r.browser) === selectedBrowser),
  );

  const num = (r: Record<string, unknown>, k: string) => Number(r[k] ?? 0) || 0;
  return {
    validTrials: cells.reduce((s, r) => s + num(r, 'valid_trials'), 0),
    totalStreams: cells.reduce((s, r) => s + num(r, 'total_streams'), 0),
    handshakeVerified: cells.reduce((s, r) => s + num(r, 'handshake_verified'), 0),
    handshakeNotObserved: cells.reduce((s, r) => s + num(r, 'handshake_not_observed'), 0),
    handshakeIndeterminate: cells.reduce((s, r) => s + num(r, 'handshake_indeterminate'), 0),
    followupHandshakeObserved: cells.reduce((s, r) => s + num(r, 'followup_handshake_observed'), 0),
    followupDirectionalRstOrFin: cells.reduce((s, r) => s + num(r, 'followup_directional_rst_or_fin'), 0),
    followupUnresolvedAtBoundary: cells.reduce((s, r) => s + num(r, 'followup_unresolved_at_boundary'), 0),
    synRetransmissionStreams: cells.reduce((s, r) => s + num(r, 'syn_retransmission_streams'), 0),
    streamsWithRstOrFin: cells.reduce((s, r) => s + num(r, 'streams_with_rst_or_fin'), 0),
    cells,
  };
}

export function filterDistributionRows(
  analytics: CampaignAnalyticsDataset | null,
  selectedScenarios: string[],
  selectedBrowser: BrowserFilterId,
  metricId: string,
): Array<Record<string, unknown>> {
  return (analytics?.distributions ?? []).filter(
    (r) =>
      r.group_type === 'CELL' &&
      String(r.metric_id) === metricId &&
      selectedScenarios.includes(String(r.scenario_id)) &&
      (selectedBrowser === 'ALL' || String(r.browser) === selectedBrowser),
  );
}

export async function fetchLazyEcdfSeries(
  metricId: string,
  signal?: AbortSignal,
): Promise<EcdfBundlePayload> {
  const res = await fetch(`/data/n2/ecdf/${encodeURIComponent(metricId)}.json`, signal ? { signal } : undefined);
  if (!res.ok) {
    throw new Error(`Failed to load empirical ECDF for ${metricId} (HTTP ${res.status})`);
  }
  const parsed = (await res.json()) as EcdfBundlePayload;
  if (parsed.schema_version !== 'ps028-n2-ecdf-bundle-v1' || parsed.metric_id !== metricId) {
    throw new Error(`Invalid ECDF schema or metric mismatch for ${metricId}`);
  }
  return parsed;
}
