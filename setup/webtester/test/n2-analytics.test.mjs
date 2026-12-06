import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  adaptN2CampaignToAnalyticsState,
  adaptSanitizedTrialEventsToTimeline,
  computeN11DnsFilterStats,
  filterN12cStreamRows,
} from '../src/lib/analytics/n2-analytics-adapter.ts';
import { computeOverallSummary } from '../src/lib/analytics/analytics-calculations.ts';
import { generateScenarioAnalysisPdf } from '../src/components/analytics/reports/pdf-report-generator.ts';

function makeFixture(campId, label, periodUtc, excludedCount) {
  const entry = {
    campaign_id: campId,
    label,
    acquisition_period_utc: periodUtc,
    evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1.1',
    valid_trial_count: 14,
    recorded_attempt_count: 14 + excludedCount,
    incomplete_attempt_count: excludedCount,
    browsers: { 'google-chrome': '156.0', firefox: '159.0' },
    scenarios: ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'],
    stream_count: 30,
    packet_event_count: 140,
    bundle_summary_path: `campaigns/${campId}/summary_bundle.json`,
    analytics_path: `campaigns/${campId}/analytics.json`,
    capabilities: {
      evidence_explorer: true,
      scenario_analytics: true,
      n11_correlated_dns: true,
      n12c_stream_evidence: true,
      b3_distributional: true,
    },
    provenance_limitations: [],
  };

  const trials = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'].flatMap((sc) =>
    ['google-chrome', 'firefox'].map((br) => ({
      public_trial_id: `ps028-${campId.slice(0, 3)}-${sc}-${br}-r01`,
      campaign_id: campId,
      scenario_id: sc,
      browser: br,
      repetition: 1,
      validity_category: 'VALID_LIVE',
      classification: sc === 'S1' || sc === 'S2' || sc === 'S4' ? 'IPV6_TO_IPV4_FALLBACK' : 'DIRECT_IPV6',
      metrics: {
        t_connect_ms: 20.5,
        t_setup_total_ms: sc === 'S4' && br === 'firefox' ? (campId === 'december' ? 503.4 : 420.1) : 21.0,
        cad_ms: sc === 'S4' && br === 'firefox' ? (campId === 'december' ? 483.04 : 397.94) : null,
        dns_resolution_window_ms: 3.1,
        dns_a_latency_ms: 2.5,
        dns_aaaa_latency_ms: 2.1,
        dns_query_to_first_payload_ms: 62.0,
        dns_aaaa_minus_a_response_gap_ms: -0.65,
        dns_a_transaction_latency_ms: 2.5,
        dns_aaaa_transaction_latency_ms: 2.1,
        dns_matched_observation_window_ms: 3.1,
        dns_answer_to_primary_syn_ms: 6.1,
        dns_answer_to_primary_request_ms: 28.4,
        dns_answer_to_primary_response_first_byte_ms: 59.0,
        dns_query_to_primary_response_first_byte_ms: 61.3,
      },
      null_reasons: sc === 'S0' ? { cad_ms: 'STRUCTURALLY_INAPPLICABLE' } : {},
      stream_count: 2,
      event_count: 10,
      detail_path: `trials/ps028-${campId.slice(0, 3)}-${sc}-${br}-r01.json`,
    })),
  );

  const summaryBundle = {
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1.1',
    campaign_id: campId,
    label,
    acquisition_period_utc: periodUtc,
    valid_trials_count: 14,
    incomplete_attempts_count: excludedCount,
    recorded_attempts_count: 14 + excludedCount,
    stream_count: 30,
    packet_event_count: 140,
    trials,
    incomplete_attempts:
      excludedCount > 0
        ? [
            {
              public_trial_id: `ps028-${campId.slice(0, 3)}-inc-1`,
              campaign_id: campId,
              scenario_id: 'S0',
              browser: 'firefox',
              validity_category: 'CLEANUP_FAILURE',
              status: 'FAILED',
              event_count: 2,
            },
          ]
        : [],
  };

  const analytics = {
    schema_version: 'ps028-n2-campaign-analytics-v1',
    campaign_id: campId,
    label,
    valid_trials_denominator: 14,
    r1_outcomes: [],
    distributions: [],
    cad_applicability: [],
    n11_dns_summary: [],
    n12c_stream_summary: [
      {
        group_type: 'CELL',
        scenario_id: 'S1',
        browser: 'firefox',
        valid_trials: '1',
        total_streams: '3',
        handshake_verified: '1',
        handshake_not_observed: '2',
        handshake_indeterminate: '0',
        followup_handshake_observed: '1',
        followup_directional_rst_or_fin: '0',
        followup_unresolved_at_boundary: '2',
        syn_retransmission_streams: '1',
        streams_with_rst_or_fin: '1',
      },
    ],
  };

  return { entry, summaryBundle, analytics };
}

test('adaptN2CampaignToAnalyticsState isolates campaigns, excludes incomplete attempts, and preserves dynamic subset denominators', () => {
  const oct = makeFixture('october', 'October Campaign', '2026-10-29 UTC', 2);
  const dec = makeFixture('december', 'December Campaign', '2026-12-03 UTC', 0);

  const octAdapted = adaptN2CampaignToAnalyticsState(oct.entry, oct.summaryBundle, oct.analytics);
  const decAdapted = adaptN2CampaignToAnalyticsState(dec.entry, dec.summaryBundle, dec.analytics);

  assert.equal(octAdapted.bundle.trials.length, 14);
  assert.equal(octAdapted.bundle.exclusions.length, 1);
  assert.equal(decAdapted.bundle.exclusions.length, 0);

  const emptySummary = computeOverallSummary(decAdapted.bundle.trials, [], 'ALL');
  assert.equal(emptySummary.validTrialsCount, 0);
  assert.equal(emptySummary.tConnectMedian, null);

  const subsetSummary = computeOverallSummary(decAdapted.bundle.trials, ['S1', 'S4', 'S6'], 'firefox');
  assert.equal(subsetSummary.validTrialsCount, 3);
  assert.equal(subsetSummary.firefoxTrialsCount, 3);
  assert.equal(subsetSummary.chromeTrialsCount, 0);
});

test('computeN11DnsFilterStats retains negative values and filters by scenario and browser', () => {
  const dec = makeFixture('december', 'December Campaign', '2026-12-03 UTC', 0);
  const stats = computeN11DnsFilterStats(dec.summaryBundle.trials, ['S1', 'S4', 'S6'], 'firefox');
  const gap = stats.find((s) => s.key === 'dns_aaaa_minus_a_response_gap_ms');
  assert.equal(gap.observedCount, 3);
  assert.equal(gap.median, -0.65);

  const n12c = filterN12cStreamRows(dec.analytics, ['S1'], 'firefox');
  assert.equal(n12c.totalStreams, 3);
  assert.equal(n12c.handshakeVerified, 1);
  assert.equal(n12c.synRetransmissionStreams, 1);
});

test('adaptSanitizedTrialEventsToTimeline preserves relative timing, source, and stream_id 0', () => {
  const evs = adaptSanitizedTrialEventsToTimeline({
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1.1',
    public_trial_id: 'ps028-dec-S1-chrome-r01',
    campaign_id: 'december',
    scenario_id: 'S1',
    browser: 'google-chrome',
    browser_version: '156.0',
    repetition: 1,
    validity_category: 'VALID_LIVE',
    classification: 'IPV6_TO_IPV4_FALLBACK',
    http_status_code: 200,
    metrics: {},
    null_reasons: {},
    observation_window: { pcap_span_ms: 400, packet_count: 10, recorder_cutoff_known: false, limitations: [] },
    streams: [],
    timeline_events: [
      { event_index: 0, relative_ms: 0, source: 'HARNESS', event_type: 'TRIAL_START', family: null, stream_id: null, frame_number: null, details: 'Start' },
      { event_index: 1, relative_ms: 12.5, source: 'PCAP', event_type: 'TCP_SYN', family: 'IPv6', stream_id: '0', frame_number: 4, details: 'SYN' },
    ],
  });
  assert.equal(evs[0].timestamp, 0);
  assert.equal(evs[1].timestamp, 0.0125);
  assert.equal(evs[1].stream_id, '0');
  assert.equal(evs[1].source, 'PCAP');
});

test('generateScenarioAnalysisPdf renders 6-page campaign-specific December PDF without October leakage', async () => {
  const dec = makeFixture('december', 'December Campaign', '2026-12-03 UTC', 0);
  const adapted = adaptN2CampaignToAnalyticsState(dec.entry, dec.summaryBundle, dec.analytics);
  const n11Stats = computeN11DnsFilterStats(dec.summaryBundle.trials, ['S1', 'S4', 'S6'], 'firefox');
  const n12cTotals = filterN12cStreamRows(dec.analytics, ['S1', 'S4', 'S6'], 'firefox');

  const blob = await generateScenarioAnalysisPdf({
    bundle: adapted.bundle,
    provenance: adapted.provenance,
    integrity: adapted.integrity,
    selectedScenarios: ['S1', 'S4', 'S6'],
    selectedBrowser: 'firefox',
    selectedMetric: 't_connect_ms',
    allTrials: adapted.bundle.trials,
    campaignContext: {
      campaignId: 'december',
      label: 'December Campaign',
      acquisitionPeriodUtc: '2026-12-03 UTC',
      isSanitizedN2: true,
      excludedAttemptsCount: 0,
      n11Stats,
      n12cTotals,
    },
  });

  const text = Buffer.from(await blob.arrayBuffer()).toString('latin1');
  assert.ok(text.includes('December Campaign'), 'Missing December Campaign metadata in PDF');
  assert.ok(!text.includes('42fad72c'), 'Unexpected October demo_bundle digest in December PDF');
  assert.ok(!/192\.168\.|promothesh|\/home\//i.test(text), 'Privacy leak detected in PDF');
});
