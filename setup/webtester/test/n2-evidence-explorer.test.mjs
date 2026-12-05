import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prepareN2Data } from '../scripts/prepare-n2-data.mjs';
import {
  buildTrialPdfReportDocument,
  formatNullableMetric,
  LEGACY_DNS_LABELS,
  N11_CORRELATED_DNS_LABELS,
} from '../src/lib/n2-evidence-adapter.ts';

test('prepareN2Data gracefully skips when PS028_N2_DATA_DIR is unset', () => {
  const res = prepareN2Data(undefined);
  assert.equal(res.staged, false);
  assert.equal(res.filesCopied, 0);
});

test('prepareN2Data rejects prohibited private_identity_map.json or unsafe paths', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'n22-prep-'));
  try {
    fs.writeFileSync(path.join(tmp, 'campaign_registry.json'), JSON.stringify({ schema_version: 'ps028-n2-campaign-registry-v1', campaigns: [] }));
    fs.writeFileSync(path.join(tmp, 'private_identity_map.json'), '{}');
    fs.writeFileSync(path.join(tmp, 'SHA256SUMS'), 'deadbeef  private_identity_map.json\n');
    assert.throws(() => prepareN2Data(tmp), /Prohibited private file/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('formatNullableMetric preserves genuine zeros and renders null reasons without 0 ms coercion', () => {
  assert.equal(formatNullableMetric(0, 'ms'), '0.00 ms');
  assert.equal(formatNullableMetric(null, 'ms', 'STRUCTURALLY_INAPPLICABLE'), 'Unavailable (STRUCTURALLY_INAPPLICABLE)');
  assert.equal(formatNullableMetric(undefined, 'ms', 'NO_PRIMARY_HTTP_STREAM'), 'Unavailable (NO_PRIMARY_HTTP_STREAM)');
  assert.equal(N11_CORRELATED_DNS_LABELS.length, 8);
  assert.equal(LEGACY_DNS_LABELS.length, 5);
});

test('buildTrialPdfReportDocument generates campaign-specific PDFs without October leakage', () => {
  const decEntry = {
    campaign_id: 'december',
    label: 'December Campaign',
    acquisition_period_utc: '2026-12-03 UTC',
    evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    valid_trial_count: 280,
    recorded_attempt_count: 280,
    incomplete_attempt_count: 0,
    browsers: { firefox: '159.0' },
    scenarios: ['S4'],
    stream_count: 769,
    packet_event_count: 28840,
    bundle_summary_path: 'campaigns/december/summary_bundle.json',
    analytics_path: 'campaigns/december/analytics.json',
    capabilities: { evidence_explorer: true, scenario_analytics: true, n11_correlated_dns: true, n12c_stream_evidence: true, b3_distributional: true },
    provenance_limitations: ['Exact recorder cutoff timestamp unavailable (EXACT_RECORDER_CUTOFF_UNAVAILABLE).'],
  };
  const decTrial = {
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    public_trial_id: 'ps028-dec-S4-firefox-r01',
    campaign_id: 'december',
    scenario_id: 'S4',
    browser: 'firefox',
    browser_version: '159.0',
    repetition: 1,
    validity_category: 'VALID_LIVE',
    classification: 'IPV6_TO_IPV4_FALLBACK',
    http_status_code: 200,
    metrics: { t_connect_ms: 20.5, cad_ms: 483.04, dns_a_transaction_latency_ms: 1.8 },
    null_reasons: {},
    observation_window: { pcap_span_ms: 1869.9, packet_count: 140, recorder_cutoff_known: false, limitations: ['EXACT_RECORDER_CUTOFF_UNAVAILABLE'] },
    streams: [{ stream_id: '0', family: 'IPv6', role: 'PRIMARY_HTTP', is_primary: true, handshake: 'VERIFIED', matching_synack_observed: true, pre_establishment_followup: 'HANDSHAKE_OBSERVED', observed_syn_retransmission_count: 0, termination_kinds: ['FIN'], legacy_classification: 'ESTABLISHED_PRIMARY', initial_syn_offset_ms: 100.0, stream_packet_span_ms: 500.0 }],
    timeline_events: [],
  };

  const doc = buildTrialPdfReportDocument(decEntry, decTrial);
  const raw = doc.output('arraybuffer');
  assert.ok(raw.byteLength > 500);
  const text = Buffer.from(raw).toString('latin1');
  assert.ok(text.includes('December Campaign'));
  assert.ok(text.includes('ps028-dec-S4-firefox-r01'));
  assert.ok(!text.includes('October Campaign'));
  assert.ok(!text.includes('ps028-a10-live'));
  assert.ok(!text.includes('ps028-jarvis'));
});

test('prepareN2Data rejects unexpected unmanifested files and missing manifest files', () => {
  const crypto = await_import_crypto();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'n22-strict-'));
  try {
    const regBytes = Buffer.from(JSON.stringify({ schema_version: 'ps028-n2-campaign-registry-v1', campaigns: [] }));
    const regHash = crypto.createHash('sha256').update(regBytes).digest('hex');
    fs.writeFileSync(path.join(tmp, 'campaign_registry.json'), regBytes);
    fs.writeFileSync(path.join(tmp, 'SHA256SUMS'), `${regHash}  campaign_registry.json\n`);
    fs.writeFileSync(path.join(tmp, 'unexpected.json'), '{}');
    assert.throws(() => prepareN2Data(tmp), /Unexpected unmanifested file/);

    fs.rmSync(path.join(tmp, 'unexpected.json'));
    fs.appendFileSync(path.join(tmp, 'SHA256SUMS'), `${regHash}  missing.json\n`);
    assert.throws(() => prepareN2Data(tmp), /Missing manifest file/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

import {
  buildCampaignCohortMatrix,
  buildCampaignInvariants,
  deriveWinningFamily,
  evaluateCampaignRfcChecks,
  resolveTimelineEventSource,
} from '../src/lib/n2-evidence-adapter.ts';

test('buildCampaignCohortMatrix computes campaign-specific comparisons and handles missing analytics gracefully', () => {
  const makeTrials = (campId, s1FirefoxCad, s2ChromeCad) =>
    ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'].flatMap((sc) =>
      ['firefox', 'google-chrome'].map((br) => ({
        public_trial_id: `ps028-${campId}-${sc}-${br}-r01`,
        campaign_id: campId,
        scenario_id: sc,
        browser: br,
        repetition: 1,
        validity_category: 'VALID_LIVE',
        classification: sc === 'S1' || sc === 'S2' || sc === 'S4' ? 'IPV6_TO_IPV4_FALLBACK' : 'DIRECT_IPV6',
        metrics: {
          t_connect_ms: 20.5,
          t_setup_total_ms: sc === 'S1' ? 350.0 : 21.0,
          cad_ms:
            sc === 'S1' && br === 'firefox'
              ? s1FirefoxCad
              : sc === 'S2' && br === 'google-chrome'
              ? s2ChromeCad
              : sc === 'S1' || sc === 'S2' || sc === 'S4'
              ? 300.5
              : null,
          dns_aaaa_minus_a_response_gap_ms: sc === 'S6' ? 501.0 : 0.01,
        },
        null_reasons: {},
        stream_count: 2,
        event_count: 10,
        detail_path: `trials/ps028-${campId}-${sc}-${br}-r01.json`,
      })),
    );

  const octMatrix = buildCampaignCohortMatrix(
    {
      schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
      campaign_id: 'october',
      label: 'October Campaign',
      acquisition_period_utc: '2026-10-29 UTC',
      valid_trials_count: 14,
      incomplete_attempts_count: 2,
      recorded_attempts_count: 16,
      stream_count: 28,
      packet_event_count: 140,
      trials: makeTrials('october', 408.46, 0.71),
      incomplete_attempts: [],
    },
    null,
  );
  const decMatrix = buildCampaignCohortMatrix(
    {
      schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
      campaign_id: 'december',
      label: 'December Campaign',
      acquisition_period_utc: '2026-12-03 UTC',
      valid_trials_count: 14,
      incomplete_attempts_count: 0,
      recorded_attempts_count: 14,
      stream_count: 28,
      packet_event_count: 140,
      trials: makeTrials('december', 462.1, 0.73),
      incomplete_attempts: [],
    },
    null,
  );

  assert.equal(octMatrix.length, 14);
  assert.equal(decMatrix.length, 14);
  const octS1Ff = octMatrix.find((r) => r.scenarioId === 'S1' && r.browserId === 'firefox');
  const decS1Ff = decMatrix.find((r) => r.scenarioId === 'S1' && r.browserId === 'firefox');
  assert.equal(octS1Ff.cadMedian, 408.46);
  assert.equal(decS1Ff.cadMedian, 462.1);
  assert.equal(decS1Ff.totalStreams, null);
  assert.equal(octMatrix.find((r) => r.scenarioId === 'S2').cadClassification, 'NOT_ASSESSED');
  assert.equal(octMatrix.find((r) => r.scenarioId === 'S0').cadClassification, 'NOT_APPLICABLE');
});

test('evaluateCampaignRfcChecks separates normative statuses, adapts to campaign, and marks missing metrics NOT_ASSESSED', () => {
  const entry = {
    campaign_id: 'december',
    label: 'December Campaign',
    acquisition_period_utc: '2026-12-03 UTC',
    evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    valid_trial_count: 4,
    recorded_attempt_count: 4,
    incomplete_attempt_count: 0,
    browsers: {},
    scenarios: ['S0', 'S1', 'S2', 'S6'],
    stream_count: 8,
    packet_event_count: 40,
    bundle_summary_path: 'campaigns/december/summary_bundle.json',
    capabilities: {
      evidence_explorer: true,
      scenario_analytics: true,
      n11_correlated_dns: true,
      n12c_stream_evidence: true,
      b3_distributional: true,
    },
    provenance_limitations: [],
  };

  const summaryMissing = {
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    campaign_id: 'december',
    label: 'December Campaign',
    acquisition_period_utc: '2026-12-03 UTC',
    valid_trials_count: 4,
    incomplete_attempts_count: 0,
    recorded_attempts_count: 4,
    stream_count: 8,
    packet_event_count: 40,
    trials: [
      {
        public_trial_id: 'ps028-dec-S0-firefox-r01',
        campaign_id: 'december',
        scenario_id: 'S0',
        browser: 'firefox',
        repetition: 1,
        validity_category: 'VALID_LIVE',
        classification: 'DIRECT_IPV6',
        metrics: { t_connect_ms: 20.5, t_setup_total_ms: 20.5, cad_ms: null },
        null_reasons: {},
        stream_count: 2,
        event_count: 10,
        detail_path: 'trials/ps028-dec-S0-firefox-r01.json',
      },
      {
        public_trial_id: 'ps028-dec-S1-firefox-r01',
        campaign_id: 'december',
        scenario_id: 'S1',
        browser: 'firefox',
        repetition: 1,
        validity_category: 'VALID_LIVE',
        classification: 'IPV6_TO_IPV4_FALLBACK',
        metrics: { t_connect_ms: 20.5, t_setup_total_ms: 482.6, cad_ms: null },
        null_reasons: { cad_ms: 'MISSING' },
        stream_count: 2,
        event_count: 10,
        detail_path: 'trials/ps028-dec-S1-firefox-r01.json',
      },
    ],
    incomplete_attempts: [],
  };

  const checks = evaluateCampaignRfcChecks(entry, summaryMissing);
  assert.equal(checks.length, 7);
  const quic = checks.find((c) => c.check_id === 'HEV3-DRAFT04-SEC6.1-QUIC');
  assert.equal(quic.reference_kind, 'PINNED_INTERNET_DRAFT');
  assert.equal(quic.recommendation_alignment_status, 'OUT_OF_SCOPE');
  const hist = checks.find((c) => c.check_id === 'RFC8305-SEC4-HISTORICAL-STATE');
  assert.equal(hist.assessment_category, 'INSUFFICIENT_EVIDENCE');
  assert.equal(hist.recommendation_alignment_status, 'NOT_ASSESSED');
  const s1 = checks.find((c) => c.check_id === 'RFC8305-SEC5-CAD-SYN-TIMEOUT');
  assert.equal(s1.recommendation_alignment_status, 'NOT_ASSESSED');
  assert.equal(s1.assessment_category, 'INSUFFICIENT_EVIDENCE');

  const serialized = JSON.stringify(checks);
  assert.ok(!/192\.168\.|promothesh|\/home\/|wlan0|eth0|docker0/i.test(serialized));
});

test('dual-campaign explorer source exposes all seven original tabs including comparison and rfc', () => {
  const src = fs.readFileSync(
    path.resolve(import.meta.dirname, '../src/components/evidence/dual-campaign-evidence-explorer.tsx'),
    'utf8',
  );
  for (const tabId of ['overview', 'comparison', 'trials', 'detail', 'exclusions', 'provenance', 'rfc']) {
    assert.ok(src.includes(`['${tabId}',`), `Missing tab ${tabId}`);
  }
  for (const marker of [
    'Authoritative Evidence Cross-Checks',
    'Recorded TCP Connection Attempts',
    'Chronological Multi-Source Event Timeline',
    't_setup_total',
    'Rep #',
    'Winning Family',
  ]) {
    assert.ok(src.includes(marker), `Missing restored marker: ${marker}`);
  }
});

test('buildCampaignInvariants computes campaign-aware invariants and distinguishes offline/unavailable/failed states', () => {
  const entry = {
    campaign_id: 'october',
    label: 'October Campaign',
    acquisition_period_utc: '2026-10-29 UTC',
    evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    valid_trial_count: 280,
    recorded_attempt_count: 282,
    incomplete_attempt_count: 2,
    browsers: {},
    scenarios: ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'],
    stream_count: 765,
    packet_event_count: 28330,
    bundle_summary_path: 'campaigns/october/summary_bundle.json',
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
    ['firefox', 'google-chrome'].flatMap((br) =>
      Array.from({ length: 20 }, (_, i) => ({
        public_trial_id: `ps028-oct-${sc}-${br}-r${i + 1}`,
        campaign_id: 'october',
        scenario_id: sc,
        browser: br,
        repetition: i + 1,
        validity_category: 'VALID_LIVE',
        classification: 'DIRECT_IPV6',
        metrics: { t_connect_ms: 20, t_setup_total_ms: 20, cad_ms: null },
        null_reasons: {},
        stream_count: 2,
        event_count: i === 0 && sc === 'S0' && br === 'firefox' ? 101 : 101,
        detail_path: 'trials/x.json',
      })),
    ),
  );
  // Adjust sum to 28326: 280 * 101 = 28280 -> add 46 to first trial
  trials[0].event_count += 46;

  const summary = {
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    campaign_id: 'october',
    label: 'October Campaign',
    acquisition_period_utc: '2026-10-29 UTC',
    valid_trials_count: 280,
    incomplete_attempts_count: 2,
    recorded_attempts_count: 282,
    stream_count: 765,
    packet_event_count: 28330,
    trials,
    incomplete_attempts: [
      { public_trial_id: 'inc-1', campaign_id: 'october', scenario_id: 'S0', browser: 'firefox', validity_category: 'INCOMPLETE', status: 'FAILED', event_count: 2 },
      { public_trial_id: 'inc-2', campaign_id: 'october', scenario_id: 'S1', browser: 'firefox', validity_category: 'INCOMPLETE', status: 'FAILED', event_count: 2 },
    ],
  };

  const analytics = {
    schema_version: 'ps028-b3-dist-v1',
    campaign_id: 'october',
    label: 'October Campaign',
    valid_trials_denominator: 280,
    n12c_stream_summary: [
      { group_type: 'CELL', scenario_id: 'S5', browser: 'google-chrome', valid_trials: '20', total_streams: '55', handshake_verified: '35', handshake_not_observed: '20', followup_unresolved_at_boundary: '20', syn_retransmission_streams: '0', streams_with_rst_or_fin: '35' },
      { group_type: 'CELL', scenario_id: 'S5', browser: 'firefox', valid_trials: '20', total_streams: '40', handshake_verified: '23', handshake_not_observed: '17', followup_unresolved_at_boundary: '17', syn_retransmission_streams: '0', streams_with_rst_or_fin: '23' },
    ],
  };

  const checks = buildCampaignInvariants(entry, summary, analytics);
  assert.equal(checks.length, 11);
  assert.equal(checks.find((c) => c.name === 'Valid Trial Events').actual, '28,326');
  assert.equal(checks.find((c) => c.name === 'Exclusion Events').actual, '4');
  assert.equal(checks.find((c) => c.name === 'Total Timeline Events').actual, '28,330');
  assert.equal(checks.find((c) => c.name === 'S5 HTTP/1.1 Subflows').actual, 95);
  assert.equal(checks.find((c) => c.name === 'Chronological Timeline Integrity').status, 'OFFLINE_VERIFIED');
  assert.equal(checks.find((c) => c.name === 'Campaign Epoch Time Range').status, 'UNAVAILABLE');

  // Missing analytics -> S5 subflows marked UNAVAILABLE; mismatched total -> FAILED
  const checksNoAnalytics = buildCampaignInvariants(entry, { ...summary, packet_event_count: 999 }, null);
  assert.equal(checksNoAnalytics.find((c) => c.name === 'S5 HTTP/1.1 Subflows').status, 'UNAVAILABLE');
  assert.equal(checksNoAnalytics.find((c) => c.name === 'Total Timeline Events').status, 'FAILED');
});

test('resolveTimelineEventSource, deriveWinningFamily, and multipage Trial PDF report behave accurately', () => {
  assert.equal(resolveTimelineEventSource({ source: null, event_type: 'TRIAL_START', frame_number: null }).source, 'HARNESS');
  assert.equal(resolveTimelineEventSource({ source: null, event_type: 'TCP_SYN', frame_number: 5 }).source, 'PCAP');
  assert.equal(resolveTimelineEventSource({ source: null, event_type: 'SOCKET_CONNECT', frame_number: null }).source, 'BROWSER_TELEMETRY');
  assert.equal(deriveWinningFamily('DIRECT_IPV6'), 'IPv6');
  assert.equal(deriveWinningFamily('IPV6_TO_IPV4_FALLBACK'), 'IPv4');
  assert.equal(deriveWinningFamily('OTHER'), 'Unavailable');

  const doc = buildTrialPdfReportDocument(
    {
      campaign_id: 'december',
      label: 'December Campaign',
      acquisition_period_utc: '2026-12-03 UTC',
      evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
      schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
      valid_trial_count: 280,
      recorded_attempt_count: 280,
      incomplete_attempt_count: 0,
      browsers: {},
      scenarios: ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'],
      stream_count: 769,
      packet_event_count: 28840,
      bundle_summary_path: 'campaigns/december/summary_bundle.json',
      capabilities: { evidence_explorer: true, scenario_analytics: true, n11_correlated_dns: true, n12c_stream_evidence: true, b3_distributional: true },
      provenance_limitations: ['Exact recorder cutoff unavailable.'],
    },
    {
      schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
      public_trial_id: 'ps028-dec-S1-chrome-r01',
      campaign_id: 'december',
      scenario_id: 'S1',
      browser: 'google-chrome',
      browser_version: '156.0',
      repetition: 1,
      validity_category: 'VALID_LIVE',
      classification: 'IPV6_TO_IPV4_FALLBACK',
      http_status_code: 200,
      metrics: { t_connect_ms: 21.1, t_setup_total_ms: 322.2, cad_ms: 301.0 },
      null_reasons: {},
      observation_window: { pcap_span_ms: 480.2, recorder_cutoff_known: false },
      streams: Array.from({ length: 5 }, (_, i) => ({
        stream_id: String(i),
        family: i === 0 ? 'IPv6' : 'IPv4',
        role: i === 1 ? 'PRIMARY_HTTP' : 'ANCILLARY',
        is_primary: i === 1,
        handshake: i === 1 ? 'VERIFIED' : 'NOT_OBSERVED',
        matching_synack_observed: i === 1,
        pre_establishment_followup: 'HANDSHAKE_OBSERVED',
        observed_syn_retransmission_count: 0,
        termination_kinds: ['FIN'],
        legacy_classification: i === 1 ? 'ESTABLISHED_PRIMARY' : 'NO_SYNACK',
        initial_syn_offset_ms: 100 + i * 20,
        stream_packet_span_ms: 50,
      })),
      timeline_events: Array.from({ length: 45 }, (_, idx) => ({
        event_index: idx,
        relative_ms: null,
        source: null,
        event_type: idx === 0 ? 'TRIAL_START' : idx % 2 === 0 ? 'TCP_SYN' : 'SOCKET_CONNECT',
        family: idx % 2 === 0 ? 'IPv6' : null,
        stream_id: idx % 2 === 0 ? '0' : null,
        frame_number: idx % 2 === 0 ? idx + 1 : null,
        details: `Sanitized event ${idx}`,
      })),
    },
  );
  assert.ok(doc.getNumberOfPages() >= 2, `Expected multipage PDF, got ${doc.getNumberOfPages()}`);
});

import nodeCrypto from 'node:crypto';
function await_import_crypto() {
  return nodeCrypto;
}
