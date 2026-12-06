import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prepareHistoricalData } from '../scripts/prepare-historical-data.mjs';
import { prepareN2Data } from '../scripts/prepare-n2-data.mjs';
import {
  buildCampaignInvariants,
  buildTrialPdfReportDocument,
  computeClientSha256Hex,
  deriveWinningFamily,
  evaluateCampaignRfcChecks,
  formatNullableMetric,
  LEGACY_DNS_LABELS,
  N11_CORRELATED_DNS_LABELS,
  parseSha256SumsText,
  resolveTimelineEventSource,
  verifyPublicSanitizedArtifacts,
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
    assert.throws(() => prepareN2Data(tmp, { expectedManifestSha256: null }), /Prohibited private file/);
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
    assert.throws(() => prepareN2Data(tmp, { expectedManifestSha256: null }), /Unexpected unmanifested file/);

    fs.rmSync(path.join(tmp, 'unexpected.json'));
    fs.appendFileSync(path.join(tmp, 'SHA256SUMS'), `${regHash}  missing.json\n`);
    assert.throws(() => prepareN2Data(tmp, { expectedManifestSha256: null }), /Missing manifest file/);

    // Default trust-anchor rejects altered/untrusted manifest
    assert.throws(() => prepareN2Data(tmp), /Untrusted N2 candidate SHA256SUMS manifest digest/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('prepareN2Data rejects privacy-defective v1 and v1.1 summary schemas from public staging', () => {
  const crypto = await_import_crypto();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'n22-v11-reject-'));
  try {
    fs.mkdirSync(path.join(tmp, 'campaigns/october'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'campaigns/october/summary_bundle.json'),
      JSON.stringify({ schema_version: 'ps028-n2-sanitized-trial-bundle-v1.1', campaign_id: 'october', trials: [] }),
    );
    fs.writeFileSync(
      path.join(tmp, 'campaign_registry.json'),
      JSON.stringify({
        schema_version: 'ps028-n2-campaign-registry-v1',
        campaigns: [{ campaign_id: 'october', bundle_summary_path: 'campaigns/october/summary_bundle.json' }],
      }),
    );
    const lines = ['campaign_registry.json', 'campaigns/october/summary_bundle.json'].map((rel) => {
      const h = crypto.createHash('sha256').update(fs.readFileSync(path.join(tmp, rel))).digest('hex');
      return `${h}  ${rel}`;
    });
    fs.writeFileSync(path.join(tmp, 'SHA256SUMS'), `${lines.join('\n')}\n`);
    assert.throws(
      () => prepareN2Data(tmp, { expectedManifestSha256: null }),
      /Rejected unapproved\/privacy-defective N2 summary schema_version/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('N2.3-P packaging excludes stale legacy demo_bundle.json in integrated/release mode and fails closed when PS028_N2_DATA_DIR is missing', () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'n23p-data-'));
  try {
    fs.writeFileSync(path.join(tmpData, 'demo_bundle.json'), '{"stale":true}');
    fs.writeFileSync(path.join(tmpData, 'demo_bundle.json.provenance.json'), '{"stale":true}');

    const histExcluded = prepareHistoricalData({
      n2DataDir: '/tmp/some-v12-candidate',
      releaseBuild: false,
      targetDir: tmpData,
    });
    assert.equal(histExcluded.staged, false);
    assert.equal(histExcluded.excludedForIntegratedN2, true);
    assert.equal(fs.existsSync(path.join(tmpData, 'demo_bundle.json')), false);
    assert.equal(fs.existsSync(path.join(tmpData, 'demo_bundle.json.provenance.json')), false);

    assert.throws(
      () => prepareN2Data(undefined, { releaseMode: true, dataRoot: tmpData, distDataRoot: tmpData }),
      /Fail-closed release admission error: PS028_N2_DATA_DIR is required/,
    );
    assert.equal(fs.existsSync(path.join(tmpData, 'demo_bundle.json')), false);
    assert.equal(fs.existsSync(path.join(tmpData, 'n2')), false);
  } finally {
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});

import {
  buildCampaignCohortMatrix,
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

test('N2.3-F provenance helpers parse SHA256SUMS, compute WebCrypto digests, and detect match, mismatch, and not-yet-loaded', async () => {
  const registryBytes = new TextEncoder().encode('{"campaigns":[]}');
  const summaryBytes = new TextEncoder().encode('{"trials":[]}');
  const analyticsBytes = new TextEncoder().encode('{"scenarios":[]}');
  const tamperedBytes = new TextEncoder().encode('{"tampered":true}');

  const regHex = await computeClientSha256Hex(registryBytes.buffer);
  const sumHex = await computeClientSha256Hex(summaryBytes.buffer);
  const anaHex = await computeClientSha256Hex(analyticsBytes.buffer);

  const manifestText = [
    `${regHex}  ./campaign_registry.json`,
    `${sumHex}  campaigns/october/summary_bundle.json`,
    `${anaHex} *campaigns/october/analytics.json`,
    '',
  ].join('\n');
  const manifestBytes = new TextEncoder().encode(manifestText);
  const manifestHex = await computeClientSha256Hex(manifestBytes.buffer);

  const parsed = parseSha256SumsText(manifestText);
  assert.equal(parsed['campaign_registry.json'], regHex);
  assert.equal(parsed['campaigns/october/summary_bundle.json'], sumHex);
  assert.equal(parsed['campaigns/october/analytics.json'], anaHex);

  const mockFetchMatch = async (url) => {
    const u = String(url);
    if (u.endsWith('/SHA256SUMS')) return new Response(manifestText, { status: 200 });
    if (u.endsWith('/campaign_registry.json')) return new Response(registryBytes, { status: 200 });
    if (u.endsWith('/campaigns/october/summary_bundle.json')) return new Response(summaryBytes, { status: 200 });
    if (u.endsWith('/campaigns/october/analytics.json')) return new Response(analyticsBytes, { status: 200 });
    return new Response('Not found', { status: 404 });
  };

  const reportOk = await verifyPublicSanitizedArtifacts({
    campaignId: 'october',
    loadedTrialId: null,
    expectedManifestSha256: manifestHex,
    fetchImpl: mockFetchMatch,
  });
  assert.equal(reportOk.manifestLoaded, true);
  assert.equal(reportOk.manifestTrustStatus, 'TRUSTED_ANCHOR_MATCH');
  assert.equal(reportOk.rows.find((r) => r.id === 'campaign_registry')?.status, 'VERIFIED_MATCH');
  assert.equal(reportOk.rows.find((r) => r.id === 'summary_bundle')?.status, 'VERIFIED_MATCH');
  assert.equal(reportOk.rows.find((r) => r.id === 'analytics')?.status, 'VERIFIED_MATCH');
  assert.equal(reportOk.rows.find((r) => r.id === 'trial_detail')?.status, 'NOT_YET_LOADED');

  // Case 1: Altered artifact with unchanged manifest
  const mockFetchMismatch = async (url) => {
    if (String(url).endsWith('/campaigns/october/summary_bundle.json')) {
      return new Response(tamperedBytes, { status: 200 });
    }
    return mockFetchMatch(url);
  };
  const reportBad = await verifyPublicSanitizedArtifacts({
    campaignId: 'october',
    loadedTrialId: null,
    expectedManifestSha256: manifestHex,
    fetchImpl: mockFetchMismatch,
  });
  assert.equal(reportBad.manifestTrustStatus, 'TRUSTED_ANCHOR_MATCH');
  assert.equal(reportBad.rows.find((r) => r.id === 'summary_bundle')?.status, 'HASH_MISMATCH');
  assert.equal(reportBad.rows.find((r) => r.id === 'campaign_registry')?.status, 'VERIFIED_MATCH');

  // Case 2: Altered artifact WITH correspondingly altered manifest -> rejected by trust anchor
  const tamperedHex = await computeClientSha256Hex(tamperedBytes.buffer);
  const alteredManifest = [
    `${regHex}  campaign_registry.json`,
    `${tamperedHex}  campaigns/october/summary_bundle.json`,
    `${anaHex}  campaigns/october/analytics.json`,
    '',
  ].join('\n');
  const mockFetchAlteredBoth = async (url) => {
    if (String(url).endsWith('/SHA256SUMS')) return new Response(alteredManifest, { status: 200 });
    if (String(url).endsWith('/campaigns/october/summary_bundle.json')) return new Response(tamperedBytes, { status: 200 });
    return mockFetchMatch(url);
  };
  const reportAlteredBoth = await verifyPublicSanitizedArtifacts({
    campaignId: 'october',
    loadedTrialId: null,
    expectedManifestSha256: manifestHex,
    fetchImpl: mockFetchAlteredBoth,
  });
  assert.equal(reportAlteredBoth.manifestLoaded, false);
  assert.equal(reportAlteredBoth.manifestTrustStatus, 'MANIFEST_TRUST_MISMATCH');
  assert.equal(reportAlteredBoth.rows.find((r) => r.id === 'summary_bundle')?.status, 'HASH_MISMATCH');
  assert.equal(reportAlteredBoth.rows.find((r) => r.id === 'campaign_registry')?.status, 'HASH_MISMATCH');
});

test('N2.3-F refinements expose clean Cross-Checks, speed/follow timeline controls, and provenance UI markers', () => {
  const src = fs.readFileSync(
    path.resolve(import.meta.dirname, '../src/components/evidence/dual-campaign-evidence-explorer.tsx'),
    'utf8',
  );
  for (const marker of [
    'replay-speed-select',
    'follow-active-event-toggle',
    'timeline-scroll-container',
    'replay-filtered-notice',
    'Cryptographic Provenance Verification',
    'reverify-provenance-btn',
    'Cohort Audit Scope Note:',
  ]) {
    assert.ok(src.includes(marker), `Missing N2.3-F refinement marker: ${marker}`);
  }
  assert.ok(!src.includes('{chk.verificationKind}'), 'Cross-Check cards should not render verificationKind pill tags');

  const adapterSrc = fs.readFileSync(
    path.resolve(import.meta.dirname, '../src/lib/n2-evidence-adapter.ts'),
    'utf8',
  );
  assert.ok(adapterSrc.includes('100% Chronologically Verified'));
  assert.ok(adapterSrc.includes("expected: 'Published campaign date'"));
});

import nodeCrypto from 'node:crypto';
function await_import_crypto() {
  return nodeCrypto;
}

test('RFC assessment scientific correction verified against actual v1.2 October and December summaries', () => {
  const v12Dir = path.resolve(import.meta.dirname, '../../../research/release-data/n2-v1.2');
  const registry = JSON.parse(fs.readFileSync(path.join(v12Dir, 'campaign_registry.json'), 'utf8'));

  const expectations = {
    october: { s2Median: 68.8, s6Median: 501.1925 },
    december: { s2Median: 74.805, s6Median: 500.976 },
  };

  for (const campId of ['october', 'december']) {
    const entry = registry.campaigns.find((c) => c.campaign_id === campId);
    assert.ok(entry, `Missing ${campId} in v1.2 registry`);
    const summary = JSON.parse(fs.readFileSync(path.join(v12Dir, entry.bundle_summary_path), 'utf8'));
    const checks = evaluateCampaignRfcChecks(entry, summary);
    assert.equal(checks.length, 7);

    // Task 1: HEv3 OUT_OF_SCOPE
    const quic = checks.find((c) => c.check_id === 'HEV3-DRAFT04-SEC6.1-QUIC');
    assert.equal(quic.reference_kind, 'PINNED_INTERNET_DRAFT');
    assert.equal(quic.assessment_category, 'NOT_ASSESSED_OUT_OF_SCOPE');
    assert.equal(quic.recommendation_alignment_status, 'OUT_OF_SCOPE');
    assert.equal(quic.display_status, 'Not tested in this campaign');
    assert.equal(quic.observed_sample_size, 0);
    assert.equal(quic.normative_eligible_sample_size, 0);
    assert.ok(quic.observable_behavior_summary.includes('HTTP/1.1 over TCP'));
    assert.ok(!quic.observable_behavior_summary.includes('HTTPS/TCP'));
    assert.ok(quic.observable_behavior_summary.includes('SVCB/HTTPS'));
    assert.ok(quic.rfc_section.includes('5.1'));
    assert.ok(quic.rfc_section.includes('6.1'));

    // Task 2: Historical state NOT_ASSESSED
    const hist = checks.find((c) => c.check_id === 'RFC8305-SEC4-HISTORICAL-STATE');
    assert.equal(hist.assessment_category, 'INSUFFICIENT_EVIDENCE');
    assert.equal(hist.recommendation_alignment_status, 'NOT_ASSESSED');
    assert.equal(hist.display_status, 'Not verified by available evidence');
    assert.equal(hist.observed_sample_size, 0);
    assert.equal(hist.normative_eligible_sample_size, 0);
    assert.ok(hist.rfc_specification_requirement.includes('historical RTT'));
    assert.ok(hist.rfc_specification_requirement.includes('interface-specific'));
    assert.ok(hist.rfc_specification_requirement.includes('network-transition'));
    assert.ok(!hist.caveat.includes('instrumented browser internals'));

    // Task 3: S2 CAD NOT_ASSESSED with preserved medians & 10ms vs 100-2000ms distinction
    const s2 = checks.find((c) => c.check_id === 'RFC8305-SEC5-CAD-10MS-FLOOR');
    assert.equal(s2.assessment_category, 'INSUFFICIENT_EVIDENCE');
    assert.equal(s2.recommendation_alignment_status, 'NOT_ASSESSED');
    assert.equal(s2.display_status, 'Observed; logical CAD not verified');
    assert.ok(Math.abs(s2.observed_median_ms - expectations[campId].s2Median) < 1e-6);
    assert.equal(s2.observed_sample_size, 40);
    assert.equal(s2.normative_eligible_sample_size, 0);
    assert.equal(s2.total_scenario_trials, 40);
    assert.ok(s2.rfc_specification_requirement.includes('10 ms'));
    assert.ok(s2.rfc_specification_requirement.includes('100 ms'));
    assert.ok(s2.rfc_specification_requirement.includes('250 ms'));
    assert.ok(s2.rfc_specification_requirement.includes('2,000 ms'));

    // Task 4: S6 Resolution Delay NOT_ASSESSED (never compared to 0-50ms)
    const s6 = checks.find((c) => c.check_id === 'RFC8305-SEC3-RESOLUTION-DELAY');
    assert.equal(s6.assessment_category, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR');
    assert.equal(s6.recommendation_alignment_status, 'NOT_ASSESSED');
    assert.equal(s6.display_status, 'Observed; timer not verified');
    assert.ok(Math.abs(s6.observed_median_ms - expectations[campId].s6Median) < 1e-6);
    assert.equal(s6.observed_sample_size, 40);
    assert.equal(s6.normative_eligible_sample_size, 0);
    assert.equal(s6.total_scenario_trials, 40);
    assert.ok(s6.observable_behavior_summary.includes('40/40 DIRECT_IPV6'));

    // Task 5: ALIGNED checks prefer Observed alignment
    const s0 = checks.find((c) => c.check_id === 'RFC8305-SEC2-IPV6-PREFERENCE');
    assert.equal(s0.recommendation_alignment_status, 'ALIGNED');
    assert.equal(s0.display_status, 'Observed alignment');
  }
});

test('S6 Resolution Delay never marks ALIGNED or OUTSIDE_RECOMMENDED_RANGE for <50, ==50, >50, negative, zero, or null DNS gaps', () => {
  const baseEntry = {
    campaign_id: 'october',
    label: 'October Campaign',
    acquisition_period_utc: '2026-10-16 UTC',
    evidence_class: 'SANITIZED_LIVE_CAMPAIGN_DERIVATIVE',
    schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
    valid_trial_count: 1,
    recorded_attempt_count: 1,
    incomplete_attempt_count: 0,
    browsers: {},
    scenarios: ['S6'],
    stream_count: 2,
    packet_event_count: 10,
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

  for (const [gap, expectedCat, expectedDisplay] of [
    [-12.5, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR', 'Observed; timer not verified'],
    [0, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR', 'Observed; timer not verified'],
    [25, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR', 'Observed; timer not verified'],
    [50, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR', 'Observed; timer not verified'],
    [500, 'OBSERVED_EXPERIMENTAL_BEHAVIOUR', 'Observed; timer not verified'],
    [null, 'INSUFFICIENT_EVIDENCE', 'Not verified by available evidence'],
  ]) {
    const summary = {
      schema_version: 'ps028-n2-sanitized-trial-bundle-v1',
      campaign_id: 'october',
      label: 'October Campaign',
      acquisition_period_utc: '2026-10-16 UTC',
      valid_trials_count: 1,
      incomplete_attempts_count: 0,
      recorded_attempts_count: 1,
      stream_count: 2,
      packet_event_count: 10,
      trials: [
        {
          public_trial_id: 'ps028-oct-S6-firefox-r01',
          campaign_id: 'october',
          scenario_id: 'S6',
          browser: 'firefox',
          repetition: 1,
          validity_category: 'VALID_LIVE',
          classification: 'DIRECT_IPV6',
          metrics: { dns_aaaa_minus_a_response_gap_ms: gap },
          null_reasons: gap === null ? { dns_aaaa_minus_a_response_gap_ms: 'MISSING' } : {},
          stream_count: 2,
          event_count: 10,
          detail_path: 'trials/ps028-oct-S6-firefox-r01.json',
        },
      ],
      incomplete_attempts: [],
    };
    const s6 = evaluateCampaignRfcChecks(baseEntry, summary).find(
      (c) => c.check_id === 'RFC8305-SEC3-RESOLUTION-DELAY',
    );
    assert.equal(s6.recommendation_alignment_status, 'NOT_ASSESSED', `gap=${gap}`);
    assert.equal(s6.assessment_category, expectedCat, `gap=${gap}`);
    assert.equal(s6.display_status, expectedDisplay, `gap=${gap}`);
    assert.equal(s6.observed_median_ms, gap, `gap=${gap}`);
    assert.equal(s6.normative_eligible_sample_size, 0, `gap=${gap}`);
  }
});
