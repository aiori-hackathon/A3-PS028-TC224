import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertComparativeResearchSchema,
  assertEcdfSchema,
  TRUSTED_V12_MANIFEST_SHA256,
} from '../src/lib/n2-data-contracts.ts';
import { computeClientSha256Hex } from '../src/lib/n2-evidence-adapter.ts';
import {
  buildCampaignAccountingSummary,
  buildFourteenCellMatrix,
  extractEcdfOverlay,
  verifyComparativeArtifacts,
} from '../src/lib/research/comparative-research-adapter.ts';
import {
  buildComparativePdfFilename,
  buildComparativeResearchPdfDocument,
} from '../src/lib/research/comparative-pdf-generator.ts';

const V12_DIR = path.join(
  os.homedir(),
  'ps028-private-evidence/national-round-6SFBEti4/n21-timeline-correction-v1.2/run1/public_candidate',
);
const HAS_V12 = fs.existsSync(path.join(V12_DIR, 'comparative_research.json'));

test('assertComparativeResearchSchema and assertEcdfSchema fail closed on invalid or pooled N1.3 payloads', () => {
  assert.throws(() => assertComparativeResearchSchema(null), /JSON object/);
  assert.throws(
    () =>
      assertComparativeResearchSchema({
        schema_version: 'ps028-n2-comparative-research-v1',
        campaigns: ['october', 'december'],
        n13_socket_probe_validation: { pooled_with_browser_campaigns: true },
      }),
    /strictly non-pooled/,
  );
  assert.throws(
    () => assertEcdfSchema({ schema_version: 'ps028-n2-ecdf-bundle-v1', empirical_only: false, points: [] }),
    /empirical_only === true/,
  );
});

test('verifyComparativeArtifacts validates trusted v1.2 manifest and rejects altered manifests', async () => {
  const regBytes = new TextEncoder().encode('{"schema_version":"ps028-n2-campaign-registry-v1"}');
  const compBytes = new TextEncoder().encode('{"schema_version":"ps028-n2-comparative-research-v1"}');
  const ecdfBytes = new TextEncoder().encode('{"schema_version":"ps028-n2-ecdf-bundle-v1"}');
  const regHex = await computeClientSha256Hex(regBytes.buffer);
  const compHex = await computeClientSha256Hex(compBytes.buffer);
  const ecdfHex = await computeClientSha256Hex(ecdfBytes.buffer);

  const manifestText = [
    `${regHex}  campaign_registry.json`,
    `${compHex}  comparative_research.json`,
    `${ecdfHex}  ecdf/t_setup_total_ms.json`,
    '',
  ].join('\n');
  const manifestHex = await computeClientSha256Hex(new TextEncoder().encode(manifestText).buffer);

  const mockFetch = async (url) => {
    const u = String(url);
    if (u.endsWith('/SHA256SUMS')) return new Response(manifestText, { status: 200 });
    if (u.endsWith('/campaign_registry.json')) return new Response(regBytes, { status: 200 });
    if (u.endsWith('/comparative_research.json')) return new Response(compBytes, { status: 200 });
    if (u.endsWith('/ecdf/t_setup_total_ms.json')) return new Response(ecdfBytes, { status: 200 });
    return new Response('Not found', { status: 404 });
  };

  const okBefore = await verifyComparativeArtifacts({
    expectedManifestSha256: manifestHex,
    fetchImpl: mockFetch,
  });
  assert.equal(okBefore.manifestTrustStatus, 'TRUSTED_ANCHOR_MATCH');
  assert.equal(okBefore.rows.find((r) => r.id === 'comparative_research')?.status, 'VERIFIED_MATCH');
  assert.equal(okBefore.rows.find((r) => r.id === 'ecdf_metric')?.status, 'NOT_YET_LOADED');

  const okWithEcdf = await verifyComparativeArtifacts({
    loadedEcdfMetricId: 't_setup_total_ms',
    loadedEcdfPath: 'ecdf/t_setup_total_ms.json',
    expectedManifestSha256: manifestHex,
    fetchImpl: mockFetch,
  });
  assert.equal(okWithEcdf.rows.find((r) => r.id === 'ecdf_metric')?.status, 'VERIFIED_MATCH');

  // Altered manifest + altered artifact must fail closed
  const tamperedComp = new TextEncoder().encode('{"tampered":true}');
  const tamperedHex = await computeClientSha256Hex(tamperedComp.buffer);
  const tamperedManifest = `${regHex}  campaign_registry.json\n${tamperedHex}  comparative_research.json\n`;
  const badBoth = await verifyComparativeArtifacts({
    expectedManifestSha256: manifestHex,
    fetchImpl: async (url) => {
      if (String(url).endsWith('/SHA256SUMS')) return new Response(tamperedManifest, { status: 200 });
      if (String(url).endsWith('/comparative_research.json')) return new Response(tamperedComp, { status: 200 });
      return mockFetch(url);
    },
  });
  assert.equal(badBoth.manifestTrustStatus, 'MANIFEST_TRUST_MISMATCH');
  assert.equal(badBoth.rows.find((r) => r.id === 'comparative_research')?.status, 'HASH_MISMATCH');
});

test('N2.4 source-to-UI scientific reconciliation and PDF scope verification against approved v1.2 candidate', { skip: !HAS_V12 }, () => {
  const registry = JSON.parse(fs.readFileSync(path.join(V12_DIR, 'campaign_registry.json'), 'utf8'));
  const comparative = JSON.parse(fs.readFileSync(path.join(V12_DIR, 'comparative_research.json'), 'utf8'));
  assertComparativeResearchSchema(comparative);

  // Accounting
  const acct = buildCampaignAccountingSummary(registry);
  assert.equal(acct.october.valid_trial_count, 280);
  assert.equal(acct.october.incomplete_attempt_count, 2);
  assert.equal(acct.october.stream_count, 765);
  assert.equal(acct.october.validEvents, 28326);
  assert.equal(acct.october.exclusionEvents, 4);
  assert.equal(acct.october.packet_event_count, 28330);
  assert.equal(acct.december.valid_trial_count, 280);
  assert.equal(acct.december.stream_count, 769);
  assert.equal(acct.december.validEvents, 28840);
  assert.equal(acct.combined.validTrials, 560);
  assert.equal(acct.combined.recordedAttempts, 562);
  assert.equal(acct.combined.streams, 1534);
  assert.equal(acct.combined.totalEvents, 57170);

  // 14 cells + S4 Firefox shift (adj_n = 8)
  const cells = buildFourteenCellMatrix(comparative);
  assert.equal(cells.length, 14);
  const s4Fx = cells.find((c) => c.scenarioId === 'S4' && c.browserId === 'firefox');
  assert.ok(s4Fx);
  assert.equal(s4Fx.cadHistMedian, 397.94);
  assert.equal(s4Fx.cadPartMedian, 483.04);
  assert.equal(s4Fx.cadDiffMs, 85.1);
  assert.equal(s4Fx.cadCliffsDelta, 0.5158);
  assert.equal(s4Fx.cadAdjHypothesesCount, 8);
  assert.ok(Math.abs((s4Fx.cadBhQ ?? 0) - 0.016408) < 1e-5);

  // ECDF negative DNS values preserved (dns_aaaa_minus_a_response_gap_ms has min -6.423 ms)
  const ecdfDns = JSON.parse(fs.readFileSync(path.join(V12_DIR, comparative.ecdf_index.dns_aaaa_minus_a_response_gap_ms), 'utf8'));
  assertEcdfSchema(ecdfDns);
  assert.ok(ecdfDns.points.some((p) => p.x_ms < 0), 'ECDF should preserve valid negative DNS gap values');
  const overlay = extractEcdfOverlay(ecdfDns, 'S6', 'ALL');
  assert.equal(overlay.available, true);
  assert.ok(overlay.october.usableN > 0 && overlay.december.usableN > 0);

  // Tail uncertainty preserves explicit null endpoints
  assert.ok(comparative.tail_uncertainty.some((r) => r.order_stat_ci_low === null || r.order_stat_ci_high === null));

  // N1.3 non-pooled
  assert.equal(comparative.n13_socket_probe_validation.pooled_with_browser_campaigns, false);
  assert.equal(comparative.n13_socket_probe_validation.observed_initial_syn_loss_pct, 42.5);

  // PDF generation & mandatory scope/provenance retention
  const ecdfSetup = JSON.parse(fs.readFileSync(path.join(V12_DIR, comparative.ecdf_index.t_setup_total_ms), 'utf8'));
  const cfg = {
    scenarios: ['S4', 'S5'],
    browser: 'firefox',
    metrics: ['t_setup_total_ms', 'cad_ms'],
    sections: ['s4_racing', 's5_bounds', 'n13_probe'],
    ecdfMetricId: 't_setup_total_ms',
    ecdfData: ecdfSetup,
    horizonMs: 400,
  };
  assert.equal(buildComparativePdfFilename(cfg), 'ps028-comparative-oct-vs-dec-s4-s5-firefox.pdf');
  const doc = buildComparativeResearchPdfDocument(registry, comparative, cfg);
  assert.ok(doc.getNumberOfPages() >= 1);
  const rawTxt = Buffer.from(doc.output('arraybuffer')).toString('latin1');
  assert.ok(rawTxt.includes(TRUSTED_V12_MANIFEST_SHA256) || rawTxt.includes('ed61435ffddce420'));
  assert.ok(rawTxt.includes('Essential Research Limitations'));

  const fullDoc = buildComparativeResearchPdfDocument(registry, comparative, {
    scenarios: ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'],
    browser: 'ALL',
    metrics: ['t_connect_ms', 't_setup_total_ms', 'cad_ms'],
    sections: ['fallback', 'matrix', 's4_racing', 'ecdf', 'tail_uncertainty', 'dns', 'tcp_evidence', 'obs_window', 's5_bounds', 'n13_probe'],
    ecdfMetricId: 't_setup_total_ms',
    ecdfData: ecdfSetup,
    horizonMs: 400,
  });
  assert.ok(fullDoc.getNumberOfPages() >= 2);
});
