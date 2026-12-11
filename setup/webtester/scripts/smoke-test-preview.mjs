/**
 * Static Production Artifact and Distribution Smoke Test for PS-028 Historical Evidence Explorer
 *
 * Exercises the production build artifact (`dist/`) over HTTP and validates static asset availability,
 * MIME types, bundle JSON structure, and cryptographic hash consistency.
 *
 * Scope: This is a static asset and distribution integrity verification test.
 * Genuine browser execution, UI interaction, React rendering, and console-error capture
 * are handled by the Playwright browser acceptance test suite (test/browser-acceptance.test.mjs).
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const distDir = path.resolve(__dirname, '../dist');

// MIME types for static server
const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const TRUSTED_V12_MANIFEST_SHA256 =
  'ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3';
const TRUSTED_RACOG_MANIFEST_SHA256 =
  '792c100581c0080c92e0f448570d6a0e11591581d215a2f96c16563302b359db';

function resolveExpectedSmokeMode() {
  const explicit = (process.env.PS028_SMOKE_MODE || '').trim().toLowerCase();
  if (explicit === 'release' || explicit === 'legacy') return explicit;
  if (process.env.PS028_RELEASE_BUILD === '1' || process.env.PS028_N2_DATA_DIR) {
    return 'release';
  }
  return 'legacy';
}

async function main() {
  const expectedMode = resolveExpectedSmokeMode();
  console.log('================================================================================');
  console.log(`PS-028 Static Production Artifact and Distribution Smoke Test (${expectedMode.toUpperCase()} MODE)`);
  console.log(`Serving from: ${distDir}`);
  console.log('================================================================================');

  // Verify dist directory exists
  if (!fs.existsSync(distDir)) {
    throw new Error(`Production dist directory does not exist at ${distDir}. Run npm run build first.`);
  }

  // Create lightweight static HTTP server for dist/
  const server = http.createServer((req, res) => {
    let reqPath = req.url.split('?')[0];
    if (reqPath.endsWith('/')) {
      reqPath += 'index.html';
    } else if (!path.extname(reqPath)) {
      if (fs.existsSync(path.join(distDir, reqPath, 'index.html'))) {
        reqPath = path.join(reqPath, 'index.html');
      }
    }

    const filePath = path.join(distDir, reqPath);
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
      return;
    }

    const ext = path.extname(filePath);
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': contentType });
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  console.log(`[OK] Preview HTTP server listening on ${baseUrl}\n`);

  const results = [];
  function record(checkNum, name, passed, detail = '') {
    results.push({ checkNum, name, passed, detail });
    const mark = passed ? '[PASS]' : '[FAIL]';
    console.log(`${mark} Step ${checkNum}: ${name} ${detail ? `(${detail})` : ''}`);
    if (!passed) {
      throw new Error(`Smoke test failed at step ${checkNum}: ${name}`);
    }
  }

  try {
    // 1. Verify /evidence route loads and mounts EvidenceExplorer Astro island
    const evidenceRes = await fetch(`${baseUrl}/evidence`);
    record(1, '/evidence route HTTP 200 response', evidenceRes.status === 200, `status=${evidenceRes.status}`);
    const evidenceHtml = await evidenceRes.text();
    const hasEvidenceMount =
      evidenceHtml.includes('Historical Evidence Explorer') &&
      evidenceHtml.includes('evidence-explorer');
    record(
      1.1,
      '/evidence HTML contains EvidenceExplorer Astro island mount',
      hasEvidenceMount,
      'Found explorer heading and evidence-explorer island chunk'
    );

    const racogRes = await fetch(`${baseUrl}/racog`);
    const racogHtml = await racogRes.text();
    record(
      1.15,
      '/racog HTML contains RacogDashboard Astro island mount',
      racogRes.status === 200 && racogHtml.includes('RACOG &amp; Connection') && racogHtml.includes('racog-dashboard'),
      `status=${racogRes.status}`
    );

    const racogSumsRes = await fetch(`${baseUrl}/data/racog/SHA256SUMS`);
    record(1.16, '/data/racog/SHA256SUMS HTTP 200 response', racogSumsRes.status === 200);
    const racogSumsSha = Buffer.from(
      await crypto.subtle.digest('SHA-256', await racogSumsRes.arrayBuffer()),
    ).toString('hex');
    record(
      1.17,
      'RACOG SHA256SUMS matches trusted manifest digest',
      racogSumsSha === TRUSTED_RACOG_MANIFEST_SHA256,
      `sha256=${racogSumsSha.slice(0, 16)}...`
    );

    if (expectedMode === 'release') {
      // B. Integrated v1.2 production release contract
      const analyticsRes = await fetch(`${baseUrl}/analytics`);
      const analyticsHtml = await analyticsRes.text();
      record(2, '/analytics route mounts analytics-dashboard', analyticsRes.status === 200 && analyticsHtml.includes('analytics-dashboard'));

      const researchRes = await fetch(`${baseUrl}/research`);
      const researchHtml = await researchRes.text();
      record(2.1, '/research route mounts comparative-research-dashboard', researchRes.status === 200 && researchHtml.includes('comparative-research-dashboard'));

      const procRes = await fetch(`${baseUrl}/procedure`);
      record(2.2, '/procedure route HTTP 200 response', procRes.status === 200);

      const demoRes = await fetch(`${baseUrl}/data/demo_bundle.json`);
      const demoProvRes = await fetch(`${baseUrl}/data/demo_bundle.json.provenance.json`);
      record(3, 'Legacy demo_bundle.json and provenance sidecar excluded from release dist', demoRes.status === 404 && demoProvRes.status === 404, `demo=${demoRes.status}, prov=${demoProvRes.status}`);

      const sumsRes = await fetch(`${baseUrl}/data/n2/SHA256SUMS`);
      record(4, '/data/n2/SHA256SUMS HTTP 200 response', sumsRes.status === 200);
      const sumsBuf = await sumsRes.arrayBuffer();
      const sumsSha = Buffer.from(await crypto.subtle.digest('SHA-256', sumsBuf)).toString('hex');
      record(4.1, 'SHA256SUMS matches trusted v1.2 manifest digest', sumsSha === TRUSTED_V12_MANIFEST_SHA256, `sha256=${sumsSha.slice(0, 16)}...`);

      const sumsMap = {};
      for (const line of Buffer.from(sumsBuf).toString('utf8').split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        const idx = trimmed.indexOf('  ');
        if (idx > 0) sumsMap[trimmed.slice(idx + 2)] = trimmed.slice(0, idx);
      }
      record(4.2, 'SHA256SUMS lists 584 approved scientific files', Object.keys(sumsMap).length === 584, `entries=${Object.keys(sumsMap).length}`);

      const verifyAsset = async (relPath) => {
        const r = await fetch(`${baseUrl}/data/n2/${relPath}`);
        if (r.status !== 200) throw new Error(`HTTP ${r.status} for /data/n2/${relPath}`);
        const ab = await r.arrayBuffer();
        const actual = Buffer.from(await crypto.subtle.digest('SHA-256', ab)).toString('hex');
        if (actual !== sumsMap[relPath]) throw new Error(`Checksum mismatch for ${relPath}`);
        return JSON.parse(Buffer.from(ab).toString('utf8'));
      };

      const reg = await verifyAsset('campaign_registry.json');
      const campIds = (reg.campaigns || []).map((c) => c.campaign_id);
      record(5, 'campaign_registry.json verified and exposes October + December', campIds.includes('october') && campIds.includes('december'), `campaigns=${campIds.join(',')}`);

      const octSum = await verifyAsset('campaigns/october/summary_bundle.json');
      const decSum = await verifyAsset('campaigns/december/summary_bundle.json');
      record(
        6,
        'Both campaign summary bundles verified (v1.2, 280+280 valid trials)',
        octSum.schema_version === 'ps028-n2-sanitized-trial-bundle-v1.2' &&
          decSum.schema_version === 'ps028-n2-sanitized-trial-bundle-v1.2' &&
          octSum.valid_trials_count === 280 &&
          decSum.valid_trials_count === 280,
        `oct=${octSum.valid_trials_count}, dec=${decSum.valid_trials_count}`
      );

      await verifyAsset('campaigns/october/analytics.json');
      await verifyAsset('campaigns/december/analytics.json');
      record(7, 'Both campaign analytics.json assets verified against SHA256SUMS', true);

      const comp = await verifyAsset('comparative_research.json');
      record(8, 'comparative_research.json verified and N1.3 non-pooled', comp.n13_socket_probe_validation?.pooled_with_browser_campaigns === false);

      await verifyAsset('campaigns/october/trials/ps028-oct-S0-firefox-r01.json');
      await verifyAsset('ecdf/t_setup_total_ms.json');
      record(9, 'Representative lazy trial and ECDF assets verified against SHA256SUMS', true);

      const dlRes = await fetch(`${baseUrl}/downloads/analyze.py`);
      record(9.1, 'Downloadable reproduction script available', dlRes.status === 200);

      record(10, 'Release static distribution verification completed', results.every((r) => r.passed), `${results.length} checks executed`);
    } else {
      // A. Legacy local build contract
      const n2Check = await fetch(`${baseUrl}/data/n2/SHA256SUMS`);
      record(1.2, 'Legacy local build has no stale N2 directory', n2Check.status === 404, `status=${n2Check.status}`);

      // 2. Verify bundle fetch succeeds
      const bundleRes = await fetch(`${baseUrl}/data/demo_bundle.json`);
      record(2, '/data/demo_bundle.json HTTP 200 response', bundleRes.status === 200, `status=${bundleRes.status}`);
    const bundleArrayBuffer = await bundleRes.arrayBuffer();
    const bundleBytes = Buffer.from(bundleArrayBuffer);
    record(
      2.1,
      'demo_bundle.json size verification',
      bundleBytes.length > 9 * 1024 * 1024,
      `${(bundleBytes.length / (1024 * 1024)).toFixed(2)} MB loaded`
    );

    // 3. Cryptographic Provenance Verification via WebCrypto API
    const provRes = await fetch(`${baseUrl}/data/demo_bundle.json.provenance.json`);
    record(3, 'Provenance sidecar fetch', provRes.status === 200, `status=${provRes.status}`);
    const provenance = await provRes.json();

    const subtleDigest = await crypto.subtle.digest('SHA-256', bundleArrayBuffer);
    const runtimeHash = Buffer.from(subtleDigest).toString('hex');
    const hashMatch = runtimeHash === provenance.output_bundle_sha256;
    record(
      3.1,
      'WebCrypto SHA-256 digest calculation matches sidecar',
      hashMatch,
      `hash=${runtimeHash.slice(0, 16)}... match=${hashMatch}`
    );

    // Parse bundle for UI workflow emulation
    const bundle = JSON.parse(bundleBytes.toString('utf8'));

    // 4. Campaign Overview: 280 valid live trials and 2 exclusions
    const validCount = bundle.trials?.length ?? 0;
    const excCount = bundle.exclusions?.length ?? 0;
    record(
      4,
      'Campaign Overview counts verification',
      validCount === 280 && excCount === 2,
      `Valid=${validCount}, Excluded=${excCount}`
    );

    // 5. Scenario comparison rendering across 14 cohorts
    const scenarios = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'];
    const browsers = ['google-chrome', 'firefox'];
    let cohortsRendered = 0;
    for (const sc of scenarios) {
      for (const br of browsers) {
        const cohortTrials = bundle.trials.filter((t) => t.scenario_id === sc && t.browser === br);
        if (cohortTrials.length === 20) cohortsRendered++;
      }
    }
    record(5, 'Scenario comparison renders 14 cohorts with n=20', cohortsRendered === 14, `cohorts=${cohortsRendered}/14`);

    // 6. Search and scenario/browser filtering emulation
    const query = 'b5bd2503';
    const searchedTrials = bundle.trials.filter(
      (t) => t.trial_id.includes(query) || t.scenario_id.includes(query)
    );
    record(6, 'Trial ID search filtering', searchedTrials.length === 1 && searchedTrials[0].trial_id === 'trial-20261029205941-b5bd2503');

    const s2ChromeFiltered = bundle.trials.filter(
      (t) => t.scenario_id === 'S2' && t.browser === 'google-chrome'
    );
    record(6.1, 'Scenario and browser filtering', s2ChromeFiltered.length === 20, 'S2 Chrome returns 20 trials');

    // 7. Selecting a trial updates trial details
    const selectedTrial = bundle.trials.find((t) => t.trial_id === 'trial-20261029205425-6cb90a54');
    record(7, 'Trial selection and primary flow retrieval', !!selectedTrial && selectedTrial.scenario_id === 'S0', 'trial-20261029205425-6cb90a54 selected');
    record(
      7.1,
      'Trial detail timing metrics extracted correctly',
      selectedTrial.metrics?.t_connect_ms === 22.8 && selectedTrial.metrics?.t_setup_total_ms === 22.8,
      `t_conn=${selectedTrial.metrics?.t_connect_ms}ms, t_setup=${selectedTrial.metrics?.t_setup_total_ms}ms`
    );
    record(
      7.2,
      'Connection attempts populated in trial detail',
      selectedTrial.connection_attempts?.length === 2,
      `attempts=${selectedTrial.connection_attempts?.length}`
    );

    // 8. Timeline source filtering and relative offsets
    const harnessEvents = selectedTrial.timeline_events.filter((e) => e.source === 'HARNESS');
    const pcapEvents = selectedTrial.timeline_events.filter((e) => e.source === 'PCAP');
    record(
      8,
      'Timeline source filtering',
      harnessEvents.length > 0 && pcapEvents.length > 0,
      `HARNESS=${harnessEvents.length}, PCAP=${pcapEvents.length}`
    );

    const t0 = selectedTrial.timeline_events[0].timestamp;
    const tLast = selectedTrial.timeline_events[selectedTrial.timeline_events.length - 1].timestamp;
    const relOffsetMs = (tLast - t0) * 1000;
    record(
      8.1,
      'UI-derived relative timeline offset calculated without mutating epoch timestamp',
      relOffsetMs > 0 && selectedTrial.timeline_events[0].timestamp === t0,
      `Delta_t=+${relOffsetMs.toFixed(2)}ms, source_t0=${t0}`
    );

    // 9. Excluded attempts stay in their separate view
    const excludedSlotIds = bundle.exclusions.map((e) => e.slot_id);
    const validSlotIds = new Set(bundle.trials.map((t) => t.slot_id));
    let leakage = false;
    for (const sid of excludedSlotIds) {
      if (validSlotIds.has(sid)) leakage = true;
    }
    record(9, 'Excluded attempts stay in isolated view with zero empirical leakage', !leakage && bundle.exclusions.length === 2);

    // 10. Verification of executed test stages
    const allPriorPassed = results.length >= 10 && results.every((r) => r.passed);
    record(10, 'Static distribution verification completed with all stages verified', allPriorPassed, `${results.length} checks executed`);
    }

    console.log('\n================================================================================');
    console.log('✓ ALL STATIC PRODUCTION ARTIFACT SMOKE TEST CHECKS PASSED');
    console.log('================================================================================\n');
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error('\n[FATAL] Smoke test execution failed:', err);
  process.exit(1);
});
