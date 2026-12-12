import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareRacogData, TRUSTED_RACOG_MANIFEST_SHA256 } from '../scripts/prepare-racog-data.mjs';
import {
  assertRacogE6SensitivitySchema,
  assertRacogRetrospectiveSchema,
  assertRacogSummarySchema,
  assertRacogValidationTrialsSchema,
} from '../src/lib/research/racog-data-contracts.ts';
import {
  buildFilteredTrialsCsv,
  computeE6SensitivityMatrixFromRows,
  computeE7AggregationFromTrials,
  computeE8BoundaryFromTrials,
  DEFAULT_TRIAL_FILTERS,
  evaluateSignedDecomposition,
  fetchVerifiedRacogSummary,
  filterValidationTrials,
  verifyRacogArtifacts,
} from '../src/lib/research/racog-research-adapter.ts';
import { computeClientSha256Hex } from '../src/lib/n2-evidence-adapter.ts';
import {
  buildRacogPdfFilename,
  buildRacogScientificPdfDocument,
} from '../src/lib/research/racog-pdf-generator.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const RACOG_RELEASE_DIR = path.resolve(__dirname, '../../../research/release-data/racog-v0.3');

const summary = JSON.parse(fs.readFileSync(path.join(RACOG_RELEASE_DIR, 'racog_summary.json'), 'utf8'));
const valTrials = JSON.parse(fs.readFileSync(path.join(RACOG_RELEASE_DIR, 'racog_validation_trials.json'), 'utf8'));
const e6Sens = JSON.parse(fs.readFileSync(path.join(RACOG_RELEASE_DIR, 'racog_e6_sensitivity.json'), 'utf8'));
const retroPath = path.join(RACOG_RELEASE_DIR, 'racog_retrospective_browser.json');
const retro = fs.existsSync(retroPath) ? JSON.parse(fs.readFileSync(retroPath, 'utf8')) : null;

test('1. RACOG schema validation accepts authentic export and rejects malformed or browser-labeled RVC payloads', () => {
  assertRacogSummarySchema(summary);
  assertRacogValidationTrialsSchema(valTrials);
  assertRacogE6SensitivitySchema(e6Sens);
  if (retro) assertRacogRetrospectiveSchema(retro);

  assert.throws(() => assertRacogSummarySchema(null), /JSON object/);
  assert.throws(
    () => assertRacogSummarySchema({ ...summary, schema_version: 'bad-version' }),
    /Unsupported RACOG summary/,
  );

  const badTrials = structuredClone(valTrials);
  badTrials.trials[0].variant_id = 'google-chrome';
  assert.throws(() => assertRacogValidationTrialsSchema(badTrials), /Browser label/);

  const dupTrials = structuredClone(valTrials);
  dupTrials.trials[1].public_trial_id = dupTrials.trials[0].public_trial_id;
  assert.throws(() => assertRacogValidationTrialsSchema(dupTrials), /Duplicate public_trial_id/);
});

test('2. Data export preparation verifies SHA256SUMS and stages cleanly into isolated temp directory', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'racog-prep-ok-'));
  try {
    const res = prepareRacogData(RACOG_RELEASE_DIR, {
      expectedManifestSha256: TRUSTED_RACOG_MANIFEST_SHA256,
      releaseMode: true,
      dataRoot: tmp,
    });
    assert.equal(res.staged, true);
    assert.ok(fs.existsSync(path.join(tmp, 'racog', 'SHA256SUMS')));
    assert.ok(fs.existsSync(path.join(tmp, 'racog', 'racog_summary.json')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('3. Missing, tampered, and unmanifested data fail closed and clear stale outputs', async () => {
  const tmpSrc = fs.mkdtempSync(path.join(os.tmpdir(), 'racog-tamper-src-'));
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'racog-tamper-data-'));
  try {
    // Seed a stale staged file first
    fs.mkdirSync(path.join(tmpData, 'racog'), { recursive: true });
    fs.writeFileSync(path.join(tmpData, 'racog', 'stale.json'), '{}');

    // Missing source dir in release mode clears stale output and throws
    assert.throws(
      () =>
        prepareRacogData(undefined, {
          releaseMode: true,
          dataRoot: tmpData,
        }),
      /PS028_RACOG_DATA_DIR is required/,
    );

    fs.mkdirSync(path.join(tmpData, 'racog'), { recursive: true });
    fs.writeFileSync(path.join(tmpData, 'racog', 'stale.json'), '{}');

    assert.throws(
      () =>
        prepareRacogData(path.join(tmpSrc, 'nonexistent'), {
          releaseMode: true,
          dataRoot: tmpData,
        }),
      /does not exist/,
    );
    assert.equal(fs.existsSync(path.join(tmpData, 'racog')), false);

    // Copy authentic release, then tamper with summary -> fails closed
    for (const f of fs.readdirSync(RACOG_RELEASE_DIR)) {
      fs.copyFileSync(path.join(RACOG_RELEASE_DIR, f), path.join(tmpSrc, f));
    }
    fs.writeFileSync(path.join(tmpSrc, 'racog_summary.json'), '{"tampered":true}');
    assert.throws(
      () => prepareRacogData(tmpSrc, { releaseMode: true, dataRoot: tmpData }),
      /checksum mismatch/i,
    );

    // Extra unmanifested file -> fails closed
    fs.copyFileSync(path.join(RACOG_RELEASE_DIR, 'racog_summary.json'), path.join(tmpSrc, 'racog_summary.json'));
    fs.writeFileSync(path.join(tmpSrc, 'unexpected.txt'), 'bad');
    assert.throws(
      () => prepareRacogData(tmpSrc, { releaseMode: true, dataRoot: tmpData }),
      /Unexpected unmanifested file/,
    );

    // Browser-side WebCrypto verifier fails closed on tampered payload
    const manifestBytes = fs.readFileSync(path.join(RACOG_RELEASE_DIR, 'SHA256SUMS'));
    const tamperedSumBytes = new TextEncoder().encode('{"tampered":true}');
    await assert.rejects(
      () =>
        fetchVerifiedRacogSummary({
          fetchImpl: async (url) => {
            if (String(url).endsWith('/SHA256SUMS')) return new Response(manifestBytes, { status: 200 });
            return new Response(tamperedSumBytes, { status: 200 });
          },
        }),
      /RACOG_INTEGRITY_FAILURE/,
    );

    const report = await verifyRacogArtifacts({
      loadedAssets: ['racog_summary.json'],
      fetchImpl: async (url) => {
        if (String(url).endsWith('/SHA256SUMS')) return new Response(manifestBytes, { status: 200 });
        if (String(url).endsWith('/racog_summary.json')) return new Response(tamperedSumBytes, { status: 200 });
        return new Response('Not found', { status: 404 });
      },
    });
    assert.equal(report.manifestTrustStatus, 'TRUSTED_ANCHOR_MATCH');
    assert.equal(report.rows.find((r) => r.id === 'summary')?.status, 'HASH_MISMATCH');
  } finally {
    fs.rmSync(tmpSrc, { recursive: true, force: true });
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});

test('4. Exact trial and cell accounting across 2,350 mandatory acquisitions', () => {
  assert.equal(summary.populations.total_mandatory_acquisitions, 2350);
  assert.equal(summary.populations.pilot_observations, 270);
  assert.equal(summary.populations.calibration_observations, 1120);
  assert.equal(summary.populations.confirmatory_observations, 960);
  assert.equal(summary.populations.confirmatory_cells, 38);
  assert.equal(summary.cell_accounting.length, 38);
  assert.equal(valTrials.trials.length, 960);
  assert.equal(e6Sens.rows.length, 270);
  assert.equal(summary.evaluations.original_frozen.verdict, 'RACOG_V0_3_VALIDATION_FAILED');
  assert.equal(summary.evaluations.original_frozen.passed_count, 10);
  assert.equal(summary.evaluations.corrected_reanalysis.verdict, 'RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED');
  assert.equal(summary.evaluations.corrected_reanalysis.passed_count, 12);
});

test('5 & 6. Signed metric handling and strict null-value preservation (never coerced to 0)', () => {
  const negE2 = valTrials.trials.filter((t) => t.experiment_id === 'E2' && t.gp_ms !== null && t.gp_ms < 0);
  assert.ok(negE2.length >= 60, 'E2 CAD150/CAD200 must preserve negative GP values');
  assert.ok(negE2.some((t) => (t.delta_f_ms ?? 0) < -90), 'Negative ΔF must remain signed');

  const dropWaitall = valTrials.trials.filter(
    (t) => t.experiment_id === 'E5' && t.condition_label === 'https_drop_controlled' && t.variant_id === 'RVC-WAITALL',
  );
  assert.equal(dropWaitall.length, 20);
  for (const t of dropWaitall) {
    assert.equal(t.gp_ms, null);
    assert.equal(t.cw_minus_q_ms, null);
    assert.equal(t.delta_i_ms, null);
    assert.notEqual(t.racog_p_eligibility, 'ELIGIBLE');
  }
  const unavailableDecomp = evaluateSignedDecomposition(dropWaitall[0], 'MEASURED_EVIDENCE');
  assert.equal(unavailableDecomp.available, false);
  assert.equal(unavailableDecomp.gp, null);
});

test('7 & 12. Decomposition identity holds across all eligible trials and measured/illustrative modes stay separated', () => {
  const eligible = valTrials.trials.filter((t) => t.racog_p_eligibility === 'ELIGIBLE');
  assert.equal(eligible.length, 940);
  for (const t of eligible) {
    const res = evaluateSignedDecomposition(t, 'MEASURED_EVIDENCE');
    assert.equal(res.available, true);
    assert.equal(res.isEmpirical, true);
    assert.equal(res.identityVerified, true, `Identity failed on ${t.public_trial_id}`);
    assert.ok(Math.abs(res.residual ?? 1) < 1e-6);
  }

  const illus = evaluateSignedDecomposition(
    { delta_i_ms: 1.5, delta_f_ms: -50.0, delta_s_ms: 0.0, delta_t_ms: 0.5 },
    'ILLUSTRATIVE_CALCULATOR',
  );
  assert.equal(illus.isEmpirical, false);
  assert.equal(illus.mode, 'ILLUSTRATIVE_CALCULATOR');
  assert.equal(illus.gp, -48.0);
});

test('8. E6 sensitivity matrix computed dynamically from 270 authoritative rows matches expected values', () => {
  const matrix = computeE6SensitivityMatrixFromRows(e6Sens.rows);
  assert.equal(matrix.length, 9);
  const find = (v, p) => matrix.find((c) => c.variant_id === v && c.reference_policy_id === p);

  assert.ok(Math.abs(find('RVC-BASE', 'D04-TCP-RD50-CAD250-FT').mean_gp_ms - 3.0544) < 1e-3);
  assert.ok(Math.abs(find('RVC-BASE', 'D04-TCP-RD50-CAD250-FR-D10').mean_gp_ms - 243.0544) < 1e-3);
  assert.ok(Math.abs(find('RVC-BASE', 'D04-TCP-RD50-CAD250-FR-D100').mean_gp_ms - 153.0544) < 1e-3);

  assert.ok(Math.abs(find('RVC-FR-D10', 'D04-TCP-RD50-CAD250-FT').mean_gp_ms - -238.4934) < 1e-3);
  assert.ok(Math.abs(find('RVC-FR-D10', 'D04-TCP-RD50-CAD250-FR-D10').mean_gp_ms - 1.5066) < 1e-3);
  assert.ok(Math.abs(find('RVC-FR-D10', 'D04-TCP-RD50-CAD250-FR-D100').mean_gp_ms - -88.4934) < 1e-3);

  assert.ok(Math.abs(find('RVC-FR-D100', 'D04-TCP-RD50-CAD250-FT').mean_gp_ms - -147.3353) < 1e-3);
  assert.ok(Math.abs(find('RVC-FR-D100', 'D04-TCP-RD50-CAD250-FR-D10').mean_gp_ms - 92.6647) < 1e-3);
  assert.ok(Math.abs(find('RVC-FR-D100', 'D04-TCP-RD50-CAD250-FR-D100').mean_gp_ms - 2.6647) < 1e-3);
});

test('9. E7 aggregation matches regression Cw-Q deltas and RACOG-P-C means', () => {
  const e7 = computeE7AggregationFromTrials(valTrials.trials);
  assert.equal(e7.length, 4);
  const byMs = Object.fromEntries(e7.map((r) => [r.delayMs, r]));
  assert.ok(Math.abs(byMs[0].increaseVsBaselineMs - 0) < 1e-4);
  assert.ok(Math.abs(byMs[0].meanGpMs - 0.5782) < 1e-3);
  assert.ok(Math.abs(byMs[100].increaseVsBaselineMs - 102.0302) < 1e-3);
  assert.ok(Math.abs(byMs[100].meanGpMs - 1.054) < 1e-3);
  assert.ok(Math.abs(byMs[250].increaseVsBaselineMs - 254.0869) < 1e-3);
  assert.ok(Math.abs(byMs[250].meanGpMs - 2.211) < 1e-3);
  assert.ok(Math.abs(byMs[500].increaseVsBaselineMs - 503.4689) < 1e-3);
  assert.ok(Math.abs(byMs[500].meanGpMs - 2.0443) < 1e-3);
});

test('10. E8 boundary accounting preserves ±0.5 ms exclusion distinct from missing observations', () => {
  const e8 = computeE8BoundaryFromTrials(valTrials.trials);
  assert.equal(e8.length, 3);
  const g48 = e8.find((r) => r.nominalDelayMs === 48);
  const g50 = e8.find((r) => r.nominalDelayMs === 50);
  const g52 = e8.find((r) => r.nominalDelayMs === 52);
  assert.equal(g48.firstSynIpv6, 20);
  assert.equal(g48.boundaryExcludedCount, 0);
  assert.equal(g50.firstSynIpv6, 8);
  assert.equal(g50.firstSynIpv4, 12);
  assert.equal(g50.boundaryExcludedCount, 3);
  assert.equal(g50.missingB6MinusA0Count, 0);
  assert.equal(g52.firstSynIpv4, 20);
  assert.equal(g52.boundaryExcludedCount, 0);
});

test('11. Eligibility filtering & CSV export consistency', () => {
  const inelig = filterValidationTrials(valTrials.trials, {
    ...DEFAULT_TRIAL_FILTERS,
    eligibility: 'INELIGIBLE',
  });
  assert.equal(inelig.length, 20);
  const csv = buildFilteredTrialsCsv(inelig);
  const lines = csv.trim().split('\n');
  assert.equal(lines.length, 21);

  const e5Wait = filterValidationTrials(valTrials.trials, {
    ...DEFAULT_TRIAL_FILTERS,
    experiment: 'E5',
    variant: 'RVC-WAITALL',
    failureMode: 'OK_ONLY',
  });
  assert.equal(e5Wait.length, 80);
});

test('13. RACOG PDF report generation matches selected experiments and fails closed when empty', () => {
  assert.throws(
    () =>
      buildRacogScientificPdfDocument(summary, valTrials.trials, {
        experiments: [],
        sections: ['overview'],
      }),
    /At least one experiment/,
  );

  const cfg = {
    experiments: ['E5', 'E7'],
    sections: ['overview', 'e7_invariance', 'validation_matrix'],
  };
  assert.equal(buildRacogPdfFilename(cfg), 'ps028-racog-v0.3-e5-e7.pdf');
  const doc = buildRacogScientificPdfDocument(summary, valTrials.trials, cfg);
  const ab = doc.output('arraybuffer');
  assert.ok(ab.byteLength > 2000);
  const head = new TextDecoder().decode(ab.slice(0, 8));
  assert.ok(head.startsWith('%PDF-'));
});
