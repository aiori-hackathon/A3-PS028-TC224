import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  doMetricsCoincideAcrossCells,
  getCellMetricBinding,
} from '../src/lib/research/n3-metric-helpers.ts';

test('1. All 42 genuine N3 v1.2 cells reconcile ipv4_count == qualified_fallback and timing medians', () => {
  const bundlePath = path.resolve(
    process.cwd(),
    '../../research/release-data/n3-v1.2/n3_observatory_bundle.json'
  );
  const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf-8'));
  const allCells = [
    ...bundle.n33_crossover.cells,
    ...bundle.n34_dns_rtt.cells,
    ...bundle.n35_syn_loss.cells,
  ];
  assert.equal(allCells.length, 42);
  assert.equal(doMetricsCoincideAcrossCells(allCells), true);

  const calcMedian = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 === 1 ? s[mid] : Number(((s[mid - 1] + s[mid]) / 2).toFixed(2));
  };

  for (const c of allCells) {
    const ipv4 = getCellMetricBinding(c, 'ipv4_prob');
    const fb = getCellMetricBinding(c, 'fallback_prob');
    assert.equal(ipv4.numerator, c.ipv4_count);
    assert.equal(fb.numerator, c.qualified_fallback);
    assert.equal(ipv4.denominator, c.eligible);
    assert.equal(fb.denominator, c.eligible);
    assert.equal(ipv4.probability, fb.probability);

    for (const metric of ['dns_to_payload_ms', 'dns_response_to_payload_ms', 't_connect_ms', 't_setup_total_ms']) {
      if (c[metric] && c.trial_series?.[metric]?.length) {
        assert.ok(Math.abs(c[metric].median - calcMedian(c.trial_series[metric])) <= 0.01);
      }
    }
    if (c.campaign === 'N3.4' && c.a_to_aaaa_gap_ms && c.trial_series?.a_to_aaaa_gap_ms?.length) {
      assert.ok(Math.abs(c.a_to_aaaa_gap_ms.median - calcMedian(c.trial_series.a_to_aaaa_gap_ms)) <= 0.01);
    }
  }
});

test('2. Synthetic non-coincident fixture renders distinct IPv4 selection vs qualified fallback bindings', () => {
  const syntheticCell = {
    campaign: 'N3.3',
    browser: 'google-chrome',
    ipv6_rtt_ms: 350,
    dns_aaaa_delay_ms: 0,
    ipv6_syn_loss_pct: 0,
    planned: 20,
    attempted: 20,
    resolved: 20,
    eligible: 20,
    direct_ipv6: 5,
    direct_ipv4: 4,
    qualified_fallback: 11,
    other_valid: 0,
    ipv4_count: 15,
    ipv4_prob: 0.75,
    ipv4_wilson_95ci: [0.53, 0.89],
    ipv4_sensitivity_bounds: [0.75, 0.75],
    fallback_prob: 0.55,
    fallback_wilson_95ci: [0.34, 0.74],
    fallback_sensitivity_bounds: [0.55, 0.55],
    cad_ms: null,
    t_connect_ms: null,
    t_setup_total_ms: null,
    dns_to_payload_ms: null,
  };

  assert.equal(doMetricsCoincideAcrossCells([syntheticCell]), false);

  const ipv4 = getCellMetricBinding(syntheticCell, 'ipv4_prob');
  const fb = getCellMetricBinding(syntheticCell, 'fallback_prob');

  assert.equal(ipv4.numerator, 15);
  assert.equal(ipv4.probability, 0.75);
  assert.deepEqual(ipv4.ci, [0.53, 0.89]);

  assert.equal(fb.numerator, 11);
  assert.equal(fb.probability, 0.55);
  assert.deepEqual(fb.ci, [0.34, 0.74]);

  assert.notEqual(ipv4.numerator, fb.numerator);
  assert.notEqual(ipv4.probability, fb.probability);
});
