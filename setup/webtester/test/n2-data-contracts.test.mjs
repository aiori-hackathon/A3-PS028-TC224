import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveCampaignEntry, assertFiniteOrNullMetrics, SUPPORTED_TRIAL_BUNDLE_SCHEMAS } from '../src/lib/n2-data-contracts.ts';

test('resolveCampaignEntry rejects unknown or duplicate campaigns without silent fallback', () => {
  const registry = {
    schema_version: 'ps028-n2-campaign-registry-v1',
    comparative_research_path: 'comparative_research.json',
    campaigns: [
      { campaign_id: 'october', label: 'October Campaign' },
      { campaign_id: 'december', label: 'December Campaign' },
    ],
  };

  assert.equal(resolveCampaignEntry(registry, 'october').label, 'October Campaign');
  assert.equal(resolveCampaignEntry(registry, 'december').label, 'December Campaign');
  assert.throws(() => resolveCampaignEntry(registry, 'january'), /Unknown campaign_id/);

  const dupRegistry = {
    ...registry,
    campaigns: [...registry.campaigns, { campaign_id: 'december', label: 'Dup' }],
  };
  assert.throws(() => resolveCampaignEntry(dupRegistry, 'december'), /Duplicate campaign_id/);
});

test('assertFiniteOrNullMetrics allows null and finite numbers, rejects NaN/strings', () => {
  assertFiniteOrNullMetrics({ t_connect_ms: 20.5, cad_ms: null });
  assert.throws(() => assertFiniteOrNullMetrics({ cad_ms: Number.NaN }), /Invalid metric value/);
  assert.throws(() => assertFiniteOrNullMetrics({ cad_ms: 'STRUCTURALLY_INAPPLICABLE' }), /Invalid metric value/);
});

test('SUPPORTED_TRIAL_BUNDLE_SCHEMAS accepts v1 and v1.1 and rejects unknown versions', () => {
  assert.ok(SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1'));
  assert.ok(SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1.1'));
  assert.ok(!SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v99'));
});
