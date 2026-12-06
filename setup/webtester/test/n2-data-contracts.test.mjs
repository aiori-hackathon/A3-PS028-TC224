import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  APPROVED_PUBLIC_RELEASE_SCHEMAS,
  TRUSTED_V12_MANIFEST_SHA256,
  resolveCampaignEntry,
  assertFiniteOrNullMetrics,
  SUPPORTED_TRIAL_BUNDLE_SCHEMAS,
} from '../src/lib/n2-data-contracts.ts';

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

test('SUPPORTED_TRIAL_BUNDLE_SCHEMAS accepts v1, v1.1, and v1.2 while APPROVED_PUBLIC_RELEASE_SCHEMAS admits only v1.2', () => {
  assert.ok(SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1'));
  assert.ok(SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1.1'));
  assert.ok(SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1.2'));
  assert.ok(!SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v99'));

  assert.equal(APPROVED_PUBLIC_RELEASE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1.2'), true);
  assert.equal(APPROVED_PUBLIC_RELEASE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1.1'), false);
  assert.equal(APPROVED_PUBLIC_RELEASE_SCHEMAS.has('ps028-n2-sanitized-trial-bundle-v1'), false);
  assert.match(TRUSTED_V12_MANIFEST_SHA256, /^[a-f0-9]{64}$/);
});
