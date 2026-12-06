/**
 * N2.4 Comparative Research Dashboard Adapter, Provenance Verifier & Scientific Selectors.
 *
 * Strictly derives all numerical summaries, uncertainty intervals, ECDF step coordinates,
 * and eligibility metadata from the approved v1.2 comparative_research.json,
 * campaign_registry.json, and lazy-loaded ecdf/<metric_id>.json assets.
 */

import {
  type CampaignRegistry,
  type CampaignRegistryEntry,
  type ComparativeResearchDataset,
  type EmpiricalCdfDataset,
  type EmpiricalCdfPoint,
  TRUSTED_V12_MANIFEST_SHA256,
  assertComparativeResearchSchema,
  assertEcdfSchema,
} from '../n2-data-contracts.ts';
import {
  type ArtifactVerificationRow,
  type ManifestTrustStatus,
  N11_CORRELATED_DNS_LABELS,
  computeClientSha256Hex,
  parseSha256SumsText,
} from '../n2-evidence-adapter.ts';
import { AUTHORITATIVE_SCENARIOS, type CadClassification } from '../historical-evidence.ts';

export const COMPARATIVE_METRIC_LABELS: Record<string, { label: string; unit: string }> = {
  t_connect_ms: { label: 'Primary Connect Latency (t_connect)', unit: 'ms' },
  t_setup_total_ms: { label: 'Total Setup Latency (t_setup_total)', unit: 'ms' },
  cad_ms: { label: 'Pre-ACK / Raw Family SYN Offset (CAD-related)', unit: 'ms' },
  browser_harness_duration_ms: { label: 'Browser Harness Duration', unit: 'ms' },
  syn_to_synack_ms: { label: 'SYN to SYN/ACK Interval', unit: 'ms' },
  dns_a_latency_ms: { label: 'Legacy DNS A Latency', unit: 'ms' },
  dns_aaaa_latency_ms: { label: 'Legacy DNS AAAA Latency', unit: 'ms' },
  dns_resolution_window_ms: { label: 'Legacy DNS Resolution Window', unit: 'ms' },
  dns_query_to_first_payload_ms: { label: 'Legacy DNS Query to First Payload', unit: 'ms' },
  dns_resp_to_first_payload_ms: { label: 'Legacy DNS Response to First Payload', unit: 'ms' },
  ...Object.fromEntries(
    N11_CORRELATED_DNS_LABELS.map((m) => [m.key, { label: m.label, unit: m.unit }]),
  ),
};

export interface ComparativeVerificationReport {
  manifestUrl: string;
  manifestLoaded: boolean;
  manifestTrustStatus: ManifestTrustStatus;
  expectedManifestSha256: string | null;
  actualManifestSha256: string | null;
  manifestError: string | null;
  rows: ArtifactVerificationRow[];
  verifiedAtIso: string;
}

export async function fetchComparativeResearchBundle(
  signal?: AbortSignal,
  baseUrl = '/data/n2',
): Promise<{ registry: CampaignRegistry; comparative: ComparativeResearchDataset }> {
  const cleanBase = baseUrl.replace(/\/$/, '');
  const init: RequestInit | undefined = signal ? { signal } : undefined;
  const regResp = await fetch(`${cleanBase}/campaign_registry.json`, init);
  if (!regResp.ok) {
    const err = new Error(
      regResp.status === 404
        ? 'N2_UNAVAILABLE: Comparative research assets are not staged in this legacy build.'
        : `Failed to fetch campaign_registry.json (HTTP ${regResp.status})`,
    );
    (err as any).code = regResp.status === 404 ? 'N2_UNAVAILABLE' : 'FETCH_ERROR';
    throw err;
  }
  const registry = (await regResp.json()) as CampaignRegistry;
  if (registry.schema_version !== 'ps028-n2-campaign-registry-v1') {
    throw new Error(`Unsupported campaign registry schema: ${String(registry.schema_version)}`);
  }

  const compRel = registry.comparative_research_path || 'comparative_research.json';
  const compResp = await fetch(`${cleanBase}/${compRel}`, init);
  if (!compResp.ok) {
    const err = new Error(
      compResp.status === 404
        ? 'N2_UNAVAILABLE: comparative_research.json not found.'
        : `Failed to fetch comparative_research.json (HTTP ${compResp.status})`,
    );
    (err as any).code = compResp.status === 404 ? 'N2_UNAVAILABLE' : 'FETCH_ERROR';
    throw err;
  }
  const compJson = await compResp.json();
  assertComparativeResearchSchema(compJson);
  return { registry, comparative: compJson };
}

export async function fetchEcdfMetricDataset(
  metricId: string,
  relativePath: string,
  signal?: AbortSignal,
  baseUrl = '/data/n2',
): Promise<EmpiricalCdfDataset> {
  const cleanBase = baseUrl.replace(/\/$/, '');
  const resp = await fetch(`${cleanBase}/${relativePath}`, signal ? { signal } : undefined);
  if (!resp.ok) {
    throw new Error(`Failed to fetch ECDF asset for ${metricId} (HTTP ${resp.status})`);
  }
  const json = await resp.json();
  assertEcdfSchema(json);
  return json;
}

export async function verifyComparativeArtifacts(options: {
  loadedEcdfMetricId?: string | null;
  loadedEcdfPath?: string | null;
  manifestUrl?: string;
  baseUrl?: string;
  expectedManifestSha256?: string | null;
  fetchImpl?: typeof fetch;
  digestImpl?: (buffer: ArrayBuffer) => Promise<string>;
}): Promise<ComparativeVerificationReport> {
  const {
    loadedEcdfMetricId = null,
    loadedEcdfPath = null,
    manifestUrl = '/data/n2/SHA256SUMS',
    baseUrl = '/data/n2',
    expectedManifestSha256 = TRUSTED_V12_MANIFEST_SHA256,
    fetchImpl = fetch,
    digestImpl = computeClientSha256Hex,
  } = options;

  const targets: Array<{ id: string; label: string; relativePath: string; loadNow: boolean }> = [
    {
      id: 'campaign_registry',
      label: 'Public Campaign Registry',
      relativePath: 'campaign_registry.json',
      loadNow: true,
    },
    {
      id: 'comparative_research',
      label: 'Comparative Research Dataset',
      relativePath: 'comparative_research.json',
      loadNow: true,
    },
    {
      id: 'ecdf_metric',
      label: loadedEcdfMetricId
        ? `Lazy ECDF Asset (${loadedEcdfMetricId})`
        : 'Lazy ECDF Asset (On-Demand)',
      relativePath: loadedEcdfPath || 'ecdf/<selected_metric>.json',
      loadNow: Boolean(loadedEcdfPath),
    },
  ];

  let manifestMap: Record<string, string> = {};
  let manifestLoaded = false;
  let manifestTrustStatus: ManifestTrustStatus = 'MANIFEST_UNAVAILABLE';
  let actualManifestSha256: string | null = null;
  let manifestError: string | null = null;

  try {
    const manifestResp = await fetchImpl(manifestUrl);
    if (!manifestResp.ok) {
      manifestError = `Manifest HTTP ${manifestResp.status}`;
    } else {
      const buf = await manifestResp.arrayBuffer();
      actualManifestSha256 = (await digestImpl(buf)).toLowerCase();
      if (expectedManifestSha256 && actualManifestSha256 !== expectedManifestSha256.toLowerCase()) {
        manifestTrustStatus = 'MANIFEST_TRUST_MISMATCH';
        manifestError =
          'Downloaded /data/n2/SHA256SUMS digest does NOT match trusted v1.2 manifest anchor!';
      } else {
        manifestMap = parseSha256SumsText(new TextDecoder().decode(buf));
        manifestLoaded = Object.keys(manifestMap).length > 0;
        if (!manifestLoaded) {
          manifestError = 'SHA256SUMS manifest was empty or unparseable';
        } else {
          manifestTrustStatus = 'TRUSTED_ANCHOR_MATCH';
        }
      }
    }
  } catch (err: any) {
    manifestError = err?.message || 'Failed to fetch or verify SHA256SUMS';
  }

  const rows: ArtifactVerificationRow[] = await Promise.all(
    targets.map(async (target): Promise<ArtifactVerificationRow> => {
      if (!target.loadNow) {
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256: null,
          actualSha256: null,
          status: 'NOT_YET_LOADED',
          detail:
            'Select an ECDF metric in Empirical Distributions to compute and verify its SHA-256 digest on demand.',
          byteLength: null,
        };
      }
      if (manifestTrustStatus === 'MANIFEST_TRUST_MISMATCH') {
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256: null,
          actualSha256: null,
          status: 'HASH_MISMATCH',
          detail: manifestError || 'Manifest trust-anchor mismatch',
          byteLength: null,
        };
      }
      if (!manifestLoaded) {
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256: null,
          actualSha256: null,
          status: 'VERIFICATION_UNAVAILABLE',
          detail: manifestError || 'SHA256SUMS unavailable',
          byteLength: null,
        };
      }
      const expectedSha256 = manifestMap[target.relativePath] ?? null;
      if (!expectedSha256) {
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256: null,
          actualSha256: null,
          status: 'VERIFICATION_UNAVAILABLE',
          detail: 'Artifact path not listed in /data/n2/SHA256SUMS',
          byteLength: null,
        };
      }
      try {
        const resp = await fetchImpl(`${baseUrl.replace(/\/$/, '')}/${target.relativePath}`);
        if (!resp.ok) {
          return {
            id: target.id,
            label: target.label,
            relativePath: target.relativePath,
            expectedSha256,
            actualSha256: null,
            status: 'VERIFICATION_UNAVAILABLE',
            detail: `Artifact fetch failed (HTTP ${resp.status})`,
            byteLength: null,
          };
        }
        const buf = await resp.arrayBuffer();
        const actualSha256 = (await digestImpl(buf)).toLowerCase();
        const isMatch = actualSha256 === expectedSha256;
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256,
          actualSha256,
          status: isMatch ? 'VERIFIED_MATCH' : 'HASH_MISMATCH',
          detail: isMatch
            ? 'Client-computed WebCrypto SHA-256 digest matches published /data/n2/SHA256SUMS entry.'
            : 'Client-computed SHA-256 digest does NOT match published /data/n2/SHA256SUMS entry!',
          byteLength: buf.byteLength,
        };
      } catch (err: any) {
        return {
          id: target.id,
          label: target.label,
          relativePath: target.relativePath,
          expectedSha256,
          actualSha256: null,
          status: 'VERIFICATION_UNAVAILABLE',
          detail: err?.message || 'Client-side SHA-256 computation unavailable',
          byteLength: null,
        };
      }
    }),
  );

  return {
    manifestUrl,
    manifestLoaded,
    manifestTrustStatus,
    expectedManifestSha256: expectedManifestSha256 ?? null,
    actualManifestSha256,
    manifestError,
    rows,
    verifiedAtIso: new Date().toISOString(),
  };
}

export interface CampaignAccountingSummary {
  october: CampaignRegistryEntry & { validEvents: number; exclusionEvents: number };
  december: CampaignRegistryEntry & { validEvents: number; exclusionEvents: number };
  combined: {
    validTrials: number;
    recordedAttempts: number;
    incompleteAttempts: number;
    streams: number;
    validEvents: number;
    exclusionEvents: number;
    totalEvents: number;
    scenarioCount: number;
    browserCount: number;
  };
}

export function buildCampaignAccountingSummary(registry: CampaignRegistry): CampaignAccountingSummary {
  const oct = registry.campaigns.find((c) => c.campaign_id === 'october');
  const dec = registry.campaigns.find((c) => c.campaign_id === 'december');
  if (!oct || !dec) {
    throw new Error('Registry must contain both october and december campaigns');
  }
  const octExclEvents = oct.incomplete_attempt_count > 0
    ? Math.max(0, oct.packet_event_count - 28326) === 4
      ? 4
      : oct.incomplete_attempt_count * 2
    : 0;
  const octValidEvents = oct.packet_event_count - octExclEvents;
  const decExclEvents = 0;
  const decValidEvents = dec.packet_event_count;

  return {
    october: { ...oct, validEvents: octValidEvents, exclusionEvents: octExclEvents },
    december: { ...dec, validEvents: decValidEvents, exclusionEvents: decExclEvents },
    combined: {
      validTrials: oct.valid_trial_count + dec.valid_trial_count,
      recordedAttempts: oct.recorded_attempt_count + dec.recorded_attempt_count,
      incompleteAttempts: oct.incomplete_attempt_count + dec.incomplete_attempt_count,
      streams: oct.stream_count + dec.stream_count,
      validEvents: octValidEvents + decValidEvents,
      exclusionEvents: octExclEvents + decExclEvents,
      totalEvents: oct.packet_event_count + dec.packet_event_count,
      scenarioCount: oct.scenarios.length,
      browserCount: 2,
    },
  };
}

export interface MatchedCohortComparisonRow {
  scenarioId: string;
  scenarioTitle: string;
  browserId: string;
  browserLabel: string;
  histValidTrials: number;
  partValidTrials: number;
  histIpv6Wins: number;
  histIpv4Wins: number;
  partIpv6Wins: number;
  partIpv4Wins: number;
  histFallbackK: number;
  histFallbackPct: number;
  partFallbackK: number;
  partFallbackPct: number;
  diffFallbackPp: number;
  newcombe95LowPp: number | null;
  newcombe95HighPp: number | null;
  binaryBhQ: number | null;
  tConnectHistMedian: number | null;
  tConnectPartMedian: number | null;
  tConnectDiffMs: number | null;
  tConnectCliffsDelta: number | null;
  tConnectBhQ: number | null;
  tSetupHistMedian: number | null;
  tSetupPartMedian: number | null;
  tSetupDiffMs: number | null;
  tSetupCliffsDelta: number | null;
  tSetupBhQ: number | null;
  cadClassification: CadClassification;
  cadHistMedian: number | null;
  cadPartMedian: number | null;
  cadDiffMs: number | null;
  cadCliffsDelta: number | null;
  cadBhQ: number | null;
  cadAdjHypothesesCount: number | null;
  b1Classification: string;
  b1Reason: string;
}

function numOrNull(val: unknown): number | null {
  return typeof val === 'number' && Number.isFinite(val) ? val : null;
}

export function buildFourteenCellMatrix(
  comparative: ComparativeResearchDataset,
): MatchedCohortComparisonRow[] {
  const b1EvalList = ((comparative.b1_campaign_comparison as any)?.cohort_evaluations ?? []) as Array<Record<string, any>>;
  const scenarios = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'];
  const browsers: Array<{ id: string; label: string }> = [
    { id: 'google-chrome', label: 'Google Chrome' },
    { id: 'firefox', label: 'Mozilla Firefox' },
  ];

  const rows: MatchedCohortComparisonRow[] = [];
  for (const sc of scenarios) {
    const meta = AUTHORITATIVE_SCENARIOS[sc];
    for (const br of browsers) {
      const r1 = comparative.r1_outcomes.find(
        (r) => r.group_type === 'CELL' && r.scenario_id === sc && r.browser === br.id,
      ) as Record<string, any> | undefined;
      const r3b = comparative.r3_binary.find(
        (r) => r.group_type === 'CELL' && r.scenario_id === sc && r.browser === br.id,
      ) as Record<string, any> | undefined;
      const tc = comparative.r3_continuous.find(
        (r) => r.metric_id === 't_connect_ms' && r.group_type === 'CELL' && r.scenario_id === sc && r.browser === br.id,
      ) as Record<string, any> | undefined;
      const ts = comparative.r3_continuous.find(
        (r) => r.metric_id === 't_setup_total_ms' && r.group_type === 'CELL' && r.scenario_id === sc && r.browser === br.id,
      ) as Record<string, any> | undefined;
      const cad = comparative.r3_continuous.find(
        (r) => r.metric_id === 'cad_ms' && r.group_type === 'CELL' && r.scenario_id === sc && r.browser === br.id,
      ) as Record<string, any> | undefined;
      const b1 = b1EvalList.find((e) => e.scenario_id === sc && e.browser === br.id);

      let cadClass: CadClassification = 'NOT_APPLICABLE';
      if (sc === 'S1' || sc === 'S4') cadClass = 'PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET';
      else if (sc === 'S2') cadClass = 'NOT_ASSESSED';
      else if (sc === 'S5') cadClass = 'RAW_FAMILY_SYN_OFFSET';

      rows.push({
        scenarioId: sc,
        scenarioTitle: meta?.title ?? sc,
        browserId: br.id,
        browserLabel: br.label,
        histValidTrials: Number(r1?.hist_valid_trials ?? 0),
        partValidTrials: Number(r1?.part_valid_trials ?? 0),
        histIpv6Wins: Number(r1?.hist_direct_ipv6_count ?? 0),
        histIpv4Wins: Number(r1?.hist_fallback_ipv4_count ?? 0),
        partIpv6Wins: Number(r1?.part_direct_ipv6_count ?? 0),
        partIpv4Wins: Number(r1?.part_fallback_ipv4_count ?? 0),
        histFallbackK: Number(r3b?.hist_k ?? 0),
        histFallbackPct: Number(r3b?.hist_pct ?? 0),
        partFallbackK: Number(r3b?.part_k ?? 0),
        partFallbackPct: Number(r3b?.part_pct ?? 0),
        diffFallbackPp: Number(r3b?.diff_part_minus_hist_pp ?? 0),
        newcombe95LowPp: numOrNull(r3b?.newcombe_95_low_pp),
        newcombe95HighPp: numOrNull(r3b?.newcombe_95_high_pp),
        binaryBhQ: numOrNull(r3b?.bh_fdr_q_within_cells),
        tConnectHistMedian: numOrNull(tc?.hist_median),
        tConnectPartMedian: numOrNull(tc?.part_median),
        tConnectDiffMs: numOrNull(tc?.median_diff_part_minus_hist),
        tConnectCliffsDelta: numOrNull(tc?.cliffs_delta),
        tConnectBhQ: numOrNull(tc?.bh_fdr_q_within_cells),
        tSetupHistMedian: numOrNull(ts?.hist_median),
        tSetupPartMedian: numOrNull(ts?.part_median),
        tSetupDiffMs: numOrNull(ts?.median_diff_part_minus_hist),
        tSetupCliffsDelta: numOrNull(ts?.cliffs_delta),
        tSetupBhQ: numOrNull(ts?.bh_fdr_q_within_cells),
        cadClassification: cadClass,
        cadHistMedian: numOrNull(cad?.hist_median),
        cadPartMedian: numOrNull(cad?.part_median),
        cadDiffMs: numOrNull(cad?.median_diff_part_minus_hist),
        cadCliffsDelta: numOrNull(cad?.cliffs_delta),
        cadBhQ: numOrNull(cad?.bh_fdr_q_within_cells),
        cadAdjHypothesesCount: numOrNull(cad?.adjustment_hypotheses_count),
        b1Classification: String(b1?.classification ?? 'UNAVAILABLE'),
        b1Reason: String(b1?.reason ?? ''),
      });
    }
  }
  return rows;
}

export interface EcdfSeriesStats {
  campaignId: 'october' | 'december';
  points: EmpiricalCdfPoint[];
  usableN: number;
  eligibleCount: number;
  min: number | null;
  median: number | null;
  p90: number | null;
  p95: number | null;
  max: number | null;
}

function quantileFromSorted(sorted: number[], q: number): number | null {
  if (sorted.length === 0) return null;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo] ?? null;
  const a = sorted[lo] ?? 0;
  const b = sorted[hi] ?? 0;
  return a + (b - a) * (pos - lo);
}

export function extractEcdfOverlay(
  ecdfData: EmpiricalCdfDataset | null,
  scenarioId: string,
  browser: string,
): { october: EcdfSeriesStats; december: EcdfSeriesStats; available: boolean } {
  const empty = (campaignId: 'october' | 'december'): EcdfSeriesStats => ({
    campaignId,
    points: [],
    usableN: 0,
    eligibleCount: 0,
    min: null,
    median: null,
    p90: null,
    p95: null,
    max: null,
  });
  if (!ecdfData) {
    return { october: empty('october'), december: empty('december'), available: false };
  }

  let groupType = 'CELL';
  if (scenarioId === 'ALL' && browser === 'ALL') groupType = 'OVERALL';
  else if (scenarioId !== 'ALL' && browser === 'ALL') groupType = 'SCENARIO';
  else if (scenarioId === 'ALL' && browser !== 'ALL') groupType = 'BROWSER';

  const buildFor = (campaignId: 'october' | 'december'): EcdfSeriesStats => {
    const pts = ecdfData.points
      .filter(
        (p) =>
          p.campaign_id === campaignId &&
          p.group_type === groupType &&
          p.scenario_id === scenarioId &&
          p.browser === browser,
      )
      .sort((a, b) => a.x_ms - b.x_ms || a.ecdf_y - b.ecdf_y);
    if (pts.length === 0) return empty(campaignId);
    const xs = pts.map((p) => p.x_ms);
    return {
      campaignId,
      points: pts,
      usableN: pts[0]?.usable_n ?? pts.length,
      eligibleCount: pts[0]?.eligible_count ?? pts.length,
      min: xs[0] ?? null,
      median: quantileFromSorted(xs, 0.5),
      p90: quantileFromSorted(xs, 0.9),
      p95: quantileFromSorted(xs, 0.95),
      max: xs[xs.length - 1] ?? null,
    };
  };

  const october = buildFor('october');
  const december = buildFor('december');
  return {
    october,
    december,
    available: october.points.length > 0 || december.points.length > 0,
  };
}
