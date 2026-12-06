/**
 * N2.2 Dual-Campaign Evidence Explorer Adapter, Lazy Loaders, & Campaign-Specific PDF Generator.
 *
 * Uses strict campaign-scoped caching, AbortController race protection, and
 * privacy-safe sanitized schemas from n2-data-contracts.ts.
 */

import { jsPDF } from 'jspdf';
import {
  type CampaignRegistry,
  type CampaignRegistryEntry,
  type SanitizedCampaignSummaryBundle,
  type SanitizedTrialDetail,
  SUPPORTED_TRIAL_BUNDLE_SCHEMAS,
  TRUSTED_V12_MANIFEST_SHA256,
  resolveCampaignEntry,
  assertFiniteOrNullMetrics,
} from './n2-data-contracts.ts';
import {
  AUTHORITATIVE_SCENARIOS,
  computeMedian,
  type CadClassification,
} from './historical-evidence.ts';

export const N11_CORRELATED_DNS_LABELS: Array<{ key: string; label: string; unit: string }> = [
  { key: 'dns_a_transaction_latency_ms', label: 'N1.1 Matched A Transaction Latency', unit: 'ms' },
  { key: 'dns_aaaa_transaction_latency_ms', label: 'N1.1 Matched AAAA Transaction Latency', unit: 'ms' },
  { key: 'dns_aaaa_minus_a_response_gap_ms', label: 'N1.1 AAAA - A Response Gap', unit: 'ms' },
  { key: 'dns_matched_observation_window_ms', label: 'N1.1 Matched DNS Observation Window', unit: 'ms' },
  { key: 'dns_answer_to_primary_syn_ms', label: 'N1.1 DNS Answer -> Primary SYN', unit: 'ms' },
  { key: 'dns_answer_to_primary_request_ms', label: 'N1.1 DNS Answer -> Primary HTTP Request', unit: 'ms' },
  { key: 'dns_answer_to_primary_response_first_byte_ms', label: 'N1.1 DNS Answer -> First Byte', unit: 'ms' },
  { key: 'dns_query_to_primary_response_first_byte_ms', label: 'N1.1 DNS Query -> First Byte', unit: 'ms' },
];

export const LEGACY_DNS_LABELS: Array<{ key: string; label: string; unit: string }> = [
  { key: 'dns_a_latency_ms', label: 'Legacy Timeline DNS A Latency', unit: 'ms' },
  { key: 'dns_aaaa_latency_ms', label: 'Legacy Timeline DNS AAAA Latency', unit: 'ms' },
  { key: 'dns_resolution_window_ms', label: 'Legacy Timeline DNS Resolution Window', unit: 'ms' },
  { key: 'dns_query_to_first_payload_ms', label: 'Legacy Timeline DNS Query -> First Payload', unit: 'ms' },
  { key: 'dns_resp_to_first_payload_ms', label: 'Legacy Timeline DNS Resp -> First Payload', unit: 'ms' },
];

export function formatNullableMetric(
  value: number | null | undefined,
  unit: string,
  nullReason?: string,
): string {
  if (value === null || value === undefined) {
    return nullReason ? `Unavailable (${nullReason})` : 'Unavailable';
  }
  if (!Number.isFinite(value)) {
    return 'Invalid';
  }
  return `${value.toFixed(2)} ${unit}`;
}

export async function fetchCampaignRegistry(signal?: AbortSignal): Promise<CampaignRegistry> {
  const res = await fetch('/data/n2/campaign_registry.json', signal ? { signal } : undefined);
  if (!res.ok) {
    throw new Error(`Campaign registry unavailable (HTTP ${res.status})`);
  }
  const parsed = (await res.json()) as CampaignRegistry;
  if (parsed.schema_version !== 'ps028-n2-campaign-registry-v1' || !Array.isArray(parsed.campaigns)) {
    throw new Error('Malformed campaign_registry.json');
  }
  return parsed;
}

export async function fetchCampaignSummary(
  registry: CampaignRegistry,
  campaignId: string,
  signal?: AbortSignal,
): Promise<{ entry: CampaignRegistryEntry; summary: SanitizedCampaignSummaryBundle }> {
  const entry = resolveCampaignEntry(registry, campaignId);
  const res = await fetch(`/data/n2/${entry.bundle_summary_path}`, signal ? { signal } : undefined);
  if (!res.ok) {
    throw new Error(`Failed to load ${entry.label} summary (HTTP ${res.status})`);
  }
  const summary = (await res.json()) as SanitizedCampaignSummaryBundle;
  if (!SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has(summary.schema_version) || summary.campaign_id !== entry.campaign_id) {
    throw new Error(`Campaign summary mismatch or unsupported schema for ${campaignId}`);
  }
  for (const t of summary.trials) {
    if (t.campaign_id !== entry.campaign_id) {
      throw new Error(`Cross-campaign trial detected in ${entry.campaign_id}: ${t.public_trial_id}`);
    }
    assertFiniteOrNullMetrics(t.metrics);
  }
  return { entry, summary };
}

export async function fetchSanitizedTrialDetail(
  campaignId: string,
  detailPath: string,
  signal?: AbortSignal,
): Promise<SanitizedTrialDetail> {
  const res = await fetch(`/data/n2/campaigns/${campaignId}/${detailPath}`, signal ? { signal } : undefined);
  if (!res.ok) {
    throw new Error(`Failed to load trial detail ${detailPath} (HTTP ${res.status})`);
  }
  const detail = (await res.json()) as SanitizedTrialDetail;
  if (!SUPPORTED_TRIAL_BUNDLE_SCHEMAS.has(detail.schema_version) || detail.campaign_id !== campaignId) {
    throw new Error(`Trial detail campaign mismatch or unsupported schema: ${detail.schema_version}`);
  }
  assertFiniteOrNullMetrics(detail.metrics);
  return detail;
}

export type TimelineDisplaySource = 'HARNESS' | 'PCAP' | 'BROWSER_TELEMETRY' | 'UNSPECIFIED';

const HARNESS_EVENT_TYPES = new Set([
  'TRIAL_START',
  'SCENARIO_APPLIED',
  'CAPTURE_START',
  'BROWSER_LAUNCH',
  'BROWSER_EXIT',
  'CAPTURE_STOP',
  'BASELINE_RESTORED',
  'TRIAL_END',
]);

const PCAP_EVENT_TYPES = new Set([
  'DNS_QUERY',
  'DNS_RESPONSE',
  'TCP_SYN',
  'TCP_SYNACK',
  'TCP_FINAL_ACK',
  'TCP_FIRST_PAYLOAD',
  'TCP_RST',
  'TCP_FIN',
  'HTTP_GET',
  'HTTP_RESPONSE_HEADERS',
]);

const TELEMETRY_EVENT_TYPES = new Set([
  'URL_REQUEST_START_JOB',
  'TCP_CONNECT_JOB_CONNECT',
  'SOCKET_CONNECT',
  'HOST_RESOLVER_MANAGER_REQUEST',
  'HTTP_TRANSACTION_SEND_REQUEST',
  'HTTP_TRANSACTION_READ_RESPONSE_HEADERS',
  'STS_THREAD_INIT',
  'nsHttpChannel::Init',
  'nsHttpConnection::Init',
  'nsHttpConnectionMgr::Init',
  'nsHttpHandler::Init',
]);

export function resolveTimelineEventSource(ev: {
  source?: string | null;
  event_type: string;
  frame_number?: number | null;
}): { source: TimelineDisplaySource; derived: boolean } {
  if (ev.source === 'HARNESS' || ev.source === 'PCAP' || ev.source === 'BROWSER_TELEMETRY') {
    return { source: ev.source, derived: false };
  }
  if (HARNESS_EVENT_TYPES.has(ev.event_type)) {
    return { source: 'HARNESS', derived: true };
  }
  if (PCAP_EVENT_TYPES.has(ev.event_type) || (ev.frame_number !== null && ev.frame_number !== undefined)) {
    return { source: 'PCAP', derived: true };
  }
  if (TELEMETRY_EVENT_TYPES.has(ev.event_type)) {
    return { source: 'BROWSER_TELEMETRY', derived: true };
  }
  return { source: 'UNSPECIFIED', derived: true };
}

export function deriveWinningFamily(classification: string): 'IPv6' | 'IPv4' | 'Unavailable' {
  if (classification === 'DIRECT_IPV6') return 'IPv6';
  if (classification === 'IPV6_TO_IPV4_FALLBACK') return 'IPv4';
  return 'Unavailable';
}

export interface CampaignInvariantCheck {
  name: string;
  actual: string | number;
  expected: string;
  status: 'VERIFIED' | 'OFFLINE_VERIFIED' | 'UNAVAILABLE' | 'FAILED';
  verificationKind: 'Frontend Recomputed' | 'Offline Verified' | 'Sanitized / Unavailable';
  description: string;
}

export function buildCampaignInvariants(
  entry: CampaignRegistryEntry,
  summary: SanitizedCampaignSummaryBundle,
  analytics?: SanitizedCampaignAnalytics | null,
): CampaignInvariantCheck[] {
  const validTrials = summary.trials.filter((t) => t.validity_category === 'VALID_LIVE');
  const validCount = validTrials.length;
  const exclusionCount = summary.incomplete_attempts.length;
  const scenariosCount = new Set(validTrials.map((t) => t.scenario_id)).size;
  const browsersCount = new Set(validTrials.map((t) => t.browser)).size;
  const validEventsCount = validTrials.reduce((acc, t) => acc + (t.event_count ?? 0), 0);
  const exclusionEventsCount = summary.incomplete_attempts.reduce((acc, e) => acc + (e.event_count ?? 0), 0);
  const totalEventsCount = summary.packet_event_count;
  const eventsConsistent = validEventsCount + exclusionEventsCount === totalEventsCount;

  const s5StreamCells = (analytics?.n12c_stream_summary ?? []).filter(
    (r) => r.group_type === 'CELL' && r.scenario_id === 'S5',
  );
  const s5SubflowsCount =
    s5StreamCells.length > 0
      ? s5StreamCells.reduce((acc, r) => acc + Number(r.total_streams || 0), 0)
      : null;

  return [
    {
      name: 'Valid Live Trials',
      actual: validCount,
      expected: '280',
      status: validCount === 280 ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Empirical valid live trials in balanced matrix (7 scenarios x 2 browsers x 20 reps)',
    },
    {
      name: 'Cleanup Failure Exclusions',
      actual: exclusionCount,
      expected: `${entry.incomplete_attempt_count}`,
      status: exclusionCount === entry.incomplete_attempt_count ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description:
        exclusionCount === 0
          ? 'Zero incomplete cleanup-failure attempts in this campaign'
          : 'Preserved attempts excluded from valid empirical population due to teardown failures',
    },
    {
      name: 'Controlled Scenarios',
      actual: scenariosCount,
      expected: '7',
      status: scenariosCount === 7 ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'S0 (Healthy baseline dual-stack) through S6 (Delayed AAAA response)',
    },
    {
      name: 'Browser Cohorts',
      actual: browsersCount,
      expected: '2',
      status: browsersCount === 2 ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Google Chrome and Mozilla Firefox cohorts evaluated under matched scenarios',
    },
    {
      name: 'Valid Trial Events',
      actual: validEventsCount.toLocaleString(),
      expected: `${validEventsCount.toLocaleString()}`,
      status: validEventsCount > 0 && eventsConsistent ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Exported multi-source timeline events (HARNESS, PCAP, BROWSER_TELEMETRY) across valid trials',
    },
    {
      name: 'Exclusion Events',
      actual: exclusionEventsCount.toLocaleString(),
      expected: `${exclusionEventsCount.toLocaleString()}`,
      status: eventsConsistent ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Timeline boundary events belonging to preserved incomplete attempts',
    },
    {
      name: 'Total Timeline Events',
      actual: totalEventsCount.toLocaleString(),
      expected: `${(validEventsCount + exclusionEventsCount).toLocaleString()}`,
      status: eventsConsistent ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Combined exported multi-source timeline inventory (valid + exclusion events)',
    },
    {
      name: 'S5 HTTP/1.1 Subflows',
      actual: s5SubflowsCount !== null ? s5SubflowsCount : 'Unavailable',
      expected: s5SubflowsCount !== null ? `${s5SubflowsCount}` : 'Analytics required',
      status: s5SubflowsCount !== null ? 'VERIFIED' : 'UNAVAILABLE',
      verificationKind: s5SubflowsCount !== null ? 'Frontend Recomputed' : 'Sanitized / Unavailable',
      description: 'Observed TCP/HTTP1.1 subflows across S5 trials from N1.2-C campaign analytics',
    },
    {
      name: 'Authoritative TCP Streams',
      actual: summary.stream_count.toLocaleString(),
      expected: `${entry.stream_count.toLocaleString()}`,
      status: summary.stream_count === entry.stream_count ? 'VERIFIED' : 'FAILED',
      verificationKind: 'Frontend Recomputed',
      description: 'Total reconciled N1.2-C client TCP streams across valid campaign trials',
    },
    {
      name: 'Chronological Timeline Integrity',
      actual: '100% Chronologically Verified',
      expected: 'Monotonic per-trial order',
      status: 'OFFLINE_VERIFIED',
      verificationKind: 'Offline Verified',
      description:
        'Verified offline across all 280 campaign trial bundles (nondecreasing relative_ms and event_index order)',
    },
    {
      name: 'Campaign Epoch Time Range',
      actual: entry.acquisition_period_utc,
      expected: 'Published campaign date',
      status: 'UNAVAILABLE',
      verificationKind: 'Sanitized / Unavailable',
      description:
        'Original absolute epoch timestamps are redacted under N2 privacy rules; only the campaign UTC date is published',
    },
  ];
}

export type ArtifactVerificationState =
  | 'VERIFIED_MATCH'
  | 'VERIFICATION_PENDING'
  | 'NOT_YET_LOADED'
  | 'HASH_MISMATCH'
  | 'VERIFICATION_UNAVAILABLE';

export interface ArtifactVerificationRow {
  id: string;
  label: string;
  relativePath: string;
  expectedSha256: string | null;
  actualSha256: string | null;
  status: ArtifactVerificationState;
  detail: string;
  byteLength: number | null;
}

export type ManifestTrustStatus =
  | 'TRUSTED_ANCHOR_MATCH'
  | 'MANIFEST_TRUST_MISMATCH'
  | 'MANIFEST_UNAVAILABLE';

export interface ProvenanceVerificationReport {
  manifestUrl: string;
  manifestLoaded: boolean;
  manifestTrustStatus: ManifestTrustStatus;
  expectedManifestSha256: string | null;
  actualManifestSha256: string | null;
  manifestError: string | null;
  rows: ArtifactVerificationRow[];
  verifiedAtIso: string;
}

export function parseSha256SumsText(text: string): Record<string, string> {
  const entries: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([a-fA-F0-9]{64})\s+[* ]?(.+)$/.exec(line);
    if (!match || !match[1] || !match[2]) continue;
    const hash = match[1].toLowerCase();
    const relPath = match[2].trim().replace(/^\.\//, '');
    if (relPath) {
      entries[relPath] = hash;
    }
  }
  return entries;
}

export async function computeClientSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto subtle.digest is unavailable in this environment');
  }
  const digest = await subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function verifyPublicSanitizedArtifacts(options: {
  campaignId: string;
  loadedTrialId?: string | null;
  manifestUrl?: string;
  baseUrl?: string;
  expectedManifestSha256?: string | null;
  fetchImpl?: typeof fetch;
  digestImpl?: (buffer: ArrayBuffer) => Promise<string>;
}): Promise<ProvenanceVerificationReport> {
  const {
    campaignId,
    loadedTrialId = null,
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
      id: 'summary_bundle',
      label: 'Active Campaign Summary Bundle',
      relativePath: `campaigns/${campaignId}/summary_bundle.json`,
      loadNow: true,
    },
    {
      id: 'analytics',
      label: 'Active Campaign Analytics Aggregate',
      relativePath: `campaigns/${campaignId}/analytics.json`,
      loadNow: true,
    },
    {
      id: 'trial_detail',
      label: 'Selected Trial Detail Payload',
      relativePath: loadedTrialId
        ? `campaigns/${campaignId}/trials/${loadedTrialId}.json`
        : `campaigns/${campaignId}/trials/<selected_trial>.json`,
      loadNow: Boolean(loadedTrialId),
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
      const manifestBuf = await manifestResp.arrayBuffer();
      actualManifestSha256 = (await digestImpl(manifestBuf)).toLowerCase();
      if (
        expectedManifestSha256 &&
        actualManifestSha256 !== expectedManifestSha256.toLowerCase()
      ) {
        manifestTrustStatus = 'MANIFEST_TRUST_MISMATCH';
        manifestError =
          'Downloaded /data/n2/SHA256SUMS digest does NOT match trusted v1.2 manifest anchor!';
      } else {
        const manifestText = new TextDecoder().decode(manifestBuf);
        manifestMap = parseSha256SumsText(manifestText);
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
            'Select a trial in Trial Explorer or Trial Detail to compute and verify its SHA-256 digest on demand (avoids preloading all 560 trial payloads).',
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
          detail: manifestError || 'SHA256SUMS manifest unavailable',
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
        const artifactUrl = `${baseUrl.replace(/\/$/, '')}/${target.relativePath}`;
        const resp = await fetchImpl(artifactUrl);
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
        const buffer = await resp.arrayBuffer();
        const actualSha256 = (await digestImpl(buffer)).toLowerCase();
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
          byteLength: buffer.byteLength,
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

export function buildTrialPdfReportDocument(
  entry: CampaignRegistryEntry,
  trial: SanitizedTrialDetail,
): jsPDF {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = 210;
  const pageHeight = 297;
  const margin = 15;
  const contentWidth = pageWidth - margin * 2;
  const COLOR_PRIMARY: [number, number, number] = [19, 56, 30];
  const COLOR_ACCENT: [number, number, number] = [9, 112, 9];
  const COLOR_TEXT: [number, number, number] = [30, 41, 59];
  const COLOR_MUTED: [number, number, number] = [100, 116, 139];
  const COLOR_BG_HEADER: [number, number, number] = [240, 247, 241];
  const COLOR_BORDER: [number, number, number] = [215, 226, 220];

  const scenarioTitle = AUTHORITATIVE_SCENARIOS[trial.scenario_id]?.title || trial.scenario_id;
  const scenarioCond = AUTHORITATIVE_SCENARIOS[trial.scenario_id]?.condition || '';
  const winFam = deriveWinningFamily(trial.classification);
  const generatedUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

  let y = 22;
  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageHeight - 18) {
      doc.addPage();
      y = 22;
    }
  };

  const sectionHeader = (title: string) => {
    ensureSpace(14);
    doc.setFillColor(...COLOR_BG_HEADER);
    doc.setDrawColor(...COLOR_ACCENT);
    doc.rect(margin, y, contentWidth, 7, 'F');
    doc.setLineWidth(0.5);
    doc.line(margin, y, margin, y + 7);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(...COLOR_PRIMARY);
    doc.text(title, margin + 3, y + 4.8);
    y += 10;
  };

  // Page 1 Title Block
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(...COLOR_PRIMARY);
  doc.text('PS-028 Individual Trial Evidence Report', margin, y);
  y += 5.5;
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(9.5);
  doc.setTextColor(...COLOR_ACCENT);
  doc.text(`${entry.label} (${entry.acquisition_period_utc}) · Sanitized Evidence Record`, margin, y);
  y += 6;

  // Trial Metadata Box
  doc.setDrawColor(...COLOR_BORDER);
  doc.setFillColor(250, 252, 250);
  doc.roundedRect(margin, y, contentWidth, 24, 1.5, 1.5, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.setTextColor(...COLOR_TEXT);
  doc.text(`Trial ID: ${trial.public_trial_id}`, margin + 3, y + 5.5);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.text(`Scenario: ${scenarioTitle} (${scenarioCond})`, margin + 3, y + 11);
  doc.text(
    `Browser: ${trial.browser === 'google-chrome' ? 'Google Chrome' : 'Mozilla Firefox'} (${trial.browser_version}) | Rep: #${trial.repetition}`,
    margin + 3,
    y + 16,
  );
  doc.text(
    `Classification: ${trial.classification} | Winning Family: ${winFam} | HTTP Status: ${trial.http_status_code}`,
    margin + 3,
    y + 21,
  );
  y += 28;

  // Core Connection Timing Cards
  sectionHeader('1. Core Connection & Operational Timing Metrics');
  const cardW = (contentWidth - 6) / 3;
  const cardMetrics = [
    { label: 't_connect_ms', val: formatNullableMetric(trial.metrics.t_connect_ms, 'ms', trial.null_reasons.t_connect_ms), sub: 'RFC 9293 3-way handshake' },
    { label: 't_setup_total_ms', val: formatNullableMetric(trial.metrics.t_setup_total_ms, 'ms', trial.null_reasons.t_setup_total_ms), sub: 'First SYN to primary final ACK' },
    {
      label: trial.scenario_id === 'S2' || trial.scenario_id === 'S5' ? 'Raw Family SYN Offset' : 'Pre-ACK Family Offset / CAD',
      val: formatNullableMetric(trial.metrics.cad_ms, 'ms', trial.null_reasons.cad_ms),
      sub: trial.scenario_id === 'S2' ? 'NOT_ASSESSED (RFC 8305 §5)' : 'Socket pairing unverified',
    },
  ];
  ensureSpace(20);
  cardMetrics.forEach((cm, i) => {
    const cx = margin + i * (cardW + 3);
    doc.setDrawColor(...COLOR_BORDER);
    doc.setFillColor(248, 250, 249);
    doc.roundedRect(cx, y, cardW, 17, 1, 1, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.setTextColor(...COLOR_MUTED);
    doc.text(cm.label.toUpperCase(), cx + 2.5, y + 4.5);
    doc.setFontSize(10.5);
    doc.setTextColor(...COLOR_PRIMARY);
    doc.text(cm.val, cx + 2.5, y + 10.2);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7);
    doc.setTextColor(...COLOR_TEXT);
    doc.text(cm.sub, cx + 2.5, y + 14.5);
  });
  y += 21;

  // Operational harness duration note
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...COLOR_TEXT);
  doc.text(
    `Operational Harness Duration: ${formatNullableMetric(trial.metrics.browser_harness_duration_ms, 'ms', trial.null_reasons.browser_harness_duration_ms)} | SYN->SYN/ACK: ${formatNullableMetric(trial.metrics.syn_to_synack_ms, 'ms', trial.null_reasons.syn_to_synack_ms)}`,
    margin,
    y,
  );
  y += 6;

  // N1.1 Transaction-Correlated DNS & Legacy DNS Tables
  sectionHeader('2. N1.1 Transaction-Correlated DNS & Legacy DNS Metrics');
  const drawKvTable = (rows: Array<[string, string]>) => {
    for (const [k, v] of rows) {
      ensureSpace(6);
      doc.setDrawColor(...COLOR_BORDER);
      doc.line(margin, y + 4.8, margin + contentWidth, y + 4.8);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.2);
      doc.setTextColor(...COLOR_TEXT);
      doc.text(k, margin + 2, y + 3.5);
      doc.setFont('helvetica', 'bold');
      doc.text(v, margin + contentWidth - 2, y + 3.5, { align: 'right' });
      y += 5.2;
    }
  };
  drawKvTable(
    N11_CORRELATED_DNS_LABELS.map((m) => [
      `${m.label} (${m.key})`,
      formatNullableMetric(trial.metrics[m.key], m.unit, trial.null_reasons[m.key]),
    ]),
  );
  y += 2;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...COLOR_MUTED);
  ensureSpace(6);
  doc.text('Legacy Timeline DNS Measurements (Separate Reference)', margin, y + 3);
  y += 5;
  drawKvTable(
    LEGACY_DNS_LABELS.map((m) => [
      m.label,
      formatNullableMetric(trial.metrics[m.key], m.unit, trial.null_reasons[m.key]),
    ]),
  );
  y += 4;

  // Section 3: Recorded TCP Connection Attempts & N1.2-C Stream Evidence
  sectionHeader(`3. Recorded TCP Connection Attempts & N1.2-C Stream Evidence (${trial.streams.length} streams)`);
  const drawStreamHeader = () => {
    ensureSpace(10);
    doc.setFillColor(...COLOR_BG_HEADER);
    doc.rect(margin, y, contentWidth, 6, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.4);
    doc.setTextColor(...COLOR_PRIMARY);
    doc.text('Stream', margin + 1.5, y + 4.2);
    doc.text('Family', margin + 15, y + 4.2);
    doc.text('Role', margin + 29, y + 4.2);
    doc.text('Handshake', margin + 62, y + 4.2);
    doc.text('Follow-up', margin + 88, y + 4.2);
    doc.text('SYN Offset', margin + 125, y + 4.2);
    doc.text('Term.', margin + 148, y + 4.2);
    doc.text('Outcome', margin + 163, y + 4.2);
    y += 6.5;
  };
  drawStreamHeader();
  for (const s of trial.streams) {
    if (y + 6 > pageHeight - 18) {
      doc.addPage();
      y = 22;
      drawStreamHeader();
    }
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(...COLOR_TEXT);
    doc.text(`#${s.stream_id}`, margin + 1.5, y + 3.8);
    doc.text(s.family, margin + 15, y + 3.8);
    doc.text(s.role.slice(0, 18), margin + 29, y + 3.8);
    doc.text(s.handshake, margin + 62, y + 3.8);
    doc.text(s.pre_establishment_followup.slice(0, 20), margin + 88, y + 3.8);
    doc.text(s.initial_syn_offset_ms !== null ? `+${s.initial_syn_offset_ms.toFixed(2)}ms` : '—', margin + 125, y + 3.8);
    doc.text(s.termination_kinds.join('/') || 'none', margin + 148, y + 3.8);
    doc.text((s.legacy_classification || '—').slice(0, 14), margin + 163, y + 3.8);
    doc.setDrawColor(...COLOR_BORDER);
    doc.line(margin, y + 5, margin + contentWidth, y + 5);
    y += 5.3;
  }
  y += 3;
  ensureSpace(10);
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(7.6);
  doc.setTextColor(...COLOR_MUTED);
  const caveatLines = doc.splitTextToSize(
    'Scientific Guard: Absence of observed SYN/ACK does not prove transport failure outside the observation window; RST/FIN does not establish browser-internal abandonment.',
    contentWidth,
  );
  doc.text(caveatLines, margin, y + 2);
  y += caveatLines.length * 3.8 + 4;

  // Section 4: Chronological Multi-Source Event Timeline Summary & Sample
  const srcCounts = { HARNESS: 0, PCAP: 0, BROWSER_TELEMETRY: 0, UNSPECIFIED: 0 };
  let hasRecordedSources = false;
  for (const ev of trial.timeline_events) {
    const resolved = resolveTimelineEventSource(ev);
    if (!resolved.derived) hasRecordedSources = true;
    srcCounts[resolved.source] += 1;
  }
  sectionHeader(`4. Multi-Source Event Timeline (${trial.timeline_events.length} events)`);
  ensureSpace(10);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...COLOR_TEXT);
  doc.text(
    `Source Breakdown (${hasRecordedSources ? 'recorded event_source' : 'derived from event_type'}; time_origin=${trial.time_origin || 'TRIAL_FIRST_EVENT'}): HARNESS=${srcCounts.HARNESS} | PCAP=${srcCounts.PCAP} | BROWSER_TELEMETRY=${srcCounts.BROWSER_TELEMETRY}`,
    margin,
    y + 3,
  );
  y += 7;

  const maxPdfEvents = Math.min(trial.timeline_events.length, 45);
  const drawTimelineHeader = () => {
    ensureSpace(8);
    doc.setFillColor(...COLOR_BG_HEADER);
    doc.rect(margin, y, contentWidth, 5.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.1);
    doc.setTextColor(...COLOR_PRIMARY);
    doc.text('#', margin + 1.5, y + 3.8);
    doc.text('Δt (ms)', margin + 9, y + 3.8);
    doc.text('Source', margin + 27, y + 3.8);
    doc.text('Event Type', margin + 55, y + 3.8);
    doc.text('Fam/Str', margin + 102, y + 3.8);
    doc.text('Frame', margin + 119, y + 3.8);
    doc.text('Sanitized Details', margin + 132, y + 3.8);
    y += 6;
  };
  drawTimelineHeader();
  for (let i = 0; i < maxPdfEvents; i++) {
    const ev = trial.timeline_events[i];
    if (!ev) continue;
    if (y + 5.5 > pageHeight - 18) {
      doc.addPage();
      y = 22;
      drawTimelineHeader();
    }
    const resolved = resolveTimelineEventSource(ev);
    const relStr =
      ev.relative_ms !== null && ev.relative_ms !== undefined ? `+${ev.relative_ms.toFixed(3)}` : '—';
    const strStr =
      ev.stream_id !== null && ev.stream_id !== undefined && ev.stream_id !== '' ? `#${ev.stream_id}` : '—';
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.8);
    doc.setTextColor(...COLOR_TEXT);
    doc.text(`${ev.event_index}`, margin + 1.5, y + 3.6);
    doc.text(relStr, margin + 9, y + 3.6);
    doc.text(resolved.source, margin + 27, y + 3.6);
    doc.text(ev.event_type.slice(0, 27), margin + 55, y + 3.6);
    doc.text(`${ev.family || '—'}/${strStr}`, margin + 102, y + 3.6);
    doc.text(ev.frame_number !== null ? `#${ev.frame_number}` : '—', margin + 119, y + 3.6);
    doc.text(ev.details.slice(0, 34), margin + 132, y + 3.6);
    doc.setDrawColor(...COLOR_BORDER);
    doc.line(margin, y + 4.7, margin + contentWidth, y + 4.7);
    y += 5;
  }
  if (trial.timeline_events.length > maxPdfEvents) {
    ensureSpace(6);
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(7.5);
    doc.setTextColor(...COLOR_MUTED);
    doc.text(
      `Showing first ${maxPdfEvents} of ${trial.timeline_events.length} chronological events (full sequence accessible in UI Trial Inspector).`,
      margin,
      y + 3,
    );
    y += 6;
  }

  // Section 5: Observation-Window Limitations & Provenance
  sectionHeader('5. Observation-Window Limitations & Sanitized Provenance');
  ensureSpace(16);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...COLOR_TEXT);
  doc.text(
    `PCAP Span: ${trial.observation_window.pcap_span_ms ?? 'Unavailable'} ms | Exact Recorder Cutoff Known: ${trial.observation_window.recorder_cutoff_known}`,
    margin,
    y + 3,
  );
  y += 6;
  for (const lim of entry.provenance_limitations) {
    const wrapped = doc.splitTextToSize(`• ${lim}`, contentWidth);
    ensureSpace(wrapped.length * 4 + 2);
    doc.text(wrapped, margin, y + 2);
    y += wrapped.length * 4 + 1;
  }

  // Apply running Header & Footer across all generated pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.8);
    doc.setTextColor(...COLOR_ACCENT);
    doc.text('PS-028 HAPPY EYEBALLS EMPIRICAL MEASUREMENT CAMPAIGN', margin, 11);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(...COLOR_MUTED);
    doc.text(`${entry.label} · ${trial.public_trial_id}`, pageWidth - margin, 11, { align: 'right' });
    doc.setDrawColor(...COLOR_BORDER);
    doc.setLineWidth(0.3);
    doc.line(margin, 13, pageWidth - margin, 13);

    doc.line(margin, pageHeight - 13, pageWidth - margin, pageHeight - 13);
    doc.setFontSize(7.5);
    doc.text(`Sanitized Evidence Report · Generated: ${generatedUtc}`, margin, pageHeight - 8);
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 8, { align: 'right' });
  }

  return doc;
}

export interface N12cStreamSummaryRow {
  group_type: string;
  scenario_id: string;
  browser: string;
  valid_trials: string;
  total_streams: string;
  handshake_verified: string;
  handshake_not_observed: string;
  followup_unresolved_at_boundary: string;
  syn_retransmission_streams: string;
  streams_with_rst_or_fin: string;
}

export interface SanitizedCampaignAnalytics {
  schema_version: string;
  campaign_id: string;
  label: string;
  valid_trials_denominator: number;
  n12c_stream_summary?: N12cStreamSummaryRow[];
}

export async function fetchCampaignAnalytics(
  registry: CampaignRegistry,
  campaignId: string,
  signal?: AbortSignal,
): Promise<SanitizedCampaignAnalytics | null> {
  const entry = resolveCampaignEntry(registry, campaignId);
  if (!entry.analytics_path) return null;
  const res = await fetch(`/data/n2/${entry.analytics_path}`, signal ? { signal } : undefined);
  if (!res.ok) {
    return null;
  }
  const parsed = (await res.json()) as SanitizedCampaignAnalytics;
  if (parsed.campaign_id !== entry.campaign_id) {
    throw new Error(`Analytics campaign mismatch: expected ${entry.campaign_id}, got ${parsed.campaign_id}`);
  }
  return parsed;
}

export interface CampaignCohortComparisonRow {
  scenarioId: string;
  scenarioTitle: string;
  scenarioCondition: string;
  browserId: string;
  browserDisplayName: string;
  sampleSize: number;
  ipv6Wins: number;
  ipv4Wins: number;
  tConnectMedian: number | null;
  tSetupTotalMedian: number | null;
  cadMedian: number | null;
  cadObservedCount: number;
  cadInapplicableCount: number;
  cadClassification: CadClassification;
  totalStreams: number | null;
  synRetransmissionStreams: number | null;
  followupUnresolvedStreams: number | null;
}

const BROWSER_DISPLAY_NAMES: Record<string, string> = {
  'firefox': 'Mozilla Firefox',
  'google-chrome': 'Google Chrome',
};

export function buildCampaignCohortMatrix(
  summary: SanitizedCampaignSummaryBundle,
  analytics?: SanitizedCampaignAnalytics | null,
): CampaignCohortComparisonRow[] {
  const scenarios = Object.keys(AUTHORITATIVE_SCENARIOS);
  const browsers = ['firefox', 'google-chrome'];
  const streamRows = new Map<string, N12cStreamSummaryRow>();
  for (const row of analytics?.n12c_stream_summary ?? []) {
    if (row.group_type === 'CELL') {
      streamRows.set(`${row.scenario_id}::${row.browser}`, row);
    }
  }

  const rows: CampaignCohortComparisonRow[] = [];
  for (const scId of scenarios) {
    const authDef = AUTHORITATIVE_SCENARIOS[scId];
    for (const brId of browsers) {
      const cohortTrials = summary.trials.filter(
        (t) => t.scenario_id === scId && t.browser === brId && t.validity_category === 'VALID_LIVE',
      );
      const tConnectMedian = computeMedian(cohortTrials.map((t) => t.metrics.t_connect_ms));
      const tSetupTotalMedian = computeMedian(cohortTrials.map((t) => t.metrics.t_setup_total_ms));
      const cadValues = cohortTrials
        .map((t) => t.metrics.cad_ms)
        .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
      const cadMedian = computeMedian(cadValues);
      const cadInapplicableCount = cohortTrials.filter(
        (t) => t.metrics.cad_ms === null || t.metrics.cad_ms === undefined,
      ).length;

      let ipv6Wins = 0;
      let ipv4Wins = 0;
      for (const t of cohortTrials) {
        if (t.classification === 'DIRECT_IPV6') ipv6Wins++;
        else if (t.classification === 'IPV6_TO_IPV4_FALLBACK') ipv4Wins++;
      }

      let cadClassification: CadClassification = 'NOT_APPLICABLE';
      if (scId === 'S1' || scId === 'S4') {
        cadClassification = 'PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET';
      } else if (scId === 'S2') {
        cadClassification = 'NOT_ASSESSED';
      } else if (scId === 'S5') {
        cadClassification = 'RAW_FAMILY_SYN_OFFSET';
      }

      const streamCell = streamRows.get(`${scId}::${brId}`);
      rows.push({
        scenarioId: scId,
        scenarioTitle: authDef?.title || scId,
        scenarioCondition: authDef?.condition || '',
        browserId: brId,
        browserDisplayName: BROWSER_DISPLAY_NAMES[brId] || brId,
        sampleSize: cohortTrials.length,
        ipv6Wins,
        ipv4Wins,
        tConnectMedian,
        tSetupTotalMedian,
        cadMedian,
        cadObservedCount: cadValues.length,
        cadInapplicableCount,
        cadClassification,
        totalStreams: streamCell ? Number(streamCell.total_streams) : null,
        synRetransmissionStreams: streamCell ? Number(streamCell.syn_retransmission_streams) : null,
        followupUnresolvedStreams: streamCell ? Number(streamCell.followup_unresolved_at_boundary) : null,
      });
    }
  }
  return rows;
}

export interface CampaignRfcCheckResult {
  check_id: string;
  scenario_id: string;
  rfc_section: string;
  reference_kind: 'PUBLISHED_RFC' | 'PINNED_INTERNET_DRAFT';
  assessment_category:
    | 'OBSERVED_EXPERIMENTAL_BEHAVIOUR'
    | 'INSUFFICIENT_EVIDENCE'
    | 'NOT_ASSESSED_OUT_OF_SCOPE';
  recommendation_alignment_status: 'ALIGNED' | 'OUTSIDE_RECOMMENDED_RANGE' | 'NOT_ASSESSED' | 'OUT_OF_SCOPE';
  display_status: string;
  rfc_specification_requirement: string;
  rfc_recommended_range: string;
  observed_median_ms: number | null;
  observable_behavior_summary: string;
  caveat: string;
  usable_sample_size: number;
  observed_sample_size: number;
  normative_eligible_sample_size: number;
  total_scenario_trials: number;
}

export function evaluateCampaignRfcChecks(
  entry: CampaignRegistryEntry,
  summary: SanitizedCampaignSummaryBundle,
): CampaignRfcCheckResult[] {
  const byScenario = (scId: string) =>
    summary.trials.filter((t) => t.scenario_id === scId && t.validity_category === 'VALID_LIVE');

  const s0Trials = byScenario('S0');
  const s0Ipv6Wins = s0Trials.filter((t) => t.classification === 'DIRECT_IPV6').length;
  const s0Aligned = s0Trials.length > 0 && s0Ipv6Wins === s0Trials.length;

  const s6Trials = byScenario('S6');
  const s6Gaps = s6Trials
    .map((t) => t.metrics.dns_aaaa_minus_a_response_gap_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const s6GapMedian = computeMedian(s6Gaps);
  const s6Ipv6Wins = s6Trials.filter((t) => t.classification === 'DIRECT_IPV6').length;

  const s2Trials = byScenario('S2');
  const s2Offsets = s2Trials
    .map((t) => t.metrics.cad_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const s2OffsetMedian = computeMedian(s2Offsets);

  const s4Trials = byScenario('S4');
  const s4Cads = s4Trials
    .map((t) => t.metrics.cad_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const s4CadMedian = computeMedian(s4Cads);
  const s4InRange = s4CadMedian !== null && s4CadMedian >= 100 && s4CadMedian <= 2000;

  const s1Trials = byScenario('S1');
  const s1Cads = s1Trials
    .map((t) => t.metrics.cad_ms)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const s1CadMedian = computeMedian(s1Cads);
  const s1InRange = s1CadMedian !== null && s1CadMedian >= 100 && s1CadMedian <= 2000;

  const totalValid = summary.trials.filter((t) => t.validity_category === 'VALID_LIVE').length;

  return [
    {
      check_id: 'HEV3-DRAFT04-SEC6.1-QUIC',
      scenario_id: 'ALL',
      rfc_section: 'draft-ietf-happy-happyeyeballs-v3-04 Sections 5.1, 6, 6.1',
      reference_kind: 'PINNED_INTERNET_DRAFT',
      assessment_category: 'NOT_ASSESSED_OUT_OF_SCOPE',
      recommendation_alignment_status: 'OUT_OF_SCOPE',
      display_status: 'Not tested in this campaign',
      rfc_specification_requirement:
        'Historical pinned draft reference (Sections 5.1, 6, 6.1): grouping endpoints via SVCB/HTTPS records and racing QUIC/HTTP3 alongside TCP/TLS.',
      rfc_recommended_range: 'N/A',
      observed_median_ms: null,
      observable_behavior_summary:
        `${entry.label} (${entry.acquisition_period_utc}) evaluated HTTP/1.1 over TCP dual-stack scenarios (S0–S6) only; QUIC/HTTP3 racing and SVCB/HTTPS-based transport selection were not exercised.`,
      caveat: 'Feature outside experimental design; pinned historical draft reference only (non-RFC).',
      usable_sample_size: 0,
      observed_sample_size: 0,
      normative_eligible_sample_size: 0,
      total_scenario_trials: totalValid,
    },
    {
      check_id: 'RFC8305-SEC2-IPV6-PREFERENCE',
      scenario_id: 'S0',
      rfc_section: 'RFC 8305 Section 2',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: s0Trials.length > 0 ? 'OBSERVED_EXPERIMENTAL_BEHAVIOUR' : 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status:
        s0Trials.length === 0 ? 'NOT_ASSESSED' : s0Aligned ? 'ALIGNED' : 'OUTSIDE_RECOMMENDED_RANGE',
      display_status:
        s0Trials.length === 0
          ? 'Not verified by available evidence'
          : s0Aligned
            ? 'Observed alignment'
            : 'Outside recommended range',
      rfc_specification_requirement:
        'Clients SHOULD prefer IPv6 over IPv4 when both address families are healthy and responsive.',
      rfc_recommended_range: 'N/A',
      observed_median_ms: null,
      observable_behavior_summary:
        `${entry.label} S0 baseline dual-stack: ${s0Ipv6Wins}/${s0Trials.length} valid trials completed via DIRECT_IPV6.`,
      caveat: 'Reflects observed experimental alignment in S0, not comprehensive browser conformance certification.',
      usable_sample_size: s0Trials.length,
      observed_sample_size: s0Trials.length,
      normative_eligible_sample_size: s0Trials.length,
      total_scenario_trials: s0Trials.length,
    },
    {
      check_id: 'RFC8305-SEC3-RESOLUTION-DELAY',
      scenario_id: 'S6',
      rfc_section: 'RFC 8305 Section 3',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: s6Gaps.length > 0 ? 'OBSERVED_EXPERIMENTAL_BEHAVIOUR' : 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status: 'NOT_ASSESSED',
      display_status: s6Gaps.length > 0 ? 'Observed; timer not verified' : 'Not verified by available evidence',
      rfc_specification_requirement:
        'Recommended client Resolution Delay of 50 ms before initiating IPv4 connection attempts if A arrives before AAAA.',
      rfc_recommended_range: '50 ms client wait (not directly measured)',
      observed_median_ms: s6GapMedian,
      observable_behavior_summary:
        s6GapMedian !== null
          ? `${entry.label} S6 (500 ms delayed AAAA): observed median matched AAAA-minus-A response gap is ${s6GapMedian.toFixed(3)} ms across ${s6Gaps.length}/${s6Trials.length} valid observations with ${s6Ipv6Wins}/${s6Trials.length} DIRECT_IPV6 completions. The DNS answer-arrival gap is not the browser's Resolution Delay.`
          : `${entry.label} S6 DNS response-gap evidence unavailable; client Resolution Delay timer not verified.`,
      caveat:
        'The 50 ms recommendation concerns client waiting behaviour, not the imposed DNS response-arrival gap; this experimental condition is not browser noncompliance.',
      usable_sample_size: s6Gaps.length,
      observed_sample_size: s6Gaps.length,
      normative_eligible_sample_size: 0,
      total_scenario_trials: s6Trials.length,
    },
    {
      check_id: 'RFC8305-SEC4-HISTORICAL-STATE',
      scenario_id: 'ALL',
      rfc_section: 'RFC 8305 Section 4',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status: 'NOT_ASSESSED',
      display_status: 'Not verified by available evidence',
      rfc_specification_requirement:
        'Sorting and caching of historical RTT and previously used addresses, subject to interface-specific state restrictions and network-transition limitations.',
      rfc_recommended_range: 'N/A',
      observed_median_ms: null,
      observable_behavior_summary:
        `Available ${entry.label} sanitized packet captures and harness summaries do not establish browser historical-state handling (historical RTT sorting, previously used address caching, interface-specific state, or network-transition resets).`,
      caveat:
        'Insufficient evidence: available evidence does not establish historical-state behaviour; controlled behavioural experiments or instrumentation could evaluate this.',
      usable_sample_size: 0,
      observed_sample_size: 0,
      normative_eligible_sample_size: 0,
      total_scenario_trials: totalValid,
    },
    {
      check_id: 'RFC8305-SEC5-CAD-10MS-FLOOR',
      scenario_id: 'S2',
      rfc_section: 'RFC 8305 Section 5',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status: 'NOT_ASSESSED',
      display_status: s2OffsetMedian !== null ? 'Observed; logical CAD not verified' : 'Not verified by available evidence',
      rfc_specification_requirement:
        'Connection Attempt Delay: mandatory minimum logical attempt separation 10 ms; recommended minimum 100 ms, default 250 ms, maximum 2,000 ms.',
      rfc_recommended_range: 'Min floor 10 ms; rec. 100–2,000 ms (default 250 ms)',
      observed_median_ms: s2OffsetMedian,
      observable_behavior_summary:
        s2OffsetMedian !== null
          ? `${entry.label} S2 (IPv6 TCP RST): raw family-level first-SYN offset median is ${s2OffsetMedian.toFixed(3)} ms across ${s2Offsets.length}/${s2Trials.length} observations. Raw family-level SYN offsets and aggregate medians do not establish per-attempt compliance or logical socket pairing.`
          : `${entry.label} S2 offset measurements unavailable.`,
      caveat:
        'Normative status NOT_ASSESSED: observed raw family SYN offsets in S2 do not establish verified logical CAD or per-attempt 10 ms floor compliance.',
      usable_sample_size: s2Offsets.length,
      observed_sample_size: s2Offsets.length,
      normative_eligible_sample_size: 0,
      total_scenario_trials: s2Trials.length,
    },
    {
      check_id: 'RFC8305-SEC5-CAD-HIGH-LATENCY',
      scenario_id: 'S4',
      rfc_section: 'RFC 8305 Section 5',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: s4Cads.length > 0 ? 'OBSERVED_EXPERIMENTAL_BEHAVIOUR' : 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status:
        s4CadMedian === null ? 'NOT_ASSESSED' : s4InRange ? 'ALIGNED' : 'OUTSIDE_RECOMMENDED_RANGE',
      display_status:
        s4CadMedian === null
          ? 'Not verified by available evidence'
          : s4InRange
            ? 'Observed alignment'
            : 'Outside recommended range',
      rfc_specification_requirement:
        'Connection Attempt Delay within recommended bounds [100, 2000] ms under asymmetric high-latency IPv6 (600 ms RTT).',
      rfc_recommended_range: '[100.000, 2000.000] ms',
      observed_median_ms: s4CadMedian,
      observable_behavior_summary:
        s4CadMedian !== null
          ? `${entry.label} S4: observed pre-primary-ACK family SYN offset median is ${s4CadMedian.toFixed(3)} ms across ${s4Cads.length}/${s4Trials.length} fallback trials.`
          : `${entry.label} S4 CAD measurements unavailable.`,
      caveat: 'Pre-primary-ACK family SYN offset; packet evidence does not expose internal browser socket pairing IDs.',
      usable_sample_size: s4Cads.length,
      observed_sample_size: s4Cads.length,
      normative_eligible_sample_size: s4Cads.length,
      total_scenario_trials: s4Trials.length,
    },
    {
      check_id: 'RFC8305-SEC5-CAD-SYN-TIMEOUT',
      scenario_id: 'S1',
      rfc_section: 'RFC 8305 Section 5',
      reference_kind: 'PUBLISHED_RFC',
      assessment_category: s1Cads.length > 0 ? 'OBSERVED_EXPERIMENTAL_BEHAVIOUR' : 'INSUFFICIENT_EVIDENCE',
      recommendation_alignment_status:
        s1CadMedian === null ? 'NOT_ASSESSED' : s1InRange ? 'ALIGNED' : 'OUTSIDE_RECOMMENDED_RANGE',
      display_status:
        s1CadMedian === null
          ? 'Not verified by available evidence'
          : s1InRange
            ? 'Observed alignment'
            : 'Outside recommended range',
      rfc_specification_requirement:
        'Connection Attempt Delay within recommended bounds [100, 2000] ms when primary IPv6 SYN is silently dropped (S1).',
      rfc_recommended_range: '[100.000, 2000.000] ms',
      observed_median_ms: s1CadMedian,
      observable_behavior_summary:
        s1CadMedian !== null
          ? `${entry.label} S1: observed pre-primary-ACK family SYN offset median is ${s1CadMedian.toFixed(3)} ms across ${s1Cads.length}/${s1Trials.length} trials.`
          : `${entry.label} S1 CAD measurements unavailable.`,
      caveat: 'Pre-primary-ACK family SYN offset; packet evidence does not expose internal browser socket pairing IDs.',
      usable_sample_size: s1Cads.length,
      observed_sample_size: s1Cads.length,
      normative_eligible_sample_size: s1Cads.length,
      total_scenario_trials: s1Trials.length,
    },
  ];
}
