/**
 * RACOG v0.3 Research Adapter, Cryptographic Integrity Verifier & Scientific Calculators.
 *
 * Enforces fail-closed SHA-256 verification against /data/racog/SHA256SUMS,
 * preserves signed metrics and explicit null values, verifies the algebraic
 * decomposition identity GP = ΔI + ΔF + ΔS + ΔT, and derives E6/E7/E8
 * aggregations directly from authenticated datasets.
 */

import {
  TRUSTED_RACOG_MANIFEST_SHA256,
  assertRacogE6SensitivitySchema,
  assertRacogRetrospectiveSchema,
  assertRacogSummarySchema,
  assertRacogValidationTrialsSchema,
  type RacogE6SensitivityDataset,
  type RacogE6SensitivityRow,
  type RacogPublicSummary,
  type RacogRetrospectiveBrowserDataset,
  type RacogValidationTrial,
  type RacogValidationTrialsDataset,
} from './racog-data-contracts.ts';
import {
  computeClientSha256Hex,
  parseSha256SumsText,
  type ArtifactVerificationRow,
  type ManifestTrustStatus,
} from '../n2-evidence-adapter.ts';

export interface MetricComparisonDefinition {
  id: string;
  name: string;
  symbol: string;
  startEvent: string;
  endEvent: string;
  quantityType: 'Absolute Duration' | 'Signed Reference-Relative Quantity' | 'Protocol Timer Parameter';
  scientificInfo: string;
  limitations: string;
  racogComplement: string;
  sourceRef: string;
}

export const METRIC_COMPARISON_CATALOG: MetricComparisonDefinition[] = [
  {
    id: 'network_rtt',
    name: 'Network RTT (SYN → SYN/ACK)',
    symbol: 't_syn_to_synack',
    startEvent: 'Client initial TCP SYN segment on primary stream',
    endEvent: 'Matching server TCP SYN/ACK segment on primary stream',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Diagnostic one-round-trip path propagation and server SYN/ACK latency proxy.',
    limitations: 'Excludes the client final ACK (RFC 9293 §3.5), DNS resolution, failed prior attempts, and racing delays.',
    racogComplement: 'Calibration forced-family handshake medians H_v4 and H_v6 feed RACOG so transport residual ΔT isolates deviations beyond baseline path RTT.',
    sourceRef: 'phase-c-metric-contract.md §1.2.3 (syn_to_synack_ms)',
  },
  {
    id: 'dns_rtt',
    name: 'Transaction-Correlated DNS RTT',
    symbol: 'τ_dns,f (A / AAAA / HTTPS)',
    startEvent: 'Client DNS query transmission matched by (dns.id, qname, qtype, 5-tuple)',
    endEvent: 'Matched authoritative/resolver DNS response packet',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Isolates per-record-type resolver responsiveness (A, AAAA, HTTPS/SVCB) without cross-query timeline conflation.',
    limitations: 'Does not reveal whether the client actually waited for or acted upon the DNS response before launching TCP SYNs.',
    racogComplement: 'RACOG translates DNS arrival times (A4, A6, B6, BH) into readiness timestamp L0 so scheduler deviations ΔI are separable from upstream DNS latency.',
    sourceRef: 'phase-c-metric-contract.md §1.3 & N1.1 (matched_a/aaaa/https_rtt_ms)',
  },
  {
    id: 'cad',
    name: 'Connection Attempt Delay (CAD)',
    symbol: 'CAD (cad_ms)',
    startEvent: 'Initial TCP SYN of preferred address family (IPv6)',
    endEvent: 'Initial TCP SYN of alternate address family (IPv4)',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Measures observed inter-family TCP stagger when IPv6 precedes IPv4 (RFC 8305 §5 / HEv3).',
    limitations: 'Undefined when IPv4 starts first, when only one family launches, or in S2/S5 without logical timer verification.',
    racogComplement: 'RACOG compares observed progression (Sw − S0) against reference progression (Lp − L0) via ΔF, handling single-attempt, late-AAAA, and FR-accelerated races.',
    sourceRef: 'phase-c-metric-contract.md §1.2.4 & RACOG_V0_3_SPECIFICATION.md §5',
  },
  {
    id: 'rd',
    name: 'Resolution Delay (RD)',
    symbol: 'RD (50 ms reference)',
    startEvent: 'Earliest positive address arrival A0 = min(A4, A6)',
    endEvent: 'Scheduled deadline DR = A0 + RD when AAAA or HTTPS/SVCB has not yet settled',
    quantityType: 'Protocol Timer Parameter',
    scientificInfo: 'Governs how long an IPv4-first client waits for preferred IPv6 or HTTPS/SVCB readiness before initiating IPv4.',
    limitations: 'Not directly observable on the wire as a standalone packet interval; entangled with DNS processing and socket dispatch.',
    racogComplement: 'RACOG embeds RD = 50 ms inside reference readiness L0 = min(max(A0, B6, BH), A0 + RD), exposing RD mis-pacing in ΔI (validated in E3 and E8).',
    sourceRef: 'REFERENCE_POLICIES.md §1.1 & RFC 8305 §3',
  },
  {
    id: 't_connect',
    name: 'Primary TCP Handshake (T_connect)',
    symbol: 'T_connect = Cw − Sw',
    startEvent: 'Initial TCP SYN of the winning primary HTTP flow (Sw)',
    endEvent: 'Sequence-validated client final ACK of that primary flow (Cw)',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Measures strict RFC 9293 §3.5 3-way handshake duration of the connection that carried HTTP traffic.',
    limitations: 'Ignores all time spent in DNS resolution, readiness waiting, failed IPv6 attempts, and fallback delays.',
    racogComplement: 'RACOG isolates transport deviation ΔT = (Cw − Sw) − Hw while accounting for scheduling and fallback gaps separately in ΔI, ΔF, and ΔS.',
    sourceRef: 'phase-c-metric-contract.md §1.2.1 & analytics-types.ts',
  },
  {
    id: 't_setup_total',
    name: 'Total Transport Setup (T_setup_total)',
    symbol: 'T_setup_total = Cw − S0',
    startEvent: 'Earliest eligible target-service TCP SYN across {IPv4, IPv6} (S0)',
    endEvent: 'Sequence-validated final ACK of the primary connection (Cw)',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Captures total transport-layer connection cost including failed attempts and CAD fallback duration.',
    limitations: 'Sensitive to network path RTT and DNS-induced ordering; cannot tell whether a 275 ms setup reflects optimal fallback or excess delay.',
    racogComplement: 'RACOG compares Cw against the readiness-aware reference completion Cπ, distinguishing expected fallback delay (low GP) from excess scheduling delay (high GP).',
    sourceRef: 'phase-c-metric-contract.md §1.2.2 & analytics-types.ts',
  },
  {
    id: 'cw_minus_q',
    name: 'DNS-Query-to-TCP-Completion',
    symbol: 'Cw − Q',
    startEvent: 'Earliest relevant DNS query Q = min(Q4, Q6, QH)',
    endEvent: 'Sequence-validated final TCP ACK of primary flow (Cw)',
    quantityType: 'Absolute Duration',
    scientificInfo: 'End-to-end wire duration from name resolution initiation through TCP connection establishment.',
    limitations: 'Shifts 1:1 with common-mode upstream DNS latency (+500 ms DNS adds ~+500 ms to Cw − Q), masking whether the client itself behaved efficiently.',
    racogComplement: 'Demonstrated in E7: Cw − Q rises by +503.47 ms at 500 ms DNS delay while RACOG-P-C stays ~2.04 ms because client scheduling tracks DNS readiness.',
    sourceRef: 'RACOG_V0_3_SPECIFICATION.md §6 (Theorem 4) & compute_racog.py',
  },
  {
    id: 'ttfb',
    name: 'DNS-to-First-Payload / TTFB',
    symbol: 'dns_query_to_primary_response_first_byte_ms',
    startEvent: 'Earliest relevant DNS query (or HTTP GET dispatch) depending on span',
    endEvent: 'First server HTTP payload segment (tcp.len > 0) on primary stream',
    quantityType: 'Absolute Duration',
    scientificInfo: 'Captures application-visible response readiness including HTTP request/response turnaround (also exported as dns_query_to_first_payload_ms in Phase C).',
    limitations: 'Pools DNS latency, TCP connection setup, and server application think time; explicitly outside RACOG plain-TCP handshake scope.',
    racogComplement: 'RACOG keeps TCP handshake evaluation strictly non-interchangeable with HTTP payload/TTFB while providing clean pre-HTTP transport diagnostics.',
    sourceRef: 'phase-c-metric-contract.md §1.3.3 & N1.1 / RACOG_V0_3_SPECIFICATION.md §1',
  },
  {
    id: 'racog_p',
    name: 'RACOG-P (Policy-Relative Gap)',
    symbol: 'GP = Cw − Cπ',
    startEvent: 'Declared non-clairvoyant reference completion (Cπ)',
    endEvent: 'Observed sequence-validated primary TCP completion (Cw)',
    quantityType: 'Signed Reference-Relative Quantity',
    scientificInfo: 'Signed opportunity gap relative to a non-clairvoyant readiness-aware policy (FT, FR-D10, FR-D100); invariant to common-mode DNS shifts.',
    limitations: 'Evaluates adherence to a declared reference model, not absolute user-perceived latency or RFC conformance certification.',
    racogComplement: 'Must always be interpreted alongside absolute latency metrics (Cw − Q, T_setup_total) and its 4-component decomposition (ΔI + ΔF + ΔS + ΔT).',
    sourceRef: 'RACOG_V0_3_SPECIFICATION.md §4.1 & §5',
  },
  {
    id: 'racog_o',
    name: 'RACOG-O (Oracle-Relative Regret)',
    symbol: 'GO = Cw − CO = Kπ + GP',
    startEvent: 'Estimated clairvoyant viable-path completion (CO)',
    endEvent: 'Observed sequence-validated primary TCP completion (Cw)',
    quantityType: 'Signed Reference-Relative Quantity',
    scientificInfo: 'Separates total gap relative to an unconstrained viable-path oracle into modelled policy timer/gating cost Kπ and execution gap GP.',
    limitations: 'CO is a modelled clairvoyant bound that omits HTTPS/SVCB waiting; Kπ is NOT automatically avoidable delay without sacrificing safety or IPv6 preference.',
    racogComplement: 'Completes the dual-reference identity GO = Kπ + GP so policy design cost and implementation deviation are never conflated.',
    sourceRef: 'RACOG_V0_3_SPECIFICATION.md §4.2 & §4.3 (Theorem 1)',
  },
];

export interface RacogVerificationReport {
  manifestUrl: string;
  manifestLoaded: boolean;
  manifestTrustStatus: ManifestTrustStatus;
  expectedManifestSha256: string | null;
  actualManifestSha256: string | null;
  manifestError: string | null;
  rows: ArtifactVerificationRow[];
  verifiedAtIso: string;
}

export interface VerifiedRacogManifest {
  manifestMap: Record<string, string>;
  manifestSha256: string;
  trustStatus: ManifestTrustStatus;
}

export interface RacogFetchOptions {
  baseUrl?: string | undefined;
  expectedManifestSha256?: string | null | undefined;
  fetchImpl?: typeof fetch | undefined;
  digestImpl?: ((buffer: ArrayBuffer) => Promise<string>) | undefined;
  signal?: AbortSignal | undefined;
}

export async function fetchAndVerifyRacogManifest(options?: {
  manifestUrl?: string | undefined;
  expectedManifestSha256?: string | null | undefined;
  fetchImpl?: typeof fetch | undefined;
  digestImpl?: ((buffer: ArrayBuffer) => Promise<string>) | undefined;
  signal?: AbortSignal | undefined;
}): Promise<VerifiedRacogManifest> {
  const {
    manifestUrl = '/data/racog/SHA256SUMS',
    expectedManifestSha256 = TRUSTED_RACOG_MANIFEST_SHA256,
    fetchImpl = fetch,
    digestImpl = computeClientSha256Hex,
    signal,
  } = options ?? {};

  const resp = await fetchImpl(manifestUrl, signal ? { signal } : undefined);
  if (!resp.ok) {
    throw new Error(`RACOG_UNAVAILABLE: SHA256SUMS manifest unavailable (HTTP ${resp.status})`);
  }
  const ab = await resp.arrayBuffer();
  const actualSha = await digestImpl(ab);
  if (expectedManifestSha256 && actualSha !== expectedManifestSha256.toLowerCase()) {
    throw new Error(
      `RACOG_INTEGRITY_FAILURE: SHA256SUMS digest mismatch (expected ${expectedManifestSha256}, got ${actualSha})`,
    );
  }
  const text = new TextDecoder().decode(ab);
  const manifestMap = parseSha256SumsText(text);
  return {
    manifestMap,
    manifestSha256: actualSha,
    trustStatus: expectedManifestSha256 ? 'TRUSTED_ANCHOR_MATCH' : 'MANIFEST_UNAVAILABLE',
  };
}

async function fetchVerifiedRacogJson<T>(
  relPath: string,
  manifestMap: Record<string, string>,
  options?: RacogFetchOptions,
): Promise<T> {
  const {
    baseUrl = '/data/racog',
    fetchImpl = fetch,
    digestImpl = computeClientSha256Hex,
    signal,
  } = options ?? {};
  const expectedHash = manifestMap[relPath];
  if (!expectedHash) {
    throw new Error(`RACOG_INTEGRITY_FAILURE: ${relPath} is missing from verified SHA256SUMS`);
  }
  const url = `${baseUrl.replace(/\/$/, '')}/${relPath}`;
  const resp = await fetchImpl(url, signal ? { signal } : undefined);
  if (!resp.ok) {
    throw new Error(`RACOG_UNAVAILABLE: failed to fetch ${relPath} (HTTP ${resp.status})`);
  }
  const ab = await resp.arrayBuffer();
  const actualHash = await digestImpl(ab);
  if (actualHash !== expectedHash) {
    throw new Error(
      `RACOG_INTEGRITY_FAILURE: checksum mismatch for ${relPath} (expected ${expectedHash}, got ${actualHash})`,
    );
  }
  return JSON.parse(new TextDecoder().decode(ab)) as T;
}

export async function fetchVerifiedRacogSummary(
  options?: RacogFetchOptions,
): Promise<{ summary: RacogPublicSummary; manifest: VerifiedRacogManifest }> {
  const baseUrl = (options?.baseUrl ?? '/data/racog').replace(/\/$/, '');
  const manifest = await fetchAndVerifyRacogManifest({
    manifestUrl: `${baseUrl}/SHA256SUMS`,
    expectedManifestSha256: options?.expectedManifestSha256,
    fetchImpl: options?.fetchImpl,
    digestImpl: options?.digestImpl,
    signal: options?.signal,
  });
  const raw = await fetchVerifiedRacogJson<unknown>('racog_summary.json', manifest.manifestMap, {
    baseUrl,
    fetchImpl: options?.fetchImpl,
    digestImpl: options?.digestImpl,
    signal: options?.signal,
  });
  assertRacogSummarySchema(raw);
  return { summary: raw, manifest };
}

export async function fetchVerifiedRacogValidationTrials(
  manifestMap: Record<string, string>,
  options?: RacogFetchOptions,
): Promise<RacogValidationTrialsDataset> {
  const raw = await fetchVerifiedRacogJson<unknown>('racog_validation_trials.json', manifestMap, options);
  assertRacogValidationTrialsSchema(raw);
  return raw;
}

export async function fetchVerifiedRacogE6Sensitivity(
  manifestMap: Record<string, string>,
  options?: RacogFetchOptions,
): Promise<RacogE6SensitivityDataset> {
  const raw = await fetchVerifiedRacogJson<unknown>('racog_e6_sensitivity.json', manifestMap, options);
  assertRacogE6SensitivitySchema(raw);
  return raw;
}

export async function fetchVerifiedRacogRetrospectiveBrowser(
  manifestMap: Record<string, string>,
  options?: RacogFetchOptions,
): Promise<RacogRetrospectiveBrowserDataset> {
  const raw = await fetchVerifiedRacogJson<unknown>('racog_retrospective_browser.json', manifestMap, options);
  assertRacogRetrospectiveSchema(raw);
  return raw;
}

export async function verifyRacogArtifacts(options: {
  loadedAssets?: string[] | undefined;
  manifestUrl?: string | undefined;
  baseUrl?: string | undefined;
  expectedManifestSha256?: string | null | undefined;
  fetchImpl?: typeof fetch | undefined;
  digestImpl?: ((buffer: ArrayBuffer) => Promise<string>) | undefined;
}): Promise<RacogVerificationReport> {
  const {
    loadedAssets = ['racog_summary.json'],
    manifestUrl = '/data/racog/SHA256SUMS',
    baseUrl = '/data/racog',
    expectedManifestSha256 = TRUSTED_RACOG_MANIFEST_SHA256,
    fetchImpl = fetch,
    digestImpl = computeClientSha256Hex,
  } = options;

  const catalog: Array<{ id: string; label: string; relativePath: string }> = [
    { id: 'summary', label: 'RACOG Summary & Acceptance Matrix', relativePath: 'racog_summary.json' },
    { id: 'validation_trials', label: 'Confirmatory Validation Trials (960)', relativePath: 'racog_validation_trials.json' },
    { id: 'e6_sensitivity', label: 'E6 Policy Sensitivity Matrix (270 rows)', relativePath: 'racog_e6_sensitivity.json' },
    { id: 'calibration_trials', label: 'Gate D Calibration Probes (1,120)', relativePath: 'racog_calibration_trials.json' },
    { id: 'retrospective_browser', label: 'Retrospective Browser Dataset (562 attempts)', relativePath: 'racog_retrospective_browser.json' },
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
      const ab = await manifestResp.arrayBuffer();
      actualManifestSha256 = await digestImpl(ab);
      manifestMap = parseSha256SumsText(new TextDecoder().decode(ab));
      manifestLoaded = true;
      if (!expectedManifestSha256) {
        manifestTrustStatus = 'MANIFEST_UNAVAILABLE';
      } else if (actualManifestSha256 === expectedManifestSha256.toLowerCase()) {
        manifestTrustStatus = 'TRUSTED_ANCHOR_MATCH';
      } else {
        manifestTrustStatus = 'MANIFEST_TRUST_MISMATCH';
        manifestError = `Trusted RACOG manifest mismatch: expected ${expectedManifestSha256}, got ${actualManifestSha256}`;
      }
    }
  } catch (err: any) {
    manifestError = err?.message || 'Failed to read RACOG SHA256SUMS';
  }

  const loadedSet = new Set(loadedAssets);
  const rows: ArtifactVerificationRow[] = [];
  for (const item of catalog) {
    const expectedSha256 = manifestLoaded ? manifestMap[item.relativePath] ?? null : null;
    if (!manifestLoaded) {
      rows.push({
        id: item.id,
        label: item.label,
        relativePath: item.relativePath,
        expectedSha256: null,
        actualSha256: null,
        status: 'VERIFICATION_UNAVAILABLE',
        detail: manifestError || 'Manifest unavailable',
        byteLength: null,
      });
      continue;
    }
    if (!expectedSha256) {
      rows.push({
        id: item.id,
        label: item.label,
        relativePath: item.relativePath,
        expectedSha256: null,
        actualSha256: null,
        status: 'VERIFICATION_UNAVAILABLE',
        detail: `${item.relativePath} not listed in SHA256SUMS`,
        byteLength: null,
      });
      continue;
    }
    if (!loadedSet.has(item.relativePath)) {
      rows.push({
        id: item.id,
        label: item.label,
        relativePath: item.relativePath,
        expectedSha256,
        actualSha256: null,
        status: 'NOT_YET_LOADED',
        detail: 'Listed in SHA256SUMS; fetched lazily on demand',
        byteLength: null,
      });
      continue;
    }
    try {
      const resp = await fetchImpl(`${baseUrl.replace(/\/$/, '')}/${item.relativePath}`);
      if (!resp.ok) {
        rows.push({
          id: item.id,
          label: item.label,
          relativePath: item.relativePath,
          expectedSha256,
          actualSha256: null,
          status: 'VERIFICATION_UNAVAILABLE',
          detail: `HTTP ${resp.status}`,
          byteLength: null,
        });
        continue;
      }
      const ab = await resp.arrayBuffer();
      const actualSha256 = await digestImpl(ab);
      const matched = actualSha256 === expectedSha256;
      rows.push({
        id: item.id,
        label: item.label,
        relativePath: item.relativePath,
        expectedSha256,
        actualSha256,
        status: matched ? 'VERIFIED_MATCH' : 'HASH_MISMATCH',
        detail: matched
          ? manifestTrustStatus === 'TRUSTED_ANCHOR_MATCH'
            ? 'SHA-256 matches trusted RACOG release manifest'
            : 'SHA-256 matches manifest (manifest anchor unpinned/mismatched)'
          : 'Computed SHA-256 differs from manifest',
        byteLength: ab.byteLength,
      });
    } catch (err: any) {
      rows.push({
        id: item.id,
        label: item.label,
        relativePath: item.relativePath,
        expectedSha256,
        actualSha256: null,
        status: 'VERIFICATION_UNAVAILABLE',
        detail: err?.message || 'Verification fetch error',
        byteLength: null,
      });
    }
  }

  return {
    manifestUrl,
    manifestLoaded,
    manifestTrustStatus,
    expectedManifestSha256,
    actualManifestSha256,
    manifestError,
    rows,
    verifiedAtIso: new Date().toISOString(),
  };
}

export interface DecompositionStep {
  key: 'delta_i' | 'delta_f' | 'delta_s' | 'delta_t';
  symbol: string;
  label: string;
  value: number | null;
  cumStart: number | null;
  cumEnd: number | null;
}

export interface DecompositionEvaluation {
  mode: 'MEASURED_EVIDENCE' | 'ILLUSTRATIVE_CALCULATOR';
  isEmpirical: boolean;
  available: boolean;
  gp: number | null;
  componentSum: number | null;
  residual: number | null;
  identityVerified: boolean;
  steps: DecompositionStep[];
}

export function evaluateSignedDecomposition(
  values: {
    delta_i_ms: number | null;
    delta_f_ms: number | null;
    delta_s_ms: number | null;
    delta_t_ms: number | null;
    gp_ms?: number | null;
  },
  mode: 'MEASURED_EVIDENCE' | 'ILLUSTRATIVE_CALCULATOR',
): DecompositionEvaluation {
  const { delta_i_ms: di, delta_f_ms: df, delta_s_ms: ds, delta_t_ms: dt, gp_ms } = values;
  const allFinite = [di, df, ds, dt].every((v) => typeof v === 'number' && Number.isFinite(v));

  if (!allFinite) {
    return {
      mode,
      isEmpirical: mode === 'MEASURED_EVIDENCE',
      available: false,
      gp: gp_ms ?? null,
      componentSum: null,
      residual: null,
      identityVerified: false,
      steps: [
        { key: 'delta_i', symbol: 'ΔI', label: 'Initial launch deviation', value: di, cumStart: null, cumEnd: null },
        { key: 'delta_f', symbol: 'ΔF', label: 'Connection progression deviation', value: df, cumStart: null, cumEnd: null },
        { key: 'delta_s', symbol: 'ΔS', label: 'Selected-path reference difference', value: ds, cumStart: null, cumEnd: null },
        { key: 'delta_t', symbol: 'ΔT', label: 'Transport residual', value: dt, cumStart: null, cumEnd: null },
      ],
    };
  }

  const sum = (di as number) + (df as number) + (ds as number) + (dt as number);
  const targetGp = mode === 'ILLUSTRATIVE_CALCULATOR' ? sum : (gp_ms ?? sum);
  const residual = targetGp - sum;
  const identityVerified = Math.abs(residual) < 1e-6;

  let running = 0;
  const rawSteps: Array<{ key: 'delta_i' | 'delta_f' | 'delta_s' | 'delta_t'; symbol: string; label: string; value: number }> = [
    { key: 'delta_i', symbol: 'ΔI', label: 'Initial launch deviation', value: di as number },
    { key: 'delta_f', symbol: 'ΔF', label: 'Connection progression deviation', value: df as number },
    { key: 'delta_s', symbol: 'ΔS', label: 'Selected-path reference difference', value: ds as number },
    { key: 'delta_t', symbol: 'ΔT', label: 'Transport residual', value: dt as number },
  ];

  const steps: DecompositionStep[] = rawSteps.map((s) => {
    const cumStart = running;
    const cumEnd = running + s.value;
    running = cumEnd;
    return { ...s, cumStart, cumEnd };
  });

  return {
    mode,
    isEmpirical: mode === 'MEASURED_EVIDENCE',
    available: true,
    gp: targetGp,
    componentSum: sum,
    residual,
    identityVerified,
    steps,
  };
}

export interface ComputedE6MatrixCell {
  variant_id: string;
  reference_policy_id: string;
  is_matching_diagonal: boolean;
  n: number;
  mean_gp_ms: number;
  mean_delta_f_ms: number;
}

export function computeE6SensitivityMatrixFromRows(rows: RacogE6SensitivityRow[]): ComputedE6MatrixCell[] {
  const variants = ['RVC-BASE', 'RVC-FR-D10', 'RVC-FR-D100'];
  const policies = [
    'D04-TCP-RD50-CAD250-FT',
    'D04-TCP-RD50-CAD250-FR-D10',
    'D04-TCP-RD50-CAD250-FR-D100',
  ];
  const result: ComputedE6MatrixCell[] = [];
  for (const variant_id of variants) {
    for (const reference_policy_id of policies) {
      const cell = rows.filter(
        (r) => r.variant_id === variant_id && r.reference_policy_id === reference_policy_id && r.gp_ms !== null,
      );
      const n = cell.length;
      const mean_gp_ms = n > 0 ? cell.reduce((acc, r) => acc + (r.gp_ms ?? 0), 0) / n : 0;
      const dfRows = cell.filter((r) => r.delta_f_ms !== null);
      const mean_delta_f_ms = dfRows.length > 0 ? dfRows.reduce((acc, r) => acc + (r.delta_f_ms ?? 0), 0) / dfRows.length : 0;
      const is_matching_diagonal =
        (variant_id === 'RVC-BASE' && reference_policy_id === 'D04-TCP-RD50-CAD250-FT') ||
        (variant_id === 'RVC-FR-D10' && reference_policy_id === 'D04-TCP-RD50-CAD250-FR-D10') ||
        (variant_id === 'RVC-FR-D100' && reference_policy_id === 'D04-TCP-RD50-CAD250-FR-D100');
      result.push({
        variant_id,
        reference_policy_id,
        is_matching_diagonal,
        n,
        mean_gp_ms,
        mean_delta_f_ms,
      });
    }
  }
  return result;
}

export interface ComputedE7Level {
  delayMs: number;
  conditionLabel: string;
  n: number;
  meanCwMinusQMs: number;
  increaseVsBaselineMs: number;
  meanGpMs: number;
  meanARttMs: number;
  meanAaaaRttMs: number;
  meanHttpsRttMs: number;
}

export function computeE7AggregationFromTrials(trials: RacogValidationTrial[]): ComputedE7Level[] {
  const levels = [0, 100, 250, 500];
  let baseCwq = 0;
  return levels.map((delayMs) => {
    const label = `CM${delayMs}`;
    const sub = trials.filter((t) => t.experiment_id === 'E7' && t.condition_label === label);
    const cwqs = sub.map((t) => t.cw_minus_q_ms).filter((v): v is number => v !== null);
    const gps = sub.map((t) => t.gp_ms).filter((v): v is number => v !== null);
    const aRtts = sub.map((t) => t.matched_a_rtt_ms).filter((v): v is number => v !== null);
    const aaaaRtts = sub.map((t) => t.matched_aaaa_rtt_ms).filter((v): v is number => v !== null);
    const httpsRtts = sub.map((t) => t.matched_https_rtt_ms).filter((v): v is number => v !== null);
    const meanCwq = cwqs.length > 0 ? cwqs.reduce((a, b) => a + b, 0) / cwqs.length : 0;
    if (delayMs === 0) baseCwq = meanCwq;
    return {
      delayMs,
      conditionLabel: label,
      n: sub.length,
      meanCwMinusQMs: meanCwq,
      increaseVsBaselineMs: meanCwq - baseCwq,
      meanGpMs: gps.length > 0 ? gps.reduce((a, b) => a + b, 0) / gps.length : 0,
      meanARttMs: aRtts.length > 0 ? aRtts.reduce((a, b) => a + b, 0) / aRtts.length : 0,
      meanAaaaRttMs: aaaaRtts.length > 0 ? aaaaRtts.reduce((a, b) => a + b, 0) / aaaaRtts.length : 0,
      meanHttpsRttMs: httpsRtts.length > 0 ? httpsRtts.reduce((a, b) => a + b, 0) / httpsRtts.length : 0,
    };
  });
}

export interface ComputedE8BoundaryRow {
  nominalDelayMs: number;
  conditionLabel: string;
  n: number;
  firstSynIpv6: number;
  firstSynIpv4: number;
  boundaryExcludedCount: number;
  outsideBoundaryCount: number;
  missingB6MinusA0Count: number;
}

export function computeE8BoundaryFromTrials(trials: RacogValidationTrial[]): ComputedE8BoundaryRow[] {
  return [48, 50, 52].map((nominalDelayMs) => {
    const label = `AAAA${nominalDelayMs}`;
    const sub = trials.filter((t) => t.experiment_id === 'E8' && t.condition_label === label);
    const boundaryExcluded = sub.filter(
      (t) => t.b6_minus_a0_ms !== null && Math.abs(t.b6_minus_a0_ms - 50.0) <= 0.5,
    );
    const outsideBoundary = sub.filter(
      (t) => t.b6_minus_a0_ms !== null && Math.abs(t.b6_minus_a0_ms - 50.0) > 0.5,
    );
    const missing = sub.filter((t) => t.b6_minus_a0_ms === null);
    return {
      nominalDelayMs,
      conditionLabel: label,
      n: sub.length,
      firstSynIpv6: sub.filter((t) => t.first_syn_family === 'IPv6').length,
      firstSynIpv4: sub.filter((t) => t.first_syn_family === 'IPv4').length,
      boundaryExcludedCount: boundaryExcluded.length,
      outsideBoundaryCount: outsideBoundary.length,
      missingB6MinusA0Count: missing.length,
    };
  });
}

export interface ValidationTrialFilters {
  experiment: string;
  condition: string;
  variant: string;
  family: string;
  eligibility: string;
  failureMode: 'ALL' | 'OK_ONLY' | 'NON_OK_ONLY' | 'EXPECTED_FAILURE_PATH';
  minGp: string;
  maxGp: string;
  query: string;
}

export const DEFAULT_TRIAL_FILTERS: ValidationTrialFilters = {
  experiment: 'ALL',
  condition: 'ALL',
  variant: 'ALL',
  family: 'ALL',
  eligibility: 'ALL',
  failureMode: 'ALL',
  minGp: '',
  maxGp: '',
  query: '',
};

export function isExpectedFailureConditionTrial(t: RacogValidationTrial): boolean {
  return (
    t.condition_id === 'S1' ||
    t.condition_id === 'S2' ||
    t.condition_label === 'https_drop_controlled' ||
    t.status !== 'OK'
  );
}

export function filterValidationTrials(
  trials: RacogValidationTrial[],
  filters: ValidationTrialFilters,
): RacogValidationTrial[] {
  const q = filters.query.trim().toLowerCase();
  const minGp = filters.minGp.trim() !== '' ? Number(filters.minGp) : null;
  const maxGp = filters.maxGp.trim() !== '' ? Number(filters.maxGp) : null;

  return trials.filter((t) => {
    if (filters.experiment !== 'ALL' && t.experiment_id !== filters.experiment) return false;
    if (filters.condition !== 'ALL' && t.condition_id !== filters.condition && t.condition_label !== filters.condition) {
      return false;
    }
    if (filters.variant !== 'ALL' && t.variant_id !== filters.variant) return false;
    if (filters.family !== 'ALL') {
      if (filters.family === 'UNAVAILABLE') {
        if (t.first_syn_family !== null) return false;
      } else if (t.first_syn_family !== filters.family) {
        return false;
      }
    }
    if (filters.eligibility !== 'ALL') {
      if (filters.eligibility === 'ELIGIBLE' && t.racog_p_eligibility !== 'ELIGIBLE') return false;
      if (filters.eligibility === 'INELIGIBLE' && t.racog_p_eligibility === 'ELIGIBLE') return false;
    }
    if (filters.failureMode === 'OK_ONLY' && t.status !== 'OK') return false;
    if (filters.failureMode === 'NON_OK_ONLY' && t.status === 'OK') return false;
    if (filters.failureMode === 'EXPECTED_FAILURE_PATH' && !isExpectedFailureConditionTrial(t)) return false;

    if (minGp !== null && Number.isFinite(minGp)) {
      if (t.gp_ms === null || t.gp_ms < minGp) return false;
    }
    if (maxGp !== null && Number.isFinite(maxGp)) {
      if (t.gp_ms === null || t.gp_ms > maxGp) return false;
    }
    if (q) {
      const hay = `${t.public_trial_id} ${t.experiment_id} ${t.variant_id} ${t.condition_id} ${t.condition_label} ${t.status} ${t.rvc_status} ${t.racog_p_eligibility} ${t.dns_service_state ?? ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function buildFilteredTrialsCsv(trials: RacogValidationTrial[]): string {
  const headers = [
    'public_trial_id',
    'experiment_id',
    'variant_id',
    'condition_id',
    'condition_label',
    'status',
    'rvc_status',
    'racog_p_eligibility',
    'racog_o_eligibility',
    'first_syn_family',
    'cw_minus_q_ms',
    'gp_ms',
    'go_ms',
    'k_pi_ms',
    'delta_i_ms',
    'delta_f_ms',
    'delta_s_ms',
    'delta_t_ms',
    'b6_minus_a0_ms',
    'matched_a_rtt_ms',
    'matched_aaaa_rtt_ms',
    'matched_https_rtt_ms',
    'dns_service_state',
  ];
  const esc = (v: unknown) => {
    if (v === null || v === undefined) return '';
    const s = String(v);
    return s.includes(',') || s.includes('"') || s.includes('\n') ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [headers.join(',')];
  for (const t of trials) {
    lines.push(headers.map((h) => esc((t as unknown as Record<string, unknown>)[h])).join(','));
  }
  return lines.join('\n') + '\n';
}
