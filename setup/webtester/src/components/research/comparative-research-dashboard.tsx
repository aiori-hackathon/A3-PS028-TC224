import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  type CampaignRegistry,
  type ComparativeResearchDataset,
  type EmpiricalCdfDataset,
} from '@/lib/n2-data-contracts.ts';
import { N11_CORRELATED_DNS_LABELS } from '@/lib/n2-evidence-adapter.ts';
import {
  COMPARATIVE_METRIC_LABELS,
  type ComparativeVerificationReport,
  buildCampaignAccountingSummary,
  buildFourteenCellMatrix,
  extractEcdfOverlay,
  fetchComparativeResearchBundle,
  fetchEcdfMetricDataset,
  verifyComparativeArtifacts,
} from '@/lib/research/comparative-research-adapter.ts';
import {
  type ComparativePdfSectionId,
  buildComparativePdfFilename,
  buildComparativeResearchPdfDocument,
} from '@/lib/research/comparative-pdf-generator.ts';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Check,
  Copy,
  Download,
  FileText,
  GitCompare,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';

type ResearchTab =
  | 'overview'
  | 'matrix'
  | 'distributions'
  | 'dns_tcp'
  | 'sensitivity_n13'
  | 'provenance'
  | 'report';

const ALL_SCENARIOS = ['S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'S6'];

const ALL_PDF_SECTIONS: Array<{ id: ComparativePdfSectionId; label: string }> = [
  { id: 'fallback', label: 'Overall Fallback Reproducibility & Newcombe 95% CI' },
  { id: 'matrix', label: '14-Cell Matched Matrix & B1 Operational Equivalence' },
  { id: 's4_racing', label: 'Scenario S4 Browser-Specific Racing Analysis' },
  { id: 'ecdf', label: 'Empirical Cumulative Distribution (ECDF) Summary' },
  { id: 'tail_uncertainty', label: 'Tail Uncertainty & Order-Statistic Applicability' },
  { id: 'dns', label: 'Transaction-Correlated DNS Comparison (N1.1 — S6)' },
  { id: 'tcp_evidence', label: 'Evidence-Aware TCP Summary (N1.2-C)' },
  { id: 'obs_window', label: 'S4 Observation-Window Sensitivity' },
  { id: 's5_bounds', label: 'S5 Partial-Identification Bounds' },
  { id: 'n13_probe', label: 'Independent N1.3 S5 Socket-Probe Validation' },
];

function fmtMs(v: unknown, digits = 2): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(digits)} ms` : 'Unavailable';
}

function fmtNum(v: unknown, digits = 3): string {
  return typeof v === 'number' && Number.isFinite(v) ? v.toFixed(digits) : 'Unavailable';
}

export const ComparativeResearchDashboard: React.FC = () => {
  const [registry, setRegistry] = useState<CampaignRegistry | null>(null);
  const [comparative, setComparative] = useState<ComparativeResearchDataset | null>(null);
  const [loading, setLoading] = useState(true);
  const [unavailableReason, setUnavailableReason] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<ResearchTab>('overview');
  const [scenarioFilter, setScenarioFilter] = useState<string>('ALL');
  const [browserFilter, setBrowserFilter] = useState<'ALL' | 'google-chrome' | 'firefox'>('ALL');

  // ECDF lazy loading & caching
  const [ecdfMetric, setEcdfMetric] = useState<string>('t_setup_total_ms');
  const [ecdfData, setEcdfData] = useState<EmpiricalCdfDataset | null>(null);
  const [ecdfLoading, setEcdfLoading] = useState(false);
  const [ecdfError, setEcdfError] = useState<string | null>(null);
  const ecdfCacheRef = useRef<Map<string, EmpiricalCdfDataset>>(new Map());
  const ecdfGenRef = useRef(0);

  // Tail uncertainty metric selector
  const [tailMetric, setTailMetric] = useState<string>('t_setup_total_ms');
  const [horizonMs, setHorizonMs] = useState<number>(400);

  // Provenance state
  const [provReport, setProvReport] = useState<ComparativeVerificationReport | null>(null);
  const [provLoading, setProvLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const provGenRef = useRef(0);

  // PDF builder state
  const [pdfScenarios, setPdfScenarios] = useState<string[]>(ALL_SCENARIOS);
  const [pdfBrowser, setPdfBrowser] = useState<'ALL' | 'google-chrome' | 'firefox'>('ALL');
  const [pdfMetrics, setPdfMetrics] = useState<string[]>(['t_connect_ms', 't_setup_total_ms', 'cad_ms']);
  const [pdfSections, setPdfSections] = useState<ComparativePdfSectionId[]>(ALL_PDF_SECTIONS.map((s) => s.id));
  const [pdfGenerating, setPdfGenerating] = useState(false);

  // Initial load of comparative_research.json + campaign_registry.json
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setUnavailableReason(null);
    fetchComparativeResearchBundle(controller.signal)
      .then(({ registry: reg, comparative: comp }) => {
        setRegistry(reg);
        setComparative(comp);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return;
        setUnavailableReason(err?.message || 'Comparative research assets unavailable.');
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, []);

  // Lazy load ECDF only when distributions tab or report ECDF needs it
  useEffect(() => {
    if (!comparative) return;
    if (activeTab !== 'distributions' && activeTab !== 'report') return;
    const relPath = comparative.ecdf_index[ecdfMetric];
    if (!relPath) {
      setEcdfData(null);
      setEcdfError(`No accepted ECDF asset listed for ${ecdfMetric}`);
      return;
    }
    const cached = ecdfCacheRef.current.get(ecdfMetric);
    if (cached) {
      setEcdfData(cached);
      setEcdfError(null);
      return;
    }
    const controller = new AbortController();
    const myGen = ++ecdfGenRef.current;
    setEcdfLoading(true);
    setEcdfError(null);
    fetchEcdfMetricDataset(ecdfMetric, relPath, controller.signal)
      .then((data) => {
        if (myGen !== ecdfGenRef.current) return;
        ecdfCacheRef.current.set(ecdfMetric, data);
        setEcdfData(data);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError' || myGen !== ecdfGenRef.current) return;
        setEcdfError(err?.message || 'Failed to load ECDF metric');
        setEcdfData(null);
      })
      .finally(() => {
        if (myGen === ecdfGenRef.current) setEcdfLoading(false);
      });
    return () => controller.abort();
  }, [comparative, activeTab, ecdfMetric]);

  const runProvenanceCheck = (loadedMetricId: string | null, loadedPath: string | null) => {
    const myGen = ++provGenRef.current;
    setProvLoading(true);
    verifyComparativeArtifacts({
      loadedEcdfMetricId: loadedMetricId,
      loadedEcdfPath: loadedPath,
    })
      .then((rep) => {
        if (myGen !== provGenRef.current) return;
        setProvReport(rep);
      })
      .finally(() => {
        if (myGen === provGenRef.current) setProvLoading(false);
      });
  };

  useEffect(() => {
    if (!comparative) return;
    const loadedPath = ecdfData ? comparative.ecdf_index[ecdfData.metric_id] ?? null : null;
    runProvenanceCheck(ecdfData?.metric_id ?? null, loadedPath);
  }, [comparative, ecdfData]);

  const accounting = useMemo(() => (registry ? buildCampaignAccountingSummary(registry) : null), [registry]);
  const fourteenCells = useMemo(() => (comparative ? buildFourteenCellMatrix(comparative) : []), [comparative]);
  const filteredCells = useMemo(
    () =>
      fourteenCells.filter(
        (c) =>
          (scenarioFilter === 'ALL' || c.scenarioId === scenarioFilter) &&
          (browserFilter === 'ALL' || c.browserId === browserFilter),
      ),
    [fourteenCells, scenarioFilter, browserFilter],
  );

  const ecdfOverlay = useMemo(
    () => extractEcdfOverlay(ecdfData, scenarioFilter, browserFilter),
    [ecdfData, scenarioFilter, browserFilter],
  );

  if (loading) {
    return (
      <div className="rounded-xl border border-border bg-card p-8 text-center text-sm text-foreground/80">
        Loading approved v1.2 Comparative Research assets…
      </div>
    );
  }

  if (unavailableReason || !registry || !comparative || !accounting) {
    return (
      <div
        data-testid="comparative-unavailable-panel"
        className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-6 space-y-2 text-sm"
      >
        <div className="font-semibold text-amber-900 dark:text-amber-200 flex items-center gap-2">
          <AlertTriangle className="size-4 shrink-0" />
          Comparative Research Dashboard Unavailable in Current Build Mode
        </div>
        <p className="text-foreground/85">{unavailableReason}</p>
        <p className="text-xs text-foreground/75">
          In legacy local mode without staged N2 v1.2 assets, Comparative Research fails closed rather than fabricating October/December comparisons or substituting historical <code>demo_bundle.json</code>.
        </p>
      </div>
    );
  }

  const overallBinary = comparative.r3_binary.find((r) => r.group_type === 'OVERALL') as Record<string, any> | undefined;
  const b1 = comparative.b1_campaign_comparison as Record<string, any>;
  const s4Continuous = comparative.r3_continuous.filter(
    (r) => r.scenario_id === 'S4' && r.metric_id === 'cad_ms',
  ) as Array<Record<string, any>>;
  const availableHorizons = Array.from(
    new Set(comparative.observation_window_sensitivity.map((r) => Number(r.horizon_ms))),
  ).sort((a, b) => a - b);

  const copyDigest = (key: string, val: string | null) => {
    if (!val || !navigator?.clipboard) return;
    navigator.clipboard.writeText(val).then(() => {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
    });
  };

  return (
    <div className="space-y-6" data-testid="comparative-research-dashboard">
      {/* Top Campaign Identity & Global Filter Bar */}
      <div className="rounded-xl border border-border bg-card/85 p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="px-2.5 py-1 rounded bg-[#097009]/10 text-[#097009] border border-[#097009]/30 font-semibold">
              {accounting.october.label} — {accounting.october.acquisition_period_utc}
            </span>
            <span className="text-foreground/60">vs</span>
            <span className="px-2.5 py-1 rounded bg-sky-500/10 text-sky-800 dark:text-sky-300 border border-sky-500/30 font-semibold">
              {accounting.december.label} — {accounting.december.acquisition_period_utc}
            </span>
          </div>
          <p className="text-xs text-foreground/75">
            Two controlled-lab measurement campaigns (not proven independent physical-host replication or representative national Internet sampling).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs font-medium text-foreground/80">
            Scenario:
            <select
              aria-label="Filter comparative scenario"
              data-testid="comparative-scenario-filter"
              value={scenarioFilter}
              onChange={(e) => setScenarioFilter(e.target.value)}
              className="ml-1.5 px-2.5 py-1 text-xs rounded border border-border bg-background text-foreground"
            >
              <option value="ALL">All Scenarios (S0–S6)</option>
              {ALL_SCENARIOS.map((sc) => (
                <option key={sc} value={sc}>{sc}</option>
              ))}
            </select>
          </label>

          <label className="text-xs font-medium text-foreground/80">
            Browser:
            <select
              aria-label="Filter comparative browser"
              data-testid="comparative-browser-filter"
              value={browserFilter}
              onChange={(e) => setBrowserFilter(e.target.value as any)}
              className="ml-1.5 px-2.5 py-1 text-xs rounded border border-border bg-background text-foreground"
            >
              <option value="ALL">Both Browsers</option>
              <option value="google-chrome">Google Chrome</option>
              <option value="firefox">Mozilla Firefox</option>
            </select>
          </label>
        </div>
      </div>

      {/* Section Navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-2" role="tablist" aria-label="Comparative research sections">
        {(
          [
            ['overview', 'Overview & Fallback'],
            ['matrix', '14-Cell Matrix & S4'],
            ['distributions', 'ECDF & Tail Uncertainty'],
            ['dns_tcp', 'DNS (N1.1) & TCP (N1.2-C)'],
            ['sensitivity_n13', 'Obs. Window, S5 Bounds & N1.3'],
            ['provenance', 'Cryptographic Provenance'],
            ['report', 'Comparative PDF Report'],
          ] as Array<[ResearchTab, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            data-testid={`research-tab-${id}`}
            onClick={() => setActiveTab(id)}
            className={`px-3 py-1.5 text-xs sm:text-sm rounded-lg font-medium border transition-colors cursor-pointer ${
              activeTab === id
                ? 'bg-[#097009] text-white border-[#097009]'
                : 'bg-card text-foreground/80 border-border hover:bg-muted/50'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: Overview, Accounting, Fallback Reproducibility & Scientific Insights */}
      {activeTab === 'overview' && (
        <div className="space-y-6" data-testid="research-overview-panel">
          {/* Accounting Summary Cards */}
          <div className="grid md:grid-cols-3 gap-4">
            <div className="rounded-xl border border-border bg-card p-4 space-y-1.5">
              <div className="text-xs font-mono text-[#097009] font-semibold">OCTOBER CAMPAIGN ({accounting.october.acquisition_period_utc})</div>
              <div className="text-2xl font-bold font-mono tabular-nums">{accounting.october.valid_trial_count} Valid Trials</div>
              <p className="text-xs text-foreground/80">
                {accounting.october.incomplete_attempt_count} incomplete attempts · {accounting.october.stream_count} TCP streams · {accounting.october.validEvents.toLocaleString()} valid-trial events (+{accounting.october.exclusionEvents} exclusion = {accounting.october.packet_event_count.toLocaleString()} multi-source records).
              </p>
            </div>
            <div className="rounded-xl border border-border bg-card p-4 space-y-1.5">
              <div className="text-xs font-mono text-sky-700 dark:text-sky-300 font-semibold">DECEMBER CAMPAIGN ({accounting.december.acquisition_period_utc})</div>
              <div className="text-2xl font-bold font-mono tabular-nums">{accounting.december.valid_trial_count} Valid Trials</div>
              <p className="text-xs text-foreground/80">
                {accounting.december.incomplete_attempt_count} incomplete attempts · {accounting.december.stream_count} TCP streams · {accounting.december.validEvents.toLocaleString()} valid-trial multi-source timeline events.
              </p>
            </div>
            <div className="rounded-xl border border-border bg-card p-4 space-y-1.5">
              <div className="text-xs font-mono text-foreground/75 font-semibold">COMBINED DATASET (7 SCENARIOS × 2 BROWSERS)</div>
              <div className="text-2xl font-bold font-mono tabular-nums">{accounting.combined.validTrials} Valid Trials</div>
              <p className="text-xs text-foreground/80">
                {accounting.combined.recordedAttempts} recorded attempts · {accounting.combined.streams.toLocaleString()} TCP streams · {accounting.combined.validEvents.toLocaleString()} valid-trial events (+{accounting.combined.exclusionEvents} exclusion = {accounting.combined.totalEvents.toLocaleString()} total records).
              </p>
            </div>
          </div>

          {/* Overall Binary Fallback Reproducibility */}
          {overallBinary && (
            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
                <div>
                  <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                    <GitCompare className="size-4 text-[#097009]" />
                    Overall IPv6-to-IPv4 Fallback Reproducibility
                  </h3>
                  <p className="text-xs text-foreground/80">
                    Overall pooled comparison ({overallBinary.eligibility_status}); does not apply to individual filtered scenario subsets.
                  </p>
                </div>
                <span className="px-2.5 py-1 rounded text-xs font-mono font-bold border border-border bg-muted/40">
                  Diff (Dec − Oct): {overallBinary.diff_part_minus_hist_pp} pp · Newcombe 95% CI [{overallBinary.newcombe_95_low_pp}, +{overallBinary.newcombe_95_high_pp}] pp
                </span>
              </div>

              <div className="grid md:grid-cols-2 gap-4 items-center">
                {/* Bar comparison + Newcombe interval SVG */}
                <div className="space-y-3">
                  <div className="space-y-1.5 text-xs font-mono">
                    <div className="flex justify-between">
                      <span>October ({overallBinary.hist_k}/{overallBinary.hist_n})</span>
                      <span className="font-bold">{overallBinary.hist_pct}% (Wilson 95% [{overallBinary.hist_wilson_95_low_pct}%, {overallBinary.hist_wilson_95_high_pct}%])</span>
                    </div>
                    <div className="h-3 rounded bg-muted overflow-hidden">
                      <div className="h-full bg-[#097009]" style={{ width: `${overallBinary.hist_pct}%` }} />
                    </div>
                    <div className="flex justify-between pt-1">
                      <span>December ({overallBinary.part_k}/{overallBinary.part_n})</span>
                      <span className="font-bold">{overallBinary.part_pct}% (Wilson 95% [{overallBinary.part_wilson_95_low_pct}%, {overallBinary.part_wilson_95_high_pct}%])</span>
                    </div>
                    <div className="h-3 rounded bg-muted overflow-hidden">
                      <div className="h-full bg-sky-600" style={{ width: `${overallBinary.part_pct}%` }} />
                    </div>
                  </div>
                </div>

                {/* Newcombe 95% Difference Interval Plot */}
                <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                  <div className="text-xs font-semibold text-foreground">Newcombe 95% Difference Interval (Dec − Oct, pp)</div>
                  <svg viewBox="0 0 320 60" className="w-full h-16" role="img" aria-label="Newcombe 95% difference interval plot">
                    <line x1="20" y1="30" x2="300" y2="30" stroke="currentColor" strokeOpacity="0.25" strokeWidth="1" />
                    <line x1="160" y1="12" x2="160" y2="48" stroke="currentColor" strokeOpacity="0.4" strokeDasharray="3,3" strokeWidth="1" />
                    {(() => {
                      const toX = (pp: number) => 160 + pp * 12;
                      const x1 = toX(Number(overallBinary.newcombe_95_low_pp));
                      const x2 = toX(Number(overallBinary.newcombe_95_high_pp));
                      const xp = toX(Number(overallBinary.diff_part_minus_hist_pp));
                      return (
                        <>
                          <line x1={x1} y1="30" x2={x2} y2="30" stroke="#097009" strokeWidth="3" />
                          <line x1={x1} y1="24" x2={x1} y2="36" stroke="#097009" strokeWidth="2" />
                          <line x1={x2} y1="24" x2={x2} y2="36" stroke="#097009" strokeWidth="2" />
                          <circle cx={xp} cy="30" r="4" fill="#097009" />
                          <text x={x1} y="52" fontSize="9" textAnchor="middle" fill="currentColor">{overallBinary.newcombe_95_low_pp}</text>
                          <text x="160" y="10" fontSize="9" textAnchor="middle" fill="currentColor">0 pp</text>
                          <text x={x2} y="52" fontSize="9" textAnchor="middle" fill="currentColor">+{overallBinary.newcombe_95_high_pp}</text>
                        </>
                      );
                    })()}
                  </svg>
                  <p className="text-[11px] text-foreground/75">
                    Fisher exact p={overallBinary.fisher_exact_p}. Nonsignificant difference does not prove equivalence; overall interval reflects pooled cohorts only.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* Research Insight Synthesis Panels (Task Q) */}
          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <h3 className="font-semibold text-base text-foreground">Research Synthesis: Observations, Inference &amp; Unresolved Questions</h3>
            <div className="grid md:grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">Similar Across Campaigns (Observation)</div>
                <p className="text-foreground/80">Overall IPv6-to-IPv4 fallback rates (45.0% vs 44.64%), Chrome S4 Pre-ACK offset (~300.81 vs ~300.96 ms), and S6 DNS response arrival gap (~501 ms) were closely aligned.</p>
              </div>
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">Statistically Supported Shift (Inference)</div>
                <p className="text-foreground/80">Firefox S4 Pre-ACK offset shifted from 397.94 ms (October) to 483.04 ms (December, +85.10 ms; Cliff&apos;s delta=0.5158, BH-adjusted q=0.016408 across 8 eligible BH hypotheses). B1 overall classification: <code>{String(b1.overall_classification)}</code>.</p>
              </div>
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">Unresolved &amp; Window Effects (Interpretation)</div>
                <p className="text-foreground/80">Exact recorder cutoff is unknown; October captures truncated shorter than December at H=400 ms (74/159 vs 160/161 eligible streams). Socket-to-attempt pairing remains unverified, so S4 differences do not establish an internal browser algorithm change.</p>
              </div>
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">N1.3 Validation &amp; Future Work (Hypothesis)</div>
                <p className="text-foreground/80">Non-pooled N1.3 confirmed 42.5% router initial SYN drops (99% Clopper-Pearson [33.52%, 51.85%]). Future delay sweeps, multi-vantage acquisition, adaptive racing fingerprints, and HEv3 simulations are reserved for later phases.</p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: 14-Cell Matrix, B1 Equivalence & S4 Racing */}
      {activeTab === 'matrix' && (
        <div className="space-y-6" data-testid="research-matrix-panel">
          <div className="rounded-xl border border-border bg-card overflow-hidden">
            <div className="p-4 border-b border-border flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-base text-foreground">Matched Scenario × Browser Matrix ({filteredCells.length} / 14 Cells)</h3>
                <p className="text-xs text-foreground/80">
                  Cohort-specific estimands from B1 operational equivalence and B2 Mann-Whitney / Cliff&apos;s delta / BH-FDR analyses. B1 equivalence margins are kept strictly separate from p-values.
                </p>
              </div>
              <span className="px-2.5 py-1 rounded text-xs font-mono font-bold border border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-200">
                B1 Overall: {String(b1.overall_classification)}
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead>
                  <tr className="border-b border-border bg-muted/40 font-medium text-foreground">
                    <th className="p-2.5">Scenario</th>
                    <th className="p-2.5">Browser</th>
                    <th className="p-2.5">Oct FB (n)</th>
                    <th className="p-2.5">Dec FB (n)</th>
                    <th className="p-2.5">t_connect (Oct → Dec)</th>
                    <th className="p-2.5">t_setup_total (Oct → Dec)</th>
                    <th className="p-2.5">CAD Class &amp; Medians</th>
                    <th className="p-2.5">B1 Classification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border font-mono">
                  {filteredCells.map((c) => (
                    <tr key={`${c.scenarioId}-${c.browserId}`} data-testid={`comparative-cell-${c.scenarioId}-${c.browserId}`} className="hover:bg-muted/25">
                      <td className="p-2.5">
                        <span className="inline-block px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20 font-bold">{c.scenarioId}</span>
                      </td>
                      <td className="p-2.5 font-sans font-semibold">{c.browserLabel}</td>
                      <td className="p-2.5 tabular-nums">{c.histFallbackK}/{c.histValidTrials} ({c.histFallbackPct}%)</td>
                      <td className="p-2.5 tabular-nums">{c.partFallbackK}/{c.partValidTrials} ({c.partFallbackPct}%)</td>
                      <td className="p-2.5 tabular-nums">{fmtMs(c.tConnectHistMedian)} → {fmtMs(c.tConnectPartMedian)}</td>
                      <td className="p-2.5 tabular-nums font-bold">{fmtMs(c.tSetupHistMedian)} → {fmtMs(c.tSetupPartMedian)}</td>
                      <td className="p-2.5">
                        {c.cadClassification === 'PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET' ? (
                          <div className="space-y-0.5">
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-purple-500/15 text-purple-900 dark:text-purple-200 border border-purple-500/30">PRE-ACK OFFSET*</span>
                            <div>{fmtMs(c.cadHistMedian)} → {fmtMs(c.cadPartMedian)}</div>
                          </div>
                        ) : c.cadClassification === 'NOT_ASSESSED' ? (
                          <div className="space-y-0.5">
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-500/15 text-amber-900 dark:text-amber-200 border border-amber-500/30">NOT_ASSESSED*</span>
                            <div>Raw: {fmtMs(c.cadHistMedian)} → {fmtMs(c.cadPartMedian)}</div>
                          </div>
                        ) : c.cadClassification === 'RAW_FAMILY_SYN_OFFSET' ? (
                          <div className="space-y-0.5">
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-sky-500/15 text-sky-900 dark:text-sky-200 border border-sky-500/30">RAW OFFSET*</span>
                            <div>Raw: {fmtMs(c.cadHistMedian)} → {fmtMs(c.cadPartMedian)}</div>
                          </div>
                        ) : (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-muted text-foreground/80 border border-border">N/A</span>
                        )}
                      </td>
                      <td className="p-2.5">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          c.b1Classification === 'REPLICATED'
                            ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40'
                            : 'bg-amber-500/15 text-amber-900 dark:text-amber-200 border-amber-500/40'
                        }`}>
                          {c.b1Classification}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Dedicated S4 Browser-Specific Racing Analysis */}
          <div className="rounded-xl border border-border bg-card p-5 space-y-3" data-testid="s4-racing-panel">
            <h3 className="font-semibold text-base text-foreground">Scenario S4 Browser-Specific Racing Analysis (Pre-Primary-ACK Family SYN Offset)</h3>
            <p className="text-xs text-foreground/80">
              BH-FDR q-values use <code>adjustment_hypotheses_count = 8</code> structurally eligible CAD hypotheses (not 14). Mann-Whitney significance tests stochastic dominance rather than solely median equality.
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left font-mono">
                <thead>
                  <tr className="border-b border-border bg-muted/40">
                    <th className="p-2">Cohort</th>
                    <th className="p-2">Oct Median</th>
                    <th className="p-2">Dec Median</th>
                    <th className="p-2">Median Diff (Dec−Oct)</th>
                    <th className="p-2">Cliff&apos;s Delta</th>
                    <th className="p-2">BH-FDR q (adj_n)</th>
                    <th className="p-2">Eligibility</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {s4Continuous.map((r) => (
                    <tr key={String(r.browser)}>
                      <td className="p-2 font-bold">{String(r.browser)}</td>
                      <td className="p-2">{fmtMs(r.hist_median, 3)}</td>
                      <td className="p-2">{fmtMs(r.part_median, 3)}</td>
                      <td className="p-2 font-bold">{fmtMs(r.median_diff_part_minus_hist, 2)}</td>
                      <td className="p-2">{fmtNum(r.cliffs_delta, 4)}</td>
                      <td className="p-2">{r.bh_fdr_q_within_cells !== null ? `${Number(r.bh_fdr_q_within_cells).toFixed(6)} (n=${r.adjustment_hypotheses_count})` : `Unavailable (n=${r.adjustment_hypotheses_count})`}</td>
                      <td className="p-2">{String(r.eligibility_status)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Interactive Empirical Distributions (ECDF) & Tail Uncertainty */}
      {activeTab === 'distributions' && (
        <div className="space-y-6" data-testid="research-distributions-panel">
          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
              <div>
                <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                  <BarChart3 className="size-4 text-[#097009]" />
                  Interactive Empirical Cumulative Distribution (Non-Interpolated Step Coordinates)
                </h3>
                <p className="text-xs text-foreground/80">
                  Lazy-loads individual <code>ecdf/&lt;metric&gt;.json</code> assets on demand; preserves ties and valid negative values without smoothing or synthetic curves.
                </p>
              </div>
              <select
                aria-label="Select ECDF metric"
                data-testid="ecdf-metric-select"
                value={ecdfMetric}
                onChange={(e) => setEcdfMetric(e.target.value)}
                className="px-2.5 py-1.5 text-xs rounded border border-border bg-background text-foreground font-mono"
              >
                {Object.keys(comparative.ecdf_index).map((mId) => (
                  <option key={mId} value={mId}>
                    {COMPARATIVE_METRIC_LABELS[mId]?.label ?? mId} ({mId})
                  </option>
                ))}
              </select>
            </div>

            {ecdfLoading ? (
              <p className="text-xs text-foreground/75">Loading empirical step coordinates for {ecdfMetric}…</p>
            ) : ecdfError ? (
              <p className="text-xs text-destructive">{ecdfError}</p>
            ) : !ecdfOverlay.available ? (
              <p className="text-xs text-amber-800 dark:text-amber-300">
                No empirical ECDF points available for metric={ecdfMetric}, scenario={scenarioFilter}, browser={browserFilter}.
              </p>
            ) : (
              <div className="space-y-4">
                <svg viewBox="0 0 640 220" className="w-full h-56 rounded-lg border border-border bg-background/70" role="img" aria-label={`ECDF step plot for ${ecdfMetric}`}>
                  {(() => {
                    const allPts = [...ecdfOverlay.october.points, ...ecdfOverlay.december.points];
                    const xs = allPts.map((p) => p.x_ms);
                    const minX = Math.min(...xs);
                    const maxX = Math.max(...xs);
                    const spanX = maxX > minX ? maxX - minX : 1;
                    const padL = 48; const padR = 20; const padT = 16; const padB = 30;
                    const w = 640 - padL - padR; const h = 220 - padT - padB;
                    const toSvgX = (x: number) => padL + ((x - minX) / spanX) * w;
                    const toSvgY = (y: number) => padT + (1 - y) * h;

                    const buildStepPath = (pts: typeof ecdfOverlay.october.points) => {
                      if (pts.length === 0) return '';
                      let d = `M ${toSvgX(pts[0]!.x_ms)} ${toSvgY(0)}`;
                      for (const p of pts) {
                        const sx = toSvgX(p.x_ms);
                        const sy = toSvgY(p.ecdf_y);
                        d += ` L ${sx} ${toSvgY(p.ecdf_y === pts[0]!.ecdf_y ? 0 : (pts[pts.indexOf(p) - 1]?.ecdf_y ?? 0))} L ${sx} ${sy}`;
                      }
                      return d;
                    };
                    return (
                      <>
                        <line x1={padL} y1={padT + h} x2={padL + w} y2={padT + h} stroke="currentColor" strokeOpacity="0.3" />
                        <line x1={padL} y1={padT} x2={padL} y2={padT + h} stroke="currentColor" strokeOpacity="0.3" />
                        <text x={padL - 6} y={padT + 4} fontSize="9" textAnchor="end" fill="currentColor">1.0</text>
                        <text x={padL - 6} y={padT + h / 2} fontSize="9" textAnchor="end" fill="currentColor">0.5</text>
                        <text x={padL - 6} y={padT + h} fontSize="9" textAnchor="end" fill="currentColor">0.0</text>
                        <text x={padL} y={padT + h + 16} fontSize="9" textAnchor="start" fill="currentColor">{minX.toFixed(2)} ms</text>
                        <text x={padL + w} y={padT + h + 16} fontSize="9" textAnchor="end" fill="currentColor">{maxX.toFixed(2)} ms</text>
                        <path d={buildStepPath(ecdfOverlay.october.points)} fill="none" stroke="#097009" strokeWidth="2" />
                        <path d={buildStepPath(ecdfOverlay.december.points)} fill="none" stroke="#0284c7" strokeWidth="2" strokeDasharray="5,3" />
                      </>
                    );
                  })()}
                </svg>

                <div className="grid sm:grid-cols-2 gap-3 text-xs font-mono">
                  <div className="rounded-lg border border-border bg-background/70 p-3">
                    <div className="font-bold text-[#097009]">October (n={ecdfOverlay.october.usableN} / {ecdfOverlay.october.eligibleCount})</div>
                    <div>min={fmtMs(ecdfOverlay.october.min)} · p50={fmtMs(ecdfOverlay.october.median)} · p90={fmtMs(ecdfOverlay.october.p90)} · p95={fmtMs(ecdfOverlay.october.p95)} · max={fmtMs(ecdfOverlay.october.max)}</div>
                  </div>
                  <div className="rounded-lg border border-border bg-background/70 p-3">
                    <div className="font-bold text-sky-700 dark:text-sky-300">December (n={ecdfOverlay.december.usableN} / {ecdfOverlay.december.eligibleCount})</div>
                    <div>min={fmtMs(ecdfOverlay.december.min)} · p50={fmtMs(ecdfOverlay.december.median)} · p90={fmtMs(ecdfOverlay.december.p90)} · p95={fmtMs(ecdfOverlay.december.p95)} · max={fmtMs(ecdfOverlay.december.max)}</div>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Tail Uncertainty & Order-Statistic Intervals */}
          <div className="rounded-xl border border-border bg-card p-5 space-y-3" data-testid="tail-uncertainty-panel">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-base text-foreground">B3 Tail Uncertainty &amp; Order-Statistic Intervals</h3>
                <p className="text-xs text-foreground/80">
                  Preserves explicit <code>null</code> (unbounded) interval endpoints and suppresses pooled intervals when strata are heterogeneous. p99 is omitted for 20-trial cohorts.
                </p>
              </div>
              <select
                aria-label="Select tail uncertainty metric"
                value={tailMetric}
                onChange={(e) => setTailMetric(e.target.value)}
                className="px-2.5 py-1 text-xs rounded border border-border bg-background font-mono"
              >
                {Array.from(new Set(comparative.tail_uncertainty.map((r) => String(r.metric_id)))).map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
            </div>
            <div className="overflow-x-auto max-h-[340px]">
              <table className="w-full text-xs text-left font-mono">
                <thead className="sticky top-0 bg-card border-b border-border">
                  <tr>
                    <th className="p-2">Campaign</th>
                    <th className="p-2">Scope</th>
                    <th className="p-2">Quantile</th>
                    <th className="p-2">n</th>
                    <th className="p-2">Point Est.</th>
                    <th className="p-2">Order-Stat CI</th>
                    <th className="p-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {comparative.tail_uncertainty
                    .filter(
                      (r) =>
                        String(r.metric_id) === tailMetric &&
                        (scenarioFilter === 'ALL' || r.scenario_id === scenarioFilter) &&
                        (browserFilter === 'ALL' || r.browser === browserFilter),
                    )
                    .slice(0, 40)
                    .map((r, idx) => (
                      <tr key={idx}>
                        <td className="p-2">{String(r.campaign)}</td>
                        <td className="p-2">{String(r.scenario_id)}/{String(r.browser)}</td>
                        <td className="p-2 font-bold">{String(r.quantile_name)}</td>
                        <td className="p-2">{String(r.usable_n)}</td>
                        <td className="p-2">{fmtMs(r.point_estimate)}</td>
                        <td className="p-2">[{r.order_stat_ci_low !== null ? fmtNum(r.order_stat_ci_low, 2) : 'null (unbounded)'}, {r.order_stat_ci_high !== null ? fmtNum(r.order_stat_ci_high, 2) : 'null (unbounded)'}]</td>
                        <td className="p-2">{String(r.order_stat_ci_status)}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: N1.1 Correlated DNS & N1.2-C TCP Evidence */}
      {activeTab === 'dns_tcp' && (
        <div className="space-y-6" data-testid="research-dns-tcp-panel">
          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <h3 className="font-semibold text-base text-foreground">Transaction-Correlated DNS Comparison (8 N1.1 Metrics — {scenarioFilter === 'ALL' ? 'S6 Focus' : scenarioFilter})</h3>
            <p className="text-xs text-foreground/80">
              Legacy DNS metrics remain separate. In S6, the ~500 ms AAAA arrival gap reflects controlled lab DNS impairment rather than a browser resolution-delay timer.
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left font-mono">
                <thead>
                  <tr className="border-b border-border bg-muted/40">
                    <th className="p-2">N1.1 Correlated DNS Metric</th>
                    <th className="p-2">October Median</th>
                    <th className="p-2">December Median</th>
                    <th className="p-2">Diff (Dec − Oct)</th>
                    <th className="p-2">n (Oct / Dec)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {N11_CORRELATED_DNS_LABELS.map((m) => {
                    const targetSc = scenarioFilter === 'ALL' ? 'S6' : scenarioFilter;
                    const row = comparative.n11_dns_comparison.find(
                      (r) =>
                        r.metric_id === m.key &&
                        r.scenario_id === targetSc &&
                        (browserFilter === 'ALL' ? r.group_type === 'SCENARIO' : r.browser === browserFilter),
                    ) as Record<string, any> | undefined;
                    return (
                      <tr key={m.key}>
                        <td className="p-2 font-sans font-semibold">{m.label} <code className="text-[10px] text-foreground/70">({m.key})</code></td>
                        <td className="p-2">{fmtMs(row?.hist_median, 4)}</td>
                        <td className="p-2">{fmtMs(row?.part_median, 4)}</td>
                        <td className="p-2">{fmtMs(row?.median_diff_part_minus_hist, 4)}</td>
                        <td className="p-2">{row?.hist_n ?? 0} / {row?.part_n ?? 0}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <h3 className="font-semibold text-base text-foreground">Evidence-Aware TCP Stream Summary (N1.2-C)</h3>
            <p className="text-xs text-foreground/80">
              Distinguishes verified completed handshakes from directional RST/FIN or unresolved follow-up without assuming independent streams within a trial.
            </p>
            <div className="overflow-x-auto max-h-[320px]">
              <table className="w-full text-xs text-left font-mono">
                <thead className="sticky top-0 bg-card border-b border-border">
                  <tr>
                    <th className="p-2">Campaign</th>
                    <th className="p-2">Scope</th>
                    <th className="p-2">Valid Trials</th>
                    <th className="p-2">Total Streams</th>
                    <th className="p-2">HS Verified</th>
                    <th className="p-2">Dir. RST/FIN</th>
                    <th className="p-2">Unresolved</th>
                    <th className="p-2">SYN Retx</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {comparative.n12c_stream_summary
                    .filter(
                      (r) =>
                        (scenarioFilter === 'ALL' ? r.group_type === 'OVERALL' || r.group_type === 'SCENARIO' : r.scenario_id === scenarioFilter) &&
                        (browserFilter === 'ALL' || r.browser === browserFilter),
                    )
                    .map((r, idx) => (
                      <tr key={idx}>
                        <td className="p-2">{String(r.campaign)}</td>
                        <td className="p-2">{String(r.scenario_id)}/{String(r.browser)}</td>
                        <td className="p-2">{String(r.valid_trials)}</td>
                        <td className="p-2 font-bold">{String(r.total_streams)}</td>
                        <td className="p-2 text-emerald-700 dark:text-emerald-300 font-bold">{String(r.handshake_verified)}</td>
                        <td className="p-2">{String(r.followup_directional_rst_or_fin)}</td>
                        <td className="p-2">{String(r.followup_unresolved_at_boundary)}</td>
                        <td className="p-2">{String(r.syn_retransmission_streams)}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: S4 Observation-Window Sensitivity, S5 Partial Identification & N1.3 */}
      {activeTab === 'sensitivity_n13' && (
        <div className="space-y-6" data-testid="research-sensitivity-n13-panel">
          {/* S4 Observation-Window Sensitivity */}
          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                  <Activity className="size-4 text-[#097009]" />
                  Observation-Window Sensitivity (B3 — Planned Horizons)
                </h3>
                <p className="text-xs text-foreground/80">
                  Exact recorder cutoff is unknown; eligibility conditions retrospectively on observed packet span. Excluded short-window streams are not failures.
                </p>
              </div>
              <select
                aria-label="Select observation window horizon"
                data-testid="horizon-select"
                value={String(horizonMs)}
                onChange={(e) => setHorizonMs(Number(e.target.value))}
                className="px-2.5 py-1 text-xs rounded border border-border bg-background font-mono"
              >
                {availableHorizons.map((h) => (
                  <option key={h} value={h}>H = {h} ms</option>
                ))}
              </select>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left font-mono">
                <thead>
                  <tr className="border-b border-border bg-muted/40">
                    <th className="p-2">Campaign</th>
                    <th className="p-2">Scenario / Browser</th>
                    <th className="p-2">Horizon</th>
                    <th className="p-2">Eligible / Applicable</th>
                    <th className="p-2">Verified Within H</th>
                    <th className="p-2">Excluded Short Window</th>
                    <th className="p-2">Unresolved</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {comparative.observation_window_sensitivity
                    .filter(
                      (r) =>
                        Number(r.horizon_ms) === horizonMs &&
                        (scenarioFilter === 'ALL' ? r.scenario_id === 'S4' : r.scenario_id === scenarioFilter) &&
                        (browserFilter === 'ALL' ? r.browser === 'ALL' : r.browser === browserFilter),
                    )
                    .map((r, idx) => (
                      <tr key={idx}>
                        <td className="p-2">{String(r.campaign)}</td>
                        <td className="p-2">{String(r.scenario_id)}/{String(r.browser)}</td>
                        <td className="p-2">{String(r.horizon_ms)} ms</td>
                        <td className="p-2 font-bold">{String(r.eligible_horizon_streams)} / {String(r.applicable_streams)}</td>
                        <td className="p-2 text-emerald-700 dark:text-emerald-300 font-bold">{String(r.verified_handshake_within_horizon)}</td>
                        <td className="p-2">{String(r.excluded_short_window_streams)}</td>
                        <td className="p-2">{String(r.unresolved_within_horizon)}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* S5 Partial Identification & Missingness Bounds */}
          <div className="rounded-xl border border-border bg-card p-5 space-y-3" data-testid="s5-bounds-panel">
            <h3 className="font-semibold text-base text-foreground">Scenario S5 Partial-Identification Bounds &amp; Missingness</h3>
            <p className="text-xs text-foreground/80">
              Partial-identification bounds reflect unknown-outcome accounting (not confidence intervals and not MCAR). Unresolved S5 streams are not classified as confirmed failures.
            </p>
            <div className="grid md:grid-cols-2 gap-3 text-xs font-mono">
              {comparative.missingness_sensitivity
                .filter((r) => r.scenario_id === 'S5' && r.worst_case_low !== null)
                .map((r, idx) => (
                  <div key={idx} className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                    <div className="font-bold text-foreground">{String(r.campaign).toUpperCase()} — {String(r.analysis_target)}</div>
                    <div>Verified Handshakes: <strong>{String(r.complete_case_n)} / {String(r.applicable_denominator)}</strong> (unresolved: {String(r.excluded_unexpected_missing)})</div>
                    <div>Underlying Completion Bounds: <strong>[{String(r.worst_case_low)}%, {String(r.worst_case_high)}%]</strong></div>
                  </div>
                ))}
            </div>
          </div>

          {/* Independent N1.3 Socket-Probe Experiment */}
          <div className="rounded-xl border border-sky-500/40 bg-sky-500/5 p-5 space-y-3" data-testid="n13-experiment-panel">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                <ShieldCheck className="size-4 text-sky-600" />
                Independent S5 Impairment Validation ({comparative.n13_socket_probe_validation.experiment_id})
              </h3>
              <span className="px-2.5 py-1 rounded text-xs font-mono font-bold border border-sky-500/40 bg-background">
                pooled_with_browser_campaigns: {String(comparative.n13_socket_probe_validation.pooled_with_browser_campaigns)}
              </span>
            </div>
            <div className="grid sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="rounded border border-border bg-background/80 p-3">
                <div className="text-foreground/70">Matched Initial SYNs</div>
                <div className="text-lg font-bold">{comparative.n13_socket_probe_validation.initial_syn_probes}</div>
              </div>
              <div className="rounded border border-border bg-background/80 p-3">
                <div className="text-foreground/70">Forwarded / Dropped</div>
                <div className="text-lg font-bold">{comparative.n13_socket_probe_validation.verified_forwarded_syns} / {comparative.n13_socket_probe_validation.verified_router_drops}</div>
              </div>
              <div className="rounded border border-border bg-background/80 p-3">
                <div className="text-foreground/70">Observed Initial SYN Loss</div>
                <div className="text-lg font-bold">{comparative.n13_socket_probe_validation.observed_initial_syn_loss_pct}%</div>
              </div>
              <div className="rounded border border-border bg-background/80 p-3">
                <div className="text-foreground/70">99% Clopper-Pearson CI</div>
                <div className="text-sm font-bold">[{comparative.n13_socket_probe_validation.clopper_pearson_99_ci_pct[0]}%, {comparative.n13_socket_probe_validation.clopper_pearson_99_ci_pct[1]}%]</div>
              </div>
            </div>
            <div className="text-xs text-foreground/85 space-y-1">
              <div>
                <strong>Status:</strong> Original V5 = <code>{comparative.n13_socket_probe_validation.original_v5_status}</code> → Amended V6 = <code>{comparative.n13_socket_probe_validation.amended_v6_status}</code> · <code>interface_drops = {String(comparative.n13_socket_probe_validation.interface_drops)}</code>
              </div>
              <ul className="list-disc pl-5 text-foreground/75">
                {comparative.n13_socket_probe_validation.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: Cryptographic Provenance */}
      {activeTab === 'provenance' && (
        <div className="rounded-xl border border-border bg-card p-5 space-y-4 text-sm" data-testid="comparative-provenance-panel">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
            <div>
              <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                <Lock className="size-4 text-[#097009]" />
                Cryptographic Provenance Verification (Trusted v1.2 Anchor)
              </h3>
              <p className="text-xs text-foreground/80">
                Independently verifies downloaded <code>/data/n2/SHA256SUMS</code> against the trusted v1.2 digest before computing WebCrypto SHA-256 on comparative artifacts.
              </p>
            </div>
            <button
              type="button"
              onClick={() => runProvenanceCheck(ecdfData?.metric_id ?? null, ecdfData ? comparative.ecdf_index[ecdfData.metric_id] ?? null : null)}
              disabled={provLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-border bg-background hover:bg-muted/40 cursor-pointer"
            >
              <RefreshCw className={`size-3.5 ${provLoading ? 'animate-spin' : ''}`} />
              {provLoading ? 'Verifying…' : 'Re-Verify SHA-256'}
            </button>
          </div>

          <div
            data-testid="comparative-manifest-trust-card"
            className={`rounded-lg border p-3 text-xs space-y-1 ${
              provReport?.manifestTrustStatus === 'MANIFEST_TRUST_MISMATCH'
                ? 'border-red-500/60 bg-red-500/10'
                : 'border-emerald-600/50 bg-emerald-500/10'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold">Manifest Trust-Anchor Status</span>
              <span data-testid="comparative-manifest-trust-status" className="px-2 py-0.5 rounded font-mono font-bold border border-border bg-background">
                {provLoading ? 'VERIFICATION_PENDING' : provReport?.manifestTrustStatus ?? 'MANIFEST_UNAVAILABLE'}
              </span>
            </div>
            {provReport?.manifestError && <p className="text-red-700 dark:text-red-300 font-medium">{provReport.manifestError}</p>}
            <div className="font-mono text-[11px] break-all">Trusted Anchor: {provReport?.expectedManifestSha256 ?? '—'}</div>
            <div className="font-mono text-[11px] break-all">Downloaded SHA256SUMS: {provReport?.actualManifestSha256 ?? '—'}</div>
          </div>

          <div className="space-y-2.5">
            {(provReport?.rows ?? []).map((row) => (
              <div key={row.id} className="rounded-lg border border-border bg-background/70 p-3 space-y-1.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold">{row.label} <code className="font-mono text-[11px] text-foreground/75">{row.relativePath}</code></span>
                  <span data-testid={`comp-prov-status-${row.id}`} className="px-2 py-0.5 rounded font-mono text-[11px] font-bold border border-border bg-muted/40">
                    {provLoading ? 'VERIFICATION_PENDING' : row.status}
                  </span>
                </div>
                <p className="text-foreground/80">{row.detail}</p>
                {row.expectedSha256 && (
                  <div className="font-mono text-[11px] space-y-1 bg-muted/25 p-2 rounded">
                    <div className="flex items-center justify-between gap-2 break-all">
                      <span>Expected: {row.expectedSha256}</span>
                      <button type="button" onClick={() => copyDigest(`${row.id}-exp`, row.expectedSha256)} className="px-1.5 py-0.5 rounded border border-border bg-background text-[10px] cursor-pointer">
                        {copiedKey === `${row.id}-exp` ? <Check className="size-3 inline text-emerald-600" /> : <Copy className="size-3 inline" />}
                      </button>
                    </div>
                    <div className="flex items-center justify-between gap-2 break-all">
                      <span>Computed: {row.actualSha256 ?? '—'}</span>
                      <button type="button" onClick={() => copyDigest(`${row.id}-act`, row.actualSha256)} className="px-1.5 py-0.5 rounded border border-border bg-background text-[10px] cursor-pointer">
                        {copiedKey === `${row.id}-act` ? <Check className="size-3 inline text-emerald-600" /> : <Copy className="size-3 inline" />}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 7: Customizable Comparative PDF Generator */}
      {activeTab === 'report' && (
        <div className="rounded-xl border border-border bg-card p-5 space-y-4 text-sm" data-testid="comparative-pdf-panel">
          <div className="border-b border-border pb-3">
            <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
              <FileText className="size-4 text-[#097009]" />
              Customizable Comparative Research PDF Report
            </h3>
            <p className="text-xs text-foreground/80">
              Report Scope, Scientific Provenance, and Essential Limitations remain mandatory in every generated PDF so custom subsets are never misleading.
            </p>
          </div>

          <div className="grid md:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2">
              <div className="font-semibold text-foreground">Scenarios</div>
              <div className="flex flex-wrap gap-2">
                {ALL_SCENARIOS.map((sc) => {
                  const active = pdfScenarios.includes(sc);
                  return (
                    <label key={sc} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-border bg-background cursor-pointer">
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() =>
                          setPdfScenarios((prev) =>
                            prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc].sort(),
                          )
                        }
                      />
                      <span className="font-mono font-bold">{sc}</span>
                    </label>
                  );
                })}
              </div>

              <div className="pt-2 font-semibold text-foreground">Browser Scope</div>
              <select
                aria-label="PDF browser scope"
                data-testid="pdf-browser-select"
                value={pdfBrowser}
                onChange={(e) => setPdfBrowser(e.target.value as any)}
                className="px-2.5 py-1.5 rounded border border-border bg-background font-mono"
              >
                <option value="ALL">Both Browsers (Chrome &amp; Firefox)</option>
                <option value="google-chrome">Google Chrome only</option>
                <option value="firefox">Mozilla Firefox only</option>
              </select>

              <div className="pt-2 font-semibold text-foreground">Tail &amp; Continuous Metrics</div>
              <div className="flex flex-wrap gap-2">
                {['t_connect_ms', 't_setup_total_ms', 'cad_ms'].map((mId) => (
                  <label key={mId} className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-border bg-background cursor-pointer font-mono">
                    <input
                      type="checkbox"
                      checked={pdfMetrics.includes(mId)}
                      onChange={() =>
                        setPdfMetrics((prev) =>
                          prev.includes(mId) && prev.length > 1
                            ? prev.filter((x) => x !== mId)
                            : prev.includes(mId)
                            ? prev
                            : [...prev, mId],
                        )
                      }
                    />
                    <span>{mId}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="font-semibold text-foreground">Optional Research Sections (Provenance &amp; Limitations locked On)</div>
              <div className="grid gap-1">
                {ALL_PDF_SECTIONS.map((sec) => (
                  <label key={sec.id} className="inline-flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={pdfSections.includes(sec.id)}
                      onChange={() =>
                        setPdfSections((prev) =>
                          prev.includes(sec.id) ? prev.filter((s) => s !== sec.id) : [...prev, sec.id],
                        )
                      }
                    />
                    <span>{sec.label}</span>
                  </label>
                ))}
              </div>
            </div>
          </div>

          <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-border">
            <span className="text-xs font-mono text-foreground/75">
              Output: {buildComparativePdfFilename({ scenarios: pdfScenarios.length ? pdfScenarios : ['S0'], browser: pdfBrowser, metrics: pdfMetrics, sections: pdfSections })}
            </span>
            <button
              type="button"
              data-testid="download-comparative-pdf-btn"
              disabled={pdfGenerating || pdfScenarios.length === 0}
              onClick={() => {
                setPdfGenerating(true);
                try {
                  const cfg = {
                    scenarios: pdfScenarios,
                    browser: pdfBrowser,
                    metrics: pdfMetrics,
                    sections: pdfSections,
                    ecdfMetricId: ecdfMetric,
                    ecdfData,
                    horizonMs,
                  };
                  const doc = buildComparativeResearchPdfDocument(registry, comparative, cfg);
                  doc.save(buildComparativePdfFilename(cfg));
                } finally {
                  setPdfGenerating(false);
                }
              }}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#097009] hover:bg-[#075807] text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
            >
              <Download className="size-4" />
              {pdfGenerating ? 'Generating Comparative PDF…' : 'Download Comparative Research PDF'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
