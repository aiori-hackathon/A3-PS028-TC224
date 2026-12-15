import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  ChevronDown,
  ChevronUp,
  Download,
  GitCompare,
  Layers,
  ShieldCheck,
} from 'lucide-react';
import type { N3Cell, N3Manifest, N3ObservatoryBundle } from '@/lib/n3-data-contracts.ts';
import { fetchVerifiedN3Bundle } from '@/lib/research/n3-research-adapter.ts';
import {
  buildN33ScientificInterpretation,
  buildN34ScientificInterpretation,
  buildN35ScientificInterpretation,
  fmtCiPct,
  fmtPct,
  fmtTimingSummary,
  getBrowserVersionLabel,
  getCellMetricBinding,
  type ProbabilityMetricKey,
} from '@/lib/research/n3-metric-helpers.ts';
import {
  N3CrossoverProbabilityChart,
  N3DnsContrastForestPlot,
  N3HeatmapMatrix,
  N3PacketTimelineView,
  N3TimingDistributionWorkspace,
  N3TopologyDiagram,
  type TimingMetricKey,
} from './n3/n3-interactive-charts.tsx';

type ObservatoryMode = 'rtt_crossover' | 'dns_rtt' | 'syn_loss';

const MODES: Array<{
  id: ObservatoryMode;
  label: string;
  campaign: 'N3.3' | 'N3.4' | 'N3.5';
  badge: string;
  icon: React.ReactNode;
}> = [
  {
    id: 'rtt_crossover',
    label: 'RTT Crossover',
    campaign: 'N3.3',
    badge: '540 slots • 18 cells',
    icon: <Activity className="size-4" />,
  },
  {
    id: 'dns_rtt',
    label: 'DNS–RTT Interaction',
    campaign: 'N3.4',
    badge: '240 slots • 12 cells',
    icon: <Layers className="size-4" />,
  },
  {
    id: 'syn_loss',
    label: 'SYN-Loss Characterization',
    campaign: 'N3.5',
    badge: '240 slots • 12 cells',
    icon: <AlertTriangle className="size-4" />,
  },
];

function fmtProb(v: number | null): string {
  return typeof v === 'number' ? v.toFixed(2) : 'UNAVAILABLE';
}

function fmtCi(ci: [number | null, number | null]): string {
  return ci[0] !== null && ci[1] !== null
    ? `[${ci[0].toFixed(2)}, ${ci[1].toFixed(2)}]`
    : 'Unavailable';
}

function fmtMs(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(2)} ms` : 'Unavailable';
}

function cellKey(c: N3Cell): string {
  return `${c.browser}|${c.ipv6_rtt_ms}|${c.dns_aaaa_delay_ms}|${c.ipv6_syn_loss_pct}`;
}

function downloadBlob(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function sanitizeAllowlistedCellsForExport(cells: N3Cell[]) {
  return cells.map((c) => ({
    campaign: c.campaign,
    browser: c.browser,
    ipv6_rtt_ms: c.ipv6_rtt_ms,
    dns_aaaa_delay_ms: c.dns_aaaa_delay_ms,
    ipv6_syn_loss_pct: c.ipv6_syn_loss_pct,
    planned: c.planned,
    eligible: c.eligible,
    direct_ipv6: c.direct_ipv6,
    direct_ipv4: c.direct_ipv4,
    qualified_fallback: c.qualified_fallback,
    ipv4_prob: c.ipv4_prob,
    ipv4_wilson_95ci: c.ipv4_wilson_95ci,
    fallback_prob: c.fallback_prob,
    fallback_wilson_95ci: c.fallback_wilson_95ci,
    cad_median_ms: c.cad_ms?.median ?? null,
    t_connect_median_ms: c.t_connect_ms?.median ?? null,
    t_setup_total_median_ms: c.t_setup_total_ms?.median ?? null,
    dns_to_payload_median_ms: c.dns_to_payload_ms?.median ?? null,
  }));
}

export const N3ResearchExplorer: React.FC = () => {
  const [bundle, setBundle] = useState<N3ObservatoryBundle | null>(null);
  const [manifest, setManifest] = useState<N3Manifest | null>(null);
  const [integrityVerified, setIntegrityVerified] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [mode, setMode] = useState<ObservatoryMode>('rtt_crossover');
  const [metric, setMetric] = useState<ProbabilityMetricKey>('ipv4_prob');
  const [topoFocus, setTopoFocus] = useState<'all' | 'ipv6' | 'ipv4' | 'dns'>('all');
  const [selectedCellKey, setSelectedCellKey] = useState<string>('');
  const [n33SelectedRtt, setN33SelectedRtt] = useState<number>(325);
  const [n33SelectedBrowser, setN33SelectedBrowser] = useState<'google-chrome' | 'firefox' | 'both'>('google-chrome');
  const [n33SnapNote, setN33SnapNote] = useState<string | null>(null);
  const [showTable, setShowTable] = useState(false);
  const [browserTableFilter, setBrowserTableFilter] = useState<'ALL' | 'google-chrome' | 'firefox'>('ALL');

  useEffect(() => {
    let active = true;
    fetchVerifiedN3Bundle()
      .then((res) => {
        if (!active) return;
        setBundle(res.bundle);
        setManifest(res.manifest);
        setIntegrityVerified(res.integrityVerified);
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const modeCells = useMemo(() => {
    if (!bundle) return [];
    if (mode === 'rtt_crossover') return bundle.n33_crossover.cells;
    if (mode === 'dns_rtt') return bundle.n34_dns_rtt.cells;
    return bundle.n35_syn_loss.cells;
  }, [bundle, mode]);

  const filteredTableCells = useMemo(
    () =>
      modeCells.filter(
        (c) => browserTableFilter === 'ALL' || c.browser === browserTableFilter
      ),
    [modeCells, browserTableFilter]
  );

  const n33Pair = useMemo(() => {
    if (!bundle) return { chrome: null, firefox: null };
    const chrome =
      bundle.n33_crossover.cells.find(
        (c) => c.browser === 'google-chrome' && c.ipv6_rtt_ms === n33SelectedRtt
      ) ?? null;
    const firefox =
      bundle.n33_crossover.cells.find(
        (c) => c.browser === 'firefox' && c.ipv6_rtt_ms === n33SelectedRtt
      ) ?? null;
    return { chrome, firefox };
  }, [bundle, n33SelectedRtt]);

  const selectedCell = useMemo(() => {
    if (!modeCells.length) return null;
    if (mode === 'rtt_crossover') {
      const targetBr = n33SelectedBrowser === 'both' ? 'google-chrome' : n33SelectedBrowser;
      return (
        modeCells.find((c) => c.browser === targetBr && c.ipv6_rtt_ms === n33SelectedRtt) ??
        modeCells[0] ??
        null
      );
    }
    const found = modeCells.find((c) => cellKey(c) === selectedCellKey);
    if (found) return found;
    if (mode === 'dns_rtt') {
      return (
        modeCells.find((c) => c.browser === 'firefox' && c.ipv6_rtt_ms === 300 && c.dns_aaaa_delay_ms === 100) ??
        modeCells[0] ??
        null
      );
    }
    return (
      modeCells.find((c) => c.browser === 'firefox' && c.ipv6_rtt_ms === 300 && c.ipv6_syn_loss_pct === 50) ??
      modeCells[0] ??
      null
    );
  }, [modeCells, mode, selectedCellKey, n33SelectedRtt, n33SelectedBrowser]);

  if (error) {
    return (
      <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-6 text-sm text-foreground">
        <strong>Dataset Verification Error:</strong> {error}
      </div>
    );
  }

  if (!bundle || !manifest) {
    return (
      <div className="rounded-lg border border-border bg-card p-8 text-sm text-muted-foreground">
        Verifying N3 Research Observatory dataset integrity...
      </div>
    );
  }

  const activeModeMeta = MODES.find((m) => m.id === mode)!;
  const campStats = bundle.summary.campaigns[activeModeMeta.campaign];

  const rfcRows =
    mode === 'rtt_crossover'
      ? bundle.rfc_standards_assessment?.mode_assessments.RTT_CROSSOVER ?? []
      : mode === 'dns_rtt'
        ? bundle.rfc_standards_assessment?.mode_assessments.DNS_RTT_INTERACTION ?? []
        : bundle.rfc_standards_assessment?.mode_assessments.SYN_LOSS_CHARACTERIZATION ?? [];

  const availableTimingMetrics: TimingMetricKey[] =
    mode === 'dns_rtt'
      ? [
          't_setup_total_ms',
          't_connect_ms',
          'cad_ms',
          'dns_to_payload_ms',
          'dns_a_ms',
          'dns_aaaa_ms',
          'a_to_aaaa_gap_ms',
        ]
      : ['t_setup_total_ms', 't_connect_ms', 'cad_ms', 'dns_to_payload_ms'];

  const handleExportJson = () => {
    const payload = {
      schema_version: bundle.schema_version,
      dataset_id: bundle.dataset_id,
      mode,
      campaign: activeModeMeta.campaign,
      active_metric: metric,
      campaigns_kept_separate: bundle.campaigns_kept_separate,
      cells: sanitizeAllowlistedCellsForExport(filteredTableCells),
    };
    downloadBlob(
      `ps028-${activeModeMeta.campaign.toLowerCase()}-filtered.json`,
      JSON.stringify(payload, null, 2),
      'application/json'
    );
  };

  const handleExportCsv = () => {
    const headers = [
      'campaign',
      'browser',
      'ipv6_rtt_ms',
      'dns_aaaa_delay_ms',
      'ipv6_syn_loss_pct',
      'planned',
      'eligible',
      'direct_ipv6',
      'direct_ipv4',
      'qualified_fallback',
      'ipv4_prob',
      'fallback_prob',
      'cad_median_ms',
      't_connect_median_ms',
      't_setup_total_median_ms',
    ];
    const rows = filteredTableCells.map((c) =>
      [
        c.campaign,
        c.browser,
        c.ipv6_rtt_ms,
        c.dns_aaaa_delay_ms,
        c.ipv6_syn_loss_pct,
        c.planned,
        c.eligible,
        c.direct_ipv6,
        c.direct_ipv4,
        c.qualified_fallback,
        c.ipv4_prob ?? 'UNAVAILABLE',
        c.fallback_prob ?? 'UNAVAILABLE',
        c.cad_ms?.median ?? 'UNAVAILABLE',
        c.t_connect_ms?.median ?? 'UNAVAILABLE',
        c.t_setup_total_ms?.median ?? 'UNAVAILABLE',
      ].join(',')
    );
    downloadBlob(
      `ps028-${activeModeMeta.campaign.toLowerCase()}-filtered.csv`,
      [headers.join(','), ...rows].join('\n'),
      'text/csv'
    );
  };

  const handleExportSvg = () => {
    const svgId =
      mode === 'rtt_crossover'
        ? 'n33-crossover-svg'
        : mode === 'dns_rtt'
          ? 'n34-heatmap-svg'
          : 'n35-heatmap-svg';
    const el = document.getElementById(svgId);
    if (!el) return;
    const serializer = new XMLSerializer();
    const xml = serializer.serializeToString(el);
    downloadBlob(
      `ps028-${activeModeMeta.campaign.toLowerCase()}-figure.svg`,
      xml,
      'image/svg+xml'
    );
  };

  const renderN33CellCard = (cell: N3Cell) => {
    const bIpv4 = getCellMetricBinding(cell, 'ipv4_prob');
    const bFb = getCellMetricBinding(cell, 'fallback_prob');
    const otherIpv4 = cell.ipv4_count - cell.qualified_fallback - cell.direct_ipv4;
    return (
      <div
        key={cell.browser}
        className="rounded-lg border border-border bg-muted/35 p-3.5 space-y-2 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-bold text-foreground">
            {getBrowserVersionLabel(bundle, cell.browser)} @ {cell.ipv6_rtt_ms} ms IPv6 RTT
          </div>
          <span className="rounded bg-primary/15 px-2 py-0.5 text-[10px] font-semibold text-primary">
            Eligible {cell.eligible}/{cell.planned}
          </span>
        </div>
        <div className="grid gap-1.5 sm:grid-cols-2">
          <div>
            <strong>Configured Path:</strong> IPv4 20 ms RTT, IPv6 {cell.ipv6_rtt_ms} ms RTT, AAAA delay {cell.dns_aaaa_delay_ms} ms, SYN loss {cell.ipv6_syn_loss_pct}%
          </div>
          <div>
            <strong>Outcomes:</strong> Direct IPv6 {cell.direct_ipv6}/{cell.eligible}, Qualified Fallback {cell.qualified_fallback}/{cell.eligible}, Direct IPv4 {cell.direct_ipv4}/{cell.eligible}, Other IPv4 {otherIpv4}/{cell.eligible}, Other Valid {cell.other_valid}/{cell.eligible}
          </div>
          <div>
            <strong>IPv4 Selection Prob:</strong> {bIpv4.numerator}/{bIpv4.denominator} = {fmtPct(bIpv4.probability)} (Wilson 95% CI {fmtCiPct(bIpv4.ci)})
          </div>
          <div>
            <strong>Qualified Fallback Prob:</strong> {bFb.numerator}/{bFb.denominator} = {fmtPct(bFb.probability)} (Wilson 95% CI {fmtCiPct(bFb.ci)})
          </div>
          <div>
            <strong>CAD:</strong> {fmtTimingSummary(cell.cad_ms)}
          </div>
          <div>
            <strong>Winning T_connect:</strong> {fmtTimingSummary(cell.t_connect_ms)}
          </div>
          <div>
            <strong>Total Setup Latency:</strong> {fmtTimingSummary(cell.t_setup_total_ms)}
          </div>
          <div>
            <strong>DNS-to-Payload:</strong> {fmtTimingSummary(cell.dns_to_payload_ms)}
          </div>
        </div>
        <p className="text-foreground leading-relaxed pt-1 border-t border-border/60">
          {buildN33ScientificInterpretation(cell, bundle)}
        </p>
      </div>
    );
  };

  return (
    <div className="space-y-6" data-testid="n3-research-explorer">
      {/* Integrity & Dataset Header */}
      <div className="rounded-xl border border-border bg-card p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-primary">
              <ShieldCheck className="size-4" />
              <span>
                {integrityVerified ? 'Dataset Integrity Verified (SHA-256)' : 'Unverified'} •{' '}
                {bundle.schema_version}
              </span>
            </div>
            <h2 className="mt-1 text-xl font-bold text-foreground">
              PS-028 Confirmatory Multidimensional Observatory (1,020 Eligible Slots • 42 Cells)
            </h2>
            <p className="text-xs text-muted-foreground">
              Three orthogonal confirmatory experiments kept strictly separate (N3.3, N3.4, N3.5) — zero synthetic pooling or fabricated 3D surfaces.
            </p>
          </div>
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg border border-border bg-muted/60 px-3 py-2">
              <div className="text-[10px] uppercase text-muted-foreground">Eligible Slots</div>
              <div className="text-base font-bold text-foreground">
                {bundle.summary.total_eligible_slots} / {bundle.summary.total_planned_slots}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-muted/60 px-3 py-2">
              <div className="text-[10px] uppercase text-muted-foreground">Physical Attempts</div>
              <div className="text-base font-bold text-foreground">
                {bundle.summary.total_physical_attempts}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-muted/60 px-3 py-2">
              <div className="text-[10px] uppercase text-muted-foreground">Measured Cells</div>
              <div className="text-base font-bold text-foreground">
                {bundle.summary.total_measured_cells}
              </div>
            </div>
          </div>
        </div>

        {/* 3 Primary Scientific Mode Switcher */}
        <div
          className="grid gap-2 sm:grid-cols-3"
          role="tablist"
          aria-label="N3 Scientific Modes"
          data-testid="n3-mode-selector"
        >
          {MODES.map((m) => {
            const active = mode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                role="tab"
                aria-selected={active}
                data-mode={m.id}
                onClick={() => {
                  setMode(m.id);
                  setSelectedCellKey('');
                  setShowTable(false);
                }}
                className={`flex items-center justify-between rounded-lg border px-4 py-3 text-left transition-colors ${
                  active
                    ? 'border-primary bg-primary text-primary-foreground shadow-xs'
                    : 'border-border bg-muted/40 text-foreground hover:bg-muted'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  {m.icon}
                  <div>
                    <div className="text-sm font-bold">{m.label}</div>
                    <div
                      className={`text-[11px] ${
                        active ? 'text-primary-foreground/85' : 'text-muted-foreground'
                      }`}
                    >
                      {m.campaign} • {m.badge}
                    </div>
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Section 1 & 2: Research Question & Controlled Parameter Space */}
      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-xl border border-border bg-card p-5 space-y-2">
          <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
            1. Research Question &amp; Experimental Rationale
          </h3>
          {mode === 'rtt_crossover' && (
            <p className="text-sm text-foreground leading-relaxed">
              At what controlled IPv6 RTT threshold does each browser transition from IPv6 preference
              to IPv4 fallback when IPv4 RTT is healthy (20 ms), DNS delays are zero, and SYN loss is 0%?
              Chrome 157 crosses over at <strong>[300, 325] ms</strong> (linear interp{' '}
              <strong>312.50 ms</strong>), whereas Firefox 162 crosses over at{' '}
              <strong>[400, 425] ms</strong> (linear interp <strong>422.06 ms</strong>).
            </p>
          )}
          {mode === 'dns_rtt' && (
            <p className="text-sm text-foreground leading-relaxed">
              How does asymmetric DNS AAAA resolution delay (0, 100, 250 ms) interact with IPv6 RTT
              (300 vs 450 ms)? At 300 ms RTT, Firefox exhibits nonlinear sensitivity (0.00 → 0.15 →
              1.00 fallback), while Chrome stays 0.00 across all AAAA delays. At 450 ms RTT, both
              browsers fall back 100% regardless of AAAA delay.
            </p>
          )}
          {mode === 'syn_loss' && (
            <p className="text-sm text-foreground leading-relaxed">
              How do IPv6 SYN packet-drop rates (0%, 50%, 100% via router nftables) map to browser
              connection-level fallback at 150 ms and 300 ms IPv6 RTT? At 50% packet loss, TCP SYN
              retransmissions compete with Happy Eyeballs CAD timers, decoupling packet drop rate from
              connection fallback rate.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-border bg-card p-5 space-y-2">
          <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
            2. Controlled Parameter Space &amp; Configuration
          </h3>
          <ul className="space-y-1.5 text-xs text-foreground">
            <li>
              <strong>Campaign:</strong> {activeModeMeta.campaign} ({campStats.blocks} randomized
              blocks, {campStats.cells} cells)
            </li>
            <li>
              <strong>IPv4 Baseline Path:</strong> 20 ms RTT, 0 ms DNS A delay, 0% SYN loss
            </li>
            {mode === 'rtt_crossover' && (
              <li>
                <strong>IPv6 Sweep:</strong> 200, 250, 300, 325, 350, 400, 425, 450, 600 ms RTT
                (0 ms AAAA delay, 0% SYN loss)
              </li>
            )}
            {mode === 'dns_rtt' && (
              <li>
                <strong>DNS × RTT Grid:</strong> IPv6 RTT ∈ {'{300, 450}'} ms × AAAA Delay ∈{' '}
                {'{0, 100, 250}'} ms (0% SYN loss)
              </li>
            )}
            {mode === 'syn_loss' && (
              <li>
                <strong>SYN-Loss × RTT Grid:</strong> IPv6 RTT ∈ {'{150, 300}'} ms × IPv6 SYN Loss ∈{' '}
                {'{0%, 50%, 100%}'} (0 ms AAAA delay)
              </li>
            )}
            <li>
              <strong>Browser Cohort:</strong>{' '}
              {bundle.provenance_and_observability.browser_cohort
                .map((b) => `${b.version} (${b.runtime_identity_status})`)
                .join(' • ')}
            </li>
          </ul>
        </section>
      </div>

      {/* Section 3: Topology & Measurement Architecture */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3">
        <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
          3. Dual-Stack Topology &amp; Measurement Architecture
        </h3>
        <N3TopologyDiagram
          focus={topoFocus}
          onFocusChange={setTopoFocus}
          modeSubtitle={`Active configuration: ${activeModeMeta.campaign} (${activeModeMeta.label}) — isolated Linux netns emulation`}
        />
      </section>

      {/* Section 4: Sample Accounting & Eligibility Disclosure */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3">
        <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
          4. Sample Accounting &amp; Capture Observability Disclosure
        </h3>
        <div className="grid gap-3 sm:grid-cols-4 text-xs">
          <div className="rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-muted-foreground">Planned / Eligible</div>
            <div className="text-base font-bold text-foreground">
              {campStats.eligible} / {campStats.planned}
            </div>
          </div>
          <div className="rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-muted-foreground">Physical Attempts</div>
            <div className="text-base font-bold text-foreground">
              {campStats.attempts} (retried: {campStats.retried_slots})
            </div>
          </div>
          <div className="rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-muted-foreground">PCAP Validity</div>
            <div className="text-base font-bold text-foreground">
              {bundle.provenance_and_observability.capture_observability.pcap_valid_rate}
            </div>
          </div>
          <div className="rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-muted-foreground">Capture Loss False</div>
            <div className="text-base font-bold text-foreground">
              {bundle.provenance_and_observability.capture_observability.capture_loss_false_rate}
            </div>
          </div>
        </div>
        {campStats.retry_note && (
          <p className="text-xs text-muted-foreground">{campStats.retry_note}</p>
        )}
      </section>

      {/* Section 5: Primary Mode Results & Persistent Interactive Interpretation */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4">
        <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
          5. Primary Results &amp; Interactive Scientific Visualization
        </h3>

        {mode === 'rtt_crossover' && (
          <>
            <N3CrossoverProbabilityChart
              cells={bundle.n33_crossover.cells}
              chromeBracket={bundle.n33_crossover.browsers['google-chrome'].observed_discrete_bracket_ms}
              firefoxBracket={bundle.n33_crossover.browsers.firefox.observed_discrete_bracket_ms}
              chromeInterp={bundle.n33_crossover.browsers['google-chrome'].linear_interp_crossover_ms}
              firefoxInterp={bundle.n33_crossover.browsers.firefox.linear_interp_crossover_ms}
              selectedRtt={n33SelectedRtt}
              selectedBrowser={n33SelectedBrowser}
              onSelectPoint={(br, rtt, note) => {
                setN33SelectedBrowser(br);
                setN33SelectedRtt(rtt);
                setN33SnapNote(note ?? null);
              }}
              metric={metric}
              onMetricChange={setMetric}
              svgId="n33-crossover-svg"
            />

            {/* Persistent N3.3 Selected-Point Interpretation Panel */}
            <div
              className="rounded-lg border border-border bg-card p-4 space-y-3"
              data-testid="n33-selected-point-panel"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold uppercase tracking-wide text-primary">
                    Selected RTT Condition: {n33SelectedRtt} ms IPv6 RTT
                  </div>
                  {n33SnapNote && (
                    <div className="text-[11px] text-muted-foreground">{n33SnapNote}</div>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['google-chrome', 'Inspect Chrome'],
                      ['firefox', 'Inspect Firefox'],
                      ['both', 'Side-by-Side (Coincident)'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setN33SelectedBrowser(id)}
                      aria-pressed={n33SelectedBrowser === id}
                      data-testid={`n33-inspect-${id}`}
                      className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                        n33SelectedBrowser === id
                          ? 'border-primary bg-primary text-primary-foreground'
                          : 'border-border bg-muted/40 text-foreground hover:bg-muted'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div
                className={`grid gap-3 ${
                  n33SelectedBrowser === 'both' ? 'md:grid-cols-2' : 'grid-cols-1'
                }`}
              >
                {(n33SelectedBrowser === 'google-chrome' || n33SelectedBrowser === 'both') &&
                  n33Pair.chrome &&
                  renderN33CellCard(n33Pair.chrome)}
                {(n33SelectedBrowser === 'firefox' || n33SelectedBrowser === 'both') &&
                  n33Pair.firefox &&
                  renderN33CellCard(n33Pair.firefox)}
              </div>
            </div>
          </>
        )}

        {mode === 'dns_rtt' && (
          <div className="space-y-4">
            <N3HeatmapMatrix
              cells={bundle.n34_dns_rtt.cells}
              yKey="dns_aaaa_delay_ms"
              yLabel="DNS AAAA Delay"
              yUnit="ms"
              selectedCell={selectedCell}
              onSelectCell={(c) => setSelectedCellKey(cellKey(c))}
              metric={metric}
              onMetricChange={setMetric}
              svgId="n34-heatmap-svg"
            />

            {selectedCell && (
              <div
                className="rounded-lg border border-border bg-muted/35 p-4 space-y-2 text-xs"
                data-testid="n3-heatmap-selected-panel"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-bold text-foreground">
                    Selected N3.4 Cell: {getBrowserVersionLabel(bundle, selectedCell.browser)} •{' '}
                    {selectedCell.ipv6_rtt_ms} ms IPv6 RTT • {selectedCell.dns_aaaa_delay_ms} ms configured AAAA delay
                  </div>
                  <span className="rounded bg-primary/15 px-2 py-0.5 text-[10px] font-semibold text-primary">
                    Eligible {selectedCell.eligible}/{selectedCell.planned}
                  </span>
                </div>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <div>
                    <strong>IPv4 Selection Prob:</strong> {selectedCell.ipv4_count}/{selectedCell.eligible} = {fmtPct(selectedCell.ipv4_prob)} (Wilson 95% CI {fmtCiPct(selectedCell.ipv4_wilson_95ci)})
                  </div>
                  <div>
                    <strong>Qualified Fallback Prob:</strong> {selectedCell.qualified_fallback}/{selectedCell.eligible} = {fmtPct(selectedCell.fallback_prob)} (Wilson 95% CI {fmtCiPct(selectedCell.fallback_wilson_95ci)})
                  </div>
                  <div>
                    <strong>Observed DNS A Latency:</strong> {fmtTimingSummary(selectedCell.dns_a_ms)}
                  </div>
                  <div>
                    <strong>Observed DNS AAAA Latency:</strong> {fmtTimingSummary(selectedCell.dns_aaaa_ms)}
                  </div>
                  <div>
                    <strong>Observed A-to-AAAA Gap:</strong> {fmtTimingSummary(selectedCell.a_to_aaaa_gap_ms)}
                  </div>
                  <div>
                    <strong>CAD:</strong> {fmtTimingSummary(selectedCell.cad_ms)}
                  </div>
                  <div>
                    <strong>Winning T_connect:</strong> {fmtTimingSummary(selectedCell.t_connect_ms)}
                  </div>
                  <div>
                    <strong>Total Setup / DNS-to-Payload:</strong> {fmtTimingSummary(selectedCell.t_setup_total_ms)} • {fmtTimingSummary(selectedCell.dns_to_payload_ms)}
                  </div>
                </div>
                <p className="text-foreground leading-relaxed pt-1 border-t border-border/60">
                  {buildN34ScientificInterpretation(
                    selectedCell,
                    bundle.n34_dns_rtt.cells.find(
                      (c) =>
                        c.browser === selectedCell.browser &&
                        c.ipv6_rtt_ms === selectedCell.ipv6_rtt_ms &&
                        c.dns_aaaa_delay_ms === 0
                    )
                  )}
                </p>
              </div>
            )}

            <N3DnsContrastForestPlot contrasts={bundle.n34_dns_rtt.within_browser_contrasts} />
          </div>
        )}

        {mode === 'syn_loss' && (
          <div className="space-y-4">
            <N3HeatmapMatrix
              cells={bundle.n35_syn_loss.cells}
              yKey="ipv6_syn_loss_pct"
              yLabel="IPv6 SYN Loss"
              yUnit="%"
              selectedCell={selectedCell}
              onSelectCell={(c) => setSelectedCellKey(cellKey(c))}
              metric={metric}
              onMetricChange={setMetric}
              svgId="n35-heatmap-svg"
            />

            {selectedCell && (
              <div
                className="rounded-lg border border-border bg-muted/35 p-4 space-y-2 text-xs"
                data-testid="n3-heatmap-selected-panel"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-bold text-foreground">
                    Selected N3.5 Cell: {getBrowserVersionLabel(bundle, selectedCell.browser)} •{' '}
                    {selectedCell.ipv6_rtt_ms} ms IPv6 RTT • {selectedCell.ipv6_syn_loss_pct}% configured SYN loss
                  </div>
                  <span className="rounded bg-primary/15 px-2 py-0.5 text-[10px] font-semibold text-primary">
                    Eligible {selectedCell.eligible}/{selectedCell.planned}
                  </span>
                </div>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <div>
                    <strong>IPv4 Selection Prob:</strong> {selectedCell.ipv4_count}/{selectedCell.eligible} = {fmtPct(selectedCell.ipv4_prob)} (Wilson 95% CI {fmtCiPct(selectedCell.ipv4_wilson_95ci)})
                  </div>
                  <div>
                    <strong>Qualified Fallback Prob:</strong> {selectedCell.qualified_fallback}/{selectedCell.eligible} = {fmtPct(selectedCell.fallback_prob)} (Wilson 95% CI {fmtCiPct(selectedCell.fallback_wilson_95ci)})
                  </div>
                  <div>
                    <strong>Router SYN Counters:</strong>{' '}
                    {selectedCell.router_counters
                      ? `${selectedCell.router_counters.syn_dropped_sum} dropped / ${selectedCell.router_counters.syn_total_sum} counted (${selectedCell.router_counters.syn_not_dropped_sum} forwarded)`
                      : 'UNAVAILABLE'}
                  </div>
                  <div>
                    <strong>Empirical Router Packet-Drop Freq:</strong>{' '}
                    {selectedCell.router_counters
                      ? `${fmtPct(selectedCell.router_counters.empirical_packet_drop_prop)} (conserved=${String(selectedCell.router_counters.conserved_all_trials)})`
                      : 'UNAVAILABLE'}
                  </div>
                  <div>
                    <strong>IPv6 SYN Retransmissions:</strong> {fmtTimingSummary(selectedCell.retrans_v6, 'pkts')}
                  </div>
                  <div>
                    <strong>Connection Outcomes:</strong> Direct IPv6 {selectedCell.direct_ipv6}/{selectedCell.eligible}, Qualified Fallback {selectedCell.qualified_fallback}/{selectedCell.eligible}
                  </div>
                  <div>
                    <strong>CAD:</strong> {fmtTimingSummary(selectedCell.cad_ms)}
                  </div>
                  <div>
                    <strong>Winning T_connect / Setup:</strong> {fmtTimingSummary(selectedCell.t_connect_ms)} • {fmtTimingSummary(selectedCell.t_setup_total_ms)}
                  </div>
                </div>
                <p className="text-foreground leading-relaxed pt-1 border-t border-border/60">
                  {buildN35ScientificInterpretation(selectedCell)}
                </p>
              </div>
            )}

            <div className="rounded-lg border border-border bg-muted/40 p-3 text-xs text-foreground">
              <strong>Router-Counter Attribution Disclosure:</strong>{' '}
              {bundle.n35_syn_loss.attribution_disclosure}
            </div>
          </div>
        )}
      </section>

      {/* Section 6: Timing Distribution & Latency Workspace */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3">
        <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
          6. Timing Distribution &amp; Latency Workspace (Sanitized Trial Arrays)
        </h3>
        <N3TimingDistributionWorkspace
          cells={modeCells}
          selectedCell={selectedCell}
          availableMetrics={availableTimingMetrics}
        />
      </section>

      {/* Section 7: Packet & Connection Timeline / Protocol Behavior View */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
            7. Representative Packet &amp; Connection Racing Timeline
          </h3>
          <select
            aria-label="Select cell for packet timeline"
            value={selectedCell ? cellKey(selectedCell) : ''}
            onChange={(e) => {
              if (mode === 'rtt_crossover') {
                const [br, rttStr] = e.target.value.split('|');
                if ((br === 'google-chrome' || br === 'firefox') && rttStr) {
                  setN33SelectedBrowser(br);
                  setN33SelectedRtt(Number(rttStr));
                }
              } else {
                setSelectedCellKey(e.target.value);
              }
            }}
            className="rounded-md border border-border bg-card px-2.5 py-1 text-xs text-foreground"
          >
            {modeCells.map((c) => {
              const k = cellKey(c);
              return (
                <option key={k} value={k}>
                  {c.browser} • RTT {c.ipv6_rtt_ms}ms • AAAA {c.dns_aaaa_delay_ms}ms • Loss{' '}
                  {c.ipv6_syn_loss_pct}%
                </option>
              );
            })}
          </select>
        </div>
        <N3PacketTimelineView cells={modeCells} selectedCell={selectedCell} />
      </section>

      {/* Section 8 & 9: Statistical Uncertainty & Conclusions/Limitations */}
      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-xl border border-border bg-card p-5 space-y-2">
          <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
            8. Statistical Uncertainty &amp; Sensitivity Analysis
          </h3>
          <ul className="space-y-1.5 text-xs text-foreground">
            {mode === 'rtt_crossover' && (
              <>
                <li>
                  <strong>Chrome Crossover:</strong> Bracket{' '}
                  {bundle.n33_crossover.browsers['google-chrome'].observed_discrete_bracket_ms.join(
                    '–'
                  )}{' '}
                  ms; linear interp{' '}
                  {bundle.n33_crossover.browsers['google-chrome'].linear_interp_crossover_ms.toFixed(
                    2
                  )}{' '}
                  ms (block bootstrap 95% CI{' '}
                  {bundle.n33_crossover.browsers['google-chrome'].block_bootstrap_95ci_ms.join(
                    '–'
                  )}{' '}
                  ms).
                </li>
                <li>
                  <strong>Firefox Crossover:</strong> Bracket{' '}
                  {bundle.n33_crossover.browsers.firefox.observed_discrete_bracket_ms.join('–')} ms;
                  linear interp{' '}
                  {bundle.n33_crossover.browsers.firefox.linear_interp_crossover_ms.toFixed(2)} ms
                  (block bootstrap 95% CI{' '}
                  {bundle.n33_crossover.browsers.firefox.block_bootstrap_95ci_ms.join('–')} ms).
                </li>
                <li>
                  <strong>Paired Difference (Firefox − Chrome):</strong>{' '}
                  {bundle.n33_crossover.paired_block_difference_firefox_minus_chrome.point_estimate_ms.toFixed(
                    2
                  )}{' '}
                  ms (95% CI{' '}
                  {bundle.n33_crossover.paired_block_difference_firefox_minus_chrome.paired_block_bootstrap_95ci_ms.join(
                    '–'
                  )}{' '}
                  ms, 1000 block-bootstrap draws).
                </li>
              </>
            )}
            {mode === 'dns_rtt' && (
              <li>
                <strong>Degenerate Bootstrap Disclosure:</strong> At 0/20 or 20/20 boundary
                separation, paired-block bootstrap CIs collapse to [0.00, 0.00] or [1.00, 1.00];
                non-degenerate supplementary Newcombe 95% score intervals are plotted above.
              </li>
            )}
            {mode === 'syn_loss' && (
              <li>
                <strong>Counter Conservation:</strong> All N3.5 cells verify pre/post nftables SYN
                counter conservation (`syn_dropped + syn_not_dropped == syn_total`) across every
                measured trial.
              </li>
            )}
            <li>
              <strong>Intervals:</strong> Per-cell proportions use Wilson 95% score intervals +
              worst-case sensitivity bounds.
            </li>
          </ul>
        </section>

        <section className="rounded-xl border border-border bg-card p-5 space-y-2">
          <h3 className="text-sm font-bold uppercase tracking-wide text-primary">
            9. Scientific Conclusions &amp; Limitations
          </h3>
          <ul className="space-y-1.5 text-xs text-foreground">
            {bundle.provenance_and_observability.limitations.map((lim, i) => (
              <li key={i}>• {lim}</li>
            ))}
          </ul>
        </section>
      </div>

      {/* Section 10: Mode-Specific RFC Compliance & Standards Assessment */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3" data-testid="n3-rfc-panel">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wide text-primary">
            <BookOpen className="size-4" />
            <span>10. RFC Compliance &amp; IETF Standards Assessment</span>
          </h3>
          <span className="text-[11px] text-muted-foreground">
            Normative terms: RFC 2119 / RFC 8174 • HEv3-06 is an active WG Last Call draft (NOT an RFC)
          </span>
        </div>
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {rfcRows.map((row, idx) => (
            <div key={idx} className="rounded-lg border border-border bg-muted/35 p-3.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold text-foreground">{row.standard}</span>
                <span className="rounded bg-primary/15 px-2 py-0.5 text-[10px] font-semibold text-primary">
                  {row.status}
                </span>
              </div>
              <div className="text-xs font-medium text-foreground">{row.aspect}</div>
              <div className="text-[11px] text-muted-foreground">
                <strong>Chrome:</strong> {row.chrome_observation}
              </div>
              <div className="text-[11px] text-muted-foreground">
                <strong>Firefox:</strong> {row.firefox_observation}
              </div>
              <p className="text-[11px] text-foreground pt-1">{row.note}</p>
            </div>
          ))}
        </div>
        <div
          className="rounded-lg border border-border bg-muted/40 px-3.5 py-2.5 text-[11px] text-muted-foreground"
          data-testid="n3-erratum-e-n3-001"
        >
          <strong className="text-foreground">Provenance Note (Errata E-N3-001 &amp; E-N3-002 Reconciled in n3-v1.2):</strong>{' '}
          Authoritative cell counts, timing summaries, and bootstrap intervals in{' '}
          <code>n3-v1.2</code> record Chrome N3.3 crossover at <code>312.50 ms</code> (95% CI <code>[311.11, 313.89] ms</code>; <code>1/30</code> at <code>300 ms</code>, <code>29/30</code> at <code>325 ms</code>) and Firefox at <code>422.06 ms</code> (95% CI <code>[417.05, 430.26] ms</code>), and unify <code>dns_to_payload_ms</code> (DNS query-to-payload) and <code>a_to_aaaa_gap_ms</code> (response-arrival gap) across all 42 cells. See{' '}
          <code>docs/grand-finals/SCIENTIFIC_DOCUMENTATION_ERRATA.md</code>.
        </div>
      </section>

      {/* Section 11 & 12: Expandable Table + Filtered Exports */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setShowTable((s) => !s)}
            className="inline-flex items-center gap-2 rounded-md border border-border bg-muted/50 px-3 py-1.5 text-xs font-semibold text-foreground hover:bg-muted"
          >
            {showTable ? <ChevronUp className="size-4" /> : <ChevronDown className="size-4" />}
            <span>
              11. {showTable ? 'Hide' : 'Expand'} Cell Summary Table ({filteredTableCells.length} cells)
            </span>
          </button>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter cells by browser"
              value={browserTableFilter}
              onChange={(e) =>
                setBrowserTableFilter(e.target.value as 'ALL' | 'google-chrome' | 'firefox')
              }
              className="rounded-md border border-border bg-card px-2.5 py-1 text-xs text-foreground"
            >
              <option value="ALL">All Browsers</option>
              <option value="google-chrome">Google Chrome</option>
              <option value="firefox">Firefox</option>
            </select>
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted"
            >
              <Download className="size-3.5" /> JSON
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted"
            >
              <Download className="size-3.5" /> CSV
            </button>
            <button
              type="button"
              onClick={handleExportSvg}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted"
            >
              <Download className="size-3.5" /> SVG
            </button>
          </div>
        </div>

        {showTable && (
          <div className="overflow-x-auto rounded-lg border border-border">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-muted/60 text-foreground">
                <tr>
                  <th className="p-2.5">Browser</th>
                  <th className="p-2.5">IPv6 RTT</th>
                  <th className="p-2.5">AAAA Delay</th>
                  <th className="p-2.5">SYN Loss</th>
                  <th className="p-2.5">Eligible</th>
                  <th className="p-2.5">IPv4 Prob (95% CI)</th>
                  <th className="p-2.5">Fallback Prob (95% CI)</th>
                  <th className="p-2.5">CAD Median</th>
                  <th className="p-2.5">Setup Median</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filteredTableCells.map((c, idx) => (
                  <tr key={idx} className="hover:bg-muted/30">
                    <td className="p-2.5 font-medium text-foreground">{c.browser}</td>
                    <td className="p-2.5">{c.ipv6_rtt_ms} ms</td>
                    <td className="p-2.5">{c.dns_aaaa_delay_ms} ms</td>
                    <td className="p-2.5">{c.ipv6_syn_loss_pct}%</td>
                    <td className="p-2.5">
                      {c.eligible}/{c.planned}
                    </td>
                    <td className="p-2.5">
                      {fmtProb(c.ipv4_prob)} {fmtCi(c.ipv4_wilson_95ci)}
                    </td>
                    <td className="p-2.5">
                      {fmtProb(c.fallback_prob)} {fmtCi(c.fallback_wilson_95ci)}
                    </td>
                    <td className="p-2.5">{fmtMs(c.cad_ms?.median)}</td>
                    <td className="p-2.5">{fmtMs(c.t_setup_total_ms?.median)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* N3.6 Cross-Experiment Synthesis & Discrete 2D Coverage */}
      {bundle.n36_synthesis && (
        <section className="rounded-xl border border-border bg-card p-5 space-y-3">
          <h3 className="flex items-center gap-2 text-sm font-bold uppercase tracking-wide text-primary">
            <GitCompare className="size-4" />
            <span>N3.6 Cross-Experiment Synthesis &amp; Discrete 2D Parameter Coverage</span>
          </h3>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {bundle.n36_synthesis.parameter_space_coverage.map((item, idx) => (
              <div key={idx} className="rounded-lg border border-border bg-muted/40 p-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-bold text-foreground">{item.campaign}</span>
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-semibold ${
                      item.state === 'MEASURED'
                        ? 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300'
                        : item.state === 'INTERPOLATED'
                          ? 'bg-amber-500/20 text-amber-800 dark:text-amber-300'
                          : 'bg-muted text-muted-foreground'
                    }`}
                  >
                    {item.state}
                  </span>
                </div>
                <div className="text-xs text-foreground">{item.axis_pair}</div>
                {item.slots > 0 && (
                  <div className="text-[11px] text-muted-foreground">
                    {item.cells} cells • {item.slots} eligible slots
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
};
