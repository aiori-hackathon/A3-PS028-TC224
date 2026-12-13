import React, { useState } from 'react';
import type { RacogPublicSummary } from '@/lib/research/racog-data-contracts';
import { METRIC_COMPARISON_CATALOG } from '@/lib/research/racog-research-adapter';
import { AlertTriangle, BarChart3, CheckCircle2, Info } from 'lucide-react';

interface RacogMetricComparisonProps {
  summary: RacogPublicSummary;
}

const E7_DELAY_OPTIONS = [0, 100, 250, 500] as const;

export const RacogMetricComparison: React.FC<RacogMetricComparisonProps> = ({ summary }) => {
  const [selectedDelayMs, setSelectedDelayMs] = useState<number>(250);
  const [metricCategoryFilter, setMetricCategoryFilter] = useState<'ALL' | 'Absolute Duration' | 'Signed Reference-Relative Quantity'>('ALL');
  const [hoveredDelay, setHoveredDelay] = useState<number | null>(null);
  const [showE7Table, setShowE7Table] = useState(false);

  const e7Rows = summary.experiments.e7_common_mode;
  const activeE7 = e7Rows.find((r) => r.delay_ms === selectedDelayMs) ?? e7Rows[0];
  const mEq = summary.contract.frozen_m_eq_ms;

  const filteredMetrics = METRIC_COMPARISON_CATALOG.filter((m) =>
    metricCategoryFilter === 'ALL' ? true : m.quantityType === metricCategoryFilter,
  );

  // Representative Policy vs Oracle scenarios from E1 + E6 (all from summary)
  const e1Map = new Map(summary.experiments.e1_matching.map((r) => [r.scenario_id, r]));
  const dualRefComparison = [
    {
      label: 'S0 (Baseline Dual-Stack)',
      observedCwQ: e1Map.get('S0')?.mean_cw_minus_q_ms ?? null,
      gp: e1Map.get('S0')?.mean_gp_ms ?? null,
      kPi: 0.0,
      note: 'IPv6 preferred & healthy; FT policy equals oracle (Kπ = 0 ms).',
    },
    {
      label: 'S1 (IPv6 Blackhole, FT)',
      observedCwQ: e1Map.get('S1')?.mean_cw_minus_q_ms ?? null,
      gp: e1Map.get('S1')?.mean_gp_ms ?? null,
      kPi: 250.0,
      note: 'Non-clairvoyant FT waits CAD=250 ms before IPv4 fallback; oracle omits blackholed IPv6.',
    },
    {
      label: 'S2 (IPv6 RST, FT vs FR-D10)',
      observedCwQ: 33.35,
      gp: 1.5066,
      kPi: 10.0,
      note: 'Under matching FR-D10, Kπ ≈ 10 ms floor; under FT, Kπ = 250 ms.',
    },
    {
      label: 'S6 (AAAA +500 ms, RD50)',
      observedCwQ: e1Map.get('S6')?.mean_cw_minus_q_ms ?? null,
      gp: e1Map.get('S6')?.mean_gp_ms ?? null,
      kPi: 50.0,
      note: 'Policy waits RD = 50 ms before launching IPv4; oracle starts IPv4 immediately at A4.',
    },
  ];

  // SVG scales for E7 synchronized panels
  const w = 440;
  const h = 250;
  const margin = { top: 24, right: 20, bottom: 42, left: 56 };
  const iw = w - margin.left - margin.right;
  const ih = h - margin.top - margin.bottom;

  const absMax = 600;
  const racogMin = -6.5;
  const racogMax = 6.5;
  const yAbs = (v: number) => margin.top + ih - (Math.max(0, Math.min(absMax, v)) / absMax) * ih;
  const yRacog = (v: number) =>
    margin.top + ih - ((Math.max(racogMin, Math.min(racogMax, v)) - racogMin) / (racogMax - racogMin)) * ih;

  const barStep = iw / e7Rows.length;

  return (
    <div className="space-y-6" data-testid="racog-metric-comparison-panel">
      {/* Flagship E7 Common-Mode DNS Invariance */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-3">
          <div className="space-y-1 max-w-3xl">
            <div className="inline-flex items-center gap-1.5 text-[11px] font-mono uppercase tracking-wide px-2 py-0.5 rounded bg-[#097009]/10 text-[#097009] dark:text-[#86EFAC] border border-[#097009]/30">
              <BarChart3 className="size-3.5" />
              Flagship Empirical Demonstration · Experiment E7 (n = 80 trials)
            </div>
            <h2 className="text-lg font-bold text-foreground">
              Why RACOG Is Needed: Absolute Latency Surges (+503 ms) While RACOG-P-C Remains Near Zero (~2 ms)
            </h2>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
              When upstream DNS latency increases across <code>A</code>, <code>AAAA</code>, and <code>HTTPS</code> records equally, conventional DNS-to-TCP latency (<code>Cw − Q</code>) rises 1:1 with the delay—hiding whether the client behaved efficiently. Readiness-adjusted <code>RACOG-P-C</code> isolates client scheduling &amp; transport execution relative to DNS readiness.
            </p>
          </div>

          <div className="flex flex-col items-end gap-2">
            <div className="text-[11px] font-semibold text-foreground/80">Common-Mode DNS Delay Condition</div>
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="E7 common-mode DNS delay selector">
              {E7_DELAY_OPTIONS.map((ms) => {
                const active = selectedDelayMs === ms;
                return (
                  <button
                    key={ms}
                    type="button"
                    data-testid={`e7-delay-btn-${ms}`}
                    aria-pressed={active}
                    onClick={() => setSelectedDelayMs(ms)}
                    className={`px-3 py-1.5 rounded-md text-xs font-mono font-semibold border transition-colors cursor-pointer ${
                      active
                        ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                        : 'bg-background text-foreground border-border hover:bg-muted/60'
                    }`}
                  >
                    {ms} ms
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Selected condition KPI summary strip */}
        {activeE7 && (
          <div
            className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs"
            data-testid="e7-selected-kpi-strip"
          >
            <div className="rounded-lg border border-border bg-background/80 p-3">
              <div className="text-muted-foreground">Configured DNS Shift</div>
              <div className="text-lg font-bold font-mono text-foreground mt-0.5">
                +{activeE7.delay_ms} ms <span className="text-xs font-normal">(n={activeE7.n})</span>
              </div>
              <div className="text-[11px] font-mono text-muted-foreground">
                A {activeE7.mean_a_rtt_ms.toFixed(1)} · AAAA {activeE7.mean_aaaa_rtt_ms.toFixed(1)} · HTTPS {activeE7.mean_https_rtt_ms.toFixed(1)} ms
              </div>
            </div>
            <div className="rounded-lg border border-border bg-background/80 p-3">
              <div className="text-muted-foreground">Mean Absolute Duration (Cw − Q)</div>
              <div className="text-lg font-bold font-mono text-amber-800 dark:text-[#FCD34D] mt-0.5" data-testid="e7-cwq-readout">
                {activeE7.mean_cw_minus_q_ms.toFixed(2)} ms
              </div>
              <div className="text-[11px] font-mono text-amber-700 dark:text-[#FCD34D]">
                +{activeE7.increase_vs_baseline_ms.toFixed(2)} ms vs 0 ms baseline
              </div>
            </div>
            <div className="rounded-lg border border-[#097009]/40 bg-[#097009]/5 p-3">
              <div className="text-[#097009] dark:text-[#86EFAC] font-medium">Mean RACOG-P-C (Readiness-Adjusted)</div>
              <div className="text-lg font-bold font-mono text-[#097009] dark:text-[#86EFAC] mt-0.5" data-testid="e7-gp-readout">
                {activeE7.mean_gp_ms.toFixed(4)} ms
              </div>
              <div className="text-[11px] font-mono text-foreground/80">
                95% CI [{activeE7.gp_ci_low_ms?.toFixed(3)}, {activeE7.gp_ci_high_ms?.toFixed(3)}] ms
              </div>
            </div>
            <div className="rounded-lg border border-border bg-background/80 p-3">
              <div className="text-muted-foreground">CI Equivalence (±{mEq.toFixed(2)} ms)</div>
              <div className="mt-1 inline-flex items-center gap-1.5 font-mono font-bold text-[#097009] dark:text-[#86EFAC]">
                <CheckCircle2 className="size-4" />
                {activeE7.within_margin ? '95% CI WITHIN MARGIN' : 'OUTSIDE MARGIN'}
              </div>
              <div className="text-[11px] text-muted-foreground mt-0.5">
                ΔI={activeE7.mean_delta_i_ms.toFixed(2)}, ΔT={activeE7.mean_delta_t_ms.toFixed(2)} ms
              </div>
            </div>
          </div>
        )}

        {/* Dual Synchronized Panels with Explicitly Separate Scales */}
        <div className="grid lg:grid-cols-2 gap-4">
          {/* Panel 1: Absolute Cw - Q */}
          <div className="rounded-lg border border-border bg-background/75 p-3 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-foreground">
                Panel 1 — Absolute DNS-to-TCP Completion (<code>Cw − Q</code>)
              </span>
              <span className="font-mono text-[11px] text-amber-800 dark:text-[#FCD34D]">Scale: 0 to 600 ms</span>
            </div>
            <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto" role="img" aria-label="Absolute Cw minus Q duration across E7 common-mode DNS delays">
              {[0, 150, 300, 450, 600].map((tick) => (
                <g key={tick}>
                  <line x1={margin.left} y1={yAbs(tick)} x2={w - margin.right} y2={yAbs(tick)} className="stroke-border" strokeDasharray="3 3" strokeWidth={0.8} />
                  <text x={margin.left - 8} y={yAbs(tick) + 3.5} textAnchor="end" className="fill-slate-600 dark:fill-[#B5C9BC] text-[10px] font-mono">
                    {tick}
                  </text>
                </g>
              ))}
              <line x1={margin.left} y1={margin.top} x2={margin.left} y2={h - margin.bottom} className="stroke-foreground/60" strokeWidth={1.2} />
              <line x1={margin.left} y1={h - margin.bottom} x2={w - margin.right} y2={h - margin.bottom} className="stroke-foreground/60" strokeWidth={1.2} />
              <text x={14} y={margin.top + ih / 2} transform={`rotate(-90 14 ${margin.top + ih / 2})`} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px] font-semibold">
                Mean Cw − Q (ms)
              </text>

              {e7Rows.map((row, idx) => {
                const cx = margin.left + barStep * idx + barStep / 2;
                const bw = 42;
                const topY = yAbs(row.mean_cw_minus_q_ms);
                const baseY = yAbs(0);
                const isSelected = row.delay_ms === selectedDelayMs;
                const isHovered = hoveredDelay === row.delay_ms;
                return (
                  <g
                    key={row.delay_ms}
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    aria-label={`Select ${row.delay_ms} ms DNS delay bar (${row.mean_cw_minus_q_ms.toFixed(1)} ms)`}
                    data-testid={`e7-bar-${row.delay_ms}`}
                    className="cursor-pointer focus:outline-none"
                    onClick={() => setSelectedDelayMs(row.delay_ms)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedDelayMs(row.delay_ms);
                      }
                    }}
                    onMouseEnter={() => setHoveredDelay(row.delay_ms)}
                    onMouseLeave={() => setHoveredDelay(null)}
                  >
                    <rect
                      x={cx - bw / 2}
                      y={topY}
                      width={bw}
                      height={Math.max(2, baseY - topY)}
                      rx={3}
                      fill={isSelected ? '#f59e0b' : isHovered ? '#fbbf24' : '#d97706'}
                      fillOpacity={isSelected ? 1 : isHovered ? 0.85 : 0.45}
                      className={isSelected ? 'stroke-[#13381e] dark:stroke-[#EDF5EF]' : isHovered ? 'stroke-foreground/60' : ''}
                      strokeWidth={isSelected ? 2.5 : isHovered ? 1.5 : 0}
                    />
                    <text x={cx} y={topY - 5} textAnchor="middle" className={`text-[10px] font-mono font-bold ${isSelected ? 'fill-slate-900 dark:fill-[#FCD34D]' : 'fill-slate-900 dark:fill-[#EDF5EF]'}`}>
                      {row.mean_cw_minus_q_ms.toFixed(1)}
                    </text>
                    <text x={cx} y={h - margin.bottom + 15} textAnchor="middle" className={`text-[10px] font-mono ${isSelected ? 'fill-[#097009] dark:fill-[#86EFAC] font-bold underline' : 'fill-slate-700 dark:fill-[#B5C9BC]'}`}>
                      +{row.delay_ms} ms
                    </text>
                    <text x={cx} y={h - margin.bottom + 27} textAnchor="middle" className="fill-slate-500 dark:fill-[#B5C9BC] text-[9px] font-mono">
                      (+{row.increase_vs_baseline_ms.toFixed(0)})
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Panel 2: Mean RACOG-P-C with 95% CI & +/-5.49 ms margin */}
          <div className="rounded-lg border border-border bg-background/75 p-3 space-y-2">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-foreground">
                Panel 2 — Mean <code>RACOG-P-C</code> &amp; 95% Bootstrap CI
              </span>
              <span className="font-mono text-[11px] text-[#097009] dark:text-[#86EFAC]">Scale: −6.5 to +6.5 ms (Dedicated Axis)</span>
            </div>
            <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto" role="img" aria-label="Mean RACOG-P-C with bootstrap confidence intervals across E7 delays">
              {/* Shaded frozen equivalence region */}
              <rect
                x={margin.left}
                y={yRacog(mEq)}
                width={iw}
                height={yRacog(-mEq) - yRacog(mEq)}
                className="fill-[#097009] dark:fill-[#86EFAC]"
                fillOpacity={0.14}
                pointerEvents="none"
              />
              <line x1={margin.left} y1={yRacog(mEq)} x2={w - margin.right} y2={yRacog(mEq)} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeDasharray="4 3" strokeWidth={1.1} />
              <line x1={margin.left} y1={yRacog(-mEq)} x2={w - margin.right} y2={yRacog(-mEq)} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeDasharray="4 3" strokeWidth={1.1} />
              <text x={w - margin.right - 4} y={yRacog(mEq) - 4} textAnchor="end" className="fill-[#097009] dark:fill-[#86EFAC] text-[9px] font-mono font-semibold">
                +M_eq (+{mEq.toFixed(2)} ms)
              </text>
              <text x={w - margin.right - 4} y={yRacog(-mEq) + 10} textAnchor="end" className="fill-[#097009] dark:fill-[#86EFAC] text-[9px] font-mono font-semibold">
                −M_eq (−{mEq.toFixed(2)} ms)
              </text>

              {[-6, -3, 0, 3, 6].map((tick) => (
                <g key={tick}>
                  <line
                    x1={margin.left}
                    y1={yRacog(tick)}
                    x2={w - margin.right}
                    y2={yRacog(tick)}
                    className={tick === 0 ? 'stroke-foreground/80' : 'stroke-border'}
                    strokeDasharray={tick === 0 ? undefined : '3 3'}
                    strokeWidth={tick === 0 ? 1.1 : 0.8}
                  />
                  <text x={margin.left - 8} y={yRacog(tick) + 3.5} textAnchor="end" className="fill-slate-600 dark:fill-[#B5C9BC] text-[10px] font-mono">
                    {tick > 0 ? `+${tick}` : tick}
                  </text>
                </g>
              ))}
              <line x1={margin.left} y1={margin.top} x2={margin.left} y2={h - margin.bottom} className="stroke-foreground/60" strokeWidth={1.2} />
              <text x={14} y={margin.top + ih / 2} transform={`rotate(-90 14 ${margin.top + ih / 2})`} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px] font-semibold">
                RACOG-P-C (ms)
              </text>

              {e7Rows.map((row, idx) => {
                const cx = margin.left + barStep * idx + barStep / 2;
                const yMean = yRacog(row.mean_gp_ms);
                const yLow = yRacog(row.gp_ci_low_ms ?? row.mean_gp_ms);
                const yHigh = yRacog(row.gp_ci_high_ms ?? row.mean_gp_ms);
                const isSelected = row.delay_ms === selectedDelayMs;
                const isHovered = hoveredDelay === row.delay_ms;
                return (
                  <g
                    key={row.delay_ms}
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    aria-label={`Select ${row.delay_ms} ms DNS delay RACOG-P-C point (${row.mean_gp_ms.toFixed(3)} ms)`}
                    data-testid={`e7-point-${row.delay_ms}`}
                    className="cursor-pointer focus:outline-none"
                    onClick={() => setSelectedDelayMs(row.delay_ms)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedDelayMs(row.delay_ms);
                      }
                    }}
                    onMouseEnter={() => setHoveredDelay(row.delay_ms)}
                    onMouseLeave={() => setHoveredDelay(null)}
                  >
                    <rect x={cx - 22} y={margin.top} width={44} height={ih} fill="transparent" />
                    <line x1={cx} y1={yHigh} x2={cx} y2={yLow} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={isSelected ? 2.8 : 1.8} opacity={isSelected || isHovered ? 1 : 0.65} />
                    <line x1={cx - 8} y1={yHigh} x2={cx + 8} y2={yHigh} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={isSelected ? 2.2 : 1.5} opacity={isSelected || isHovered ? 1 : 0.65} />
                    <line x1={cx - 8} y1={yLow} x2={cx + 8} y2={yLow} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={isSelected ? 2.2 : 1.5} opacity={isSelected || isHovered ? 1 : 0.65} />
                    {isSelected && (
                      <circle
                        cx={cx}
                        cy={yMean}
                        r={9}
                        fill="none"
                        className="stroke-[#097009] dark:stroke-[#86EFAC]"
                        strokeWidth={2}
                      />
                    )}
                    <circle
                      cx={cx}
                      cy={yMean}
                      r={isSelected ? 6 : isHovered ? 5.5 : 4.2}
                      className={isSelected ? 'fill-[#097009] dark:fill-[#86EFAC] stroke-card' : 'fill-[#15803d] dark:fill-[#86EFAC]/75 stroke-card'}
                      strokeWidth={1.5}
                    />
                    <text x={cx} y={yHigh - 6} textAnchor="middle" className={`text-[10px] font-mono font-bold ${isSelected ? 'fill-[#097009] dark:fill-[#86EFAC]' : 'fill-[#097009] dark:fill-[#B5C9BC]'}`}>
                      {row.mean_gp_ms.toFixed(3)}
                    </text>
                    <text x={cx} y={h - margin.bottom + 15} textAnchor="middle" className={`text-[10px] font-mono ${isSelected ? 'fill-[#097009] dark:fill-[#86EFAC] font-bold underline' : 'fill-slate-700 dark:fill-[#B5C9BC]'}`}>
                      +{row.delay_ms} ms
                    </text>
                    <text x={cx} y={h - margin.bottom + 27} textAnchor="middle" className="fill-slate-500 dark:fill-[#B5C9BC] text-[9px] font-mono">
                      n={row.n}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Scientific Explanation + Tabular Alternative */}
        <div className="rounded-lg border border-border bg-muted/25 p-3 text-xs text-black/85 dark:text-[#EDF5EF]/90 flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1 max-w-4xl">
            <div className="font-semibold flex items-center gap-1.5 text-foreground">
              <Info className="size-3.5 text-[#097009] dark:text-[#86EFAC]" />
              Exact Mathematical Invariance vs Real Measured Variation (Theorem 4)
            </div>
            <p>
              Mathematical common-mode DNS invariance requires equal shifts preserving all intra-trial intervals, yielding zero change in <code>GP</code>. Measured laboratory executions contain natural resolver and kernel scheduling variation (mean <code>RACOG-P-C</code> varies modestly between <code>0.5782 ms</code> and <code>2.2110 ms</code>), while remaining inside <code>±{mEq.toFixed(2)} ms</code> even as <code>Cw − Q</code> climbs by <code>+503.47 ms</code>. RACOG complements—and never replaces—absolute latency metrics.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowE7Table((s) => !s)}
            className="px-2.5 py-1 rounded border border-border bg-background hover:bg-muted text-xs font-medium cursor-pointer"
          >
            {showE7Table ? 'Hide E7 Data Table' : 'Show E7 Data Table'}
          </button>
        </div>

        {showE7Table && (
          <div className="overflow-x-auto rounded-lg border border-border">
            <table className="w-full text-xs">
              <thead className="bg-muted/40 border-b border-border text-left">
                <tr>
                  <th className="p-2">Configured Delay</th>
                  <th className="p-2 text-right">n</th>
                  <th className="p-2 text-right">Mean Cw − Q</th>
                  <th className="p-2 text-right">Increase vs 0 ms</th>
                  <th className="p-2 text-right">Mean RACOG-P-C</th>
                  <th className="p-2 text-right">95% Bootstrap CI</th>
                  <th className="p-2 text-right">Matched A / AAAA / HTTPS RTT</th>
                </tr>
              </thead>
              <tbody className="divide-y font-mono">
                {e7Rows.map((row) => (
                  <tr key={row.delay_ms} className={row.delay_ms === selectedDelayMs ? 'bg-[#097009]/10' : ''}>
                    <td className="p-2 font-bold">{row.delay_ms} ms</td>
                    <td className="p-2 text-right">{row.n}</td>
                    <td className="p-2 text-right">{row.mean_cw_minus_q_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right">+{row.increase_vs_baseline_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right font-bold text-[#097009] dark:text-[#86EFAC]">{row.mean_gp_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right">[{row.gp_ci_low_ms?.toFixed(4)}, {row.gp_ci_high_ms?.toFixed(4)}]</td>
                    <td className="p-2 text-right">
                      {row.mean_a_rtt_ms.toFixed(2)} / {row.mean_aaaa_rtt_ms.toFixed(2)} / {row.mean_https_rtt_ms.toFixed(2)} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Section 10: Policy-Relative vs Oracle-Relative Opportunity */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs" data-testid="policy-vs-oracle-section">
        <div className="border-b border-border pb-3 space-y-1">
          <h3 className="text-base font-bold text-foreground">
            Policy-Relative Gap (<code>GP</code>) vs Estimated Oracle-Relative Regret (<code>GO</code>)
          </h3>
          <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
            <code>GP = Cw − Cπ</code> evaluates observed packet completion <code>Cw</code> against a non-clairvoyant reference policy <code>Cπ</code>. <code>GO = Cw − CO = Kπ + GP</code> adds modelled policy cost <code>Kπ = Cπ − CO</code> against an estimated clairvoyant oracle <code>CO</code>.
          </p>
        </div>

        <div className="grid md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
            <div className="font-mono font-bold text-foreground">1. Observed Packet Evidence (Cw)</div>
            <p className="text-black/80 dark:text-[#B5C9BC]">Measured client-side PCAP sequence-validated TCP handshake completion of the primary HTTP flow.</p>
          </div>
          <div className="rounded-lg border border-[#097009]/40 bg-[#097009]/5 p-3 space-y-1">
            <div className="font-mono font-bold text-[#097009] dark:text-[#86EFAC]">2. Modelled Reference Policy (Cπ)</div>
            <p className="text-black/80 dark:text-[#B5C9BC]">Discrete-event non-clairvoyant simulation using declared <code>RD=50 ms</code>, <code>CAD=250 ms</code> (or FR), and <code>SERVICE_AWARE</code> HTTPS/SVCB waiting.</p>
          </div>
          <div className="rounded-lg border border-sky-600/40 bg-sky-500/5 p-3 space-y-1">
            <div className="font-mono font-bold text-sky-900 dark:text-sky-200">3. Estimated Clairvoyant Oracle (CO)</div>
            <p className="text-black/80 dark:text-[#B5C9BC]">
              <code>min(Af + Hf)</code> over viable paths only, intentionally omitting HTTPS/SVCB waiting under <code>OMITTED_UNCONSTRAINED_ORACLE</code>.
            </p>
          </div>
        </div>

        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {dualRefComparison.map((item) => (
            <div key={item.label} className="rounded-lg border border-border bg-background/75 p-3 space-y-1.5 text-xs">
              <div className="font-semibold text-foreground">{item.label}</div>
              <div className="font-mono space-y-0.5">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Observed Cw−Q:</span>
                  <span className="font-bold">{item.observedCwQ !== null ? `${item.observedCwQ.toFixed(2)} ms` : '—'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">GP (Cw−Cπ):</span>
                  <span className="font-bold text-[#097009] dark:text-[#86EFAC]">{item.gp !== null ? `${item.gp.toFixed(2)} ms` : '—'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Kπ (Cπ−CO):</span>
                  <span className="font-bold text-sky-800 dark:text-sky-300">+{item.kPi.toFixed(1)} ms</span>
                </div>
                <div className="flex justify-between border-t border-border/60 pt-0.5">
                  <span className="text-muted-foreground">GO = Kπ + GP:</span>
                  <span className="font-bold">{item.gp !== null ? `${(item.kPi + item.gp).toFixed(2)} ms` : '—'}</span>
                </div>
              </div>
              <p className="text-[11px] text-black/75 dark:text-[#B5C9BC]">{item.note}</p>
            </div>
          ))}
        </div>

        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-950 dark:text-[#FCD34D] flex items-start gap-2">
          <AlertTriangle className="size-4 shrink-0 mt-0.5 text-amber-700 dark:text-[#FCD34D]" />
          <div>
            <strong>Critical Interpretation Safeguards:</strong> <code>Kπ</code> is <strong>not</strong> automatically avoidable real-world delay (eliminating it would sacrifice IPv6 preference, HTTPS/SVCB service readiness, or congestion safety). Likewise, <code>GO</code> is an estimated clairvoyant oracle-regret bound, <strong>not</strong> an observed real-world counterfactual.
          </div>
        </div>
      </section>

      {/* 10-Metric Taxonomy Comparison */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
          <div>
            <h3 className="text-base font-bold text-foreground">
              10-Metric Timing &amp; Opportunity Taxonomy (PS-028 Contract vs RACOG v0.3)
            </h3>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
              Start/end packet events, measurement classification, scientific scope, and complementarity across all 10 metrics.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter metric types">
            {(['ALL', 'Absolute Duration', 'Signed Reference-Relative Quantity'] as const).map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setMetricCategoryFilter(cat)}
                className={`px-2.5 py-1 rounded text-xs font-medium border cursor-pointer ${
                  metricCategoryFilter === cat
                    ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                    : 'bg-background text-foreground border-border hover:bg-muted/60'
                }`}
              >
                {cat === 'ALL' ? `All (${METRIC_COMPARISON_CATALOG.length})` : cat}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full text-xs">
            <thead className="bg-muted/40 border-b border-border text-left">
              <tr>
                <th className="p-2.5 min-w-[160px]">Metric &amp; Symbol</th>
                <th className="p-2.5 min-w-[120px]">Type</th>
                <th className="p-2.5 min-w-[170px]">Start → End Event</th>
                <th className="p-2.5 min-w-[190px]">Scientific Information</th>
                <th className="p-2.5 min-w-[190px]">Limitations</th>
                <th className="p-2.5 min-w-[200px]">How RACOG Complements It</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {filteredMetrics.map((m) => (
                <tr key={m.id} className="hover:bg-muted/20 align-top">
                  <td className="p-2.5">
                    <div className="font-semibold text-foreground">{m.name}</div>
                    <div className="font-mono text-[11px] text-[#097009] dark:text-[#86EFAC] mt-0.5">{m.symbol}</div>
                    <div className="font-mono text-[10px] text-muted-foreground mt-0.5">{m.sourceRef}</div>
                  </td>
                  <td className="p-2.5">
                    <span
                      className={`inline-block px-2 py-0.5 rounded text-[10px] font-semibold border ${
                        m.quantityType === 'Signed Reference-Relative Quantity'
                          ? 'bg-[#097009]/10 text-[#097009] dark:text-[#86EFAC] border-[#097009]/30'
                          : m.quantityType === 'Protocol Timer Parameter'
                          ? 'bg-sky-500/10 text-sky-900 dark:text-sky-200 border-sky-500/30'
                          : 'bg-muted text-foreground border-border'
                      }`}
                    >
                      {m.quantityType}
                    </span>
                  </td>
                  <td className="p-2.5 text-black/85 dark:text-[#EDF5EF]/90">
                    <div><strong>Start:</strong> {m.startEvent}</div>
                    <div className="mt-1"><strong>End:</strong> {m.endEvent}</div>
                  </td>
                  <td className="p-2.5 text-black/85 dark:text-[#EDF5EF]/90">{m.scientificInfo}</td>
                  <td className="p-2.5 text-black/80 dark:text-[#B5C9BC]">{m.limitations}</td>
                  <td className="p-2.5 text-black/90 dark:text-[#EDF5EF]">{m.racogComplement}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
