import React, { useMemo, useState } from 'react';
import { HelpCircle } from 'lucide-react';
import type {
  N3Cell,
  N3DnsContrast,
  N3RepresentativeTimeline,
  N3TrialSeries,
} from '@/lib/n3-data-contracts.ts';
import {
  doMetricsCoincideAcrossCells,
  getCellMetricBinding,
  type ProbabilityMetricKey,
} from '@/lib/research/n3-metric-helpers.ts';

export type TimingMetricKey = keyof Pick<
  N3TrialSeries,
  | 't_setup_total_ms'
  | 't_connect_ms'
  | 'cad_ms'
  | 'dns_to_payload_ms'
  | 'dns_a_ms'
  | 'dns_aaaa_ms'
  | 'a_to_aaaa_gap_ms'
>;

const TIMING_LABELS: Record<TimingMetricKey, string> = {
  t_setup_total_ms: 'Total Setup Latency (ms)',
  t_connect_ms: 'TCP Connect Latency (ms)',
  cad_ms: 'Connection Attempt Delay — CAD (ms)',
  dns_to_payload_ms: 'DNS Query to First HTTP Payload (ms)',
  dns_a_ms: 'DNS A Resolution Latency (ms)',
  dns_aaaa_ms: 'DNS AAAA Resolution Latency (ms)',
  a_to_aaaa_gap_ms: 'DNS A-to-AAAA Arrival Gap (ms)',
};

function fmtProb(v: number | null): string {
  return typeof v === 'number' ? v.toFixed(2) : 'UNAVAILABLE';
}

function fmtCi(ci: [number | null, number | null]): string {
  return ci[0] !== null && ci[1] !== null
    ? `[${ci[0].toFixed(2)}, ${ci[1].toFixed(2)}]`
    : 'Unavailable';
}

export const N3MetricControlsAndDisclosure: React.FC<{
  metric: ProbabilityMetricKey;
  onMetricChange: (m: ProbabilityMetricKey) => void;
  coincide: boolean;
  extraControls?: React.ReactNode;
}> = ({ metric, onMetricChange, coincide, extraControls }) => {
  const [showDef, setShowDef] = useState(false);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => onMetricChange('ipv4_prob')}
            aria-pressed={metric === 'ipv4_prob'}
            className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
              metric === 'ipv4_prob'
                ? 'border-primary bg-primary text-primary-foreground'
                : 'border-border bg-card text-foreground'
            }`}
          >
            IPv4 Selection Prob
          </button>
          <button
            type="button"
            onClick={() => onMetricChange('fallback_prob')}
            aria-pressed={metric === 'fallback_prob'}
            className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
              metric === 'fallback_prob'
                ? 'border-primary bg-primary text-primary-foreground'
                : 'border-border bg-card text-foreground'
            }`}
          >
            Qualified Fallback Prob
          </button>
          <button
            type="button"
            onClick={() => setShowDef((v) => !v)}
            aria-expanded={showDef}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1 text-xs font-medium text-muted-foreground hover:text-foreground"
            data-testid="metric-definition-toggle"
          >
            <HelpCircle className="size-3.5" />
            <span>Metric Definitions</span>
          </button>
        </div>
        {extraControls && <div className="flex flex-wrap gap-1.5">{extraControls}</div>}
      </div>

      {coincide && (
        <div
          className="rounded-md border border-border bg-muted/50 px-3 py-1.5 text-xs text-muted-foreground"
          data-testid="metric-coincidence-note"
        >
          Both metrics coincide for these measured conditions because every observed IPv4 selection
          satisfies the qualified fallback classification.
        </div>
      )}

      {showDef && (
        <div
          className="rounded-md border border-border bg-card p-3 text-xs text-foreground space-y-1"
          data-testid="metric-definition-panel"
        >
          <div>
            <strong>IPv4 Selection Probability:</strong> Number of eligible IPv4 selection outcomes
            (direct IPv4 + qualified IPv6-to-IPv4 fallback + other IPv4 selections) divided by the
            eligible trial denominator.
          </div>
          <div>
            <strong>Qualified Fallback Probability:</strong> Number of eligible outcomes strictly
            classified as qualified IPv6-to-IPv4 fallback divided by the eligible trial denominator.
          </div>
        </div>
      )}
    </div>
  );
};

export const N3TopologyDiagram: React.FC<{
  focus: 'all' | 'ipv6' | 'ipv4' | 'dns';
  onFocusChange: (f: 'all' | 'ipv6' | 'ipv4' | 'dns') => void;
  modeSubtitle: string;
}> = ({ focus, onFocusChange, modeSubtitle }) => {
  const buttons: Array<{ id: 'all' | 'ipv6' | 'ipv4' | 'dns'; label: string }> = [
    { id: 'all', label: 'All Paths' },
    { id: 'ipv6', label: 'IPv6 Path (Impaired)' },
    { id: 'ipv4', label: 'IPv4 Path (20 ms)' },
    { id: 'dns', label: 'Controlled UDP DNS' },
  ];

  const v6Opacity = focus === 'all' || focus === 'ipv6' ? 1 : 0.25;
  const v4Opacity = focus === 'all' || focus === 'ipv4' ? 1 : 0.25;
  const dnsOpacity = focus === 'all' || focus === 'dns' ? 1 : 0.25;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-muted-foreground">{modeSubtitle}</span>
        <div className="flex flex-wrap gap-1.5">
          {buttons.map((b) => (
            <button
              key={b.id}
              type="button"
              onClick={() => onFocusChange(b.id)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                focus === b.id
                  ? 'border-primary bg-primary text-primary-foreground'
                  : 'border-border bg-card text-foreground hover:bg-muted'
              }`}
            >
              {b.label}
            </button>
          ))}
        </div>
      </div>
      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        <svg
          viewBox="0 0 780 185"
          className="h-auto w-full min-w-[560px]"
          role="img"
          aria-label="Dual-stack controlled emulation topology"
        >
          <rect
            x="16"
            y="28"
            width="180"
            height="120"
            rx="10"
            className="fill-muted/70 stroke-border"
            strokeWidth="1.5"
          />
          <text x="106" y="58" textAnchor="middle" className="fill-foreground text-xs font-semibold">
            Client Namespace
          </text>
          <text x="106" y="78" textAnchor="middle" className="fill-muted-foreground text-[11px]">
            Chrome 157 / Firefox 162
          </text>
          <text x="106" y="98" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            Client-side tcpdump
          </text>
          <text x="106" y="116" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            Runtime ELF + netns verified
          </text>

          <rect
            x="295"
            y="28"
            width="190"
            height="120"
            rx="10"
            className="fill-muted/70 stroke-border"
            strokeWidth="1.5"
          />
          <text x="390" y="55" textAnchor="middle" className="fill-foreground text-xs font-semibold">
            Router &amp; DNS Namespace
          </text>
          <text x="390" y="75" textAnchor="middle" className="fill-muted-foreground text-[11px]">
            netem RTT + nftables SYN loss
          </text>
          <text x="390" y="95" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            UDP DNS (A / AAAA delays)
          </text>
          <text x="390" y="113" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            Type 65 HTTPS: NODATA
          </text>
          <text x="390" y="131" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            Pre/Post SYN counters
          </text>

          <rect
            x="584"
            y="28"
            width="180"
            height="120"
            rx="10"
            className="fill-muted/70 stroke-border"
            strokeWidth="1.5"
          />
          <text x="674" y="58" textAnchor="middle" className="fill-foreground text-xs font-semibold">
            Server Namespace
          </text>
          <text x="674" y="78" textAnchor="middle" className="fill-muted-foreground text-[11px]">
            Dual-stack Nginx HTTP/1.1
          </text>
          <text x="674" y="98" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            IPv6 + IPv4 listeners
          </text>
          <text x="674" y="116" textAnchor="middle" className="fill-muted-foreground text-[10px]">
            HTTP 200 (zero fallback content)
          </text>

          <g opacity={v6Opacity}>
            <line x1="196" y1="60" x2="295" y2="60" stroke="#7c3aed" strokeWidth="2.5" />
            <line x1="485" y1="60" x2="584" y2="60" stroke="#7c3aed" strokeWidth="2.5" />
            <text x="245" y="52" textAnchor="middle" fill="#7c3aed" className="text-[10px] font-semibold">
              IPv6 Path
            </text>
            <text x="534" y="52" textAnchor="middle" fill="#7c3aed" className="text-[10px] font-semibold">
              Impaired v6
            </text>
          </g>

          <g opacity={v4Opacity}>
            <line x1="196" y1="98" x2="295" y2="98" stroke="#16a34a" strokeWidth="2.5" />
            <line x1="485" y1="98" x2="584" y2="98" stroke="#16a34a" strokeWidth="2.5" />
            <text x="245" y="91" textAnchor="middle" fill="#16a34a" className="text-[10px] font-semibold">
              IPv4 (20 ms)
            </text>
            <text x="534" y="91" textAnchor="middle" fill="#16a34a" className="text-[10px] font-semibold">
              Healthy v4
            </text>
          </g>

          <g opacity={dnsOpacity}>
            <line
              x1="196"
              y1="132"
              x2="295"
              y2="132"
              stroke="#0284c7"
              strokeWidth="2"
              strokeDasharray="5 3"
            />
            <text x="245" y="147" textAnchor="middle" fill="#0284c7" className="text-[10px] font-semibold">
              UDP/53 DNS
            </text>
          </g>
        </svg>
      </div>
    </div>
  );
};

export const N3CrossoverProbabilityChart: React.FC<{
  cells: N3Cell[];
  chromeBracket: [number, number];
  firefoxBracket: [number, number];
  chromeInterp: number;
  firefoxInterp: number;
  selectedRtt: number;
  selectedBrowser: 'google-chrome' | 'firefox' | 'both';
  onSelectPoint: (browser: 'google-chrome' | 'firefox' | 'both', rtt: number, note?: string) => void;
  metric: ProbabilityMetricKey;
  onMetricChange: (m: ProbabilityMetricKey) => void;
  svgId?: string;
}> = ({
  cells,
  chromeBracket,
  firefoxBracket,
  chromeInterp,
  firefoxInterp,
  selectedRtt,
  selectedBrowser,
  onSelectPoint,
  metric,
  onMetricChange,
  svgId = 'n33-crossover-svg',
}) => {
  const [showCi, setShowCi] = useState(true);
  const [browserFilter, setBrowserFilter] = useState<'ALL' | 'google-chrome' | 'firefox'>('ALL');
  const [hovered, setHovered] = useState<N3Cell | null>(null);

  const coincide = useMemo(() => doMetricsCoincideAcrossCells(cells), [cells]);
  const rtts = useMemo(
    () => Array.from(new Set(cells.map((c) => c.ipv6_rtt_ms))).sort((a, b) => a - b),
    [cells]
  );

  const chromeCells = useMemo(
    () =>
      cells
        .filter((c) => c.browser === 'google-chrome')
        .sort((a, b) => a.ipv6_rtt_ms - b.ipv6_rtt_ms),
    [cells]
  );
  const firefoxCells = useMemo(
    () =>
      cells
        .filter((c) => c.browser === 'firefox')
        .sort((a, b) => a.ipv6_rtt_ms - b.ipv6_rtt_ms),
    [cells]
  );

  const W = 740;
  const H = 310;
  const padL = 58;
  const padR = 24;
  const padT = 24;
  const padB = 46;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const minRtt = rtts[0] ?? 200;
  const maxRtt = rtts[rtts.length - 1] ?? 600;
  const xOf = (rtt: number) =>
    padL + ((rtt - minRtt) / Math.max(1, maxRtt - minRtt)) * plotW;
  const yOf = (p: number) => padT + (1 - p) * plotH;

  const handleBackgroundClick = (e: React.MouseEvent<SVGRectElement>) => {
    const svg = e.currentTarget.ownerSVGElement;
    if (!svg || !rtts.length) return;
    const rect = svg.getBoundingClientRect();
    const relX = ((e.clientX - rect.left) / rect.width) * W;
    const estRtt = minRtt + ((relX - padL) / plotW) * (maxRtt - minRtt);
    let nearest = rtts[0]!;
    let bestDist = Math.abs(estRtt - nearest);
    for (const r of rtts) {
      const d = Math.abs(estRtt - r);
      if (d < bestDist) {
        bestDist = d;
        nearest = r;
      }
    }
    onSelectPoint(
      browserFilter === 'ALL' ? selectedBrowser : browserFilter,
      nearest,
      `Snapped click (${Math.round(estRtt)} ms) to nearest measured RTT (${nearest} ms). Intermediate RTT values are interpolated, not directly measured.`
    );
  };

  const renderSeries = (
    series: N3Cell[],
    color: string,
    browserId: 'google-chrome' | 'firefox',
    label: string
  ) => {
    const pts = series.map((c) => {
      const binding = getCellMetricBinding(c, metric);
      const p = binding.probability ?? 0;
      const ci = binding.ci;
      return {
        c,
        binding,
        x: xOf(c.ipv6_rtt_ms),
        y: yOf(p),
        lo: yOf(ci[0] ?? p),
        hi: yOf(ci[1] ?? p),
      };
    });
    const pathD = pts
      .map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
      .join(' ');
    const bandD =
      pts.length > 0
        ? [
            ...pts.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.hi.toFixed(1)}`),
            ...[...pts].reverse().map((pt) => `L ${pt.x.toFixed(1)} ${pt.lo.toFixed(1)}`),
            'Z',
          ].join(' ')
        : '';

    return (
      <g key={label}>
        {showCi && bandD && <path d={bandD} fill={color} opacity="0.16" />}
        <path d={pathD} fill="none" stroke={color} strokeWidth="2.5" />
        {pts.map((pt) => {
          const isSelected =
            pt.c.ipv6_rtt_ms === selectedRtt &&
            (selectedBrowser === 'both' || selectedBrowser === browserId);
          return (
            <g
              key={`${label}-${pt.c.ipv6_rtt_ms}`}
              role="button"
              tabIndex={0}
              aria-label={`Inspect ${label} at ${pt.c.ipv6_rtt_ms} ms RTT (${pt.binding.numerator}/${pt.binding.denominator})`}
              aria-pressed={isSelected}
              data-testid={`n33-point-${browserId}-${pt.c.ipv6_rtt_ms}`}
              className="cursor-pointer focus:outline-none"
              onClick={(e) => {
                e.stopPropagation();
                onSelectPoint(browserId, pt.c.ipv6_rtt_ms);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectPoint(browserId, pt.c.ipv6_rtt_ms);
                }
              }}
              onMouseEnter={() => setHovered(pt.c)}
              onFocus={() => setHovered(pt.c)}
            >
              {showCi && (
                <line
                  x1={pt.x}
                  x2={pt.x}
                  y1={pt.lo}
                  y2={pt.hi}
                  stroke={color}
                  strokeWidth="1.25"
                  opacity="0.65"
                />
              )}
              {isSelected && (
                <circle
                  cx={pt.x}
                  cy={pt.y}
                  r={9}
                  fill="none"
                  stroke={color}
                  strokeWidth="2.5"
                />
              )}
              <circle
                cx={pt.x}
                cy={pt.y}
                r={isSelected ? 5.8 : hovered === pt.c ? 6 : 4.5}
                fill={color}
                className="stroke-card"
                strokeWidth="1.5"
              />
            </g>
          );
        })}
      </g>
    );
  };

  return (
    <div className="space-y-3" data-testid="n33-crossover-chart">
      <N3MetricControlsAndDisclosure
        metric={metric}
        onMetricChange={onMetricChange}
        coincide={coincide}
        extraControls={
          <>
            <button
              type="button"
              onClick={() => setShowCi((v) => !v)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                showCi
                  ? 'border-primary bg-primary/15 text-foreground'
                  : 'border-border bg-card text-muted-foreground'
              }`}
            >
              95% Wilson CI: {showCi ? 'ON' : 'OFF'}
            </button>
            {(['ALL', 'google-chrome', 'firefox'] as const).map((b) => (
              <button
                key={b}
                type="button"
                onClick={() => setBrowserFilter(b)}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                  browserFilter === b
                    ? 'border-primary bg-primary text-primary-foreground'
                    : 'border-border bg-card text-foreground'
                }`}
              >
                {b === 'ALL' ? 'Both Browsers' : b === 'google-chrome' ? 'Chrome' : 'Firefox'}
              </button>
            ))}
          </>
        }
      />

      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        <svg
          id={svgId}
          viewBox={`0 0 ${W} ${H}`}
          className="h-auto w-full min-w-[560px]"
          role="img"
          aria-label="N3.3 IPv6 RTT crossover probability curve"
        >
          {/* Click-capture background for nearest-measured-RTT snapping */}
          <rect
            x={padL}
            y={padT}
            width={plotW}
            height={plotH}
            fill="transparent"
            onClick={handleBackgroundClick}
          />

          {/* Selected RTT vertical guide */}
          <line
            x1={xOf(selectedRtt)}
            x2={xOf(selectedRtt)}
            y1={padT}
            y2={H - padB}
            className="stroke-primary"
            strokeWidth="1.5"
            strokeDasharray="2 2"
            opacity="0.7"
          />

          {/* Crossover bracket shading */}
          <rect
            x={xOf(chromeBracket[0])}
            y={padT}
            width={Math.max(4, xOf(chromeBracket[1]) - xOf(chromeBracket[0]))}
            height={plotH}
            fill="#3b82f6"
            opacity="0.10"
            pointerEvents="none"
          />
          <rect
            x={xOf(firefoxBracket[0])}
            y={padT}
            width={Math.max(4, xOf(firefoxBracket[1]) - xOf(firefoxBracket[0]))}
            height={plotH}
            fill="#f59e0b"
            opacity="0.10"
            pointerEvents="none"
          />

          <line
            x1={padL}
            x2={W - padR}
            y1={yOf(0.5)}
            y2={yOf(0.5)}
            className="stroke-muted-foreground"
            strokeDasharray="4 4"
            strokeWidth="1"
          />
          <text
            x={padL + 6}
            y={yOf(0.5) - 5}
            className="fill-muted-foreground text-[10px]"
          >
            p = 0.50 crossover threshold
          </text>

          {[0, 0.25, 0.5, 0.75, 1.0].map((v) => (
            <g key={v}>
              <line
                x1={padL}
                x2={W - padR}
                y1={yOf(v)}
                y2={yOf(v)}
                className="stroke-border"
                strokeWidth="0.7"
                opacity="0.6"
              />
              <text
                x={padL - 8}
                y={yOf(v) + 4}
                textAnchor="end"
                className="fill-muted-foreground text-[10px]"
              >
                {v.toFixed(2)}
              </text>
            </g>
          ))}

          {rtts.map((rtt) => (
            <g key={rtt}>
              <line
                x1={xOf(rtt)}
                x2={xOf(rtt)}
                y1={padT}
                y2={H - padB}
                className="stroke-border"
                strokeWidth="0.5"
                opacity="0.4"
              />
              <text
                x={xOf(rtt)}
                y={H - padB + 16}
                textAnchor="middle"
                className={`text-[10px] ${rtt === selectedRtt ? 'fill-primary font-bold' : 'fill-muted-foreground'}`}
              >
                {rtt}
              </text>
            </g>
          ))}

          <text
            x={padL + plotW / 2}
            y={H - 8}
            textAnchor="middle"
            className="fill-foreground text-[11px] font-medium"
          >
            Controlled IPv6 RTT (ms) — click or Tab+Enter any point to inspect
          </text>
          <text
            x={16}
            y={padT + plotH / 2}
            textAnchor="middle"
            transform={`rotate(-90 16 ${padT + plotH / 2})`}
            className="fill-foreground text-[11px] font-medium"
          >
            {metric === 'ipv4_prob' ? 'IPv4 Selection Probability' : 'Qualified Fallback Probability'}
          </text>

          <line
            x1={xOf(chromeInterp)}
            x2={xOf(chromeInterp)}
            y1={padT}
            y2={H - padB}
            stroke="#3b82f6"
            strokeDasharray="3 3"
            strokeWidth="1.2"
          />
          <line
            x1={xOf(firefoxInterp)}
            x2={xOf(firefoxInterp)}
            y1={padT}
            y2={H - padB}
            stroke="#f59e0b"
            strokeDasharray="3 3"
            strokeWidth="1.2"
          />

          {(browserFilter === 'ALL' || browserFilter === 'google-chrome') &&
            renderSeries(chromeCells, '#3b82f6', 'google-chrome', 'Google Chrome')}
          {(browserFilter === 'ALL' || browserFilter === 'firefox') &&
            renderSeries(firefoxCells, '#f59e0b', 'firefox', 'Mozilla Firefox')}

          <g transform={`translate(${W - 220}, ${padT + 8})`}>
            <rect
              x="0"
              y="0"
              width="200"
              height="48"
              rx="6"
              className="fill-card stroke-border"
              opacity="0.95"
            />
            <circle cx="14" cy="16" r="4" fill="#3b82f6" />
            <text x="24" y="20" className="fill-foreground text-[10px]">
              Chrome (interp {chromeInterp.toFixed(2)} ms)
            </text>
            <circle cx="14" cy="34" r="4" fill="#f59e0b" />
            <text x="24" y="38" className="fill-foreground text-[10px]">
              Firefox (interp {firefoxInterp.toFixed(2)} ms)
            </text>
          </g>
        </svg>
      </div>

      {hovered && (
        <div className="rounded-md border border-border bg-muted/60 px-3 py-2 text-xs text-foreground">
          <strong>
            Hover — {hovered.browser} @ {hovered.ipv6_rtt_ms} ms IPv6 RTT:
          </strong>{' '}
          {(() => {
            const b = getCellMetricBinding(hovered, metric);
            return `${b.label} = ${b.numerator}/${b.denominator} (${fmtProb(b.probability)}, Wilson ${fmtCi(b.ci)})`;
          })()}
          , Setup median={hovered.t_setup_total_ms?.median ?? 'N/A'} ms
        </div>
      )}
    </div>
  );
};

export const N3HeatmapMatrix: React.FC<{
  cells: N3Cell[];
  yKey: 'dns_aaaa_delay_ms' | 'ipv6_syn_loss_pct';
  yLabel: string;
  yUnit: string;
  selectedCell: N3Cell | null;
  onSelectCell: (cell: N3Cell) => void;
  metric: ProbabilityMetricKey;
  onMetricChange: (m: ProbabilityMetricKey) => void;
  svgId?: string;
}> = ({
  cells,
  yKey,
  yLabel,
  yUnit,
  selectedCell,
  onSelectCell,
  metric,
  onMetricChange,
  svgId,
}) => {
  const coincide = useMemo(() => doMetricsCoincideAcrossCells(cells), [cells]);
  const rtts = useMemo(
    () => Array.from(new Set(cells.map((c) => c.ipv6_rtt_ms))).sort((a, b) => a - b),
    [cells]
  );
  const yVals = useMemo(
    () => Array.from(new Set(cells.map((c) => c[yKey]))).sort((a, b) => a - b),
    [cells, yKey]
  );

  const cellColor = (p: number | null) => {
    if (p === null) return '#64748b';
    if (p <= 0.05) return '#15803d';
    if (p <= 0.35) return '#0284c7';
    if (p <= 0.7) return '#d97706';
    return '#b91c1c';
  };

  return (
    <div className="space-y-3">
      <N3MetricControlsAndDisclosure
        metric={metric}
        onMetricChange={onMetricChange}
        coincide={coincide}
        extraControls={
          <span className="text-xs text-muted-foreground self-center">
            Click or Tab+Enter any cell to inspect
          </span>
        }
      />

      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        <svg
          id={svgId}
          viewBox="0 0 740 230"
          className="h-auto w-full min-w-[540px]"
          role="img"
          aria-label={`2D ${yLabel} vs IPv6 RTT heatmap`}
        >
          {(['google-chrome', 'firefox'] as const).map((br, bIdx) => {
            const ox = bIdx === 0 ? 75 : 425;
            const cellW = 120;
            const cellH = 44;
            return (
              <g key={br}>
                <text
                  x={ox + (rtts.length * cellW) / 2}
                  y="22"
                  textAnchor="middle"
                  className="fill-foreground text-xs font-semibold"
                >
                  {br === 'google-chrome' ? 'Google Chrome 157' : 'Mozilla Firefox 162'}
                </text>
                {rtts.map((rtt, xi) => (
                  <text
                    key={rtt}
                    x={ox + xi * cellW + cellW / 2}
                    y="40"
                    textAnchor="middle"
                    className="fill-muted-foreground text-[10px]"
                  >
                    {rtt} ms RTT
                  </text>
                ))}
                {yVals.map((yv, yi) => (
                  <g key={yv}>
                    {bIdx === 0 && (
                      <text
                        x={ox - 10}
                        y={52 + yi * cellH + cellH / 2 + 4}
                        textAnchor="end"
                        className="fill-muted-foreground text-[10px]"
                      >
                        {yv} {yUnit}
                      </text>
                    )}
                    {rtts.map((rtt, xi) => {
                      const c = cells.find(
                        (item) =>
                          item.browser === br && item.ipv6_rtt_ms === rtt && item[yKey] === yv
                      );
                      const binding = c ? getCellMetricBinding(c, metric) : null;
                      const p = binding ? binding.probability : null;
                      const isSel = selectedCell === c;
                      return (
                        <g
                          key={`${br}-${rtt}-${yv}`}
                          role="button"
                          tabIndex={c ? 0 : -1}
                          aria-pressed={isSel}
                          aria-label={
                            c && binding
                              ? `${br} RTT ${rtt} ms ${yLabel} ${yv} ${yUnit}: ${binding.label} ${fmtProb(p)} (${binding.numerator}/${binding.denominator})`
                              : 'Unavailable cell'
                          }
                          data-testid={`heatmap-cell-${br}-${rtt}-${yv}`}
                          className="cursor-pointer focus:outline-none"
                          onClick={() => c && onSelectCell(c)}
                          onKeyDown={(e) => {
                            if (c && (e.key === 'Enter' || e.key === ' ')) {
                              e.preventDefault();
                              onSelectCell(c);
                            }
                          }}
                        >
                          <rect
                            x={ox + xi * cellW + 2}
                            y={52 + yi * cellH + 2}
                            width={cellW - 4}
                            height={cellH - 4}
                            rx="6"
                            fill={cellColor(p)}
                            stroke={isSel ? '#ffffff' : 'transparent'}
                            strokeWidth={isSel ? '3' : '0'}
                          />
                          {isSel && (
                            <rect
                              x={ox + xi * cellW}
                              y={50 + yi * cellH}
                              width={cellW}
                              height={cellH}
                              rx="7"
                              fill="none"
                              className="stroke-primary"
                              strokeWidth="2"
                            />
                          )}
                          <text
                            x={ox + xi * cellW + cellW / 2}
                            y={52 + yi * cellH + 22}
                            textAnchor="middle"
                            fill="#ffffff"
                            className="text-xs font-bold"
                          >
                            {fmtProb(p)}
                          </text>
                          <text
                            x={ox + xi * cellW + cellW / 2}
                            y={52 + yi * cellH + 35}
                            textAnchor="middle"
                            fill="#f8fafc"
                            className="text-[9px]"
                          >
                            {binding ? `${binding.numerator}/${binding.denominator}` : 'N/A'}
                          </text>
                        </g>
                      );
                    })}
                  </g>
                ))}
              </g>
            );
          })}
          <text
            x="370"
            y="214"
            textAnchor="middle"
            className="fill-muted-foreground text-[10px]"
          >
            Y-axis: {yLabel} ({yUnit}) • Color: 0.00 (Green) → 0.15–0.35 (Blue) → 0.55 (Amber) → 1.00 (Red)
          </text>
        </svg>
      </div>
    </div>
  );
};

export const N3TimingDistributionWorkspace: React.FC<{
  cells: N3Cell[];
  selectedCell?: N3Cell | null;
  defaultMetric?: TimingMetricKey;
  availableMetrics: TimingMetricKey[];
}> = ({ cells, selectedCell = null, defaultMetric = 't_setup_total_ms', availableMetrics }) => {
  const [metric, setMetric] = useState<TimingMetricKey>(defaultMetric);
  const [viewType, setViewType] = useState<'ecdf' | 'boxplot' | 'histogram'>('ecdf');
  const [scale, setScale] = useState<'linear' | 'log'>('linear');
  const [scope, setScope] = useState<'all' | 'selected'>('all');

  const activeCells = useMemo(() => {
    if (scope === 'selected' && selectedCell) {
      return [selectedCell];
    }
    return cells;
  }, [cells, selectedCell, scope]);

  const chromeValues = useMemo(
    () =>
      activeCells
        .filter((c) => c.browser === 'google-chrome')
        .flatMap((c) => c.trial_series?.[metric] ?? [])
        .filter((v) => Number.isFinite(v))
        .sort((a, b) => a - b),
    [activeCells, metric]
  );
  const firefoxValues = useMemo(
    () =>
      activeCells
        .filter((c) => c.browser === 'firefox')
        .flatMap((c) => c.trial_series?.[metric] ?? [])
        .filter((v) => Number.isFinite(v))
        .sort((a, b) => a - b),
    [activeCells, metric]
  );

  const allVals = [...chromeValues, ...firefoxValues];
  const minVal = allVals.length ? Math.min(...allVals) : 0;
  const maxVal = allVals.length ? Math.max(...allVals) : 100;
  const canLog = minVal > 0 && scale === 'log';

  const W = 740;
  const H = 260;
  const padL = 56;
  const padR = 24;
  const padT = 22;
  const padB = 42;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const mapX = (v: number) => {
    if (canLog) {
      const lMin = Math.log10(Math.max(0.1, minVal));
      const lMax = Math.log10(Math.max(minVal + 0.1, maxVal));
      return padL + ((Math.log10(Math.max(0.1, v)) - lMin) / Math.max(1e-6, lMax - lMin)) * plotW;
    }
    return padL + ((v - minVal) / Math.max(1e-6, maxVal - minVal)) * plotW;
  };

  const ecdfPath = (vals: number[]) => {
    if (!vals.length) return '';
    return vals
      .map((v, i) => {
        const x = mapX(v);
        const y = padT + (1 - (i + 1) / vals.length) * plotH;
        return `${i === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`;
      })
      .join(' ');
  };

  const quantile = (vals: number[], q: number): number => {
    if (!vals.length) return 0;
    const idx = Math.min(vals.length - 1, Math.max(0, Math.floor(q * (vals.length - 1))));
    return vals[idx] ?? 0;
  };

  return (
    <div className="space-y-3" data-testid="n3-timing-workspace">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs font-medium text-muted-foreground" htmlFor="timing-metric-sel">
            Metric:
          </label>
          <select
            id="timing-metric-sel"
            value={metric}
            onChange={(e) => setMetric(e.target.value as TimingMetricKey)}
            className="rounded-md border border-border bg-card px-2.5 py-1 text-xs text-foreground"
          >
            {availableMetrics.map((m) => (
              <option key={m} value={m}>
                {TIMING_LABELS[m]}
              </option>
            ))}
          </select>
          {selectedCell && (
            <button
              type="button"
              onClick={() => setScope((s) => (s === 'all' ? 'selected' : 'all'))}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                scope === 'selected'
                  ? 'border-primary bg-primary text-primary-foreground'
                  : 'border-border bg-card text-foreground'
              }`}
              data-testid="timing-scope-toggle"
            >
              Scope: {scope === 'selected' ? `Selected Cell (${selectedCell.ipv6_rtt_ms}ms)` : 'All Mode Cells'}
            </button>
          )}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(['ecdf', 'boxplot', 'histogram'] as const).map((vt) => (
            <button
              key={vt}
              type="button"
              onClick={() => setViewType(vt)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium uppercase ${
                viewType === vt
                  ? 'border-primary bg-primary text-primary-foreground'
                  : 'border-border bg-card text-foreground'
              }`}
            >
              {vt}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setScale((s) => (s === 'linear' ? 'log' : 'linear'))}
            className="rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground"
          >
            Scale: {canLog ? 'Log10' : 'Linear'}
          </button>
        </div>
      </div>

      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        {allVals.length === 0 ? (
          <div className="py-8 text-center text-xs text-muted-foreground">
            UNAVAILABLE — No valid {TIMING_LABELS[metric]} observations in the selected slice.
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="h-auto w-full min-w-[540px]"
            role="img"
            aria-label={`${TIMING_LABELS[metric]} ${viewType}`}
          >
            {viewType === 'ecdf' && (
              <g>
                {[0, 0.25, 0.5, 0.75, 1].map((p) => {
                  const y = padT + (1 - p) * plotH;
                  return (
                    <g key={p}>
                      <line
                        x1={padL}
                        x2={W - padR}
                        y1={y}
                        y2={y}
                        className="stroke-border"
                        strokeWidth="0.6"
                      />
                      <text
                        x={padL - 8}
                        y={y + 4}
                        textAnchor="end"
                        className="fill-muted-foreground text-[10px]"
                      >
                        {p.toFixed(2)}
                      </text>
                    </g>
                  );
                })}
                {chromeValues.length > 0 && (
                  <path d={ecdfPath(chromeValues)} fill="none" stroke="#3b82f6" strokeWidth="2.2" />
                )}
                {firefoxValues.length > 0 && (
                  <path d={ecdfPath(firefoxValues)} fill="none" stroke="#f59e0b" strokeWidth="2.2" />
                )}
              </g>
            )}

            {viewType === 'boxplot' &&
              [
                { label: 'Chrome', vals: chromeValues, color: '#3b82f6', cy: padT + plotH * 0.35 },
                { label: 'Firefox', vals: firefoxValues, color: '#f59e0b', cy: padT + plotH * 0.72 },
              ].map((row) => {
                if (!row.vals.length) return null;
                const q10 = quantile(row.vals, 0.1);
                const q25 = quantile(row.vals, 0.25);
                const q50 = quantile(row.vals, 0.5);
                const q75 = quantile(row.vals, 0.75);
                const q90 = quantile(row.vals, 0.9);
                return (
                  <g key={row.label}>
                    <text
                      x={padL - 8}
                      y={row.cy + 4}
                      textAnchor="end"
                      className="fill-foreground text-[11px] font-medium"
                    >
                      {row.label}
                    </text>
                    <line
                      x1={mapX(q10)}
                      x2={mapX(q90)}
                      y1={row.cy}
                      y2={row.cy}
                      stroke={row.color}
                      strokeWidth="2"
                    />
                    <rect
                      x={mapX(q25)}
                      y={row.cy - 16}
                      width={Math.max(4, mapX(q75) - mapX(q25))}
                      height="32"
                      rx="4"
                      fill={row.color}
                      opacity="0.3"
                      stroke={row.color}
                      strokeWidth="2"
                    />
                    <line
                      x1={mapX(q50)}
                      x2={mapX(q50)}
                      y1={row.cy - 18}
                      y2={row.cy + 18}
                      stroke={row.color}
                      strokeWidth="3"
                    />
                    <text
                      x={mapX(q50)}
                      y={row.cy - 23}
                      textAnchor="middle"
                      className="fill-foreground text-[10px]"
                    >
                      med {q50.toFixed(1)} ms (n={row.vals.length})
                    </text>
                  </g>
                );
              })}

            {viewType === 'histogram' &&
              (() => {
                const bins = 12;
                const span = Math.max(1e-6, maxVal - minVal);
                const bw = plotW / bins;
                const cCounts = new Array(bins).fill(0);
                const fCounts = new Array(bins).fill(0);
                for (const v of chromeValues) {
                  cCounts[Math.min(bins - 1, Math.floor(((v - minVal) / span) * bins))]++;
                }
                for (const v of firefoxValues) {
                  fCounts[Math.min(bins - 1, Math.floor(((v - minVal) / span) * bins))]++;
                }
                const maxC = Math.max(1, ...cCounts, ...fCounts);
                return cCounts.map((cc, i) => {
                  const fc = fCounts[i];
                  const x = padL + i * bw;
                  const ch = (cc / maxC) * plotH;
                  const fh = (fc / maxC) * plotH;
                  return (
                    <g key={i}>
                      <rect
                        x={x + 2}
                        y={padT + plotH - ch}
                        width={bw * 0.44}
                        height={ch}
                        fill="#3b82f6"
                        opacity="0.75"
                      />
                      <rect
                        x={x + bw * 0.48}
                        y={padT + plotH - fh}
                        width={bw * 0.44}
                        height={fh}
                        fill="#f59e0b"
                        opacity="0.75"
                      />
                    </g>
                  );
                });
              })()}

            {[minVal, (minVal + maxVal) / 2, maxVal].map((tv, idx) => (
              <text
                key={idx}
                x={mapX(tv)}
                y={H - padB + 16}
                textAnchor="middle"
                className="fill-muted-foreground text-[10px]"
              >
                {tv.toFixed(1)} ms
              </text>
            ))}
            <text
              x={padL + plotW / 2}
              y={H - 6}
              textAnchor="middle"
              className="fill-foreground text-[11px] font-medium"
            >
              {TIMING_LABELS[metric]} — Chrome (n={chromeValues.length}) vs Firefox (n={firefoxValues.length})
            </text>
          </svg>
        )}
      </div>
    </div>
  );
};

export const N3DnsContrastForestPlot: React.FC<{ contrasts: N3DnsContrast[] }> = ({
  contrasts,
}) => {
  const [showBootstrap, setShowBootstrap] = useState(true);
  const W = 740;
  const H = 40 + contrasts.length * 28;
  const padL = 225;
  const padR = 30;
  const plotW = W - padL - padR;
  const xOf = (d: number) => padL + ((d + 0.5) / 1.7) * plotW;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-muted-foreground">
          Forest plot: Newcombe 95% score CI (solid) vs Paired-block bootstrap 95% CI (dashed).
        </span>
        <button
          type="button"
          onClick={() => setShowBootstrap((v) => !v)}
          className="rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-foreground"
        >
          Bootstrap CI: {showBootstrap ? 'Shown' : 'Hidden'}
        </button>
      </div>
      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full min-w-[540px]">
          <line
            x1={xOf(0)}
            x2={xOf(0)}
            y1="12"
            y2={H - 22}
            className="stroke-muted-foreground"
            strokeDasharray="3 3"
          />
          {contrasts.map((ct, idx) => {
            const y = 26 + idx * 28;
            const color = ct.browser === 'google-chrome' ? '#3b82f6' : '#f59e0b';
            return (
              <g key={`${ct.browser}-${ct.ipv6_rtt_ms}-${ct.dns_aaaa_delay_ms}`}>
                <text x={padL - 10} y={y + 4} textAnchor="end" className="fill-foreground text-[10px]">
                  {ct.browser === 'google-chrome' ? 'Chrome' : 'Firefox'} {ct.ipv6_rtt_ms}ms (+
                  {ct.dns_aaaa_delay_ms}ms)
                </text>
                <line
                  x1={xOf(ct.supplementary_newcombe_95ci[0])}
                  x2={xOf(ct.supplementary_newcombe_95ci[1])}
                  y1={y}
                  y2={y}
                  stroke={color}
                  strokeWidth="2.2"
                />
                {showBootstrap && (
                  <line
                    x1={xOf(ct.paired_block_bootstrap_95ci[0])}
                    x2={xOf(ct.paired_block_bootstrap_95ci[1])}
                    y1={y + 5}
                    y2={y + 5}
                    stroke="#10b981"
                    strokeDasharray="3 2"
                    strokeWidth="2"
                  />
                )}
                <circle cx={xOf(ct.diff_prob)} cy={y} r="4" fill={color} />
                <text x={xOf(1.12)} y={y + 4} className="fill-muted-foreground text-[10px]">
                  {ct.diff_prob.toFixed(2)} {ct.bootstrap_degenerate ? '(boot deg.)' : ''}
                </text>
              </g>
            );
          })}
          {[-0.25, 0, 0.5, 1.0].map((v) => (
            <text
              key={v}
              x={xOf(v)}
              y={H - 4}
              textAnchor="middle"
              className="fill-muted-foreground text-[10px]"
            >
              {v.toFixed(2)}
            </text>
          ))}
        </svg>
      </div>
    </div>
  );
};

export const N3PacketTimelineView: React.FC<{
  cells: N3Cell[];
  selectedCell: N3Cell | null;
}> = ({ cells, selectedCell }) => {
  const activeCell = selectedCell ?? cells.find((c) => (c.representative_timelines?.length ?? 0) > 0) ?? cells[0];
  const timelines: N3RepresentativeTimeline[] = activeCell?.representative_timelines ?? [];
  const [tlIndex, setTlIndex] = useState(0);
  const tl = timelines[Math.min(tlIndex, Math.max(0, timelines.length - 1))];

  if (!activeCell || !tl) {
    return (
      <div className="rounded-lg border border-border bg-card p-4 text-xs text-muted-foreground">
        Representative packet/connection timeline is UNAVAILABLE for this cell.
      </div>
    );
  }

  const maxT = Math.max(10, ...tl.events.map((e) => e.t_ms));
  const W = 760;
  const rowH = 34;
  const H = 36 + tl.events.length * rowH;
  const padL = 175;
  const padR = 24;
  const plotW = W - padL - padR;
  const xOf = (t: number) => padL + (t / maxT) * plotW;

  return (
    <div className="space-y-3" data-testid="n3-packet-timeline">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-xs text-foreground">
          <strong>
            {activeCell.browser} • {activeCell.ipv6_rtt_ms} ms RTT • {activeCell.dns_aaaa_delay_ms} ms AAAA •{' '}
            {activeCell.ipv6_syn_loss_pct}% SYN loss
          </strong>{' '}
          — {tl.classification} (Winner: {tl.winning_family}, Setup: {tl.t_setup_total_ms ?? 'N/A'} ms)
        </div>
        {timelines.length > 1 && (
          <div className="flex gap-1.5">
            {timelines.map((item, idx) => (
              <button
                key={item.selection_basis}
                type="button"
                onClick={() => setTlIndex(idx)}
                className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
                  idx === tlIndex
                    ? 'border-primary bg-primary text-primary-foreground'
                    : 'border-border bg-card text-foreground'
                }`}
              >
                {item.classification}
              </button>
            ))}
          </div>
        )}
      </div>
      <div className="overflow-x-auto rounded-lg border border-border bg-card p-3">
        <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full min-w-[560px]" data-testid="n3-packet-timeline-svg">
          {tl.events.map((ev, i) => {
            const y = 26 + i * rowH;
            const color = ev.family === 'IPv6' ? '#7c3aed' : '#16a34a';
            const x = xOf(ev.t_ms);
            const nearRight = x > W - padR - 230;
            const labelX = nearRight ? Math.max(padL + 4, x - 10) : x + 10;
            const anchor = nearRight ? 'end' : 'start';
            return (
              <g key={`${ev.event_type}-${i}`}>
                <line
                  x1={padL}
                  x2={W - padR}
                  y1={y}
                  y2={y}
                  className="stroke-border"
                  strokeWidth="0.7"
                  opacity="0.65"
                />
                <text x={padL - 10} y={y + 3.5} textAnchor="end" className="fill-foreground text-[10px] font-mono">
                  {ev.event_type}
                </text>
                <circle cx={x} cy={y} r="4.5" fill={color} className="stroke-card" strokeWidth="1.2" />
                <text
                  x={labelX}
                  y={y - 8}
                  textAnchor={anchor}
                  paintOrder="stroke"
                  stroke="var(--card)"
                  strokeWidth="4"
                  strokeLinejoin="round"
                  className="fill-foreground text-[10px]"
                  data-testid={`n3-timeline-label-${i}`}
                >
                  {ev.t_ms.toFixed(2)} ms — {ev.detail}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
