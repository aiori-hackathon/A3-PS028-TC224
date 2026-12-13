import React, { useMemo, useState } from 'react';
import type {
  RacogRetrospectiveTrial,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import { evaluateSignedDecomposition } from '@/lib/research/racog-research-adapter';
import { RacogConnectionTimeline } from './racog-connection-timeline';
import { AlertTriangle, Calculator, CheckCircle2, Database, Layers } from 'lucide-react';

interface RacogDecompositionPanelProps {
  trials: RacogValidationTrial[];
  trialsLoading: boolean;
  selectedTrialId: string;
  onSelectTrialId: (id: string) => void;
  retrospectiveTrials: RacogRetrospectiveTrial[];
  retroLoading: boolean;
}

const COMPONENT_CARDS = [
  {
    key: 'delta_i',
    symbol: 'ΔI',
    formula: 'S0 − L0',
    title: 'Initial Launch Deviation',
    desc: 'Wire-referenced offset between earliest eligible target SYN (S0) and reference readiness launch (L0). Encompasses resolver delivery, client DNS processing, timer wake-up, and socket dispatch.',
  },
  {
    key: 'delta_f',
    symbol: 'ΔF',
    formula: '(Sw − S0) − (Lp − L0)',
    title: 'Connection Progression Deviation',
    desc: 'Difference between observed progression to winning SYN (Sw − S0) and reference progression (Lp − L0). Labelled fallback-specific only when fallback_interpretation_eligible holds (valid opposing-family chronology).',
  },
  {
    key: 'delta_s',
    symbol: 'ΔS',
    formula: 'Hw − Hp',
    title: 'Selected-Path Reference Difference',
    desc: 'Difference in declared calibrated handshake duration between observed winning family w and reference winning family p; identically 0 when w = p.',
  },
  {
    key: 'delta_t',
    symbol: 'ΔT',
    formula: '(Cw − Sw) − Hw',
    title: 'Transport Residual',
    desc: 'Signed deviation of the observed winning 3-way handshake duration (Cw − Sw) from its calibrated family handshake reference Hw.',
  },
] as const;

export const RacogDecompositionPanel: React.FC<RacogDecompositionPanelProps> = ({
  trials,
  trialsLoading,
  selectedTrialId,
  onSelectTrialId,
  retrospectiveTrials,
  retroLoading,
}) => {
  const [mode, setMode] = useState<'MEASURED_EVIDENCE' | 'ILLUSTRATIVE_CALCULATOR'>('MEASURED_EVIDENCE');
  const [expFilter, setExpFilter] = useState<string>('E2');

  // Illustrative Calculator values (never mixed with empirical data)
  const [calcDi, setCalcDi] = useState<number>(2.5);
  const [calcDf, setCalcDf] = useState<number>(-100.0);
  const [calcDs, setCalcDs] = useState<number>(0.0);
  const [calcDt, setCalcDt] = useState<number>(1.2);

  // Timeline state
  const [timelineSourceMode, setTimelineSourceMode] = useState<'CONFIRMATORY' | 'RETROSPECTIVE'>('RETROSPECTIVE');
  const [selectedRetroId, setSelectedRetroId] = useState<string>('');

  const filteredTrials = useMemo(
    () => (expFilter === 'ALL' ? trials : trials.filter((t) => t.experiment_id === expFilter)),
    [trials, expFilter],
  );

  const selectedTrial = useMemo(
    () =>
      trials.find((t) => t.public_trial_id === selectedTrialId) ??
      filteredTrials[0] ??
      trials[0] ??
      null,
    [trials, filteredTrials, selectedTrialId],
  );

  const activeRetroTrial = useMemo(
    () =>
      retrospectiveTrials.find((t) => t.public_retro_id === selectedRetroId) ??
      retrospectiveTrials.find((t) => t.racog_p_eligibility === 'ELIGIBLE') ??
      retrospectiveTrials[0] ??
      null,
    [retrospectiveTrials, selectedRetroId],
  );

  const decomp = useMemo(() => {
    if (mode === 'ILLUSTRATIVE_CALCULATOR') {
      return evaluateSignedDecomposition(
        { delta_i_ms: calcDi, delta_f_ms: calcDf, delta_s_ms: calcDs, delta_t_ms: calcDt },
        'ILLUSTRATIVE_CALCULATOR',
      );
    }
    if (!selectedTrial) {
      return evaluateSignedDecomposition(
        { delta_i_ms: null, delta_f_ms: null, delta_s_ms: null, delta_t_ms: null, gp_ms: null },
        'MEASURED_EVIDENCE',
      );
    }
    return evaluateSignedDecomposition(
      {
        delta_i_ms: selectedTrial.delta_i_ms,
        delta_f_ms: selectedTrial.delta_f_ms,
        delta_s_ms: selectedTrial.delta_s_ms,
        delta_t_ms: selectedTrial.delta_t_ms,
        gp_ms: selectedTrial.gp_ms,
      },
      'MEASURED_EVIDENCE',
    );
  }, [mode, selectedTrial, calcDi, calcDf, calcDs, calcDt]);

  // Waterfall SVG scales
  const w = 720;
  const h = 270;
  const margin = { top: 28, right: 28, bottom: 52, left: 64 };
  const iw = w - margin.left - margin.right;
  const ih = h - margin.top - margin.bottom;

  const allYValues = [0];
  if (decomp.available && decomp.gp !== null) {
    allYValues.push(decomp.gp);
    for (const s of decomp.steps) {
      if (s.cumStart !== null) allYValues.push(s.cumStart);
      if (s.cumEnd !== null) allYValues.push(s.cumEnd);
    }
  }
  const rawMin = Math.min(...allYValues, -5);
  const rawMax = Math.max(...allYValues, 5);
  const pad = Math.max(2, (rawMax - rawMin) * 0.15);
  const yMin = rawMin - pad;
  const yMax = rawMax + pad;
  const yOf = (v: number) => margin.top + ih - ((v - yMin) / (yMax - yMin)) * ih;
  const zeroY = yOf(0);

  const columns = [...decomp.steps.map((s) => ({ ...s, isTotal: false })), {
    key: 'gp_total' as const,
    symbol: 'GP',
    label: 'Total RACOG-P',
    value: decomp.gp,
    cumStart: 0,
    cumEnd: decomp.gp,
    isTotal: true,
  }];
  const colStep = iw / columns.length;

  return (
    <div className="space-y-6" data-testid="racog-decomposition-panel">
      {/* Header & Equation + 4 Component Cards */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-3">
          <div className="space-y-1">
            <div className="text-xs font-mono text-[#097009] dark:text-[#86EFAC] font-semibold">
              THEOREM 2 · EXACT ALGEBRAIC DECOMPOSITION IDENTITY
            </div>
            <h2 className="text-lg font-bold text-foreground font-mono overflow-x-auto">
              GP = ΔI + ΔF + ΔS + ΔT
            </h2>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC] max-w-3xl">
              Every signed component can be positive or negative and is never clamped to zero or expressed as a pie/percentage share. This algebraic identity is purely mathematical, not a causal attribution theorem.
            </p>
          </div>

          <div className="inline-flex rounded-lg border border-border overflow-hidden text-xs" role="group" aria-label="Decomposition mode switcher">
            <button
              type="button"
              data-testid="decomp-mode-measured"
              onClick={() => setMode('MEASURED_EVIDENCE')}
              className={`px-3 py-1.5 font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                mode === 'MEASURED_EVIDENCE' ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-background text-foreground'
              }`}
            >
              <Database className="size-3.5" />
              Measured Evidence Mode
            </button>
            <button
              type="button"
              data-testid="decomp-mode-illustrative"
              onClick={() => setMode('ILLUSTRATIVE_CALCULATOR')}
              className={`px-3 py-1.5 font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                mode === 'ILLUSTRATIVE_CALCULATOR' ? 'bg-amber-700 text-white' : 'bg-background text-foreground'
              }`}
            >
              <Calculator className="size-3.5" />
              Illustrative Calculator Mode
            </button>
          </div>
        </div>

        {/* 4 Explanatory Cards */}
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {COMPONENT_CARDS.map((card) => {
            const step = decomp.steps.find((s) => s.key === card.key);
            return (
              <div key={card.key} className="rounded-lg border border-border bg-background/80 p-3 space-y-1.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-sm text-[#097009] dark:text-[#86EFAC]">{card.symbol}</span>
                  <code className="text-[11px] bg-muted px-1.5 py-0.5 rounded">{card.formula}</code>
                </div>
                <div className="font-semibold text-foreground">{card.title}</div>
                <div className="font-mono text-sm font-bold text-foreground">
                  {step?.value !== null && step?.value !== undefined
                    ? `${step.value >= 0 ? '+' : ''}${step.value.toFixed(4)} ms`
                    : 'null (Unavailable)'}
                </div>
                <p className="text-[11px] text-black/75 dark:text-[#B5C9BC] leading-relaxed">{card.desc}</p>
              </div>
            );
          })}
        </div>

        {/* Mode-specific Controls */}
        {mode === 'MEASURED_EVIDENCE' ? (
          <div className="rounded-lg border border-border bg-background/70 p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-[#097009] dark:text-[#86EFAC] inline-flex items-center gap-1">
                <Layers className="size-3.5" />
                Genuine Confirmatory Trial:
              </span>
              <select
                aria-label="Filter experiment for decomposition"
                data-testid="decomp-exp-select"
                value={expFilter}
                onChange={(e) => {
                  const nextExp = e.target.value;
                  setExpFilter(nextExp);
                  const first = trials.find((t) => nextExp === 'ALL' || t.experiment_id === nextExp);
                  if (first) onSelectTrialId(first.public_trial_id);
                }}
                className="px-2 py-1 rounded border border-border bg-background font-mono"
              >
                <option value="ALL">All Experiments (960)</option>
                {(['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8'] as const).map((ex) => (
                  <option key={ex} value={ex}>{ex}</option>
                ))}
              </select>

              <select
                aria-label="Select confirmatory trial for decomposition"
                data-testid="decomp-trial-select"
                disabled={trialsLoading || filteredTrials.length === 0}
                value={selectedTrial?.public_trial_id ?? ''}
                onChange={(e) => onSelectTrialId(e.target.value)}
                className="px-2 py-1 rounded border border-border bg-background font-mono max-w-[330px]"
              >
                {filteredTrials.map((t) => (
                  <option key={t.public_trial_id} value={t.public_trial_id}>
                    {t.public_trial_id} ({t.gp_ms !== null ? `GP=${t.gp_ms.toFixed(2)} ms` : t.racog_p_eligibility})
                  </option>
                ))}
              </select>
            </div>

            {selectedTrial && (
              <div className="font-mono text-[11px] text-foreground/80">
                Variant: <strong>{selectedTrial.variant_id}</strong> · Condition: <strong>{selectedTrial.condition_label}</strong> · Eligibility: <strong>{selectedTrial.racog_p_eligibility}</strong>
              </div>
            )}
          </div>
        ) : (
          <div
            data-testid="illustrative-calculator-banner"
            className="rounded-lg border border-amber-500/50 bg-amber-500/10 p-4 space-y-3 text-xs"
          >
            <div className="flex items-center gap-2 font-semibold text-amber-950 dark:text-[#FCD34D]">
              <AlertTriangle className="size-4 text-amber-700 dark:text-[#FCD34D] shrink-0" />
              ILLUSTRATIVE CALCULATOR MODE — Hypothetical values only, NOT empirical observations or simulated live measurements.
            </div>
            <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {[
                { label: 'ΔI (Initial launch)', val: calcDi, set: setCalcDi, min: -150, max: 150, step: 0.5, id: 'calc-di' },
                { label: 'ΔF (Progression)', val: calcDf, set: setCalcDf, min: -250, max: 250, step: 1, id: 'calc-df' },
                { label: 'ΔS (Selected path)', val: calcDs, set: setCalcDs, min: -100, max: 100, step: 0.5, id: 'calc-ds' },
                { label: 'ΔT (Transport)', val: calcDt, set: setCalcDt, min: -50, max: 50, step: 0.2, id: 'calc-dt' },
              ].map((ctrl) => (
                <label key={ctrl.id} className="block space-y-1 bg-background/80 p-2.5 rounded border border-border">
                  <div className="flex justify-between font-mono font-semibold">
                    <span>{ctrl.label}</span>
                    <span>{ctrl.val >= 0 ? '+' : ''}{ctrl.val.toFixed(1)} ms</span>
                  </div>
                  <input
                    type="range"
                    data-testid={ctrl.id}
                    min={ctrl.min}
                    max={ctrl.max}
                    step={ctrl.step}
                    value={ctrl.val}
                    onChange={(e) => ctrl.set(Number(e.target.value))}
                    className="w-full accent-[#097009]"
                  />
                </label>
              ))}
            </div>
          </div>
        )}

        {/* Signed Waterfall Chart or Explicit Unavailable State */}
        {trialsLoading && mode === 'MEASURED_EVIDENCE' && trials.length === 0 ? (
          <div className="rounded-lg border border-border bg-background/70 p-8 text-center text-xs text-muted-foreground">
            Loading 960 verified confirmatory trials…
          </div>
        ) : !decomp.available ? (
          <div
            data-testid="decomp-unavailable-state"
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs text-amber-950 dark:text-[#FCD34D] space-y-1"
          >
            <div className="font-semibold">
              Signed Decomposition Unavailable for Trial {selectedTrial?.public_trial_id}
            </div>
            <p>
              Missing/null component values are strictly preserved as <code>null</code> (never coerced to <code>0.0</code>). Reason: <code>{selectedTrial?.racog_p_eligibility}</code> ({selectedTrial?.rvc_status}).
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono bg-background/80 rounded-lg border border-border px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold text-[#097009] dark:text-[#86EFAC]" data-testid="decomp-identity-badge">
                <CheckCircle2 className="size-4" />
                Identity Verified: ΔI + ΔF + ΔS + ΔT = {decomp.componentSum?.toFixed(4)} ms · GP = {decomp.gp?.toFixed(4)} ms (|residual| = {Math.abs(decomp.residual ?? 0).toExponential(2)} ms)
              </span>
              <span className="text-muted-foreground">
                {decomp.isEmpirical ? 'Source: Authenticated Empirical Trial' : 'Source: Illustrative Calculator (Non-Empirical)'}
              </span>
            </div>

            <div className="overflow-x-auto rounded-lg border border-border bg-background/80 p-2">
              <svg viewBox={`0 0 ${w} ${h}`} className="w-full min-w-[540px] h-auto" role="img" aria-label="Signed RACOG decomposition waterfall chart">
                {/* Zero baseline */}
                <line x1={margin.left} y1={zeroY} x2={w - margin.right} y2={zeroY} className="stroke-foreground/80" strokeWidth={1.4} />
                <text x={margin.left - 8} y={zeroY + 3.5} textAnchor="end" className="fill-slate-900 dark:fill-[#EDF5EF] text-[10px] font-mono font-bold">
                  0 ms
                </text>
                <line x1={margin.left} y1={margin.top} x2={margin.left} y2={h - margin.bottom} className="stroke-foreground/60" strokeWidth={1.1} />

                {/* Min/Max reference gridlines */}
                {[yMin + pad * 0.5, yMax - pad * 0.5].map((tick, idx) => (
                  <g key={idx}>
                    <line x1={margin.left} y1={yOf(tick)} x2={w - margin.right} y2={yOf(tick)} className="stroke-border" strokeDasharray="3 3" strokeWidth={0.8} />
                    <text x={margin.left - 8} y={yOf(tick) + 3.5} textAnchor="end" className="fill-slate-500 dark:fill-[#B5C9BC] text-[10px] font-mono">
                      {tick.toFixed(1)}
                    </text>
                  </g>
                ))}

                {columns.map((col, idx) => {
                  const cx = margin.left + colStep * idx + colStep / 2;
                  const bw = 54;
                  const startV = col.cumStart ?? 0;
                  const endV = col.cumEnd ?? 0;
                  const yTop = Math.min(yOf(startV), yOf(endV));
                  const barH = Math.max(3, Math.abs(yOf(endV) - yOf(startV)));
                  const val = col.value ?? 0;
                  const fill = col.isTotal
                    ? '#13381e'
                    : val >= 0
                    ? '#d97706'
                    : '#097009';

                  const nextCol = columns[idx + 1];
                  return (
                    <g key={col.key}>
                      {!col.isTotal && nextCol && !nextCol.isTotal && (
                        <line
                          x1={cx + bw / 2}
                          y1={yOf(endV)}
                          x2={margin.left + colStep * (idx + 1) + colStep / 2 - bw / 2}
                          y2={yOf(endV)}
                          className="stroke-muted-foreground"
                          strokeDasharray="3 2"
                          strokeWidth={1}
                        />
                      )}
                      <rect x={cx - bw / 2} y={yTop} width={bw} height={barH} rx={3} fill={fill} fillOpacity={0.9} />
                      <text
                        x={cx}
                        y={endV >= startV ? yTop - 6 : yTop + barH + 12}
                        textAnchor="middle"
                        className="fill-slate-900 dark:fill-[#EDF5EF] text-[10px] font-mono font-bold"
                      >
                        {val >= 0 ? '+' : ''}{val.toFixed(2)}
                      </text>
                      <text x={cx} y={h - margin.bottom + 18} textAnchor="middle" className="fill-slate-900 dark:fill-[#EDF5EF] text-[11px] font-mono font-bold">
                        {col.symbol}
                      </text>
                      <text x={cx} y={h - margin.bottom + 32} textAnchor="middle" className="fill-slate-500 dark:fill-[#B5C9BC] text-[9px]">
                        {col.isTotal ? 'Sum' : `Cum: ${endV.toFixed(1)}`}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
            <p className="text-[11px] text-muted-foreground">
              Note: Component medians are never summed to estimate median GP. In empirical strata, only mean GP equals the sum of component means over identical eligible denominators.
            </p>
          </div>
        )}
      </section>

      {/* Section 8: Interactive 5-Lane Connection Timeline */}
      <RacogConnectionTimeline
        confirmatoryTrial={selectedTrial}
        retrospectiveTrial={activeRetroTrial}
        timelineSourceMode={timelineSourceMode}
        onChangeSourceMode={setTimelineSourceMode}
        retrospectiveTrials={retrospectiveTrials}
        onSelectRetroTrialId={setSelectedRetroId}
        retroLoading={retroLoading}
      />
    </div>
  );
};
