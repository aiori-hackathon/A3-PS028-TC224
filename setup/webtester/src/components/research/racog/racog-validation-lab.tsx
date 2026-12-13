import React, { useMemo, useState } from 'react';
import type {
  MandatoryAcceptanceCriterion,
  RacogExperimentId,
  RacogPublicSummary,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import { computeE8BoundaryFromTrials } from '@/lib/research/racog-research-adapter';
import { CheckCircle2, FlaskConical, XCircle } from 'lucide-react';

interface RacogValidationLabProps {
  summary: RacogPublicSummary;
  trials: RacogValidationTrial[];
  trialsLoading: boolean;
}

const EXPERIMENT_META: Record<
  RacogExperimentId,
  {
    title: string;
    criterionId: string;
    hypothesis: string;
    population: string;
    limitations: string;
  }
> = {
  E1: {
    title: 'E1 — Reference Matching Across Scenarios',
    criterionId: 'E1_REFERENCE_MATCHING',
    hypothesis: 'When the controlled reference client executes its baseline D04-TCP-RD50-CAD250-FT behavior across S0, S1, S3, S4, and S6, mean RACOG-P-C and its 95% bootstrap CI remain inside the frozen ±5.49 ms equivalence region.',
    population: '150 trials (5 scenarios × 30 trials of RVC-BASE; all 150 ELIGIBLE).',
    limitations: 'Evaluates controlled plain-TCP RVC-BASE against calibrated forced-family medians; does not test TLS/QUIC or external browsers.',
  },
  E2: {
    title: 'E2 — Connection Attempt Delay (CAD) Recovery',
    criterionId: 'E2_RECOVERY_AND_LEAKAGE',
    hypothesis: 'Injected CAD shifts (−100, −50, 0, +50, +100 ms relative to 250 ms in S1) are linearly recovered in ΔF (slope β ∈ [0.95, 1.05], |bias| ≤ 5.49 ms, 100% sign accuracy for |x| ≥ 50 ms) with zero cross-component leakage into ΔI, ΔS, or ΔT.',
    population: '150 trials (5 RVC CAD variants × 30 trials in S1 IPv6 blackhole).',
    limitations: 'Single-endpoint controlled S1 blackhole topology; kernel timer wakeup adds ~2.3 ms configured offset (realized bias +0.13 ms).',
  },
  E3: {
    title: 'E3 — Resolution Delay (RD) Recovery',
    criterionId: 'E3_RECOVERY_AND_LEAKAGE',
    hypothesis: 'Injected RD variations (RD0, BASE/RD50, RD100, RD150 in S6 +500 ms AAAA delay) are recovered in ΔI relative to the RD=50 ms reference without leaking into ΔF, ΔS, or ΔT.',
    population: '120 trials (4 RVC RD variants × 30 trials in S6).',
    limitations: 'Scoped to S6 delayed AAAA with post-completion DNS wait; kernel wakeup accounts for configured vs realized difference.',
  },
  E4: {
    title: 'E4 — Dispatch Delay Recovery',
    criterionId: 'E4_RECOVERY_AND_LEAKAGE',
    hypothesis: 'Deliberately injected socket dispatch delays (+50 ms, +100 ms vs BASE in S0) are recovered cleanly in ΔI with zero leakage into ΔF, ΔS, or ΔT.',
    population: '90 trials (3 RVC dispatch variants × 30 trials in S0).',
    limitations: 'Wire-referenced ΔI reflects combined DNS processing + sleep + socket dispatch overhead on controlled loopback/veth.',
  },
  E5: {
    title: 'E5 — Service-Record Readiness & SVCB Control',
    criterionId: 'E5_SERVICE_RECORD_AND_SVCB_CONTROL',
    hypothesis: 'RVC-BASE (RD=50 ms cap) caps HTTPS NODATA wait at 50 ms while RVC-WAITALL waits until HTTPS settles (+51.06 ms contrast at 100 ms), fails deterministically under responder-verified controlled DROP, and type-64 SVCB control matches baseline.',
    population: '220 trials (BASE & WAITALL across HTTPS 0/25/50/100 ms, controlled DROP, plus 20 type-64 SVCB control trials).',
    limitations: 'Evaluates NODATA service-record readiness timing; unsupported SVCB aliases, IP hints, and ECH parameters remain out of scope.',
  },
  E6: {
    title: 'E6 — Explicit Rejection (FT vs FR-D10 vs FR-D100)',
    criterionId: 'E6_EXPLICIT_REJECTION_FT_FR',
    hypothesis: 'In S2 (IPv6 TCP RST), matching client-policy pairs (BASE/FT, FR-D10/FR-D10, FR-D100/FR-D100) achieve 95% bootstrap CIs inside ±5.49 ms while off-diagonal pairs quantify structural policy sensitivity.',
    population: '90 confirmatory trials (3 variants × 30 trials) evaluated across 3 policies = 270 sensitivity rows.',
    limitations: 'FR variants are parameterized research sensitivity references using calibrated S2 RST duration (~0.048 ms), not RFC-mandated timers.',
  },
  E7: {
    title: 'E7 — Common-Mode DNS Delay Invariance',
    criterionId: 'E7_COMMON_MODE_DNS_INVARIANCE',
    hypothesis: 'Equal shifts of +0, +100, +250, and +500 ms across A, AAAA, and HTTPS responses shift absolute Cw − Q 1:1 while RACOG-P-C stays within ±5.49 ms.',
    population: '80 trials (4 common-mode delay levels × 20 RVC-BASE trials in S0).',
    limitations: 'Natural resolver/OS jitter produces ~0.58–2.21 ms variation; exact zero shift holds only under idealized equal-interval shifts.',
  },
  E8: {
    title: 'E8 — RD50 Boundary & ±0.5 ms Exclusion',
    criterionId: 'E8_BOUNDARY_NEAR_RD50',
    hypothesis: 'Across nominal AAAA delays of 48, 50, and 52 ms, outside-boundary trials (|B6 − A0 − 50| > 0.5 ms) transition cleanly from IPv6-first (<49.5 ms) to IPv4-first (>50.5 ms) while staying accurate under RACOG-P-C.',
    population: '60 trials (3 nominal delay levels × 20 trials in S0; 3 boundary-excluded trials in AAAA50, 0 missing).',
    limitations: 'Natural DNS responder jitter (~0.4–2.4 ms) shifts nominal 50 ms arrivals slightly above 50.0 ms, leaving 3 trials inside [49.5, 50.5] ms.',
  },
};

export const RacogValidationLab: React.FC<RacogValidationLabProps> = ({
  summary,
  trials,
  trialsLoading,
}) => {
  const [activeExp, setActiveExp] = useState<RacogExperimentId>('E1');

  const matrixById = useMemo(() => {
    const m = new Map<string, MandatoryAcceptanceCriterion>();
    for (const row of summary.evaluations.corrected_reanalysis.mandatory_acceptance_matrix) {
      m.set(row.criterion_id, row);
    }
    return m;
  }, [summary]);

  const meta = EXPERIMENT_META[activeExp];
  const criterion = matrixById.get(meta.criterionId);
  const mEq = summary.contract.frozen_m_eq_ms;

  const expTrials = useMemo(
    () => trials.filter((t) => t.experiment_id === activeExp),
    [trials, activeExp],
  );

  const e8Computed = useMemo(
    () => (trials.length > 0 ? computeE8BoundaryFromTrials(trials) : null),
    [trials],
  );

  const renderStatusBadge = (crit?: MandatoryAcceptanceCriterion) => {
    if (!crit) {
      return <span className="px-2 py-0.5 rounded bg-muted text-xs font-mono">UNKNOWN</span>;
    }
    return crit.passed ? (
      <span
        data-testid={`exp-status-${activeExp}`}
        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] text-xs font-mono font-semibold"
      >
        <CheckCircle2 className="size-3.5" />
        {crit.status}
      </span>
    ) : (
      <span
        data-testid={`exp-status-${activeExp}`}
        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-destructive text-white text-xs font-mono font-semibold"
      >
        <XCircle className="size-3.5" />
        {crit.status}
      </span>
    );
  };

  return (
    <div className="space-y-6" data-testid="racog-validation-lab">
      {/* Experiment Selector Pills */}
      <div className="rounded-xl border border-border bg-card p-4 space-y-3 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs font-semibold text-foreground flex items-center gap-1.5">
            <FlaskConical className="size-4 text-[#097009] dark:text-[#86EFAC]" />
            Controlled Confirmatory Experiments (E1–E8 · 960 Trials · 38 Cells)
          </div>
          <div className="text-[11px] font-mono text-muted-foreground">
            Acceptance badges derived dynamically from authenticated <code>mandatory_acceptance_matrix</code>
          </div>
        </div>
        <div className="flex flex-wrap gap-2" role="tablist" aria-label="Select RACOG experiment E1 through E8">
          {(['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8'] as RacogExperimentId[]).map((expId) => {
            const c = matrixById.get(EXPERIMENT_META[expId].criterionId);
            const isActive = activeExp === expId;
            return (
              <button
                key={expId}
                type="button"
                role="tab"
                aria-selected={isActive}
                data-testid={`exp-selector-${expId}`}
                onClick={() => setActiveExp(expId)}
                className={`px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border inline-flex items-center gap-1.5 cursor-pointer transition-colors ${
                  isActive
                    ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                    : 'bg-background text-foreground border-border hover:bg-muted/60'
                }`}
              >
                <span>{expId}</span>
                <span className={`text-[10px] px-1 rounded ${isActive ? 'bg-white/20' : c?.passed ? 'bg-[#097009]/15 text-[#097009] dark:text-[#86EFAC]' : 'bg-destructive/15 text-destructive'}`}>
                  {c?.status ?? '—'}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Active Experiment Panel */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-5 shadow-xs" data-testid={`exp-panel-${activeExp}`}>
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-3">
          <div className="space-y-1 max-w-3xl">
            <h2 className="text-lg font-bold text-foreground">{meta.title}</h2>
            <p className="text-xs text-black/85 dark:text-[#EDF5EF]/90">
              <strong>Hypothesis:</strong> {meta.hypothesis}
            </p>
            <p className="text-xs text-muted-foreground">
              <strong>Population:</strong> {meta.population}
            </p>
          </div>
          <div className="flex flex-col items-end gap-1">
            {renderStatusBadge(criterion)}
            <span className="text-[11px] font-mono text-muted-foreground text-right max-w-xs">
              {criterion?.criterion_id}
            </span>
          </div>
        </div>

        {/* E1 Forest Plot */}
        {activeExp === 'E1' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-border bg-background/80 p-3">
              <div className="text-xs font-semibold mb-2">
                E1 Forest Plot — Mean RACOG-P-C &amp; 95% Bootstrap CI vs Frozen Equivalence Margin (±{mEq.toFixed(2)} ms)
              </div>
              <svg viewBox="0 0 680 220" className="w-full h-auto" role="img" aria-label="E1 Reference Matching Forest Plot">
                {(() => {
                  const ml = 120;
                  const mr = 40;
                  const mt = 24;
                  const mb = 36;
                  const iw = 680 - ml - mr;
                  const ih = 220 - mt - mb;
                  const xMin = -6.5;
                  const xMax = 6.5;
                  const xOf = (v: number) => ml + ((v - xMin) / (xMax - xMin)) * iw;
                  const rows = summary.experiments.e1_matching;
                  const stepY = ih / rows.length;
                  return (
                    <>
                      <rect x={xOf(-mEq)} y={mt} width={xOf(mEq) - xOf(-mEq)} height={ih} className="fill-[#097009] dark:fill-[#86EFAC]" fillOpacity={0.14} />
                      <line x1={xOf(-mEq)} y1={mt} x2={xOf(-mEq)} y2={mt + ih} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeDasharray="4 3" />
                      <line x1={xOf(mEq)} y1={mt} x2={xOf(mEq)} y2={mt + ih} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeDasharray="4 3" />
                      <line x1={xOf(0)} y1={mt} x2={xOf(0)} y2={mt + ih} className="stroke-foreground/80" strokeWidth={1.2} />
                      {[-6, -3, 0, 3, 6].map((tk) => (
                        <text key={tk} x={xOf(tk)} y={mt + ih + 16} textAnchor="middle" className="fill-slate-600 dark:fill-[#B5C9BC] text-[10px] font-mono">
                          {tk > 0 ? `+${tk}` : tk} ms
                        </text>
                      ))}
                      {rows.map((r, i) => {
                        const cy = mt + stepY * i + stepY / 2;
                        const lo = r.ci_low_ms ?? r.mean_gp_ms;
                        const hi = r.ci_high_ms ?? r.mean_gp_ms;
                        return (
                          <g key={r.scenario_id}>
                            <text x={ml - 10} y={cy + 4} textAnchor="end" className="fill-slate-900 dark:fill-[#EDF5EF] text-[11px] font-mono font-bold">
                              {r.scenario_id} (n={r.n})
                            </text>
                            <line x1={xOf(lo)} y1={cy} x2={xOf(hi)} y2={cy} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={2.2} />
                            <line x1={xOf(lo)} y1={cy - 5} x2={xOf(lo)} y2={cy + 5} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={1.6} />
                            <line x1={xOf(hi)} y1={cy - 5} x2={xOf(hi)} y2={cy + 5} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeWidth={1.6} />
                            <circle cx={xOf(r.mean_gp_ms)} cy={cy} r={4.5} fill="#097009" stroke="#fff" strokeWidth={1.2} />
                            <text x={xOf(hi) + 8} y={cy + 3.5} className="fill-slate-800 dark:fill-[#EDF5EF] text-[10px] font-mono">
                              {r.mean_gp_ms.toFixed(3)} [{lo.toFixed(2)}, {hi.toFixed(2)}]
                            </text>
                          </g>
                        );
                      })}
                    </>
                  );
                })()}
              </svg>
            </div>
          </div>
        )}

        {/* E2 / E3 / E4 Recovery Scatter + Identity Line + Leakage */}
        {(activeExp === 'E2' || activeExp === 'E3' || activeExp === 'E4') && (
          <div className="space-y-4">
            <div className="grid lg:grid-cols-2 gap-4">
              <div className="rounded-lg border border-border bg-background/80 p-3">
                <div className="text-xs font-semibold mb-2">
                  {activeExp} Deviation Recovery — Realized / Configured Injection vs Recovered {activeExp === 'E2' ? 'ΔF' : 'ΔI'}
                </div>
                {trialsLoading && expTrials.length === 0 ? (
                  <div className="p-8 text-center text-xs text-muted-foreground">Loading trial points…</div>
                ) : (
                  <svg viewBox="0 0 420 260" className="w-full h-auto" role="img" aria-label={`${activeExp} deviation recovery plot`}>
                    {(() => {
                      const ml = 54;
                      const mr = 20;
                      const mt = 20;
                      const mb = 40;
                      const iw = 420 - ml - mr;
                      const ih = 260 - mt - mb;
                      const xs = expTrials.map((t) => t.realized_x).filter((v): v is number => v !== null);
                      const ys = expTrials.map((t) => t.recovered_x_hat).filter((v): v is number => v !== null);
                      const minV = Math.min(...xs, ...ys, -10) - 12;
                      const maxV = Math.max(...xs, ...ys, 10) + 12;
                      const xOf = (v: number) => ml + ((v - minV) / (maxV - minV)) * iw;
                      const yOf = (v: number) => mt + ih - ((v - minV) / (maxV - minV)) * ih;
                      return (
                        <>
                          <line x1={xOf(minV)} y1={yOf(minV)} x2={xOf(maxV)} y2={yOf(maxV)} className="stroke-[#097009] dark:stroke-[#86EFAC]" strokeDasharray="4 3" strokeWidth={1.3} />
                          <line x1={ml} y1={mt} x2={ml} y2={mt + ih} className="stroke-foreground/60" />
                          <line x1={ml} y1={mt + ih} x2={ml + iw} y2={mt + ih} className="stroke-foreground/60" />
                          <text x={ml + iw / 2} y={250} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px]">
                            Realized Injected x (ms)
                          </text>
                          <text x={14} y={mt + ih / 2} transform={`rotate(-90 14 ${mt + ih / 2})`} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px]">
                            Recovered x_hat (ms)
                          </text>
                          {expTrials.map((t) => {
                            if (t.realized_x === null || t.recovered_x_hat === null) return null;
                            return (
                              <circle
                                key={t.public_trial_id}
                                cx={xOf(t.realized_x)}
                                cy={yOf(t.recovered_x_hat)}
                                r={2.8}
                                fill="#0284c7"
                                fillOpacity={0.7}
                              />
                            );
                          })}
                        </>
                      );
                    })()}
                  </svg>
                )}
              </div>

              {/* Dual ground truth recovery table + leakage */}
              <div className="space-y-3">
                <div className="rounded-lg border border-border overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-muted/40 border-b border-border text-left">
                      <tr>
                        <th className="p-2">Truth Layer</th>
                        <th className="p-2 text-right">Bias (ms)</th>
                        <th className="p-2 text-right">MAE / RMSE</th>
                        <th className="p-2 text-right">Slope β</th>
                        <th className="p-2 text-right">Sign Acc</th>
                        <th className="p-2 text-right">Pass</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y font-mono">
                      {summary.deviation_recovery
                        .filter((r) => r.experiment_id === activeExp)
                        .map((r) => (
                          <tr key={`${r.experiment_id}-${r.truth_layer}`}>
                            <td className="p-2 font-sans font-semibold">{r.truth_layer}</td>
                            <td className="p-2 text-right">{r.bias_ms.toFixed(3)}</td>
                            <td className="p-2 text-right">{r.mae_ms.toFixed(2)} / {r.rmse_ms.toFixed(2)}</td>
                            <td className="p-2 text-right">{r.beta.toFixed(4)}</td>
                            <td className="p-2 text-right">{(r.sign_accuracy_ge50 * 100).toFixed(0)}%</td>
                            <td className="p-2 text-right font-bold text-[#097009] dark:text-[#86EFAC]">{r.overall_recovery_pass ? 'PASS' : 'FAIL'}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>

                <div className="rounded-lg border border-border overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-muted/40 border-b border-border text-left">
                      <tr>
                        <th className="p-2">Leakage Target</th>
                        <th className="p-2 text-right">Net Mean</th>
                        <th className="p-2 text-right">Res. MAE</th>
                        <th className="p-2 text-right">Slope</th>
                        <th className="p-2 text-right">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y font-mono">
                      {summary.component_leakage
                        .filter((r) => r.experiment_id === activeExp)
                        .map((r) => (
                          <tr key={`${r.experiment_id}-${r.observed_component}`}>
                            <td className="p-2 font-bold">{r.observed_component}</td>
                            <td className="p-2 text-right">{r.mean_leakage_ms.toFixed(4)} ms</td>
                            <td className="p-2 text-right">{r.residual_mae_ms.toFixed(4)} ms</td>
                            <td className="p-2 text-right">{r.leakage_slope.toFixed(6)}</td>
                            <td className="p-2 text-right font-bold text-[#097009] dark:text-[#86EFAC]">{r.status}</td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* E5 Service-Record Readiness */}
        {activeExp === 'E5' && (
          <div className="space-y-4">
            <div className="grid sm:grid-cols-3 gap-3 text-xs">
              <div className="rounded-lg border border-[#097009]/40 bg-[#097009]/5 p-3">
                <div className="text-[#097009] dark:text-[#86EFAC] font-semibold">WAITALL − BASE Contrast @ 100 ms</div>
                <div className="text-lg font-bold font-mono text-[#097009] dark:text-[#86EFAC] mt-0.5">
                  +{summary.experiments.e5_service_record.waitall_minus_base_100ms_ms.toFixed(4)} ms
                </div>
                <div className="text-[11px] text-black/75 dark:text-[#B5C9BC]">BASE caps at RD=50 ms; WAITALL waits 100 ms.</div>
              </div>
              <div className="rounded-lg border border-border bg-background/80 p-3">
                <div className="font-semibold text-foreground">Controlled DROP Verification</div>
                <div className="font-mono font-bold mt-0.5">BASE: 20/20 OK · WAITALL: 20/20 DNS_TIMEOUT</div>
                <div className="text-[11px] text-black/75 dark:text-[#B5C9BC]">All 40 DROP trials verified on wire + responder log.</div>
              </div>
              <div className="rounded-lg border border-border bg-background/80 p-3">
                <div className="font-semibold text-foreground">Type-64 SVCB Control</div>
                <div className="font-mono font-bold mt-0.5">20/20 Wire &amp; Responder Matched</div>
                <div className="text-[11px] text-black/75 dark:text-[#B5C9BC]">Mean RACOG-P-C = 1.1949 ms (within ±5.49 ms).</div>
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-xs">
                <thead className="bg-muted/40 border-b border-border text-left">
                  <tr>
                    <th className="p-2">DNS Service Rule</th>
                    <th className="p-2">Variant</th>
                    <th className="p-2">Category</th>
                    <th className="p-2 text-right">OK / n</th>
                    <th className="p-2 text-right">Mean Cw − Q</th>
                    <th className="p-2 text-right">Mean RACOG-P-C</th>
                    <th className="p-2 text-right">95% CI</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono">
                  {summary.experiments.e5_service_record.cells.map((c) => (
                    <tr key={`${c.dns_rule}-${c.variant_id}`}>
                      <td className="p-2 font-semibold">{c.dns_rule}</td>
                      <td className="p-2">{c.variant_id}</td>
                      <td className="p-2 font-sans">{c.category}</td>
                      <td className="p-2 text-right">{c.ok_count} / {c.n}</td>
                      <td className="p-2 text-right">{c.mean_cw_minus_q_ms !== null ? `${c.mean_cw_minus_q_ms.toFixed(2)} ms` : 'null (TIMEOUT)'}</td>
                      <td className="p-2 text-right font-bold">{c.mean_gp_ms !== null ? `${c.mean_gp_ms.toFixed(4)} ms` : 'null'}</td>
                      <td className="p-2 text-right">{c.ci_low_ms !== null ? `[${c.ci_low_ms.toFixed(2)}, ${c.ci_high_ms?.toFixed(2)}]` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* E6 Matching CIs + Matrix summary */}
        {activeExp === 'E6' && (
          <div className="overflow-x-auto rounded-lg border border-border">
            <table className="w-full text-xs">
              <thead className="bg-muted/40 border-b border-border text-left">
                <tr>
                  <th className="p-2">Client Variant</th>
                  <th className="p-2">Reference Policy</th>
                  <th className="p-2">Diagonal</th>
                  <th className="p-2 text-right">n</th>
                  <th className="p-2 text-right">Mean GP</th>
                  <th className="p-2 text-right">95% CI</th>
                  <th className="p-2 text-right">Margin (±{mEq.toFixed(2)} ms)</th>
                </tr>
              </thead>
              <tbody className="divide-y font-mono">
                {summary.experiments.e6_policy_sensitivity.map((c) => (
                  <tr key={`${c.variant_id}-${c.reference_policy_id}`} className={c.is_matching_diagonal ? 'bg-[#097009]/10' : ''}>
                    <td className="p-2 font-bold">{c.variant_id}</td>
                    <td className="p-2">{c.reference_policy_id.replace('D04-TCP-RD50-CAD250-', '')}</td>
                    <td className="p-2 font-sans">{c.is_matching_diagonal ? 'Matching Policy' : 'Sensitivity Cross'}</td>
                    <td className="p-2 text-right">{c.n}</td>
                    <td className="p-2 text-right font-bold">{c.mean_gp_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right">[{c.ci_low_ms?.toFixed(3)}, {c.ci_high_ms?.toFixed(3)}]</td>
                    <td className="p-2 text-right">{c.within_margin ? 'WITHIN' : 'OUTSIDE (Cross-Policy)'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* E7 Summary */}
        {activeExp === 'E7' && (
          <div className="overflow-x-auto rounded-lg border border-border">
            <table className="w-full text-xs">
              <thead className="bg-muted/40 border-b border-border text-left">
                <tr>
                  <th className="p-2">Common-Mode Delay</th>
                  <th className="p-2 text-right">n</th>
                  <th className="p-2 text-right">Mean Cw − Q</th>
                  <th className="p-2 text-right">Increase vs 0 ms</th>
                  <th className="p-2 text-right">Mean RACOG-P-C</th>
                  <th className="p-2 text-right">95% CI</th>
                  <th className="p-2 text-right">A / AAAA / HTTPS RTT</th>
                </tr>
              </thead>
              <tbody className="divide-y font-mono">
                {summary.experiments.e7_common_mode.map((r) => (
                  <tr key={r.delay_ms}>
                    <td className="p-2 font-bold">{r.delay_ms} ms</td>
                    <td className="p-2 text-right">{r.n}</td>
                    <td className="p-2 text-right">{r.mean_cw_minus_q_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right">+{r.increase_vs_baseline_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right font-bold text-[#097009] dark:text-[#86EFAC]">{r.mean_gp_ms.toFixed(4)} ms</td>
                    <td className="p-2 text-right">[{r.gp_ci_low_ms?.toFixed(4)}, {r.gp_ci_high_ms?.toFixed(4)}]</td>
                    <td className="p-2 text-right">{r.mean_a_rtt_ms.toFixed(2)} / {r.mean_aaaa_rtt_ms.toFixed(2)} / {r.mean_https_rtt_ms.toFixed(2)} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* E8 RD50 Boundary Plot & Accounting */}
        {activeExp === 'E8' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-border bg-background/80 p-3">
              <div className="text-xs font-semibold mb-2">
                E8 Observed (B6 − A0) vs First-SYN Address Family — Preserving ±0.5 ms Boundary Exclusion ([49.5, 50.5] ms)
              </div>
              {trialsLoading && expTrials.length === 0 ? (
                <div className="p-8 text-center text-xs text-muted-foreground">Loading E8 boundary observations…</div>
              ) : (
                <svg viewBox="0 0 680 210" className="w-full h-auto" role="img" aria-label="E8 RD50 boundary transition scatter plot">
                  {(() => {
                    const ml = 110;
                    const mr = 28;
                    const mt = 24;
                    const mb = 40;
                    const iw = 680 - ml - mr;
                    const ih = 210 - mt - mb;
                    const xMin = 47.5;
                    const xMax = 55.0;
                    const xOf = (v: number) => ml + ((v - xMin) / (xMax - xMin)) * iw;
                    const yIpv6 = mt + ih * 0.3;
                    const yIpv4 = mt + ih * 0.72;
                    return (
                      <>
                        {/* ±0.5 ms exclusion band */}
                        <rect x={xOf(49.5)} y={mt} width={xOf(50.5) - xOf(49.5)} height={ih} fill="#d97706" fillOpacity={0.18} />
                        <line x1={xOf(49.5)} y1={mt} x2={xOf(49.5)} y2={mt + ih} stroke="#d97706" strokeDasharray="3 3" />
                        <line x1={xOf(50.5)} y1={mt} x2={xOf(50.5)} y2={mt + ih} stroke="#d97706" strokeDasharray="3 3" />
                        <line x1={xOf(50.0)} y1={mt} x2={xOf(50.0)} y2={mt + ih} className="stroke-foreground/80" strokeWidth={1.1} />
                        <text x={xOf(50.0)} y={mt - 6} textAnchor="middle" className="fill-amber-800 text-[9.5px] font-mono font-bold">
                          Excluded Boundary (50 ± 0.5 ms)
                        </text>
                        <line x1={ml} y1={yIpv6} x2={ml + iw} y2={yIpv6} className="stroke-border" />
                        <line x1={ml} y1={yIpv4} x2={ml + iw} y2={yIpv4} className="stroke-border" />
                        <text x={ml - 10} y={yIpv6 + 4} textAnchor="end" className="fill-[#097009] dark:fill-[#86EFAC] text-[11px] font-mono font-bold">
                          IPv6 First SYN
                        </text>
                        <text x={ml - 10} y={yIpv4 + 4} textAnchor="end" className="fill-sky-800 text-[11px] font-mono font-bold">
                          IPv4 First SYN
                        </text>
                        {[48, 49, 50, 51, 52, 53, 54].map((tk) => (
                          <text key={tk} x={xOf(tk)} y={mt + ih + 16} textAnchor="middle" className="fill-slate-600 dark:fill-[#B5C9BC] text-[10px] font-mono">
                            {tk} ms
                          </text>
                        ))}
                        <text x={ml + iw / 2} y={mt + ih + 32} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px]">
                          Observed B6 − A0 (ms)
                        </text>
                        {expTrials.map((t) => {
                          if (t.b6_minus_a0_ms === null) return null;
                          const inExcl = Math.abs(t.b6_minus_a0_ms - 50.0) <= 0.5;
                          const cy = t.first_syn_family === 'IPv6' ? yIpv6 : yIpv4;
                          return (
                            <circle
                              key={t.public_trial_id}
                              cx={xOf(t.b6_minus_a0_ms)}
                              cy={cy}
                              r={inExcl ? 5 : 3.8}
                              fill={inExcl ? '#d97706' : t.first_syn_family === 'IPv6' ? '#097009' : '#0284c7'}
                              fillOpacity={0.85}
                              stroke="#ffffff"
                              strokeWidth={1}
                            />
                          );
                        })}
                      </>
                    );
                  })()}
                </svg>
              )}
            </div>

            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-xs">
                <thead className="bg-muted/40 border-b border-border text-left">
                  <tr>
                    <th className="p-2">Nominal Group</th>
                    <th className="p-2 text-right">n</th>
                    <th className="p-2 text-right">IPv6 / IPv4 First SYN</th>
                    <th className="p-2 text-right">Boundary Excluded (±0.5 ms)</th>
                    <th className="p-2 text-right">Outside Boundary</th>
                    <th className="p-2 text-right">Missing B6−A0</th>
                    <th className="p-2 text-right">Observed Range (ms)</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono">
                  {summary.experiments.e8_boundary.map((g) => {
                    const live = e8Computed?.find((c) => c.conditionLabel === g.condition_label);
                    return (
                      <tr key={g.condition_label}>
                        <td className="p-2 font-bold">{g.condition_label} ({g.nominal_aaaa_delay_ms} ms)</td>
                        <td className="p-2 text-right">{live?.n ?? g.n}</td>
                        <td className="p-2 text-right">{live?.firstSynIpv6 ?? g.first_syn_ipv6_count} / {live?.firstSynIpv4 ?? g.first_syn_ipv4_count}</td>
                        <td className="p-2 text-right text-amber-800 dark:text-[#FCD34D] font-bold">{live?.boundaryExcludedCount ?? g.boundary_excluded_count}</td>
                        <td className="p-2 text-right">{live?.outsideBoundaryCount ?? g.outside_boundary_count}</td>
                        <td className="p-2 text-right">{live?.missingB6MinusA0Count ?? g.missing_b6_minus_a0_count}</td>
                        <td className="p-2 text-right">[{g.b6_minus_a0_min_ms?.toFixed(3)}, {g.b6_minus_a0_max_ms?.toFixed(3)}]</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Criterion Details & Limitations Footer */}
        <div className="rounded-lg border border-border bg-muted/25 p-3 text-xs space-y-1">
          <div>
            <strong>Acceptance Details:</strong> <code>{criterion?.details ?? 'Unavailable'}</code>
          </div>
          <div className="text-black/80 dark:text-[#B5C9BC]">
            <strong>Declared Limitations:</strong> {meta.limitations}
          </div>
        </div>
      </div>
    </div>
  );
};
