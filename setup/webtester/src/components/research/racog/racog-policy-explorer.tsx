import React, { useMemo, useState } from 'react';
import type {
  RacogE6SensitivityRow,
  RacogPublicSummary,
} from '@/lib/research/racog-data-contracts';
import { computeE6SensitivityMatrixFromRows } from '@/lib/research/racog-research-adapter';
import { CheckCircle2, Info, SlidersHorizontal } from 'lucide-react';

interface RacogPolicyExplorerProps {
  summary: RacogPublicSummary;
  e6Rows: RacogE6SensitivityRow[];
  e6Loading: boolean;
}

const POLICIES = [
  {
    id: 'D04-TCP-RD50-CAD250-FT',
    shortLabel: 'FT (Fixed Timer)',
    detail: 'Non-clairvoyant RD=50 ms, CAD=250 ms; ignores explicit IPv6 RST and waits full 250 ms.',
  },
  {
    id: 'D04-TCP-RD50-CAD250-FR-D10',
    shortLabel: 'FR-D10 (10 ms floor)',
    detail: 'Failure-responsive; accelerates alternate IPv4 launch after explicit RST with d_min = 10 ms floor.',
  },
  {
    id: 'D04-TCP-RD50-CAD250-FR-D100',
    shortLabel: 'FR-D100 (100 ms spacing)',
    detail: 'Failure-responsive; accelerates alternate IPv4 launch after explicit RST with d_min = 100 ms spacing.',
  },
] as const;

const VARIANTS = ['RVC-BASE', 'RVC-FR-D10', 'RVC-FR-D100'] as const;

export const RacogPolicyExplorer: React.FC<RacogPolicyExplorerProps> = ({
  summary,
  e6Rows,
  e6Loading,
}) => {
  const [selectedPolicyFilter, setSelectedPolicyFilter] = useState<string>('ALL');
  const [selectedTrialId, setSelectedTrialId] = useState<string>('');

  // Compute 3x3 matrix directly from the 270 authoritative sensitivity rows when loaded,
  // falling back to summary.experiments.e6_policy_sensitivity while loading.
  const matrixCells = useMemo(() => {
    if (e6Rows.length === 270) {
      const computed = computeE6SensitivityMatrixFromRows(e6Rows);
      return computed.map((c) => {
        const sumCell = summary.experiments.e6_policy_sensitivity.find(
          (s) => s.variant_id === c.variant_id && s.reference_policy_id === c.reference_policy_id,
        );
        return {
          ...c,
          ci_low_ms: sumCell?.ci_low_ms ?? null,
          ci_high_ms: sumCell?.ci_high_ms ?? null,
          within_margin: sumCell?.within_margin ?? c.is_matching_diagonal,
        };
      });
    }
    return summary.experiments.e6_policy_sensitivity;
  }, [e6Rows, summary]);

  const uniqueTrialIds = useMemo(
    () => Array.from(new Set(e6Rows.map((r) => r.trial_id))).sort(),
    [e6Rows],
  );
  const activeTrialId = selectedTrialId || uniqueTrialIds[0] || '';
  const activeTrialPolicies = useMemo(
    () => e6Rows.filter((r) => r.trial_id === activeTrialId),
    [e6Rows, activeTrialId],
  );

  const cellBgClass = (meanGp: number, isDiag: boolean) => {
    if (isDiag) {
      return 'bg-[#097009]/15 border-2 border-[#097009] text-foreground';
    }
    if (meanGp > 50) {
      return 'bg-amber-500/20 border border-amber-600/40 text-amber-950 dark:text-[#FCD34D]';
    }
    return 'bg-sky-500/15 border border-sky-600/40 text-sky-950 dark:text-sky-200';
  };

  return (
    <div className="space-y-6" data-testid="racog-policy-explorer">
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-3">
          <div className="space-y-1 max-w-3xl">
            <div className="text-xs font-mono text-[#097009] dark:text-[#86EFAC] font-semibold">
              EXPERIMENT E6 · EXPLICIT REJECTION POLICY SENSITIVITY (270 ROWS · S2 IPv6 TCP RST)
            </div>
            <h2 className="text-lg font-bold text-foreground">
              3×3 Reference Policy Sensitivity Matrix (<code>FT</code> vs <code>FR-D10</code> vs <code>FR-D100</code>)
            </h2>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
              Each of the 90 controlled E6 trials (30 <code>RVC-BASE</code>, 30 <code>RVC-FR-D10</code>, 30 <code>RVC-FR-D100</code>) is evaluated under all three reference policies. Values are computed dynamically from the 270 authoritative sensitivity rows.
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5 text-xs" role="group" aria-label="Highlight reference policy column">
            <button
              type="button"
              onClick={() => setSelectedPolicyFilter('ALL')}
              className={`px-2.5 py-1 rounded border font-medium cursor-pointer ${
                selectedPolicyFilter === 'ALL'
                  ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                  : 'bg-background text-foreground border-border'
              }`}
            >
              All Policies
            </button>
            {POLICIES.map((p) => (
              <button
                key={p.id}
                type="button"
                data-testid={`policy-highlight-${p.id}`}
                onClick={() => setSelectedPolicyFilter(p.id)}
                className={`px-2.5 py-1 rounded border font-mono font-medium cursor-pointer ${
                  selectedPolicyFilter === p.id
                    ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                    : 'bg-background text-foreground border-border'
                }`}
              >
                {p.id.replace('D04-TCP-RD50-CAD250-', '')}
              </button>
            ))}
          </div>
        </div>

        {/* Policy Definitions */}
        <div className="grid md:grid-cols-3 gap-3 text-xs">
          {POLICIES.map((p) => (
            <div
              key={p.id}
              className={`rounded-lg border p-3 space-y-1 ${
                selectedPolicyFilter === p.id
                  ? 'border-[#097009] bg-[#097009]/5'
                  : 'border-border bg-background/75'
              }`}
            >
              <div className="font-mono font-bold text-[#097009] dark:text-[#86EFAC]">{p.shortLabel}</div>
              <div className="font-mono text-[10px] text-muted-foreground">{p.id}</div>
              <p className="text-black/80 dark:text-[#B5C9BC]">{p.detail}</p>
            </div>
          ))}
        </div>

        {/* 3x3 Signed Heatmap Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-xs border-separate border-spacing-2" data-testid="e6-heatmap-table">
            <thead>
              <tr className="text-left">
                <th className="p-2 font-semibold text-foreground">Actual Controlled Client ↓ / Reference Policy →</th>
                {POLICIES.map((p) => (
                  <th
                    key={p.id}
                    className={`p-2 font-mono text-center rounded ${
                      selectedPolicyFilter === p.id ? 'bg-[#097009]/10 text-[#097009] dark:text-[#86EFAC]' : ''
                    }`}
                  >
                    {p.id.replace('D04-TCP-RD50-CAD250-', '')}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {VARIANTS.map((variant) => (
                <tr key={variant}>
                  <td className="p-2.5 font-mono font-bold text-foreground bg-background/80 rounded-lg border border-border">
                    {variant}
                  </td>
                  {POLICIES.map((pol) => {
                    const cell = matrixCells.find(
                      (c) => c.variant_id === variant && c.reference_policy_id === pol.id,
                    );
                    if (!cell) return <td key={pol.id} className="p-2">—</td>;
                    const dimmed =
                      selectedPolicyFilter !== 'ALL' && selectedPolicyFilter !== pol.id;
                    return (
                      <td
                        key={pol.id}
                        data-testid={`e6-cell-${variant}-${pol.id.replace('D04-TCP-RD50-CAD250-', '')}`}
                        className={`p-3 rounded-lg transition-opacity ${cellBgClass(cell.mean_gp_ms, cell.is_matching_diagonal)} ${
                          dimmed ? 'opacity-45' : 'opacity-100'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-sm font-bold">
                            {cell.mean_gp_ms >= 0 ? '+' : ''}{cell.mean_gp_ms.toFixed(4)} ms
                          </span>
                          {cell.is_matching_diagonal && (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] text-[10px] font-semibold">
                              <CheckCircle2 className="size-3" />
                              MATCH
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[10px] mt-1 opacity-85">
                          n={cell.n} · ΔF={cell.mean_delta_f_ms >= 0 ? '+' : ''}{cell.mean_delta_f_ms.toFixed(2)} ms
                        </div>
                        {cell.ci_low_ms !== null && cell.ci_high_ms !== null && (
                          <div className="font-mono text-[10px] opacity-80">
                            95% CI [{cell.ci_low_ms.toFixed(2)}, {cell.ci_high_ms.toFixed(2)}]
                          </div>
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Why off-diagonal values can be large or negative */}
        <div className="rounded-lg border border-border bg-muted/25 p-3 text-xs text-black/85 dark:text-[#EDF5EF]/90 flex items-start gap-2">
          <Info className="size-4 text-[#097009] dark:text-[#86EFAC] shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-semibold text-foreground">
              Interpreting Large Positive &amp; Negative Off-Diagonal Values
            </div>
            <p>
              Large negative values (e.g., <code>RVC-FR-D10</code> evaluated against <code>FT</code>: <code>−238.4934 ms</code>) do <strong>not</strong> indicate experimental error—they occur because the failure-responsive client legitimately accelerates IPv4 fallback to ~<code>10 ms</code> after an IPv6 TCP RST while the <code>FT</code> reference assumes a <code>250 ms</code> wait. Conversely, evaluating <code>RVC-BASE</code> (which uses a <code>250 ms</code> timer) against <code>FR-D10</code> yields <code>+243.0544 ms</code>. On the matching diagonal, all three variants lie well within <code>±{summary.contract.frozen_m_eq_ms.toFixed(2)} ms</code>.
            </p>
          </div>
        </div>
      </section>

      {/* Individual Trial Cross-Policy Inspector */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
          <div>
            <h3 className="text-base font-bold text-foreground flex items-center gap-2">
              <SlidersHorizontal className="size-4 text-[#097009] dark:text-[#86EFAC]" />
              Individual Trial Cross-Policy Inspector (90 E6 Trials × 3 Policies)
            </h3>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
              Select an individual S2 explicit-RST trial to inspect how its <code>GP</code> and <code>ΔF</code> change across <code>FT</code>, <code>FR-D10</code>, and <code>FR-D100</code>.
            </p>
          </div>

          <select
            aria-label="Select E6 trial to inspect across reference policies"
            data-testid="e6-trial-select"
            disabled={e6Loading || uniqueTrialIds.length === 0}
            value={activeTrialId}
            onChange={(e) => setSelectedTrialId(e.target.value)}
            className="px-2.5 py-1.5 rounded border border-border bg-background text-xs font-mono"
          >
            {uniqueTrialIds.map((tid) => (
              <option key={tid} value={tid}>{tid}</option>
            ))}
          </select>
        </div>

        {e6Loading ? (
          <div className="text-xs text-muted-foreground p-4 text-center">Loading 270 sensitivity rows…</div>
        ) : activeTrialPolicies.length === 0 ? (
          <div className="text-xs text-muted-foreground p-4 text-center">No sensitivity rows available.</div>
        ) : (
          <div className="grid md:grid-cols-3 gap-3" data-testid="e6-trial-policy-cards">
            {activeTrialPolicies.map((row) => {
              const shortPol = row.reference_policy_id.replace('D04-TCP-RD50-CAD250-', '');
              const isMatch =
                (row.variant_id === 'RVC-BASE' && shortPol === 'FT') ||
                (row.variant_id === 'RVC-FR-D10' && shortPol === 'FR-D10') ||
                (row.variant_id === 'RVC-FR-D100' && shortPol === 'FR-D100');
              return (
                <div
                  key={`${row.trial_id}-${row.reference_policy_id}`}
                  className={`rounded-lg border p-3.5 text-xs space-y-1.5 ${
                    isMatch ? 'border-2 border-[#097009] bg-[#097009]/10' : 'border-border bg-background/80'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-foreground">{shortPol}</span>
                    {isMatch && (
                      <span className="px-1.5 py-0.5 rounded bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] text-[10px] font-semibold">
                        MATCHING POLICY
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-base font-bold text-foreground">
                    GP = {row.gp_ms !== null ? `${row.gp_ms >= 0 ? '+' : ''}${row.gp_ms.toFixed(4)} ms` : 'null'}
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    ΔF = {row.delta_f_ms !== null ? `${row.delta_f_ms >= 0 ? '+' : ''}${row.delta_f_ms.toFixed(4)} ms` : 'null'}
                  </div>
                  <div className="text-[11px] text-black/75 dark:text-[#B5C9BC]">
                    Client: <code>{row.variant_id}</code> · Eligibility: <code>{row.eligibility}</code>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
};
