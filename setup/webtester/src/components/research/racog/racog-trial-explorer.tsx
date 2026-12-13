import React, { useMemo, useState } from 'react';
import type {
  RacogRetrospectiveBrowserDataset,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import {
  DEFAULT_TRIAL_FILTERS,
  type ValidationTrialFilters,
  buildFilteredTrialsCsv,
  filterValidationTrials,
} from '@/lib/research/racog-research-adapter';
import { Download, Filter, Globe, Search } from 'lucide-react';

interface RacogTrialExplorerProps {
  trials: RacogValidationTrial[];
  trialsLoading: boolean;
  selectedTrialId: string;
  onSelectTrialId: (id: string) => void;
  onInspectInDecomposition: (id: string) => void;
  retrospective: RacogRetrospectiveBrowserDataset | null;
  retroLoading: boolean;
}

const PAGE_SIZE = 25;

export const RacogTrialExplorer: React.FC<RacogTrialExplorerProps> = ({
  trials,
  trialsLoading,
  selectedTrialId,
  onSelectTrialId,
  onInspectInDecomposition,
  retrospective,
  retroLoading,
}) => {
  const [subMode, setSubMode] = useState<'CONFIRMATORY' | 'RETROSPECTIVE'>('CONFIRMATORY');
  const [filters, setFilters] = useState<ValidationTrialFilters>(DEFAULT_TRIAL_FILTERS);
  const [page, setPage] = useState<number>(1);

  // Retrospective separate filters
  const [retroScope, setRetroScope] = useState<string>('ALL_ELIGIBLE_TOTAL');
  const [retroCampaign, setRetroCampaign] = useState<string>('ALL');

  const uniqueConditions = useMemo(
    () => Array.from(new Set(trials.map((t) => t.condition_label))).sort(),
    [trials],
  );
  const uniqueVariants = useMemo(
    () => Array.from(new Set(trials.map((t) => t.variant_id))).sort(),
    [trials],
  );

  const filtered = useMemo(() => filterValidationTrials(trials, filters), [trials, filters]);
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageRows = filtered.slice((safePage - 1) * PAGE_SIZE, safePage * PAGE_SIZE);

  const selectedTrial = useMemo(
    () =>
      trials.find((t) => t.public_trial_id === selectedTrialId) ??
      pageRows[0] ??
      null,
    [trials, selectedTrialId, pageRows],
  );

  const updateFilter = <K extends keyof ValidationTrialFilters>(key: K, val: ValidationTrialFilters[K]) => {
    setFilters((prev) => ({ ...prev, [key]: val }));
    setPage(1);
  };

  const handleDownloadCsv = () => {
    const csvText = buildFilteredTrialsCsv(filtered);
    const blob = new Blob([csvText], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `racog-v0.3-filtered-trials-${filtered.length}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const retroStatsRows = useMemo(() => {
    if (!retrospective) return [];
    return retrospective.population_statistics.filter(
      (r) =>
        r.population_scope === retroScope &&
        r.group_type === 'CELL' &&
        (retroCampaign === 'ALL' || r.campaign_id === retroCampaign),
    );
  }, [retrospective, retroScope, retroCampaign]);

  return (
    <div className="space-y-6" data-testid="racog-trial-explorer">
      {/* Sub-mode switcher: Controlled Confirmatory (960) vs Separate Retrospective Browser (562) */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card p-4">
        <div className="inline-flex rounded-lg border border-border overflow-hidden text-xs">
          <button
            type="button"
            data-testid="explorer-mode-confirmatory"
            onClick={() => setSubMode('CONFIRMATORY')}
            className={`px-3 py-1.5 font-semibold cursor-pointer ${
              subMode === 'CONFIRMATORY' ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-background text-foreground'
            }`}
          >
            Controlled Confirmatory RVC Trials (960)
          </button>
          <button
            type="button"
            data-testid="explorer-mode-retrospective"
            onClick={() => setSubMode('RETROSPECTIVE')}
            className={`px-3 py-1.5 font-semibold cursor-pointer inline-flex items-center gap-1.5 ${
              subMode === 'RETROSPECTIVE' ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-background text-foreground'
            }`}
          >
            <Globe className="size-3.5" />
            Separate Retrospective Browser Analysis (562)
          </button>
        </div>

        {subMode === 'CONFIRMATORY' && (
          <button
            type="button"
            data-testid="download-filtered-csv-btn"
            disabled={filtered.length === 0}
            onClick={handleDownloadCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#097009] hover:bg-[#075807] text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
          >
            <Download className="size-3.5" />
            Export Filtered CSV ({filtered.length} trials)
          </button>
        )}
      </div>

      {subMode === 'CONFIRMATORY' ? (
        <div className="space-y-5">
          {/* Multi-filter Controls */}
          <div className="rounded-xl border border-border bg-card p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-foreground inline-flex items-center gap-1.5">
                <Filter className="size-3.5 text-[#097009] dark:text-[#86EFAC]" />
                Confirmatory Filter Controls (Controlled Reference-Client Observations Only — No Chrome/Firefox Labels)
              </span>
              <button
                type="button"
                onClick={() => {
                  setFilters(DEFAULT_TRIAL_FILTERS);
                  setPage(1);
                }}
                className="text-[#097009] dark:text-[#86EFAC] underline underline-offset-2 cursor-pointer"
              >
                Reset filters
              </button>
            </div>

            <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              <label className="block space-y-1">
                <span className="text-muted-foreground">Experiment</span>
                <select
                  aria-label="Filter trial experiment"
                  data-testid="trial-filter-experiment"
                  value={filters.experiment}
                  onChange={(e) => updateFilter('experiment', e.target.value)}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All (E1–E8)</option>
                  {['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8'].map((e) => (
                    <option key={e} value={e}>{e}</option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-muted-foreground">Condition / Rule</span>
                <select
                  aria-label="Filter trial condition"
                  data-testid="trial-filter-condition"
                  value={filters.condition}
                  onChange={(e) => updateFilter('condition', e.target.value)}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All Conditions</option>
                  {uniqueConditions.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-muted-foreground">Controlled Variant</span>
                <select
                  aria-label="Filter controlled variant"
                  data-testid="trial-filter-variant"
                  value={filters.variant}
                  onChange={(e) => updateFilter('variant', e.target.value)}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All RVC Variants</option>
                  {uniqueVariants.map((v) => (
                    <option key={v} value={v}>{v}</option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-muted-foreground">First SYN Family</span>
                <select
                  aria-label="Filter first SYN family"
                  data-testid="trial-filter-family"
                  value={filters.family}
                  onChange={(e) => updateFilter('family', e.target.value)}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All Families</option>
                  <option value="IPv6">IPv6</option>
                  <option value="IPv4">IPv4</option>
                  <option value="UNAVAILABLE">Unavailable / Timeout</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-muted-foreground">Eligibility</span>
                <select
                  aria-label="Filter RACOG-P eligibility"
                  data-testid="trial-filter-eligibility"
                  value={filters.eligibility}
                  onChange={(e) => updateFilter('eligibility', e.target.value)}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All Eligibility</option>
                  <option value="ELIGIBLE">ELIGIBLE</option>
                  <option value="INELIGIBLE">INELIGIBLE / UNRESOLVED</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-muted-foreground">Failure Conditions</span>
                <select
                  aria-label="Filter failure conditions"
                  data-testid="trial-filter-failure"
                  value={filters.failureMode}
                  onChange={(e) => updateFilter('failureMode', e.target.value as ValidationTrialFilters['failureMode'])}
                  className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                >
                  <option value="ALL">All Outcomes</option>
                  <option value="OK_ONLY">OK Only</option>
                  <option value="NON_OK_ONLY">Non-OK / Timeout Only</option>
                  <option value="EXPECTED_FAILURE_PATH">S1 / S2 / Drop Failure Paths</option>
                </select>
              </label>

              <div className="grid grid-cols-2 gap-1.5">
                <label className="block space-y-1">
                  <span className="text-muted-foreground">Min GP (ms)</span>
                  <input
                    type="number"
                    step="any"
                    aria-label="Minimum GP ms"
                    value={filters.minGp}
                    onChange={(e) => updateFilter('minGp', e.target.value)}
                    placeholder="−120"
                    className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-muted-foreground">Max GP (ms)</span>
                  <input
                    type="number"
                    step="any"
                    aria-label="Maximum GP ms"
                    value={filters.maxGp}
                    onChange={(e) => updateFilter('maxGp', e.target.value)}
                    placeholder="120"
                    className="w-full px-2 py-1.5 rounded border border-border bg-background font-mono"
                  />
                </label>
              </div>

              <label className="block space-y-1">
                <span className="text-muted-foreground">Search Trial ID / Status</span>
                <div className="relative">
                  <Search className="size-3.5 absolute left-2 top-2 text-muted-foreground" />
                  <input
                    type="text"
                    aria-label="Search trial ID"
                    data-testid="trial-search-input"
                    value={filters.query}
                    onChange={(e) => updateFilter('query', e.target.value)}
                    placeholder="e.g. CM500 or WAITALL"
                    className="w-full pl-7 pr-2 py-1.5 rounded border border-border bg-background font-mono"
                  />
                </div>
              </label>
            </div>
          </div>

          {/* Trial Table */}
          <div className="rounded-xl border border-border bg-card overflow-hidden shadow-xs">
            <div className="px-4 py-2.5 border-b border-border flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-mono font-semibold" data-testid="trial-count-banner">
                Showing {filtered.length} of {trials.length} confirmatory trials (Page {safePage} of {totalPages})
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="px-2 py-1 rounded border border-border bg-background disabled:opacity-40 cursor-pointer"
                >
                  Prev
                </button>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="px-2 py-1 rounded border border-border bg-background disabled:opacity-40 cursor-pointer"
                >
                  Next
                </button>
              </div>
            </div>

            {trialsLoading ? (
              <div className="p-8 text-center text-xs text-muted-foreground">Loading 960 confirmatory trials…</div>
            ) : pageRows.length === 0 ? (
              <div className="p-8 text-center text-xs text-muted-foreground" data-testid="trial-empty-state">
                No confirmatory trials match the active filters.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-muted/40 border-b border-border text-left">
                    <tr>
                      <th className="p-2">Public Trial ID</th>
                      <th className="p-2">Exp</th>
                      <th className="p-2">Variant</th>
                      <th className="p-2">Condition</th>
                      <th className="p-2">1st SYN</th>
                      <th className="p-2 text-right">Cw − Q</th>
                      <th className="p-2 text-right">GP (ms)</th>
                      <th className="p-2">Eligibility</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono">
                    {pageRows.map((t) => {
                      const active = selectedTrial?.public_trial_id === t.public_trial_id;
                      return (
                        <tr
                          key={t.public_trial_id}
                          data-testid={`trial-row-${t.public_trial_id}`}
                          onClick={() => onSelectTrialId(t.public_trial_id)}
                          className={`cursor-pointer hover:bg-muted/30 ${
                            active ? 'bg-[#097009]/10' : ''
                          }`}
                        >
                          <td className="p-2 font-semibold text-[#097009] dark:text-[#86EFAC]">{t.public_trial_id}</td>
                          <td className="p-2">{t.experiment_id}</td>
                          <td className="p-2">{t.variant_id}</td>
                          <td className="p-2">{t.condition_label}</td>
                          <td className="p-2">{t.first_syn_family ?? 'null'}</td>
                          <td className="p-2 text-right">{t.cw_minus_q_ms !== null ? t.cw_minus_q_ms.toFixed(2) : 'null'}</td>
                          <td className="p-2 text-right font-bold">{t.gp_ms !== null ? t.gp_ms.toFixed(3) : 'null'}</td>
                          <td className="p-2">{t.racog_p_eligibility}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Selected Trial Detail Inspector */}
          {selectedTrial && (
            <div className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs" data-testid="trial-detail-inspector">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
                <div>
                  <div className="text-xs font-mono text-[#097009] dark:text-[#86EFAC] font-semibold">SELECTED CONTROLLED TRIAL DETAIL</div>
                  <h3 className="text-base font-bold font-mono text-foreground">{selectedTrial.public_trial_id}</h3>
                </div>
                <button
                  type="button"
                  onClick={() => onInspectInDecomposition(selectedTrial.public_trial_id)}
                  className="px-3 py-1.5 rounded-lg bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] text-xs font-semibold cursor-pointer"
                >
                  Open in Signed Decomposition →
                </button>
              </div>

              <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                <div className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
                  <div className="font-sans font-semibold text-muted-foreground">Classification &amp; Status</div>
                  <div>Exp / Cond: {selectedTrial.experiment_id} / {selectedTrial.condition_label}</div>
                  <div>Variant: {selectedTrial.variant_id}</div>
                  <div>Status: {selectedTrial.status}</div>
                  <div>RVC Status: {selectedTrial.rvc_status}</div>
                </div>
                <div className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
                  <div className="font-sans font-semibold text-muted-foreground">RACOG Opportunity Gaps</div>
                  <div>GP (RACOG-P): {selectedTrial.gp_ms !== null ? `${selectedTrial.gp_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>GO (RACOG-O): {selectedTrial.go_ms !== null ? `${selectedTrial.go_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>Kπ (Cπ − CO): {selectedTrial.k_pi_ms !== null ? `${selectedTrial.k_pi_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>Cw − Q: {selectedTrial.cw_minus_q_ms !== null ? `${selectedTrial.cw_minus_q_ms.toFixed(3)} ms` : 'null'}</div>
                </div>
                <div className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
                  <div className="font-sans font-semibold text-muted-foreground">4 Signed Components</div>
                  <div>ΔI: {selectedTrial.delta_i_ms !== null ? `${selectedTrial.delta_i_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>ΔF: {selectedTrial.delta_f_ms !== null ? `${selectedTrial.delta_f_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>ΔS: {selectedTrial.delta_s_ms !== null ? `${selectedTrial.delta_s_ms.toFixed(4)} ms` : 'null'}</div>
                  <div>ΔT: {selectedTrial.delta_t_ms !== null ? `${selectedTrial.delta_t_ms.toFixed(4)} ms` : 'null'}</div>
                </div>
                <div className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
                  <div className="font-sans font-semibold text-muted-foreground">DNS &amp; Eligibility</div>
                  <div>Eligibility: {selectedTrial.racog_p_eligibility}</div>
                  <div>A / AAAA RTT: {selectedTrial.matched_a_rtt_ms?.toFixed(2) ?? 'null'} / {selectedTrial.matched_aaaa_rtt_ms?.toFixed(2) ?? 'null'} ms</div>
                  <div>HTTPS RTT: {selectedTrial.matched_https_rtt_ms?.toFixed(2) ?? 'null'} ms</div>
                  <div>Service State: {selectedTrial.dns_service_state ?? 'null'}</div>
                </div>
              </div>
            </div>
          )}
        </div>
      ) : (
        /* Strictly Separate Retrospective Browser Section */
        <div className="space-y-5" data-testid="retrospective-browser-section">
          <div className="rounded-xl border border-sky-500/40 bg-sky-500/10 p-4 text-xs text-sky-950 dark:text-sky-200 space-y-1">
            <div className="font-bold">
              Separated Retrospective Browser RACOG Evaluation (562 Attempts Across October &amp; December 2026)
            </div>
            <p>
              {retrospective?.disclaimer ??
                'Retrospective browser evaluation kept strictly separate from controlled confirmatory RVC experiments and never joined to N2 trial bundles via speculative mappings.'}
            </p>
          </div>

          {retroLoading || !retrospective ? (
            <div className="rounded-xl border border-border bg-card p-8 text-center text-xs text-muted-foreground">
              Loading authentic retrospective browser RACOG dataset…
            </div>
          ) : (
            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="text-sm font-bold text-foreground">
                  Analytical Population Strata (<code>{retroScope}</code>)
                </div>
                <div className="flex flex-wrap gap-2 text-xs">
                  <select
                    aria-label="Select retrospective analytical population"
                    value={retroScope}
                    onChange={(e) => setRetroScope(e.target.value)}
                    className="px-2.5 py-1 rounded border border-border bg-background font-mono"
                  >
                    <option value="ALL_ELIGIBLE_TOTAL">ALL_ELIGIBLE_TOTAL</option>
                    <option value="COMPLETE_DECOMPOSITION">COMPLETE_DECOMPOSITION</option>
                    <option value="STRICT_SUPPORTED_CHRONOLOGY">STRICT_SUPPORTED_CHRONOLOGY</option>
                    <option value="FALLBACK_INTERPRETATION_ELIGIBLE">FALLBACK_INTERPRETATION_ELIGIBLE</option>
                  </select>
                  <select
                    aria-label="Filter retrospective campaign"
                    value={retroCampaign}
                    onChange={(e) => setRetroCampaign(e.target.value)}
                    className="px-2.5 py-1 rounded border border-border bg-background font-mono"
                  >
                    <option value="ALL">October &amp; December</option>
                    <option value="october">October 2026</option>
                    <option value="december">December 2026</option>
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto rounded-lg border border-border">
                <table className="w-full text-xs">
                  <thead className="bg-muted/40 border-b border-border text-left">
                    <tr>
                      <th className="p-2">Campaign</th>
                      <th className="p-2">Scenario</th>
                      <th className="p-2">Browser</th>
                      <th className="p-2 text-right">Elig / Orig</th>
                      <th className="p-2 text-right">Mean GP</th>
                      <th className="p-2 text-right">Mean ΔI</th>
                      <th className="p-2 text-right">Mean ΔF</th>
                      <th className="p-2 text-right">Mean ΔT</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y font-mono">
                    {retroStatsRows.map((r, i) => (
                      <tr key={`${r.campaign_id}-${r.scenario_id}-${r.browser}-${i}`}>
                        <td className="p-2 font-sans">{r.campaign_id}</td>
                        <td className="p-2 font-bold">{r.scenario_id}</td>
                        <td className="p-2 font-sans">{r.browser}</td>
                        <td className="p-2 text-right">{r.n_eligible} / {r.n_original}</td>
                        <td className="p-2 text-right font-bold">{r.mean_gp_ms !== null ? `${r.mean_gp_ms.toFixed(2)} ms` : 'null'}</td>
                        <td className="p-2 text-right">{r.mean_delta_i_ms !== null ? `${r.mean_delta_i_ms.toFixed(2)}` : 'null'}</td>
                        <td className="p-2 text-right">{r.mean_delta_f_ms !== null ? `${r.mean_delta_f_ms.toFixed(2)}` : 'null'}</td>
                        <td className="p-2 text-right">{r.mean_delta_t_ms !== null ? `${r.mean_delta_t_ms.toFixed(2)}` : 'null'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
