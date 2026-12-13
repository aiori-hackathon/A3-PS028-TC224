import React, { useCallback, useEffect, useRef, useState } from 'react';
import type {
  RacogE6SensitivityRow,
  RacogPublicSummary,
  RacogRetrospectiveBrowserDataset,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import {
  type RacogVerificationReport,
  type VerifiedRacogManifest,
  fetchVerifiedRacogE6Sensitivity,
  fetchVerifiedRacogRetrospectiveBrowser,
  fetchVerifiedRacogSummary,
  fetchVerifiedRacogValidationTrials,
  verifyRacogArtifacts,
} from '@/lib/research/racog-research-adapter';
import { RacogMetricComparison } from './racog-metric-comparison';
import { RacogDecompositionPanel } from './racog-decomposition-panel';
import { RacogPolicyExplorer } from './racog-policy-explorer';
import { RacogValidationLab } from './racog-validation-lab';
import { RacogTrialExplorer } from './racog-trial-explorer';
import { RacogProvenancePanel } from './racog-provenance-panel';
import { AlertTriangle, CheckCircle2, ShieldCheck } from 'lucide-react';

export type RacogTabId =
  | 'metric-comparison'
  | 'decomposition'
  | 'policy-sensitivity'
  | 'experiments'
  | 'trial-explorer'
  | 'provenance';

const TABS: Array<{ id: RacogTabId; label: string }> = [
  { id: 'metric-comparison', label: 'A · Metric Comparison' },
  { id: 'decomposition', label: 'B · RACOG Decomposition' },
  { id: 'policy-sensitivity', label: 'C · Reference Policy Analysis' },
  { id: 'experiments', label: 'D · Experimental Validation' },
  { id: 'trial-explorer', label: 'E · Individual Trial Explorer' },
  { id: 'provenance', label: 'F · Scientific Provenance' },
];

export const RacogDashboard: React.FC = () => {
  const [summary, setSummary] = useState<RacogPublicSummary | null>(null);
  const [manifest, setManifest] = useState<VerifiedRacogManifest | null>(null);
  const [loading, setLoading] = useState(true);
  const [integrityError, setIntegrityError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<RacogTabId>('metric-comparison');

  // Lazy-loaded verified datasets
  const [trials, setTrials] = useState<RacogValidationTrial[]>([]);
  const [trialsLoading, setTrialsLoading] = useState(false);
  const [selectedTrialId, setSelectedTrialId] = useState<string>('');

  const [e6Rows, setE6Rows] = useState<RacogE6SensitivityRow[]>([]);
  const [e6Loading, setE6Loading] = useState(false);

  const [retrospective, setRetrospective] = useState<RacogRetrospectiveBrowserDataset | null>(null);
  const [retroLoading, setRetroLoading] = useState(false);

  const [provReport, setProvReport] = useState<RacogVerificationReport | null>(null);
  const [provLoading, setProvLoading] = useState(false);
  const loadedAssetsRef = useRef<Set<string>>(new Set(['racog_summary.json']));

  // Initial verified load of SHA256SUMS + racog_summary.json
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setIntegrityError(null);
    fetchVerifiedRacogSummary({ signal: controller.signal })
      .then(({ summary: s, manifest: m }) => {
        setSummary(s);
        setManifest(m);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return;
        setIntegrityError(err?.message || 'RACOG scientific assets failed verification or are unavailable.');
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, []);

  // Lazy-load 960 confirmatory trials when entering B, D, E, or F
  useEffect(() => {
    if (!manifest || trials.length > 0) return;
    if (
      activeTab !== 'decomposition' &&
      activeTab !== 'experiments' &&
      activeTab !== 'trial-explorer' &&
      activeTab !== 'provenance'
    ) {
      return;
    }
    const controller = new AbortController();
    setTrialsLoading(true);
    fetchVerifiedRacogValidationTrials(manifest.manifestMap, { signal: controller.signal })
      .then((ds) => {
        loadedAssetsRef.current.add('racog_validation_trials.json');
        setTrials(ds.trials);
        setSelectedTrialId((prev) => prev || ds.trials.find((t) => t.experiment_id === 'E2')?.public_trial_id || ds.trials[0]?.public_trial_id || '');
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return;
        setIntegrityError(err?.message || 'Failed to verify confirmatory validation trials.');
      })
      .finally(() => setTrialsLoading(false));
    return () => controller.abort();
  }, [manifest, activeTab, trials.length]);

  // Lazy-load E6 270 sensitivity rows when entering C
  useEffect(() => {
    if (!manifest || e6Rows.length > 0 || activeTab !== 'policy-sensitivity') return;
    const controller = new AbortController();
    setE6Loading(true);
    fetchVerifiedRacogE6Sensitivity(manifest.manifestMap, { signal: controller.signal })
      .then((ds) => {
        loadedAssetsRef.current.add('racog_e6_sensitivity.json');
        setE6Rows(ds.rows);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return;
        setIntegrityError(err?.message || 'Failed to verify E6 sensitivity matrix.');
      })
      .finally(() => setE6Loading(false));
    return () => controller.abort();
  }, [manifest, activeTab, e6Rows.length]);

  // Lazy-load Retrospective Browser dataset when entering B (timeline) or E (separate browser section)
  useEffect(() => {
    if (!manifest || !summary?.has_retrospective_browser_data || retrospective) return;
    if (activeTab !== 'decomposition' && activeTab !== 'trial-explorer') return;
    if (!manifest.manifestMap['racog_retrospective_browser.json']) return;
    const controller = new AbortController();
    setRetroLoading(true);
    fetchVerifiedRacogRetrospectiveBrowser(manifest.manifestMap, { signal: controller.signal })
      .then((ds) => {
        loadedAssetsRef.current.add('racog_retrospective_browser.json');
        setRetrospective(ds);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return;
        setIntegrityError(err?.message || 'Failed to verify retrospective RACOG browser dataset.');
      })
      .finally(() => setRetroLoading(false));
    return () => controller.abort();
  }, [manifest, summary, activeTab, retrospective]);

  const refreshVerification = useCallback(() => {
    setProvLoading(true);
    verifyRacogArtifacts({ loadedAssets: Array.from(loadedAssetsRef.current) })
      .then(setProvReport)
      .finally(() => setProvLoading(false));
  }, []);

  useEffect(() => {
    if (activeTab === 'provenance' && summary) {
      refreshVerification();
    }
  }, [activeTab, summary, refreshVerification]);

  if (loading) {
    return (
      <div className="rounded-xl border border-border bg-card p-8 text-center text-sm text-foreground/80">
        Verifying SHA-256 manifest and loading RACOG v0.3 scientific datasets…
      </div>
    );
  }

  if (integrityError || !summary) {
    return (
      <div
        data-testid="racog-integrity-error-panel"
        className="rounded-xl border border-destructive/50 bg-destructive/10 p-6 space-y-2 text-sm"
      >
        <div className="font-semibold text-destructive flex items-center gap-2">
          <AlertTriangle className="size-4 shrink-0" />
          RACOG v0.3 Scientific Data Unavailable or Integrity Verification Failed (Fail-Closed)
        </div>
        <p className="text-foreground/85">{integrityError}</p>
        <p className="text-xs text-foreground/75">
          RACOG Research Studio fails closed whenever <code>/data/racog/SHA256SUMS</code> or any scientific JSON artifact is missing, altered, or untrusted rather than rendering unverified numbers.
        </p>
      </div>
    );
  }

  const pop = summary.populations;
  const corr = summary.evaluations.corrected_reanalysis;
  const selectedTrial = trials.find((t) => t.public_trial_id === selectedTrialId) ?? null;

  return (
    <div className="space-y-6" data-testid="racog-dashboard">
      {/* Compact Scientific Overview Strip */}
      <div className="rounded-xl border border-border bg-card/90 p-4 space-y-3 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#097009]/10 text-[#097009] dark:text-[#86EFAC] border border-[#097009]/30 text-xs font-mono font-semibold">
            <ShieldCheck className="size-3.5" />
            Controlled Laboratory Research Results — Not Live Visitor Measurements
          </div>
          <div className="inline-flex items-center gap-1.5 text-xs font-mono text-[#097009] dark:text-[#86EFAC] font-semibold max-w-full break-all">
            <CheckCircle2 className="size-3.5 shrink-0" />
            <span>{corr.verdict} ({corr.passed_count}/{corr.total_count} criteria)</span>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs" data-testid="racog-overview-counts">
          <div className="rounded-lg border border-border bg-background/80 p-2.5">
            <div className="text-muted-foreground">Genuine Acquisitions</div>
            <div className="text-base font-bold font-mono text-foreground">{pop.total_mandatory_acquisitions.toLocaleString()}</div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-2.5">
            <div className="text-muted-foreground">Pilot Observations</div>
            <div className="text-base font-bold font-mono text-foreground">{pop.pilot_observations}</div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-2.5">
            <div className="text-muted-foreground">Calibration Probes</div>
            <div className="text-base font-bold font-mono text-foreground">{pop.calibration_observations.toLocaleString()}</div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-2.5">
            <div className="text-muted-foreground">Confirmatory Trials</div>
            <div className="text-base font-bold font-mono text-foreground">{pop.confirmatory_observations}</div>
            <div className="text-[10px] font-mono text-muted-foreground">940 eligible · 20 E5 timeouts</div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-2.5">
            <div className="text-muted-foreground">Experimental Cells</div>
            <div className="text-base font-bold font-mono text-foreground">{pop.confirmatory_cells} ({pop.controlled_experiments} Exps)</div>
          </div>
          <div className="rounded-lg border border-[#097009]/30 bg-[#097009]/5 p-2.5">
            <div className="text-[#097009] dark:text-[#86EFAC]">Corrected Criteria</div>
            <div className="text-base font-bold font-mono text-[#097009] dark:text-[#86EFAC]">{corr.passed_count}/{corr.total_count} PASS</div>
          </div>
        </div>
      </div>

      {/* Section Navigation Tabs (matching Comparative Research Dashboard conventions) */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-2" role="tablist" aria-label="RACOG research sections">
        {TABS.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`racog-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 text-xs sm:text-sm rounded-lg font-medium border transition-colors cursor-pointer ${
                active
                  ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] border-[#097009]'
                  : 'bg-card text-foreground/80 border-border hover:bg-muted/50'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Active Section */}
      {activeTab === 'metric-comparison' && <RacogMetricComparison summary={summary} />}

      {activeTab === 'decomposition' && (
        <RacogDecompositionPanel
          trials={trials}
          trialsLoading={trialsLoading}
          selectedTrialId={selectedTrialId}
          onSelectTrialId={setSelectedTrialId}
          retrospectiveTrials={retrospective?.trials ?? []}
          retroLoading={retroLoading}
        />
      )}

      {activeTab === 'policy-sensitivity' && (
        <RacogPolicyExplorer summary={summary} e6Rows={e6Rows} e6Loading={e6Loading} />
      )}

      {activeTab === 'experiments' && (
        <RacogValidationLab summary={summary} trials={trials} trialsLoading={trialsLoading} />
      )}

      {activeTab === 'trial-explorer' && (
        <RacogTrialExplorer
          trials={trials}
          trialsLoading={trialsLoading}
          selectedTrialId={selectedTrialId}
          onSelectTrialId={setSelectedTrialId}
          onInspectInDecomposition={(id) => {
            setSelectedTrialId(id);
            setActiveTab('decomposition');
          }}
          retrospective={retrospective}
          retroLoading={retroLoading}
        />
      )}

      {activeTab === 'provenance' && (
        <RacogProvenancePanel
          summary={summary}
          trials={trials}
          selectedTrial={selectedTrial}
          provReport={provReport}
          provLoading={provLoading}
          onRefreshVerification={refreshVerification}
        />
      )}
    </div>
  );
};
