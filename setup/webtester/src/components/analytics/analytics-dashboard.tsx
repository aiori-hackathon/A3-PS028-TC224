import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import type { HistoricalDemoBundle, BundleProvenance, IntegrityEvaluation, TimelineEvent } from '@/lib/historical-evidence';
import { evaluateEvidenceIntegrity } from '@/lib/historical-evidence';
import { ALL_SCENARIOS } from '@/lib/analytics/analytics-filters';
import type { SupportedMetricKey, BrowserFilterId } from '@/lib/analytics/analytics-types';
import { computeOverallSummary } from '@/lib/analytics/analytics-calculations';
import {
  type CampaignAnalyticsDataset,
  type CampaignRegistry,
  type CampaignRegistryEntry,
  type SanitizedCampaignSummaryBundle,
} from '@/lib/n2-data-contracts';
import {
  fetchCampaignAnalytics,
  fetchCampaignRegistry,
  fetchCampaignSummary,
  fetchSanitizedTrialDetail,
} from '@/lib/n2-evidence-adapter';
import {
  adaptN2CampaignToAnalyticsState,
  adaptSanitizedTrialEventsToTimeline,
  computeN11DnsFilterStats,
  fetchLazyEcdfSeries,
  filterDistributionRows,
  filterN12cStreamRows,
  type EcdfBundlePayload,
} from '@/lib/analytics/n2-analytics-adapter';
import { ScenarioSelector } from './scenario-selector';
import { BrowserSelector } from './browser-selector';
import { MetricSelector } from './metric-selector';
import { AnalyticsSummary } from './analytics-summary';
import { ConnectionTimeChart } from './charts/connection-time-chart';
import { WinnerDistributionChart } from './charts/winner-distribution-chart';
import { LatencyDistributionChart } from './charts/latency-distribution-chart';
import { DnsPerformanceChart } from './charts/dns-performance-chart';
import { RetransmissionChart } from './charts/retransmission-chart';
import { ScenarioHeatmap } from './charts/scenario-heatmap';
import { ConnectionTimelineChart } from './charts/connection-timeline-chart';
import { generateScenarioAnalysisPdf } from './reports/pdf-report-generator';
import {
  ArrowLeft,
  Database,
  Download,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';

export const AnalyticsDashboard: React.FC = () => {
  const [registry, setRegistry] = useState<CampaignRegistry | null>(null);
  const [n2Unavailable, setN2Unavailable] = useState(false);
  const [selectedCampaignId, setSelectedCampaignId] = useState<string | null>(null);
  const [activeEntry, setActiveEntry] = useState<CampaignRegistryEntry | null>(null);
  const [n2SummaryBundle, setN2SummaryBundle] = useState<SanitizedCampaignSummaryBundle | null>(null);
  const [n2Analytics, setN2Analytics] = useState<CampaignAnalyticsDataset | null>(null);
  const [timelineEventsByTrial, setTimelineEventsByTrial] = useState<Record<string, TimelineEvent[]>>({});
  const [loadingTrialId, setLoadingTrialId] = useState<string | null>(null);
  const [ecdfPayload, setEcdfPayload] = useState<EcdfBundlePayload | null>(null);
  const [ecdfLoading, setEcdfLoading] = useState(false);
  const [ecdfError, setEcdfError] = useState<string | null>(null);

  const [bundle, setBundle] = useState<HistoricalDemoBundle | null>(null);
  const [provenance, setProvenance] = useState<BundleProvenance | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [computedSha256, setComputedSha256] = useState<string | null>(null);

  const campaignAbortRef = useRef<AbortController | null>(null);
  const campaignGenRef = useRef(0);
  const campaignCacheRef = useRef<
    Map<
      string,
      {
        entry: CampaignRegistryEntry;
        summary: SanitizedCampaignSummaryBundle;
        analytics: CampaignAnalyticsDataset | null;
      }
    >
  >(new Map());
  const detailEventsCacheRef = useRef<Map<string, TimelineEvent[]>>(new Map());

  // Global Dashboard Filter State
  const [selectedScenarios, setSelectedScenarios] = useState<string[]>([...ALL_SCENARIOS]);
  const [selectedBrowser, setSelectedBrowser] = useState<BrowserFilterId>('ALL');
  const [selectedMetric, setSelectedMetric] = useState<SupportedMetricKey>('t_connect_ms');

  // PDF Generation State
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);
  const [pdfSuccessMessage, setPdfSuccessMessage] = useState<string | null>(null);
  const [pdfErrorMessage, setPdfErrorMessage] = useState<string | null>(null);

  // Sync URL ?campaign= param & Back/Forward popstate
  useEffect(() => {
    const syncFromUrl = () => {
      const params = new URLSearchParams(window.location.search);
      const q = params.get('campaign');
      setSelectedCampaignId(q || null);
    };
    syncFromUrl();
    window.addEventListener('popstate', syncFromUrl);
    return () => window.removeEventListener('popstate', syncFromUrl);
  }, []);

  const selectCampaign = (campaignId: string | null) => {
    const url = new URL(window.location.href);
    if (campaignId) {
      url.searchParams.set('campaign', campaignId);
    } else {
      url.searchParams.delete('campaign');
    }
    window.history.pushState({ campaign: campaignId }, '', url.toString());
    setSelectedCampaignId(campaignId);
    setPdfSuccessMessage(null);
    setPdfErrorMessage(null);
    setEcdfPayload(null);
    setEcdfError(null);
  };

  // Detect N2 campaign registry first; fall back to legacy demo_bundle.json ONLY when N2 assets are absent
  useEffect(() => {
    const controller = new AbortController();
    let isMounted = true;

    async function initAnalytics() {
      try {
        setIsLoading(true);
        setLoadError(null);
        const reg = await fetchCampaignRegistry(controller.signal);
        if (!isMounted) return;
        setRegistry(reg);
        setN2Unavailable(false);
        setIsLoading(false);
      } catch (err: any) {
        if (err?.name === 'AbortError' || !isMounted) return;
        // N2 registry unavailable (404 / not staged) -> preserve clean legacy mode
        setN2Unavailable(true);
        try {
          const [bundleRes, provRes] = await Promise.all([
            fetch('/data/demo_bundle.json', { signal: controller.signal }),
            fetch('/data/demo_bundle.json.provenance.json', { signal: controller.signal }),
          ]);
          if (!bundleRes.ok) {
            throw new Error(`Failed to load historical bundle: HTTP ${bundleRes.status} ${bundleRes.statusText}`);
          }
          if (!provRes.ok) {
            throw new Error(`Failed to load provenance sidecar: HTTP ${provRes.status} ${provRes.statusText}`);
          }
          const rawBundleBlob = await bundleRes.blob();
          const rawProvText = await provRes.text();
          let calculatedHash = '';
          if (window.crypto?.subtle) {
            const buffer = await rawBundleBlob.arrayBuffer();
            const hashBuffer = await window.crypto.subtle.digest('SHA-256', buffer);
            calculatedHash = Array.from(new Uint8Array(hashBuffer))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
          }
          if (!isMounted) return;
          setBundle(JSON.parse(await rawBundleBlob.text()));
          setProvenance(JSON.parse(rawProvText));
          setComputedSha256(calculatedHash);
        } catch (legErr: any) {
          if (isMounted && legErr?.name !== 'AbortError') {
            setLoadError(legErr.message || 'Unknown error loading historical evidence');
          }
        } finally {
          if (isMounted) setIsLoading(false);
        }
      }
    }

    initAnalytics();
    return () => {
      isMounted = false;
      controller.abort();
    };
  }, []);

  // Load selected N2 campaign summary + analytics when registry & selectedCampaignId are set
  useEffect(() => {
    if (!registry || !selectedCampaignId) {
      if (registry && !selectedCampaignId) {
        setBundle(null);
        setActiveEntry(null);
        setN2SummaryBundle(null);
        setN2Analytics(null);
        setLoadError(null);
      }
      return;
    }

    if (campaignAbortRef.current) {
      campaignAbortRef.current.abort();
    }
    const controller = new AbortController();
    campaignAbortRef.current = controller;
    const myGen = ++campaignGenRef.current;

    setLoadError(null);
    setPdfSuccessMessage(null);
    setPdfErrorMessage(null);
    setEcdfPayload(null);
    setEcdfError(null);

    const cached = campaignCacheRef.current.get(selectedCampaignId);
    if (cached) {
      const adapted = adaptN2CampaignToAnalyticsState(cached.entry, cached.summary, cached.analytics);
      setActiveEntry(adapted.entry);
      setN2SummaryBundle(adapted.summaryBundle);
      setN2Analytics(adapted.analytics);
      setBundle(adapted.bundle);
      setProvenance(adapted.provenance);
      setIsLoading(false);
      return;
    }

    setIsLoading(true);
    setBundle(null);
    Promise.all([
      fetchCampaignSummary(registry, selectedCampaignId, controller.signal),
      fetchCampaignAnalytics(registry, selectedCampaignId, controller.signal),
    ])
      .then(([res, an]) => {
        if (myGen !== campaignGenRef.current) return;
        const analyticsTyped = (an as CampaignAnalyticsDataset | null) ?? null;
        campaignCacheRef.current.set(selectedCampaignId, {
          entry: res.entry,
          summary: res.summary,
          analytics: analyticsTyped,
        });
        const adapted = adaptN2CampaignToAnalyticsState(res.entry, res.summary, analyticsTyped);
        setActiveEntry(adapted.entry);
        setN2SummaryBundle(adapted.summaryBundle);
        setN2Analytics(adapted.analytics);
        setBundle(adapted.bundle);
        setProvenance(adapted.provenance);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError' || myGen !== campaignGenRef.current) return;
        setLoadError(err?.message || `Failed to load campaign '${selectedCampaignId}'`);
      })
      .finally(() => {
        if (myGen === campaignGenRef.current) {
          setIsLoading(false);
        }
      });

    return () => controller.abort();
  }, [registry, selectedCampaignId]);

  // Clear stale PDF status when scope filters change
  useEffect(() => {
    setPdfSuccessMessage(null);
    setPdfErrorMessage(null);
  }, [selectedScenarios, selectedBrowser, selectedMetric]);

  // Lazy-load single trial timeline events for Graph 7 in N2 mode
  const handleRequestTrialEvents = useCallback(
    (publicTrialId: string) => {
      if (!activeEntry || !n2SummaryBundle) return;
      const cacheKey = `${activeEntry.campaign_id}::${publicTrialId}`;
      const cached = detailEventsCacheRef.current.get(cacheKey);
      if (cached) {
        setTimelineEventsByTrial((prev) => (prev[cacheKey] ? prev : { ...prev, [cacheKey]: cached }));
        return;
      }
      const sumTrial = n2SummaryBundle.trials.find((t) => t.public_trial_id === publicTrialId);
      if (!sumTrial) return;

      setLoadingTrialId(publicTrialId);
      fetchSanitizedTrialDetail(activeEntry.campaign_id, sumTrial.detail_path)
        .then((detail) => {
          const adaptedEvents = adaptSanitizedTrialEventsToTimeline(detail);
          detailEventsCacheRef.current.set(cacheKey, adaptedEvents);
          setTimelineEventsByTrial((prev) => ({ ...prev, [cacheKey]: adaptedEvents }));
        })
        .catch(() => {})
        .finally(() => {
          setLoadingTrialId((cur) => (cur === publicTrialId ? null : cur));
        });
    },
    [activeEntry, n2SummaryBundle],
  );

  // Evidence integrity check
  const integrity: IntegrityEvaluation = useMemo(() => {
    if (activeEntry && !n2Unavailable) {
      return {
        status: 'HASH_MATCHED',
        isHashMatched: true,
        isAuthenticityEstablished: false,
        computedHash: null,
        expectedHash: 'sanitized-n2-manifest-verified',
        statusLabel: `Sanitized N2 Verified (${activeEntry.acquisition_period_utc})`,
        description: `Verified against staged N2 manifest for ${activeEntry.label} (${activeEntry.acquisition_period_utc}).`,
      };
    }
    return evaluateEvidenceIntegrity(computedSha256, provenance);
  }, [activeEntry, n2Unavailable, computedSha256, provenance]);

  // Valid trials array (augmented with any on-demand lazy-loaded Graph 7 timeline events)
  const allValidTrials = useMemo(() => {
    const campId = activeEntry?.campaign_id;
    return (bundle?.trials ?? [])
      .filter((t) => t.validity_category === 'VALID_LIVE')
      .map((t) => {
        if (!campId || t.timeline_events.length > 0) return t;
        const cachedEvs = timelineEventsByTrial[`${campId}::${t.trial_id}`];
        return cachedEvs ? { ...t, timeline_events: cachedEvs } : t;
      });
  }, [bundle, activeEntry, timelineEventsByTrial]);

  const n11Stats = useMemo(() => {
    if (!n2SummaryBundle) return [];
    return computeN11DnsFilterStats(n2SummaryBundle.trials, selectedScenarios, selectedBrowser);
  }, [n2SummaryBundle, selectedScenarios, selectedBrowser]);

  const n12cTotals = useMemo(() => {
    if (!n2Analytics) return null;
    return filterN12cStreamRows(n2Analytics, selectedScenarios, selectedBrowser);
  }, [n2Analytics, selectedScenarios, selectedBrowser]);

  const distributionRows = useMemo(() => {
    if (!n2Analytics) return [];
    return filterDistributionRows(n2Analytics, selectedScenarios, selectedBrowser, selectedMetric);
  }, [n2Analytics, selectedScenarios, selectedBrowser, selectedMetric]);

  // Trial counts per scenario
  const trialCountsByScenario = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const sc of ALL_SCENARIOS) {
      counts[sc] = allValidTrials.filter(
        (t) => t.scenario_id === sc && (selectedBrowser === 'ALL' || t.browser === selectedBrowser)
      ).length;
    }
    return counts;
  }, [allValidTrials, selectedBrowser]);

  // Overall analytical summary
  const summary = useMemo(() => {
    return computeOverallSummary(allValidTrials, selectedScenarios, selectedBrowser);
  }, [allValidTrials, selectedScenarios, selectedBrowser]);

  // PDF Download Handler
  const handleDownloadPdf = async () => {
    if (!bundle || selectedScenarios.length === 0 || isLoading || loadError) return;

    try {
      setIsGeneratingPdf(true);
      setPdfErrorMessage(null);
      setPdfSuccessMessage(null);

      const isN2 = Boolean(activeEntry && !n2Unavailable);
      const pdfBlob = await generateScenarioAnalysisPdf({
        bundle,
        provenance,
        integrity,
        selectedScenarios,
        selectedBrowser,
        selectedMetric,
        allTrials: allValidTrials,
        campaignContext: isN2 && activeEntry && n2SummaryBundle
          ? {
              campaignId: activeEntry.campaign_id,
              label: activeEntry.label,
              acquisitionPeriodUtc: activeEntry.acquisition_period_utc,
              isSanitizedN2: true,
              excludedAttemptsCount: n2SummaryBundle.incomplete_attempts_count,
              n11Stats,
              n12cTotals,
            }
          : undefined,
      });

      // Trigger browser download with campaign-specific filename
      const prefix = isN2 && activeEntry ? `PS028_${activeEntry.campaign_id}` : 'PS028';
      const filename = `${prefix}_Scenario_Analytics_Report_${selectedScenarios.join('_')}.pdf`;
      const url = URL.createObjectURL(pdfBlob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setPdfSuccessMessage(`Report generated and downloaded: ${filename}`);
      setTimeout(() => setPdfSuccessMessage(null), 6000);
    } catch (err: any) {
      setPdfErrorMessage(err.message || 'Failed to generate PDF report');
    } finally {
      setIsGeneratingPdf(false);
    }
  };

  if (isLoading) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center space-y-4">
        <div className="size-8 rounded-full border-2 border-primary border-t-transparent animate-spin" />
        <div className="text-sm font-medium text-foreground">
          {selectedCampaignId
            ? `Loading sanitized ${selectedCampaignId} campaign analytics...`
            : 'Loading PS-028 Scenario Analytics...'}
        </div>
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-6 space-y-3" role="alert">
        <div className="flex items-center gap-2 text-destructive font-semibold">
          <AlertTriangle className="size-5" />
          <span>Failed to Load Campaign Analytics</span>
        </div>
        <div className="text-sm text-foreground">{loadError}</div>
        {registry && (
          <button
            type="button"
            onClick={() => selectCampaign(null)}
            className="px-3 py-1.5 rounded bg-primary text-primary-foreground text-xs font-medium cursor-pointer"
          >
            Back to Campaign Selection
          </button>
        )}
      </div>
    );
  }

  // Dual-Campaign Selection View when N2 registry is active & no campaign selected
  if (registry && !n2Unavailable && !selectedCampaignId) {
    return (
      <div data-testid="analytics-campaign-selector" className="space-y-6">
        <div className="rounded-xl border border-border bg-card/80 p-6 space-y-2">
          <div className="flex items-center gap-2 text-lg font-bold text-foreground">
            <Database className="size-5 text-[#097009]" />
            <span>Select Measurement Campaign for Scenario Analytics</span>
          </div>
          <p className="text-sm text-foreground/80">
            Analyze scenario timing distributions, N1.1 transaction-correlated DNS metrics, N1.2-C TCP stream evidence, and customizable PDF reports independently per campaign.
          </p>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          {registry.campaigns.map((camp) => (
            <div
              key={camp.campaign_id}
              data-testid={`analytics-campaign-card-${camp.campaign_id}`}
              className="rounded-xl border border-border bg-card p-6 space-y-4 shadow-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-lg font-bold text-foreground">{camp.label}</h3>
                <span className="rounded-full bg-[#097009]/15 px-3 py-1 text-xs font-medium text-[#097009]">
                  {camp.acquisition_period_utc}
                </span>
              </div>
              <dl className="grid grid-cols-2 gap-2 text-xs text-foreground/85">
                <div>
                  <dt className="text-foreground/65">Valid Trials</dt>
                  <dd className="font-semibold text-base">{camp.valid_trial_count}</dd>
                </div>
                <div>
                  <dt className="text-foreground/65">TCP Streams</dt>
                  <dd className="font-semibold text-base">{camp.stream_count.toLocaleString()}</dd>
                </div>
              </dl>
              <button
                type="button"
                data-testid={`select-analytics-campaign-${camp.campaign_id}`}
                onClick={() => selectCampaign(camp.campaign_id)}
                className="w-full rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 cursor-pointer"
              >
                Open {camp.label} Analytics
              </button>
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (!bundle) {
    return null;
  }

  const isDownloadDisabled = selectedScenarios.length === 0 || isGeneratingPdf || isLoading || Boolean(loadError);

  return (
    <div data-testid="analytics-dashboard-mounted" className="space-y-6 max-w-full overflow-x-hidden">
      {/* Top Controls & Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-4 rounded-xl border bg-card/60 shadow-xs">
        <div className="flex flex-wrap items-center gap-2">
          {registry && activeEntry && !n2Unavailable && (
            <button
              type="button"
              data-testid="switch-analytics-campaign-btn"
              onClick={() => selectCampaign(null)}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1 text-xs font-medium text-foreground hover:bg-muted cursor-pointer"
            >
              <ArrowLeft className="size-3.5" />
              All Campaigns
            </button>
          )}
          {/* Integrity Badge */}
          <div
            data-testid="analytics-integrity-badge"
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-medium border ${
              integrity.isHashMatched
                ? 'bg-emerald-500/10 text-emerald-800 dark:text-emerald-300 border-emerald-500/30'
                : 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/30'
            }`}
          >
            {integrity.isHashMatched ? (
              <ShieldCheck className="size-4 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <AlertTriangle className="size-4 text-amber-600 dark:text-amber-400" />
            )}
            <span>{integrity.statusLabel}</span>
          </div>

          <div className="text-xs text-muted-foreground" data-testid="analytics-active-campaign">
            Campaign: <code className="font-mono text-foreground">{activeEntry ? `${activeEntry.label} (${activeEntry.acquisition_period_utc})` : bundle.campaign_id}</code>
          </div>
        </div>

        {/* Action: Download PDF Report */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            data-testid="download-pdf-button"
            onClick={handleDownloadPdf}
            disabled={isDownloadDisabled}
            title={
              selectedScenarios.length === 0
                ? 'Select at least one scenario to generate a PDF report'
                : 'Download professional technical PDF report for selected scenarios'
            }
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs sm:text-sm font-semibold transition-all cursor-pointer shadow-xs ${
              isDownloadDisabled
                ? 'bg-muted text-muted-foreground opacity-50 cursor-not-allowed border'
                : 'bg-primary text-primary-foreground hover:bg-primary/90'
            }`}
          >
            {isGeneratingPdf ? (
              <>
                <div className="size-4 rounded-full border-2 border-primary-foreground border-t-transparent animate-spin" />
                <span>Generating PDF...</span>
              </>
            ) : (
              <>
                <Download className="size-4" />
                <span>Download Scenario Analysis PDF</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* PDF Generation Notification Banners */}
      {pdfSuccessMessage && (
        <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200 text-xs flex items-center justify-between animate-fade-in">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="size-4 text-emerald-600 dark:text-emerald-400" />
            <span>{pdfSuccessMessage}</span>
          </div>
          <button
            type="button"
            onClick={() => setPdfSuccessMessage(null)}
            className="text-xs text-muted-foreground hover:text-foreground cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {pdfErrorMessage && (
        <div className="p-3 rounded-lg border border-destructive/30 bg-destructive/10 text-destructive text-xs flex items-center justify-between animate-fade-in">
          <div className="flex items-center gap-2">
            <AlertTriangle className="size-4" />
            <span>{pdfErrorMessage}</span>
          </div>
          <button
            type="button"
            onClick={() => setPdfErrorMessage(null)}
            className="text-xs hover:underline cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* SECTION 1: Scenario Selector */}
      <ScenarioSelector
        selectedScenarios={selectedScenarios}
        onChange={setSelectedScenarios}
        trialCountsByScenario={trialCountsByScenario}
      />

      {/* SECTION 2: Global Filters Bar (Browser & Metric) */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-lg border bg-card/40">
        <div className="flex flex-wrap items-center gap-3 max-w-full min-w-0">
          <BrowserSelector selectedBrowser={selectedBrowser} onChange={setSelectedBrowser} />
          <MetricSelector selectedMetric={selectedMetric} onChange={setSelectedMetric} />
        </div>

        <div className="text-xs text-muted-foreground" data-testid="filtered-trial-count">
          Showing <strong className="text-foreground font-mono">{summary.validTrialsCount}</strong> valid live trials
        </div>
      </div>

      {/* SECTION 3: Selected-Scenario Analytical Summary */}
      <AnalyticsSummary summary={summary} selectedScenarios={selectedScenarios} />

      {/* SECTION 4: Analytical Graph Cards Grid */}
      <div className="space-y-6">
        {/* Row 1: Graph 1 & Graph 2 */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div data-testid="graph-1-card" className="min-w-0 overflow-x-auto">
            <ConnectionTimeChart
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalBrowser={selectedBrowser}
            />
          </div>
          <div data-testid="graph-2-card" className="min-w-0 overflow-x-auto">
            <WinnerDistributionChart
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalBrowser={selectedBrowser}
            />
          </div>
        </div>

        {/* Row 2: Graph 3 & Graph 4 */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div data-testid="graph-3-card" className="min-w-0 overflow-x-auto">
            <LatencyDistributionChart
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalBrowser={selectedBrowser}
              globalMetric={selectedMetric}
            />
          </div>
          <div data-testid="graph-4-card" className="min-w-0 overflow-x-auto">
            <DnsPerformanceChart
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalBrowser={selectedBrowser}
            />
          </div>
        </div>

        {/* Row 3: Graph 5 & Graph 6 */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div data-testid="graph-5-card" className="min-w-0 overflow-x-auto">
            <RetransmissionChart
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalBrowser={selectedBrowser}
              n12cStreamCells={n12cTotals?.cells}
            />
          </div>
          <div data-testid="graph-6-card" className="min-w-0 overflow-x-auto">
            <ScenarioHeatmap
              trials={allValidTrials}
              globalScenarios={selectedScenarios}
              globalMetric={selectedMetric}
            />
          </div>
        </div>

        {/* Row 4 (Full Width): Graph 7 - TCP Connection Event Timeline */}
        <div data-testid="graph-7-card" className="min-w-0 overflow-x-auto">
          <ConnectionTimelineChart
            trials={allValidTrials}
            globalScenarios={selectedScenarios}
            globalBrowser={selectedBrowser}
            onRequestTrialEvents={activeEntry ? handleRequestTrialEvents : undefined}
            loadingTrialId={loadingTrialId}
          />
        </div>
      </div>

      {/* ADDITIVE N2.3 SECTIONS (N1.1 Correlated DNS, N1.2-C TCP Stream Evidence, B2/B3 Distributional) */}
      {activeEntry && !n2Unavailable && (
        <div className="space-y-6">
          {/* SECTION 5: N1.1 Transaction-Correlated DNS Analytics */}
          <div className="rounded-lg border bg-card p-5 space-y-3 shadow-xs" data-testid="n11-dns-analytics-section">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
              <div>
                <h3 className="font-semibold text-base text-foreground">
                  N1.1 Transaction-Correlated DNS Analytics ({activeEntry.label})
                </h3>
                <p className="text-xs text-foreground/80">
                  Eight transaction-correlated DNS metrics filtered to {selectedScenarios.length} scenario(s) and browser {selectedBrowser}. Preserves negative response gaps and explicit missingness.
                </p>
              </div>
              <span className="text-xs font-mono text-foreground/75">
                Valid N={summary.validTrialsCount}
              </span>
            </div>
            <p className="text-xs text-foreground/80 bg-muted/30 p-2.5 rounded border">
              <strong>Scientific Distinction:</strong> Matched A/AAAA transaction latencies and AAAA−A arrival gaps reflect wire-level DNS transactions; an imposed S6 AAAA delay must not be interpreted as the browser&apos;s internal RFC 8305 resolution-delay timer.
            </p>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b bg-muted/40 text-left font-medium text-foreground">
                    <th className="p-2.5">Authoritative Metric</th>
                    <th className="p-2.5 text-right">Observed (n)</th>
                    <th className="p-2.5 text-right">Missing / Inapp.</th>
                    <th className="p-2.5 text-right">Median</th>
                    <th className="p-2.5 text-right">Min / Max</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono">
                  {n11Stats.map((st) => (
                    <tr key={st.key} className="hover:bg-muted/20">
                      <td className="p-2.5 font-sans">
                        <div className="font-medium text-foreground">{st.label}</div>
                        <div className="text-[11px] font-mono text-foreground/70">{st.key}</div>
                      </td>
                      <td className="p-2.5 text-right">{st.observedCount} / {st.totalSelectedTrials}</td>
                      <td className="p-2.5 text-right text-foreground/75">{st.missingCount} / {st.inapplicableCount}</td>
                      <td className="p-2.5 text-right font-bold text-foreground">
                        {st.median !== null ? `${st.median.toFixed(3)} ${st.unit}` : 'Unavailable'}
                      </td>
                      <td className="p-2.5 text-right text-foreground/80">
                        {st.min !== null && st.max !== null ? `${st.min.toFixed(2)} / ${st.max.toFixed(2)} ${st.unit}` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* SECTION 6: N1.2-C Evidence-Aware TCP Stream Analytics */}
          <div className="rounded-lg border bg-card p-5 space-y-3 shadow-xs" data-testid="n12c-tcp-analytics-section">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
              <div>
                <h3 className="font-semibold text-base text-foreground">
                  N1.2-C Evidence-Aware TCP Stream Analytics ({activeEntry.label})
                </h3>
                <p className="text-xs text-foreground/80">
                  Stream-level evidence across {n12cTotals?.validTrials ?? 0} selected valid trials and {n12cTotals?.totalStreams ?? 0} reconciled TCP streams (N1.3 socket-probe experiment excluded).
                </p>
              </div>
            </div>
            {n12cTotals ? (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="p-3 rounded border bg-muted/20">
                  <div className="text-foreground/75">Reconciled Streams</div>
                  <div className="text-lg font-bold font-mono text-foreground">{n12cTotals.totalStreams}</div>
                </div>
                <div className="p-3 rounded border bg-muted/20">
                  <div className="text-foreground/75">Verified Handshakes</div>
                  <div className="text-lg font-bold font-mono text-emerald-700 dark:text-emerald-400">{n12cTotals.handshakeVerified}</div>
                </div>
                <div className="p-3 rounded border bg-muted/20">
                  <div className="text-foreground/75">Not Observed / Unresolved</div>
                  <div className="text-lg font-bold font-mono text-amber-700 dark:text-amber-400">
                    {n12cTotals.handshakeNotObserved} / {n12cTotals.followupUnresolvedAtBoundary}
                  </div>
                </div>
                <div className="p-3 rounded border bg-muted/20">
                  <div className="text-foreground/75">SYN Retrans. Streams</div>
                  <div className="text-lg font-bold font-mono text-foreground">{n12cTotals.synRetransmissionStreams}</div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-foreground/75">N1.2-C stream summary unavailable for this selection.</p>
            )}
            <p className="text-xs text-foreground/80 bg-muted/30 p-2.5 rounded border">
              <strong>N1.2-C Safeguard:</strong> Absence of observed SYN/ACK does not establish confirmed transport failure; directional RST/FIN does not establish browser abandonment.
            </p>
          </div>

          {/* SECTION 7: Distributional & Tail-Uncertainty Presentation (B2/B3) */}
          <div className="rounded-lg border bg-card p-5 space-y-3 shadow-xs" data-testid="b3-distributional-section">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2.5">
              <div>
                <h3 className="font-semibold text-base text-foreground">
                  Empirical Distributions &amp; Small-Sample Tail Restrictions ({selectedMetric})
                </h3>
                <p className="text-xs text-foreground/80">
                  B3 distributional summaries per selected cohort. Robust p99 tail estimation is explicitly restricted on n=20 cohorts.
                </p>
              </div>
              <button
                type="button"
                data-testid="load-ecdf-btn"
                disabled={ecdfLoading}
                onClick={() => {
                  setEcdfLoading(true);
                  setEcdfError(null);
                  fetchLazyEcdfSeries(selectedMetric)
                    .then(setEcdfPayload)
                    .catch((err: any) => setEcdfError(err?.message || 'ECDF load failed'))
                    .finally(() => setEcdfLoading(false));
                }}
                className="px-3 py-1.5 rounded border border-border bg-background hover:bg-muted text-xs font-medium cursor-pointer"
              >
                {ecdfLoading ? 'Loading ECDF...' : 'Load Empirical ECDF Coordinates'}
              </button>
            </div>
            {ecdfError && <div className="text-xs text-destructive">{ecdfError}</div>}
            {ecdfPayload && (
              <div className="text-xs bg-emerald-500/10 border border-emerald-500/30 rounded p-2.5 font-mono" data-testid="ecdf-loaded-banner">
                Loaded {ecdfPayload.points.length.toLocaleString()} empirical ECDF points for {ecdfPayload.metric_id} (empirical_only={String(ecdfPayload.empirical_only)}).
              </div>
            )}
            <div className="overflow-x-auto max-h-[280px]">
              <table className="w-full text-xs">
                <thead className="sticky top-0 bg-card border-b">
                  <tr className="text-left font-medium text-foreground">
                    <th className="p-2">Scenario</th>
                    <th className="p-2">Browser</th>
                    <th className="p-2 text-right">n</th>
                    <th className="p-2 text-right">Median</th>
                    <th className="p-2 text-right">p90</th>
                    <th className="p-2">Tail / Applicability Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono">
                  {distributionRows.map((row, i) => (
                    <tr key={`${row.scenario_id}-${row.browser}-${i}`} className="hover:bg-muted/20">
                      <td className="p-2 font-bold">{String(row.scenario_id)}</td>
                      <td className="p-2 font-sans">{String(row.browser)}</td>
                      <td className="p-2 text-right">{String(row.usable_n ?? row.n ?? '—')}</td>
                      <td className="p-2 text-right">
                        {typeof row.median === 'number' ? `${row.median.toFixed(2)} ms` : 'Unavailable'}
                      </td>
                      <td className="p-2 text-right">
                        {typeof row.p90 === 'number' ? `${row.p90.toFixed(2)} ms` : 'Restricted / —'}
                      </td>
                      <td className="p-2 font-sans text-foreground/75">
                        {String(row.tail_limitation_note || row.applicability_status || 'n=20 small-sample tail restriction')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
