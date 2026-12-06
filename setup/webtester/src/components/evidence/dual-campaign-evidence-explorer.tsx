import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  type CampaignRegistry,
  type CampaignRegistryEntry,
  type SanitizedCampaignSummaryBundle,
  type SanitizedTrialDetail,
  type SanitizedTrialSummary,
} from '@/lib/n2-data-contracts.ts';
import {
  buildCampaignCohortMatrix,
  buildCampaignInvariants,
  buildTrialPdfReportDocument,
  deriveWinningFamily,
  evaluateCampaignRfcChecks,
  fetchCampaignAnalytics,
  fetchCampaignRegistry,
  fetchCampaignSummary,
  fetchSanitizedTrialDetail,
  formatNullableMetric,
  LEGACY_DNS_LABELS,
  N11_CORRELATED_DNS_LABELS,
  type ProvenanceVerificationReport,
  resolveTimelineEventSource,
  type SanitizedCampaignAnalytics,
  verifyPublicSanitizedArtifacts,
} from '@/lib/n2-evidence-adapter.ts';
import { AUTHORITATIVE_SCENARIOS } from '@/lib/historical-evidence.ts';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Database,
  Download,
  Lock,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SkipBack,
  SkipForward,
} from 'lucide-react';

interface DualCampaignProps {
  onFallbackLegacyOctober?: () => void;
}

export const DualCampaignEvidenceExplorer: React.FC<DualCampaignProps> = ({
  onFallbackLegacyOctober,
}) => {
  const [registry, setRegistry] = useState<CampaignRegistry | null>(null);
  const [registryError, setRegistryError] = useState<string | null>(null);
  const [n2Unavailable, setN2Unavailable] = useState(false);

  const [selectedCampaignId, setSelectedCampaignId] = useState<string | null>(null);
  const [activeEntry, setActiveEntry] = useState<CampaignRegistryEntry | null>(null);
  const [summaryBundle, setSummaryBundle] = useState<SanitizedCampaignSummaryBundle | null>(null);
  const [campaignAnalytics, setCampaignAnalytics] = useState<SanitizedCampaignAnalytics | null>(null);
  const [campaignError, setCampaignError] = useState<string | null>(null);
  const [isLoadingCampaign, setIsLoadingCampaign] = useState(false);

  const [activeTab, setActiveTab] = useState<'overview' | 'comparison' | 'trials' | 'detail' | 'exclusions' | 'provenance' | 'rfc'>('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [scenarioFilter, setScenarioFilter] = useState('ALL');
  const [browserFilter, setBrowserFilter] = useState('ALL');
  const [classificationFilter, setClassificationFilter] = useState('ALL');
  const [sortField, setSortField] = useState<'repetition' | 't_connect_ms' | 'cad_ms'>('repetition');
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 20;

  const [selectedTrialId, setSelectedTrialId] = useState<string | null>(null);
  const [trialDetail, setTrialDetail] = useState<SanitizedTrialDetail | null>(null);
  const [isLoadingDetail, setIsLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  // Authentic Packet Replay & Timeline filter state
  const [replayIndex, setReplayIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<0.25 | 0.5 | 1 | 2>(1);
  const [followActiveEvent, setFollowActiveEvent] = useState(true);
  const [timelineSourceFilter, setTimelineSourceFilter] = useState('ALL');
  const [timelineSearch, setTimelineSearch] = useState('');
  const timelineContainerRef = useRef<HTMLDivElement | null>(null);
  const activeTimelineRowRef = useRef<HTMLTableRowElement | null>(null);

  // Client-side Cryptographic Provenance Verification state
  const [provenanceReport, setProvenanceReport] = useState<ProvenanceVerificationReport | null>(null);
  const [isVerifyingProvenance, setIsVerifyingProvenance] = useState(false);
  const [copiedHashKey, setCopiedHashKey] = useState<string | null>(null);
  const provenanceGenRef = useRef(0);

  // Async race & cache protection
  const campaignAbortRef = useRef<AbortController | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);
  const campaignGenRef = useRef(0);
  const detailGenRef = useRef(0);
  const summaryCacheRef = useRef<Map<string, { entry: CampaignRegistryEntry; summary: SanitizedCampaignSummaryBundle; analytics: SanitizedCampaignAnalytics | null }>>(new Map());
  const detailCacheRef = useRef<Map<string, SanitizedTrialDetail>>(new Map());

  const resetCampaignScopedState = () => {
    setIsPlaying(false);
    setReplayIndex(0);
    setSelectedTrialId(null);
    setTrialDetail(null);
    setDetailError(null);
    setProvenanceReport(null);
    setSearchQuery('');
    setScenarioFilter('ALL');
    setBrowserFilter('ALL');
    setClassificationFilter('ALL');
    setSortField('repetition');
    setCurrentPage(1);
    setActiveTab((prev) => (prev === 'detail' ? 'overview' : prev));
    if (detailAbortRef.current) {
      detailAbortRef.current.abort();
      detailAbortRef.current = null;
    }
    detailGenRef.current += 1;
  };

  // Initial registry load & URL query parameter handling
  useEffect(() => {
    const controller = new AbortController();
    async function init() {
      try {
        const reg = await fetchCampaignRegistry(controller.signal);
        setRegistry(reg);
        const params = new URLSearchParams(window.location.search);
        const qCamp = params.get('campaign');
        if (qCamp) {
          setSelectedCampaignId(qCamp);
        }
      } catch (err: any) {
        if (err?.name === 'AbortError') return;
        const params = new URLSearchParams(window.location.search);
        const qCamp = params.get('campaign');
        if (!qCamp && onFallbackLegacyOctober) {
          setN2Unavailable(true);
        } else {
          setRegistryError(
            qCamp
              ? `N2 dual-campaign assets are not staged in this build; cannot load '${qCamp}' without misrepresenting October data.`
              : err?.message || 'Unable to load campaign registry.',
          );
        }
      }
    }
    init();
    const onPopState = () => {
      const qCamp = new URLSearchParams(window.location.search).get('campaign');
      if (!qCamp) {
        resetCampaignScopedState();
        setSummaryBundle(null);
        setActiveEntry(null);
        setCampaignError(null);
      }
      setSelectedCampaignId(qCamp);
    };
    window.addEventListener('popstate', onPopState);
    return () => {
      controller.abort();
      window.removeEventListener('popstate', onPopState);
    };
  }, []);

  // Load selected campaign summary when selectedCampaignId & registry are ready
  useEffect(() => {
    if (!registry || !selectedCampaignId) return;

    if (campaignAbortRef.current) {
      campaignAbortRef.current.abort();
    }
    const controller = new AbortController();
    campaignAbortRef.current = controller;
    const myGen = ++campaignGenRef.current;

    resetCampaignScopedState();
    setCampaignError(null);
    setSummaryBundle(null);
    setCampaignAnalytics(null);
    setActiveEntry(null);

    const cached = summaryCacheRef.current.get(selectedCampaignId);
    if (cached) {
      setActiveEntry(cached.entry);
      setSummaryBundle(cached.summary);
      setCampaignAnalytics(cached.analytics);
      setIsLoadingCampaign(false);
      return;
    }

    setIsLoadingCampaign(true);
    Promise.all([
      fetchCampaignSummary(registry, selectedCampaignId, controller.signal),
      fetchCampaignAnalytics(registry, selectedCampaignId, controller.signal).catch(() => null),
    ])
      .then(([res, analytics]) => {
        if (myGen !== campaignGenRef.current) return;
        summaryCacheRef.current.set(selectedCampaignId, { ...res, analytics });
        setActiveEntry(res.entry);
        setSummaryBundle(res.summary);
        setCampaignAnalytics(analytics);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError' || myGen !== campaignGenRef.current) return;
        setCampaignError(err?.message || `Failed to load campaign '${selectedCampaignId}'`);
      })
      .finally(() => {
        if (myGen === campaignGenRef.current) {
          setIsLoadingCampaign(false);
        }
      });

    return () => controller.abort();
  }, [registry, selectedCampaignId]);

  // Lazy load trial detail when a trial is selected
  useEffect(() => {
    if (!selectedCampaignId || !selectedTrialId || !summaryBundle) return;
    const summaryTrial = summaryBundle.trials.find((t) => t.public_trial_id === selectedTrialId);
    if (!summaryTrial) return;

    const cacheKey = `${selectedCampaignId}::${selectedTrialId}`;
    const cached = detailCacheRef.current.get(cacheKey);
    if (cached) {
      setTrialDetail(cached);
      setDetailError(null);
      setReplayIndex(0);
      setIsPlaying(false);
      return;
    }

    if (detailAbortRef.current) {
      detailAbortRef.current.abort();
    }
    const controller = new AbortController();
    detailAbortRef.current = controller;
    const myGen = ++detailGenRef.current;

    setIsLoadingDetail(true);
    setDetailError(null);
    setIsPlaying(false);
    setReplayIndex(0);

    fetchSanitizedTrialDetail(selectedCampaignId, summaryTrial.detail_path, controller.signal)
      .then((detail) => {
        if (myGen !== detailGenRef.current) return;
        detailCacheRef.current.set(cacheKey, detail);
        setTrialDetail(detail);
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError' || myGen !== detailGenRef.current) return;
        setDetailError(err?.message || 'Failed to load trial detail');
      })
      .finally(() => {
        if (myGen === detailGenRef.current) {
          setIsLoadingDetail(false);
        }
      });

    return () => controller.abort();
  }, [selectedCampaignId, selectedTrialId, summaryBundle]);

  // Authentic replay playback timer (single clean timer, speed-aware)
  useEffect(() => {
    if (!isPlaying || !trialDetail) return;
    const total = trialDetail.timeline_events.length;
    if (total === 0 || replayIndex >= total - 1) {
      setIsPlaying(false);
      return;
    }
    const intervalMs = { 0.25: 4000, 0.5: 2000, 1: 1000, 2: 500 }[playbackSpeed];
    const timer = window.setTimeout(() => {
      setReplayIndex((idx) => Math.min(idx + 1, total - 1));
    }, intervalMs);
    return () => window.clearTimeout(timer);
  }, [isPlaying, replayIndex, trialDetail, playbackSpeed]);

  // Automatic internal timeline container scrolling (never scrolls outer page)
  useEffect(() => {
    if (!followActiveEvent || activeTab !== 'detail' || !trialDetail) return;
    const container = timelineContainerRef.current;
    const row = activeTimelineRowRef.current;
    if (!container || !row) return;
    const containerRect = container.getBoundingClientRect();
    const rowRect = row.getBoundingClientRect();
    const targetTop =
      container.scrollTop +
      (rowRect.top - containerRect.top) -
      containerRect.height / 2 +
      rowRect.height / 2;
    const clampedTop = Math.max(0, Math.min(targetTop, container.scrollHeight - container.clientHeight));
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    container.scrollTo({
      top: clampedTop,
      behavior: prefersReducedMotion ? 'auto' : 'smooth',
    });
  }, [replayIndex, followActiveEvent, activeTab, trialDetail, timelineSourceFilter, timelineSearch]);

  const runProvenanceVerification = (campaignId: string, loadedTrialId: string | null) => {
    const myGen = ++provenanceGenRef.current;
    setIsVerifyingProvenance(true);
    verifyPublicSanitizedArtifacts({
      campaignId,
      loadedTrialId,
    })
      .then((report) => {
        if (myGen !== provenanceGenRef.current) return;
        setProvenanceReport(report);
      })
      .finally(() => {
        if (myGen === provenanceGenRef.current) {
          setIsVerifyingProvenance(false);
        }
      });
  };

  useEffect(() => {
    if (!selectedCampaignId) return;
    runProvenanceVerification(selectedCampaignId, selectedTrialId);
  }, [selectedCampaignId, selectedTrialId]);

  const handleSelectCampaign = (cid: string | null) => {
    const url = new URL(window.location.href);
    if (cid) {
      url.searchParams.set('campaign', cid);
    } else {
      url.searchParams.delete('campaign');
      resetCampaignScopedState();
      setSummaryBundle(null);
      setActiveEntry(null);
      setCampaignError(null);
    }
    window.history.pushState({ campaign: cid }, '', url.toString());
    setSelectedCampaignId(cid);
  };

  const filteredTrials = useMemo(() => {
    if (!summaryBundle) return [];
    const q = searchQuery.trim().toLowerCase();
    const list = summaryBundle.trials.filter((t) => {
      if (scenarioFilter !== 'ALL' && t.scenario_id !== scenarioFilter) return false;
      if (browserFilter !== 'ALL' && t.browser !== browserFilter) return false;
      if (classificationFilter !== 'ALL' && t.classification !== classificationFilter) return false;
      if (q && !t.public_trial_id.toLowerCase().includes(q) && !t.classification.toLowerCase().includes(q)) return false;
      return true;
    });
    return [...list].sort((a: SanitizedTrialSummary, b: SanitizedTrialSummary) => {
      if (sortField === 'repetition') {
        return a.scenario_id.localeCompare(b.scenario_id) || a.browser.localeCompare(b.browser) || a.repetition - b.repetition;
      }
      const av = a.metrics[sortField] ?? Number.POSITIVE_INFINITY;
      const bv = b.metrics[sortField] ?? Number.POSITIVE_INFINITY;
      return av - bv;
    });
  }, [summaryBundle, searchQuery, scenarioFilter, browserFilter, classificationFilter, sortField]);

  const cohortMatrix = useMemo(() => {
    if (!summaryBundle) return [];
    return buildCampaignCohortMatrix(summaryBundle, campaignAnalytics);
  }, [summaryBundle, campaignAnalytics]);

  const rfcChecks = useMemo(() => {
    if (!activeEntry || !summaryBundle) return [];
    return evaluateCampaignRfcChecks(activeEntry, summaryBundle);
  }, [activeEntry, summaryBundle]);

  const campaignInvariants = useMemo(() => {
    if (!activeEntry || !summaryBundle) return [];
    return buildCampaignInvariants(activeEntry, summaryBundle, campaignAnalytics);
  }, [activeEntry, summaryBundle, campaignAnalytics]);

  const filteredTimelineEvents = useMemo(() => {
    if (!trialDetail?.timeline_events) return [];
    const q = timelineSearch.trim().toLowerCase();
    return trialDetail.timeline_events.filter((ev) => {
      const resolved = resolveTimelineEventSource(ev);
      if (timelineSourceFilter !== 'ALL' && resolved.source !== timelineSourceFilter) return false;
      if (q) {
        const matchType = ev.event_type.toLowerCase().includes(q);
        const matchDetails = ev.details.toLowerCase().includes(q);
        const matchStream = (ev.stream_id || '').toLowerCase().includes(q);
        if (!matchType && !matchDetails && !matchStream) return false;
      }
      return true;
    });
  }, [trialDetail, timelineSourceFilter, timelineSearch]);

  if (n2Unavailable && onFallbackLegacyOctober) {
    return (
      <div className="rounded-xl border border-border bg-card/80 p-6 space-y-4">
        <div className="flex items-center gap-2 text-foreground font-semibold">
          <Database className="size-5" />
          <span>Legacy Historical Bundle Mode (N2 Dual-Campaign Assets Not Staged)</span>
        </div>
        <p className="text-sm text-foreground/80">
          Sanitized dual-campaign N2 assets are not staged in this build. You may inspect the verified legacy October 2026 bundle below.
        </p>
        <button
          type="button"
          onClick={onFallbackLegacyOctober}
          className="inline-flex items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 cursor-pointer"
        >
          Open Legacy October Explorer
        </button>
      </div>
    );
  }

  if (registryError) {
    return (
      <div className="rounded-xl border border-destructive/40 bg-destructive/10 p-6 space-y-3" role="alert">
        <div className="flex items-center gap-2 text-destructive font-semibold">
          <AlertTriangle className="size-5" />
          <span>Campaign Evidence Unavailable</span>
        </div>
        <p className="text-sm text-foreground">{registryError}</p>
      </div>
    );
  }

  if (!registry) {
    return (
      <div className="rounded-xl border border-border bg-card/60 p-8 text-center text-sm text-foreground/80">
        Loading verified dual-campaign registry...
      </div>
    );
  }

  // Initial Campaign Selection View
  if (!selectedCampaignId) {
    return (
      <section aria-label="Campaign Selection" className="space-y-6">
        <div className="rounded-xl border border-border bg-card/70 p-6">
          <h2 className="font-redaction text-2xl font-bold text-[#097009]">Select Measurement Campaign</h2>
          <p className="mt-1 text-sm text-foreground/80">
            Choose an authentic PS-028 browser measurement campaign to inspect trials, N1.1 DNS correlations, N1.2-C TCP stream evidence, and recorded packet timelines.
          </p>
          <div className="mt-6 grid gap-6 md:grid-cols-2">
            {registry.campaigns.map((camp) => (
              <div
                key={camp.campaign_id}
                data-testid={`campaign-card-${camp.campaign_id}`}
                className="rounded-xl border border-border bg-card p-6 flex flex-col justify-between gap-4"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="font-redaction text-xl font-bold text-[#097009]">{camp.label}</h3>
                    <span className="rounded-md border border-border bg-background/70 px-2.5 py-0.5 text-xs font-medium text-foreground">
                      {camp.acquisition_period_utc}
                    </span>
                  </div>
                  <dl className="grid grid-cols-2 gap-2 pt-2 text-sm text-foreground/90">
                    <div>
                      <dt className="text-xs text-foreground/70">Valid Trials</dt>
                      <dd className="font-semibold">{camp.valid_trial_count} ({camp.incomplete_attempt_count} incomplete)</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-foreground/70">Scenarios</dt>
                      <dd className="font-semibold">{camp.scenarios.length} ({camp.scenarios[0]}–{camp.scenarios[camp.scenarios.length - 1]})</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-foreground/70">TCP Streams</dt>
                      <dd className="font-semibold">{camp.stream_count.toLocaleString()}</dd>
                    </div>
                    <div>
                      <dt className="text-xs text-foreground/70">Packet Events</dt>
                      <dd className="font-semibold">{camp.packet_event_count.toLocaleString()}</dd>
                    </div>
                  </dl>
                  <p className="text-xs text-foreground/75 pt-1">
                    Browsers: {Object.entries(camp.browsers).map(([b, v]) => `${b} (${v})`).join(', ')}
                  </p>
                </div>
                <button
                  type="button"
                  data-testid={`select-campaign-${camp.campaign_id}`}
                  onClick={() => handleSelectCampaign(camp.campaign_id)}
                  className="inline-flex items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 cursor-pointer"
                >
                  Inspect {camp.label}
                </button>
              </div>
            ))}
          </div>
        </div>
      </section>
    );
  }

  // Unknown campaign or load error state
  if (campaignError) {
    return (
      <div className="rounded-xl border border-destructive/40 bg-destructive/10 p-6 space-y-4" role="alert">
        <div className="flex items-center gap-2 text-destructive font-semibold">
          <AlertTriangle className="size-5" />
          <span>Invalid or Unavailable Campaign</span>
        </div>
        <p className="text-sm text-foreground">{campaignError}</p>
        <button
          type="button"
          onClick={() => handleSelectCampaign(null)}
          className="inline-flex items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 cursor-pointer"
        >
          <ArrowLeft className="size-4" />
          Return to Campaign Selection
        </button>
      </div>
    );
  }

  if (isLoadingCampaign || !summaryBundle || !activeEntry) {
    return (
      <div className="rounded-xl border border-border bg-card/60 p-8 text-center text-sm text-foreground/80">
        Loading sanitized evidence for <strong>{selectedCampaignId}</strong>...
      </div>
    );
  }

  const ipv6Count = summaryBundle.trials.filter((t) => t.classification === 'DIRECT_IPV6').length;
  const fallbackCount = summaryBundle.trials.filter((t) => t.classification === 'IPV6_TO_IPV4_FALLBACK').length;

  return (
    <div className="space-y-6">
      {/* Campaign Header Bar */}
      <div className="rounded-xl border border-border bg-card p-4 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <ShieldCheck className="size-5 text-[#097009]" />
          <div>
            <div className="font-semibold text-foreground" data-testid="active-campaign-banner">
              {activeEntry.label} ({activeEntry.acquisition_period_utc})
            </div>
            <div className="text-xs text-foreground/75">
              {summaryBundle.valid_trials_count} valid trials · {summaryBundle.incomplete_attempts_count} incomplete ·{' '}
              {summaryBundle.stream_count.toLocaleString()} streams · {summaryBundle.packet_event_count.toLocaleString()} events
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {registry.campaigns.map((c) => (
            <button
              key={c.campaign_id}
              type="button"
              onClick={() => handleSelectCampaign(c.campaign_id)}
              disabled={c.campaign_id === activeEntry.campaign_id}
              className={`rounded-md px-3 py-1.5 text-xs font-medium border border-border cursor-pointer ${
                c.campaign_id === activeEntry.campaign_id
                  ? 'bg-primary text-primary-foreground'
                  : 'bg-background/80 text-foreground hover:bg-background'
              }`}
            >
              {c.label}
            </button>
          ))}
          <button
            type="button"
            data-testid="switch-campaign-btn"
            onClick={() => handleSelectCampaign(null)}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-background/80 px-3 py-1.5 text-xs font-medium text-foreground hover:bg-background cursor-pointer"
          >
            <ArrowLeft className="size-3.5" />
            All Campaigns
          </button>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-3">
        {(
          [
            ['overview', 'Campaign Overview'],
            ['comparison', 'Cross-Browser Comparison'],
            ['trials', `Trial Explorer (${summaryBundle.valid_trials_count})`],
            ['detail', 'Trial Inspector & Replay'],
            ['exclusions', `Exclusions (${summaryBundle.incomplete_attempts_count})`],
            ['provenance', 'Provenance'],
            ['rfc', 'RFC Checks'],
          ] as const
        ).map(([tabId, label]) => (
          <button
            key={tabId}
            type="button"
            data-testid={`tab-${tabId}`}
            onClick={() => setActiveTab(tabId)}
            className={`rounded-md px-3 py-1.5 text-sm font-medium border border-border cursor-pointer ${
              activeTab === tabId ? 'bg-primary text-primary-foreground' : 'bg-card/60 text-foreground hover:bg-card'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Overview Tab */}
      {activeTab === 'overview' && (
        <div className="space-y-6" data-testid="overview-panel">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-4">
            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Valid Live Trials</div>
              <div className="text-2xl font-bold mt-1 text-primary">{summaryBundle.valid_trials_count}</div>
              <div className="text-xs text-foreground/75 mt-1">{summaryBundle.recorded_attempts_count} total recorded attempts</div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Excluded Attempts</div>
              <div className="text-2xl font-bold mt-1 text-red-600 dark:text-red-400">
                {summaryBundle.incomplete_attempts_count}
              </div>
              <div className="text-xs text-foreground/75 mt-1">
                {summaryBundle.incomplete_attempts_count === 0 ? 'Zero teardown exclusions' : 'Isolated teardown failures'}
              </div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Controlled Scenarios</div>
              <div className="text-2xl font-bold mt-1 text-primary">{activeEntry.scenarios.length}</div>
              <div className="text-xs text-foreground/75 mt-1">S0 (Baseline dual-stack) to S6 (Delayed AAAA)</div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Browser Cohorts</div>
              <div className="text-2xl font-bold mt-1 text-primary">2</div>
              <div className="text-xs text-foreground/75 mt-1">Chrome &amp; Firefox ({ipv6Count} IPv6 / {fallbackCount} Fallback)</div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Multi-Source Events</div>
              <div className="text-2xl font-bold mt-1 text-primary">{summaryBundle.packet_event_count.toLocaleString()}</div>
              <div className="text-xs text-foreground/75 mt-1">
                {summaryBundle.trials.reduce((s, t) => s + t.event_count, 0).toLocaleString()} valid +{' '}
                {summaryBundle.incomplete_attempts.reduce((s, e) => s + e.event_count, 0).toLocaleString()} exclusion
              </div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Authoritative TCP Streams</div>
              <div className="text-2xl font-bold mt-1 text-primary">{summaryBundle.stream_count.toLocaleString()}</div>
              <div className="text-xs text-foreground/75 mt-1">N1.2-C evidence-aware flows</div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">S5 HTTP/1.1 Subflows</div>
              <div className="text-2xl font-bold mt-1 text-primary">
                {campaignInvariants.find((c) => c.name === 'S5 HTTP/1.1 Subflows')?.actual ?? 'Unavailable'}
              </div>
              <div className="text-xs text-foreground/75 mt-1">Observed in S5 (N1.2-C Telemetry)</div>
            </div>

            <div className="p-4 rounded-lg border bg-card shadow-xs">
              <div className="text-xs font-medium text-foreground/80 uppercase tracking-wider">Sanitized Provenance</div>
              <div className="text-xl font-bold mt-1 text-emerald-700 dark:text-emerald-400">N2.1 Verified</div>
              <div className="text-xs text-foreground/75 mt-1">{activeEntry.acquisition_period_utc}</div>
            </div>
          </div>

          {/* Authoritative Evidence Cross-Checks */}
          <div className="rounded-lg border bg-card p-5 space-y-4" data-testid="cross-checks-panel">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-3">
              <div>
                <h3 className="text-base font-semibold text-foreground">Authoritative Evidence Cross-Checks</h3>
                <p className="text-xs text-foreground/80">
                  Campaign-aware reconciliation for {activeEntry.label} ({activeEntry.acquisition_period_utc}), distinguishing frontend-recomputed checks from offline-verified and sanitized-unavailable fields.
                </p>
              </div>
              {(() => {
                const failed = campaignInvariants.filter((i) => i.status === 'FAILED').length;
                const verified = campaignInvariants.filter((i) => i.status === 'VERIFIED').length;
                const offline = campaignInvariants.filter((i) => i.status === 'OFFLINE_VERIFIED').length;
                return (
                  <span
                    data-testid="invariants-status-badge"
                    className={`text-xs font-mono px-2.5 py-1 rounded border ${
                      failed > 0
                        ? 'bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/20'
                        : 'bg-emerald-500/10 text-emerald-900 dark:text-emerald-300 border-emerald-500/30'
                    }`}
                  >
                    {failed > 0
                      ? `${failed} Invariant Failed`
                      : `${verified + offline} / ${campaignInvariants.length} Verified`}
                  </span>
                );
              })()}
            </div>

            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {campaignInvariants.map((chk) => (
                <div
                  key={chk.name}
                  data-testid={`invariant-card-${chk.name}`}
                  className={`p-3 rounded-xl border flex flex-col justify-between ${
                    chk.status === 'VERIFIED' || chk.status === 'OFFLINE_VERIFIED'
                      ? 'border-emerald-600/100 bg-emerald-500/18'
                      : chk.status === 'UNAVAILABLE'
                      ? 'border-amber-500/40 bg-amber-500/10'
                      : 'border-destructive/40 bg-destructive/10'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-sm font-semibold text-foreground">{chk.name}</span>
                    {chk.status === 'VERIFIED' || chk.status === 'OFFLINE_VERIFIED' ? (
                      <CheckCircle2 className="size-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    ) : chk.status === 'FAILED' ? (
                      <AlertTriangle className="size-4 text-destructive shrink-0 mt-0.5" />
                    ) : (
                      <Clock className="size-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    )}
                  </div>
                  <div className="mt-2 font-mono">
                    <span className="text-base font-bold text-foreground">{chk.actual}</span>
                  </div>
                  <p className="text-xs text-foreground/80 mt-1">{chk.description}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Quick Action Cards */}
          <div className="grid sm:grid-cols-2 gap-4 pt-2">
            <button
              type="button"
              onClick={() => setActiveTab('comparison')}
              className="p-5 rounded-lg border bg-card hover:border-primary cursor-pointer transition-all flex items-center justify-between group text-left"
            >
              <div>
                <h4 className="font-semibold text-base group-hover:text-primary transition-colors">
                  Inspect Scenario &amp; Browser Matrix
                </h4>
                <p className="text-xs text-foreground/80 mt-1">
                  Compare median t_connect_ms and t_setup_total_ms across all 14 empirical cohorts in {activeEntry.label}.
                </p>
              </div>
              <ArrowRight className="size-5 text-foreground/70 group-hover:text-primary group-hover:translate-x-1 transition-all shrink-0" />
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('trials')}
              className="p-5 rounded-lg border bg-card hover:border-primary cursor-pointer transition-all flex items-center justify-between group text-left"
            >
              <div>
                <h4 className="font-semibold text-base group-hover:text-primary transition-colors">
                  Search &amp; Filter {summaryBundle.valid_trials_count} Trials
                </h4>
                <p className="text-xs text-foreground/80 mt-1">
                  Query trials by scenario, browser, classification, or ID to inspect TCP streams and multi-source timelines.
                </p>
              </div>
              <ArrowRight className="size-5 text-foreground/70 group-hover:text-primary group-hover:translate-x-1 transition-all shrink-0" />
            </button>
          </div>
        </div>
      )}

      {/* Cross-Browser Comparison Tab */}
      {activeTab === 'comparison' && (
        <div className="space-y-6" data-testid="comparison-panel">
          <div className="p-4 rounded-lg border border-border bg-muted/40 text-xs sm:text-sm space-y-2">
            <h4 className="font-semibold text-foreground flex items-center gap-2">
              <Clock className="size-4 text-primary" /> Principal Connection Timing Metrics Definition Guide ({activeEntry.label})
            </h4>
            <div className="grid sm:grid-cols-2 gap-4 text-xs text-foreground/85">
              <div>
                <strong className="text-foreground">Primary Handshake Completion (t_connect_ms):</strong> Measures
                the strict TCP 3-way handshake duration from the initial primary SYN to matching final ACK transitioning
                the socket to ESTABLISHED (RFC 9293 §3.5).
              </div>
              <div>
                <strong className="text-foreground">Fallback Total Setup Time (t_setup_total_ms):</strong> Measures
                the trial-level transport setup interval from the client&apos;s first target-host SYN across IPv4/IPv6 to the
                primary connection&apos;s final ACK.
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-border bg-card overflow-hidden shadow-xs">
            <div className="p-4 border-b border-border bg-muted/20">
              <h3 className="font-semibold text-base text-foreground">
                {activeEntry.label} Cohort Matrix (14 Cohorts, N={summaryBundle.valid_trials_count})
              </h3>
              <p className="text-xs text-foreground/80 mt-0.5">
                Medians dynamically computed strictly from {activeEntry.label} ({activeEntry.acquisition_period_utc}) sanitized trial measurements.
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs sm:text-sm text-center" data-testid="comparison-cohort-table">
                <thead>
                  <tr className="border-b border-border bg-muted/40 font-medium text-foreground">
                    <th className="p-3">Scenario</th>
                    <th className="p-3">Condition &amp; Description</th>
                    <th className="p-3">Browser</th>
                    <th className="p-3">Sample (n)</th>
                    <th className="p-3">Winner Distribution</th>
                    <th className="p-3">Median t_connect</th>
                    <th className="p-3">Median t_setup_total</th>
                    <th className="p-3">Median CAD</th>
                    <th className="p-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {cohortMatrix.map((item, idx) => (
                    <tr
                      key={`${item.scenarioId}-${item.browserId}`}
                      data-testid={`cohort-row-${item.scenarioId}-${item.browserId}`}
                      className={`hover:bg-muted/30 transition-colors ${idx % 2 === 0 ? 'bg-transparent' : 'bg-muted/10'}`}
                    >
                      <td className="p-3 font-mono font-bold text-foreground">
                        <span className="inline-block px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                          {item.scenarioId}
                        </span>
                      </td>
                      <td className="p-3 max-w-xs text-center">
                        <div className="font-semibold text-foreground">{item.scenarioTitle}</div>
                        <div className="text-[11px] text-foreground/75 line-clamp-1 text-center">{item.scenarioCondition}</div>
                      </td>
                      <td className="p-3 font-medium text-foreground whitespace-nowrap">
                        <div className="font-semibold">{item.browserDisplayName}</div>
                        <div className="text-[11px] font-mono text-foreground/70">
                          {activeEntry.browsers[item.browserId]
                            ? `v${activeEntry.browsers[item.browserId]}`
                            : item.browserId}
                        </div>
                      </td>
                      <td className="p-3 font-mono font-bold text-foreground tabular-nums">{item.sampleSize} / 20</td>
                      <td className="p-3 whitespace-nowrap">
                        <span className="inline-flex items-center gap-1.5 text-xs font-mono font-bold">
                          <span className="px-2 py-1 rounded bg-blue-500/20 text-blue-900 dark:text-blue-200 border border-blue-500/70">
                            IPv6: {item.ipv6Wins}
                          </span>
                          <span className="px-2 py-1 rounded bg-emerald-500/20 text-emerald-900 dark:text-emerald-200 border border-emerald-500/70">
                            IPv4: {item.ipv4Wins}
                          </span>
                        </span>
                      </td>
                      <td className="p-3 font-mono font-bold text-foreground tabular-nums">
                        {item.tConnectMedian !== null ? `${item.tConnectMedian.toFixed(2)} ms` : '—'}
                      </td>
                      <td className="p-3 font-mono font-bold text-foreground tabular-nums">
                        {item.tSetupTotalMedian !== null ? `${item.tSetupTotalMedian.toFixed(2)} ms` : '—'}
                      </td>
                      <td className="p-3 font-mono">
                        {item.cadClassification === 'PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET' ? (
                          <div className="flex flex-col items-center">
                            <span className="text-sm font-bold text-foreground tabular-nums">
                              {item.cadMedian !== null ? `${item.cadMedian.toFixed(2)} ms` : '—'}
                            </span>
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-purple-500/15 text-purple-900 dark:text-purple-200 border border-purple-500/30">
                              PRE-ACK OFFSET*
                            </span>
                            <span className="text-[11px] text-foreground/75 mt-0.5">
                              (n={item.cadObservedCount}/{item.sampleSize}, pairing unverified)
                            </span>
                          </div>
                        ) : item.cadClassification === 'NOT_ASSESSED' ? (
                          <div className="flex flex-col items-center">
                            <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-amber-500/15 text-amber-900 dark:text-amber-200 border border-amber-500/30">
                              NOT_ASSESSED*
                            </span>
                            {item.cadMedian !== null && (
                              <span className="text-xs font-semibold text-foreground/85 mt-0.5 tabular-nums">
                                Raw SYN offset: ~{item.cadMedian.toFixed(2)} ms
                              </span>
                            )}
                          </div>
                        ) : item.cadClassification === 'RAW_FAMILY_SYN_OFFSET' ? (
                          <div className="flex flex-col items-center">
                            <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-sky-500/15 text-sky-900 dark:text-sky-200 border border-sky-500/30">
                              RAW OFFSET*
                            </span>
                            {item.cadMedian !== null && (
                              <span className="text-xs font-semibold text-foreground/85 mt-0.5 tabular-nums">
                                Raw SYN offset: ~{item.cadMedian.toFixed(2)} ms
                              </span>
                            )}
                            <span className="text-[11px] text-foreground/75">
                              ({item.cadObservedCount}/{item.sampleSize} dual-family)
                            </span>
                          </div>
                        ) : (
                          <div className="flex flex-col items-center">
                            <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-muted text-foreground/80 border border-border">
                              N/A
                            </span>
                            <span className="text-[11px] text-foreground/75 mt-0.5">Direct path</span>
                          </div>
                        )}
                      </td>
                      <td className="p-3">
                        <button
                          type="button"
                          onClick={() => {
                            setScenarioFilter(item.scenarioId);
                            setBrowserFilter(item.browserId);
                            setCurrentPage(1);
                            setActiveTab('trials');
                          }}
                          className="px-2.5 py-1 text-xs rounded bg-secondary hover:bg-secondary/80 text-secondary-foreground font-medium transition-colors cursor-pointer"
                        >
                          View Trials
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="px-4 py-2.5 border-t border-border bg-muted/15 text-[11px] text-foreground/80">
              <strong>Cohort Audit Scope Note:</strong> Per-trial opposite-family ordering booleans (<code>Opp. SYN &lt; Final ACK</code> / <code>Opp. SYN &gt; Final ACK</code>) are not published as standalone summary flags in the sanitized N2 campaign bundle because socket-to-attempt pairing is unverified across TCP streams; CAD classifications above (<code>PRE-ACK OFFSET*</code>, <code>NOT_ASSESSED*</code>, <code>RAW OFFSET*</code>, <code>N/A</code>) reflect the authoritative sanitized cohort breakdown.
            </div>
          </div>

          {/* Campaign-Dynamic Qualification Notices */}
          <div className="p-4 rounded-lg border border-purple-500/30 bg-purple-500/5 text-sm text-foreground/90 space-y-1.5">
            <div className="font-semibold text-purple-800 dark:text-purple-300 flex items-center gap-1.5">
              <AlertTriangle className="size-4 shrink-0 text-purple-500" />
              Qualification on Scenarios S1 &amp; S4 Pre-Primary-ACK Family SYN Offsets ({activeEntry.label}):
            </div>
            <p className="text-xs text-foreground/85">
              Captured packet evidence does not record internal browser socket/request correlation IDs linking specific TCP streams to a single attempt chain. S1 and S4 measurements are reported as{' '}
              <strong>Pre-Primary-ACK Family SYN Offsets (PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET)</strong> rather than certified logical CAD.
            </p>
          </div>

          {(() => {
            const s2Chrome = cohortMatrix.find((r) => r.scenarioId === 'S2' && r.browserId === 'google-chrome');
            const s2Firefox = cohortMatrix.find((r) => r.scenarioId === 'S2' && r.browserId === 'firefox');
            const s5Chrome = cohortMatrix.find((r) => r.scenarioId === 'S5' && r.browserId === 'google-chrome');
            const s5Firefox = cohortMatrix.find((r) => r.scenarioId === 'S5' && r.browserId === 'firefox');
            const s5Total = (s5Chrome?.sampleSize ?? 0) + (s5Firefox?.sampleSize ?? 0);
            const s5V6 = (s5Chrome?.ipv6Wins ?? 0) + (s5Firefox?.ipv6Wins ?? 0);
            return (
              <>
                <div className="p-4 rounded-lg border border-amber-500/30 bg-amber-500/5 text-sm text-foreground/90 space-y-1.5">
                  <div className="font-semibold text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                    <AlertTriangle className="size-4 shrink-0 text-amber-500" />
                    Qualification on Scenario S2 (IPv6 TCP RST) Connection Attempt Delay ({activeEntry.label}):
                  </div>
                  <p className="text-xs text-foreground/85">
                    Under RFC 8305 §5 (<code>RFC8305-SEC5-CAD-10MS-FLOOR</code>), S2 CAD is <strong>NOT_ASSESSED</strong>. Observed {activeEntry.label} raw family-level first-SYN offsets
                    (Chrome {s2Chrome?.cadMedian !== null && s2Chrome?.cadMedian !== undefined ? `~${s2Chrome.cadMedian.toFixed(2)} ms` : 'Unavailable'}, Firefox{' '}
                    {s2Firefox?.cadMedian !== null && s2Firefox?.cadMedian !== undefined ? `~${s2Firefox.cadMedian.toFixed(2)} ms` : 'Unavailable'}) are shown for empirical transparency only.
                  </p>
                </div>

                <div className="p-4 rounded-lg border border-sky-500/30 bg-sky-500/5 text-sm text-foreground/90 space-y-1.5">
                  <div className="font-semibold text-sky-800 dark:text-sky-300 flex items-center gap-1.5">
                    <AlertTriangle className="size-4 shrink-0 text-sky-500" />
                    Qualification on Scenario S5 (IPv6 50% SYN loss) Family-Level SYN Offsets ({activeEntry.label}):
                  </div>
                  <p className="text-xs text-foreground/85">
                    In {activeEntry.label} S5, IPv6 won {s5V6} of {s5Total} valid trials (Chrome {s5Chrome?.ipv6Wins ?? 0}/{s5Chrome?.sampleSize ?? 0}, Firefox {s5Firefox?.ipv6Wins ?? 0}/{s5Firefox?.sampleSize ?? 0}).
                    Dual-family offsets were observed in {s5Chrome?.cadObservedCount ?? 0} Chrome and {s5Firefox?.cadObservedCount ?? 0} Firefox trials (Chrome{' '}
                    {s5Chrome?.cadMedian !== null && s5Chrome?.cadMedian !== undefined ? `~${s5Chrome.cadMedian.toFixed(2)} ms` : 'Unavailable'}, Firefox{' '}
                    {s5Firefox?.cadMedian !== null && s5Firefox?.cadMedian !== undefined ? `~${s5Firefox.cadMedian.toFixed(2)} ms` : 'Unavailable'}), reported strictly as raw family-level offsets.
                  </p>
                </div>
              </>
            );
          })()}

          {/* N1.2-C Stream & CAD Applicability Audit Table */}
          <div className="rounded-lg border border-border bg-card overflow-hidden shadow-xs">
            <div className="p-4 border-b border-border bg-muted/20">
              <h4 className="font-semibold text-sm sm:text-base text-foreground">
                {activeEntry.label} Evidence-Aware Stream &amp; CAD Applicability Audit (N={summaryBundle.valid_trials_count})
              </h4>
              <p className="text-xs text-foreground/80 mt-0.5">
                Dual-family observation counts, structural inapplicability, and N1.2-C TCP stream metrics per cohort.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-center">
                <thead>
                  <tr className="border-b border-border bg-muted/40 font-medium text-foreground">
                    <th className="p-2.5">Scenario</th>
                    <th className="p-2.5">Browser</th>
                    <th className="p-2.5">Valid (n)</th>
                    <th className="p-2.5">Dual-Family CAD Observed</th>
                    <th className="p-2.5">Structurally Inapplicable</th>
                    <th className="p-2.5">N1.2-C Streams</th>
                    <th className="p-2.5">SYN Retrans. Streams</th>
                    <th className="p-2.5">CAD Classification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border font-mono">
                  {cohortMatrix.map((row) => (
                    <tr key={`audit-${row.scenarioId}-${row.browserId}`} className="hover:bg-muted/20">
                      <td className="p-2.5 font-bold text-foreground">{row.scenarioId}</td>
                      <td className="p-2.5 font-sans font-medium">{row.browserDisplayName}</td>
                      <td className="p-2.5">{row.sampleSize}</td>
                      <td className="p-2.5 font-semibold text-emerald-800 dark:text-emerald-300">{row.cadObservedCount}</td>
                      <td className="p-2.5 text-foreground/80">{row.cadInapplicableCount}</td>
                      <td className="p-2.5">{row.totalStreams !== null ? row.totalStreams : 'Unavailable'}</td>
                      <td className="p-2.5">{row.synRetransmissionStreams !== null ? row.synRetransmissionStreams : 'Unavailable'}</td>
                      <td className="p-2.5">{row.cadClassification}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Trials List Tab (Original 9-Column Trial Explorer) */}
      {activeTab === 'trials' && (
        <div className="space-y-4">
          <div className="p-4 rounded-lg border bg-card space-y-3">
            <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-3">
              <div className="relative">
                <Search className="size-4 absolute left-3 top-3 text-foreground/70" />
                <input
                  type="text"
                  aria-label="Search trials"
                  placeholder="Search by trial ID..."
                  value={searchQuery}
                  onChange={(e) => { setSearchQuery(e.target.value); setCurrentPage(1); }}
                  className="w-full pl-9 pr-3 py-2 text-xs sm:text-sm rounded border bg-background text-foreground placeholder:text-foreground/60 focus:outline-none focus:ring-1 focus:ring-primary"
                />
              </div>
              <select
                aria-label="Filter scenario"
                value={scenarioFilter}
                onChange={(e) => { setScenarioFilter(e.target.value); setCurrentPage(1); }}
                className="w-full px-3 py-2 text-xs sm:text-sm rounded border bg-background text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="ALL">All Scenarios (S0–S6)</option>
                {activeEntry.scenarios.map((s) => (
                  <option key={s} value={s}>{AUTHORITATIVE_SCENARIOS[s]?.title || s}</option>
                ))}
              </select>
              <select
                aria-label="Filter browser"
                value={browserFilter}
                onChange={(e) => { setBrowserFilter(e.target.value); setCurrentPage(1); }}
                className="w-full px-3 py-2 text-xs sm:text-sm rounded border bg-background text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="ALL">All Browsers</option>
                <option value="google-chrome">Google Chrome</option>
                <option value="firefox">Mozilla Firefox</option>
              </select>
              <select
                aria-label="Filter classification"
                value={classificationFilter}
                onChange={(e) => { setClassificationFilter(e.target.value); setCurrentPage(1); }}
                className="w-full px-3 py-2 text-xs sm:text-sm rounded border bg-background text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="ALL">All Classifications</option>
                <option value="DIRECT_IPV6">DIRECT_IPV6</option>
                <option value="IPV6_TO_IPV4_FALLBACK">IPV6_TO_IPV4_FALLBACK</option>
              </select>
              <select
                aria-label="Sort trials"
                value={sortField}
                onChange={(e) => setSortField(e.target.value as 'repetition' | 't_connect_ms' | 'cad_ms')}
                className="w-full px-3 py-2 text-xs sm:text-sm rounded border bg-background text-foreground focus:outline-none focus:ring-1 focus:ring-primary"
              >
                <option value="repetition">Sort: Scenario / Rep</option>
                <option value="t_connect_ms">Sort: t_connect_ms</option>
                <option value="cad_ms">Sort: cad_ms</option>
              </select>
            </div>

            <div data-testid="trial-count-summary" className="flex items-center justify-between text-xs text-foreground/80 pt-1 border-t border-border">
              <span>
                Showing <strong>{filteredTrials.length}</strong> of <strong>{summaryBundle.valid_trials_count}</strong> valid empirical trials
              </span>
              {(searchQuery || scenarioFilter !== 'ALL' || browserFilter !== 'ALL' || classificationFilter !== 'ALL') && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setScenarioFilter('ALL');
                    setBrowserFilter('ALL');
                    setClassificationFilter('ALL');
                    setCurrentPage(1);
                  }}
                  className="text-xs text-primary hover:underline font-medium inline-flex items-center gap-1 cursor-pointer"
                >
                  <RotateCcw className="size-3" /> Reset Filters
                </button>
              )}
            </div>
          </div>

          <div className="rounded-lg border bg-card overflow-hidden shadow-xs">
            <div className="overflow-x-auto">
              <table className="w-full text-xs sm:text-sm" data-testid="trials-table">
                <thead>
                  <tr className="border-b bg-muted/40 text-left font-medium text-foreground">
                    <th className="p-3">Trial ID</th>
                    <th className="p-3">Scenario</th>
                    <th className="p-3">Browser</th>
                    <th className="p-3">Rep #</th>
                    <th className="p-3">Winning Family</th>
                    <th className="p-3">Classification</th>
                    <th className="p-3 text-right">t_connect</th>
                    <th className="p-3 text-right">t_setup_total</th>
                    <th className="p-3 text-center">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filteredTrials.length === 0 ? (
                    <tr>
                      <td colSpan={9} className="p-8 text-center text-foreground/80">
                        No valid trials match the selected filter criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredTrials.slice((currentPage - 1) * pageSize, currentPage * pageSize).map((t) => {
                      const winFam = deriveWinningFamily(t.classification);
                      return (
                        <tr
                          key={t.public_trial_id}
                          className={`hover:bg-muted/30 transition-colors ${
                            selectedTrialId === t.public_trial_id ? 'bg-primary/5 font-medium' : ''
                          }`}
                        >
                          <td className="p-3 font-mono text-xs text-foreground">{t.public_trial_id}</td>
                          <td className="p-3">
                            <span className="inline-block px-2 py-0.5 rounded text-xs font-mono font-semibold bg-primary/10 text-primary border border-primary/20">
                              {t.scenario_id}
                            </span>
                          </td>
                          <td className="p-3 text-foreground whitespace-nowrap">
                            {t.browser === 'google-chrome' ? 'Chrome' : 'Firefox'}
                          </td>
                          <td className="p-3 font-mono text-foreground">#{t.repetition}</td>
                          <td className="p-3">
                            {winFam === 'IPv6' ? (
                              <span className="px-2.5 py-1 rounded text-xs font-mono bg-blue-500/20 text-blue-900 dark:text-blue-200 border border-blue-500/70">
                                IPv6
                              </span>
                            ) : winFam === 'IPv4' ? (
                              <span className="px-2.5 py-1 rounded text-xs font-mono bg-emerald-500/20 text-emerald-900 dark:text-emerald-200 border border-emerald-500/70">
                                IPv4
                              </span>
                            ) : (
                              <span className="text-xs font-mono text-foreground/70">Unavailable</span>
                            )}
                          </td>
                          <td className="p-3 font-mono text-xs text-foreground">{t.classification}</td>
                          <td className="p-3 text-right font-mono">
                            {t.metrics.t_connect_ms !== null && t.metrics.t_connect_ms !== undefined
                              ? `${t.metrics.t_connect_ms.toFixed(2)} ms`
                              : '—'}
                          </td>
                          <td className="p-3 text-right font-mono font-semibold text-foreground">
                            {t.metrics.t_setup_total_ms !== null && t.metrics.t_setup_total_ms !== undefined
                              ? `${t.metrics.t_setup_total_ms.toFixed(2)} ms`
                              : '—'}
                          </td>
                          <td className="p-3 text-center">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedTrialId(t.public_trial_id);
                                setActiveTab('detail');
                              }}
                              className="px-2.5 py-1 text-xs rounded bg-primary text-primary-foreground font-medium hover:bg-primary/90 transition-colors cursor-pointer"
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {Math.ceil(filteredTrials.length / pageSize) > 1 && (
              <div data-testid="trial-pagination" className="p-3 border-t bg-muted/20 flex items-center justify-between text-xs">
                <span className="text-foreground/80">
                  Page <strong>{currentPage}</strong> of <strong>{Math.ceil(filteredTrials.length / pageSize)}</strong>
                </span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={currentPage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    className="p-1.5 rounded border bg-background hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                    aria-label="Previous Page"
                  >
                    <ChevronLeft className="size-4" />
                  </button>
                  <button
                    type="button"
                    disabled={currentPage >= Math.ceil(filteredTrials.length / pageSize)}
                    onClick={() => setCurrentPage((p) => Math.min(Math.ceil(filteredTrials.length / pageSize), p + 1))}
                    className="p-1.5 rounded border bg-background hover:bg-muted disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                    aria-label="Next Page"
                  >
                    <ChevronRight className="size-4" />
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Trial Detail, N1.1 DNS, N1.2-C Streams & Packet Replay Tab */}
      {activeTab === 'detail' && (
        <div className="space-y-6">
          {!selectedTrialId ? (
            <div className="rounded-xl border border-border bg-card/60 p-6 text-sm text-foreground/80">
              Select any trial from the <strong>Trials</strong> tab to lazy-load its sanitized metrics, N1.1 DNS correlations, N1.2-C TCP streams, and recorded packet timeline.
            </div>
          ) : isLoadingDetail ? (
            <div className="rounded-xl border border-border bg-card/60 p-6 text-sm text-foreground/80">
              Loading sanitized trial bundle <code>{selectedTrialId}</code>...
            </div>
          ) : detailError ? (
            <div className="rounded-xl border border-destructive/40 bg-destructive/10 p-6 text-sm text-destructive" role="alert">
              {detailError}
            </div>
          ) : trialDetail ? (
            <>
              {/* Restored Original Trial Header Card */}
              <div className="rounded-lg border bg-card p-5 space-y-4" data-testid="trial-detail-header">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="px-2.5 py-0.5 rounded font-mono font-bold text-sm bg-primary/10 text-primary border border-primary/20">
                        {trialDetail.scenario_id}
                      </span>
                      <h3 className="text-lg font-bold font-mono text-foreground" data-testid="detail-trial-id">
                        {trialDetail.public_trial_id}
                      </h3>
                    </div>
                    <p className="text-xs sm:text-sm text-foreground/80 mt-1">
                      {activeEntry.label} ({activeEntry.acquisition_period_utc}) ·{' '}
                      {AUTHORITATIVE_SCENARIOS[trialDetail.scenario_id]?.title || trialDetail.scenario_id} · Repetition #{trialDetail.repetition}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 text-xs sm:text-sm">
                    <span className="px-2.5 py-1 rounded bg-muted/40 text-foreground font-medium border border-border">
                      {trialDetail.browser === 'google-chrome' ? 'Chrome' : 'Firefox'} ({trialDetail.browser_version})
                    </span>
                    <span className="px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 font-medium">
                      HTTP {trialDetail.http_status_code || 200}
                    </span>
                    <button
                      type="button"
                      data-testid="download-trial-pdf-btn"
                      onClick={() => {
                        const doc = buildTrialPdfReportDocument(activeEntry, trialDetail);
                        doc.save(`${trialDetail.public_trial_id}-evidence-report.pdf`);
                      }}
                      className="inline-flex items-center gap-2 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 cursor-pointer"
                    >
                      <Download className="size-4" />
                      Download Trial PDF Report
                    </button>
                  </div>
                </div>

                {/* Restored 6-Card Primary Metrics Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3" data-testid="detail-metrics-grid">
                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">t_connect_ms</div>
                    <div className="text-base font-bold font-mono mt-0.5 text-foreground">
                      {formatNullableMetric(trialDetail.metrics.t_connect_ms, 'ms', trialDetail.null_reasons.t_connect_ms)}
                    </div>
                    <div className="text-[11px] text-foreground/75">RFC 9293 3-way handshake</div>
                  </div>

                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">t_setup_total_ms</div>
                    <div className="text-base font-bold font-mono mt-0.5 text-primary">
                      {formatNullableMetric(trialDetail.metrics.t_setup_total_ms, 'ms', trialDetail.null_reasons.t_setup_total_ms)}
                    </div>
                    <div className="text-[11px] text-foreground/75">First SYN to final ACK</div>
                  </div>

                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">
                      {trialDetail.scenario_id === 'S2' || trialDetail.scenario_id === 'S5'
                        ? 'Raw Family SYN Offset'
                        : trialDetail.scenario_id === 'S1' || trialDetail.scenario_id === 'S4'
                        ? 'Pre-ACK Family Offset'
                        : 'CAD (ms)'}
                    </div>
                    <div className="text-base font-bold font-mono mt-0.5 text-foreground">
                      {trialDetail.metrics.cad_ms !== null && trialDetail.metrics.cad_ms !== undefined
                        ? `${trialDetail.metrics.cad_ms.toFixed(2)} ms`
                        : 'N/A'}
                    </div>
                    <div className="text-[11px] text-foreground/75">
                      {trialDetail.scenario_id === 'S2'
                        ? 'NOT_ASSESSED (RFC 8305 §5)'
                        : trialDetail.scenario_id === 'S5'
                        ? trialDetail.metrics.cad_ms !== null
                          ? 'Unpaired subflow offset'
                          : 'Single family (no IPv4)'
                        : trialDetail.scenario_id === 'S1' || trialDetail.scenario_id === 'S4'
                        ? trialDetail.metrics.cad_ms !== null
                          ? 'Pre-ACK offset (pairing unverified)'
                          : 'Single family (no fallback)'
                        : 'Single family attempt'}
                    </div>
                  </div>

                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">Winning Family</div>
                    <div className="text-base font-bold font-mono mt-0.5 text-foreground uppercase">
                      {deriveWinningFamily(trialDetail.classification)}
                    </div>
                    <div className="text-[11px] text-foreground/75">Primary flow family</div>
                  </div>

                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">DNS Window</div>
                    <div className="text-base font-bold font-mono mt-0.5 text-foreground">
                      {formatNullableMetric(
                        trialDetail.metrics.dns_matched_observation_window_ms ?? trialDetail.metrics.dns_resolution_window_ms,
                        'ms',
                      )}
                    </div>
                    <div className="text-[11px] text-foreground/75">N1.1 matched DNS window</div>
                  </div>

                  <div className="p-3 rounded border bg-muted/20">
                    <div className="text-xs text-foreground/75 uppercase">Sanitized Integrity</div>
                    <div className="text-base font-bold font-mono mt-0.5 truncate text-foreground" title={trialDetail.schema_version}>
                      N2.1 Sanitized
                    </div>
                    <div className="text-[11px] text-foreground/75">
                      PCAP span: {trialDetail.observation_window.pcap_span_ms ?? 'Unavailable'} ms
                    </div>
                  </div>
                </div>

                {/* Classification Description */}
                <div className="text-xs sm:text-sm bg-muted/30 p-3 rounded border text-foreground/90 leading-relaxed">
                  <strong className="text-foreground">Classification: </strong>
                  <span className="font-mono text-primary font-semibold">{trialDetail.classification}</span> —{' '}
                  {trialDetail.classification === 'DIRECT_IPV6'
                    ? 'Primary HTTP transaction completed directly over IPv6 without IPv4 fallback.'
                    : 'Client fell back to IPv4 after primary IPv6 failure or delay.'}
                </div>

                {/* S1 & S4 Qualification Callout */}
                {(trialDetail.scenario_id === 'S1' || trialDetail.scenario_id === 'S4') &&
                  trialDetail.metrics.cad_ms !== null && (
                    <div className="p-3.5 rounded border border-purple-500/30 bg-purple-500/5 text-xs sm:text-sm text-foreground/90 flex items-start gap-2.5">
                      <AlertTriangle className="size-4 text-purple-500 shrink-0 mt-0.5" />
                      <div>
                        <span className="font-semibold text-foreground">Stream-Level Attempt Pairing Qualification: </span>
                        The opposite-family SYN was dispatched before the primary connection final ACK. However, captured packet evidence records independent TCP streams without internal browser socket correlation IDs. This measurement is classified as a{' '}
                        <strong>Pre-Primary-ACK Family SYN Offset (PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET)</strong> rather than verified logical CAD.
                      </div>
                    </div>
                  )}

                {/* S2 CAD Qualification Callout */}
                {trialDetail.scenario_id === 'S2' && (
                  <div className="p-3.5 rounded border border-amber-500/30 bg-amber-500/5 text-xs sm:text-sm text-foreground/90 flex items-start gap-2.5">
                    <AlertTriangle className="size-4 text-amber-500 shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold text-foreground">S2 CAD Assessment: NOT_ASSESSED</span> — Per RFC 8305 §5 / Check{' '}
                      <code>RFC8305-SEC5-CAD-10MS-FLOOR</code>, family-wide first-SYN timestamps cannot establish logical attempt pairing or causal relationship to TCP RST. The observed value (
                      <code>{typeof trialDetail.metrics.cad_ms === 'number' ? `${trialDetail.metrics.cad_ms.toFixed(2)} ms` : 'N/A'}</code>) is recorded as a raw family-level first-SYN offset, not a verified logical CAD.
                    </div>
                  </div>
                )}

                {/* S5 Handshake Ordering Callout */}
                {trialDetail.scenario_id === 'S5' && (
                  <div className="p-3.5 rounded border border-sky-500/30 bg-sky-500/5 text-xs sm:text-sm text-foreground/90 flex items-start gap-2.5">
                    <AlertTriangle className="size-4 text-sky-500 shrink-0 mt-0.5" />
                    <div>
                      <span className="font-semibold text-foreground">S5 Handshake Ordering &amp; Subflow Notice: </span>
                      {trialDetail.classification === 'DIRECT_IPV6' && typeof trialDetail.metrics.cad_ms === 'number'
                        ? `Primary HTTP completed over IPv6; observed IPv4 SYN (${trialDetail.metrics.cad_ms.toFixed(2)} ms raw offset) represents a separate ancillary HTTP/1.1 subflow.`
                        : trialDetail.classification === 'IPV6_TO_IPV4_FALLBACK'
                        ? `Initial IPv6 SYN dropped under 50% loss; client fell back to IPv4 (raw offset: ${typeof trialDetail.metrics.cad_ms === 'number' ? trialDetail.metrics.cad_ms.toFixed(2) : 'N/A'} ms).`
                        : 'IPv6 won directly without alternate address-family attempt. CAD is not applicable.'}
                    </div>
                  </div>
                )}
              </div>

              {/* N1.1 Transaction-Correlated DNS & Legacy DNS Panels */}
              <div className="grid gap-4 lg:grid-cols-2">
                <div className="rounded-lg border border-border bg-card p-4 space-y-2">
                  <h4 className="font-semibold text-foreground text-sm">N1.1 Transaction-Correlated DNS Metrics (8 Metrics)</h4>
                  <dl className="grid grid-cols-1 gap-1.5 text-xs">
                    {N11_CORRELATED_DNS_LABELS.map((m) => (
                      <div key={m.key} className="flex justify-between border-b border-border/40 pb-1">
                        <dt>{m.label}</dt>
                        <dd className="font-mono">{formatNullableMetric(trialDetail.metrics[m.key], m.unit, trialDetail.null_reasons[m.key])}</dd>
                      </div>
                    ))}
                  </dl>
                </div>

                <div className="rounded-lg border border-border bg-card p-4 space-y-2">
                  <h4 className="font-semibold text-foreground text-sm">Legacy Timeline DNS &amp; Operational Metrics</h4>
                  <dl className="grid grid-cols-1 gap-1.5 text-xs">
                    {LEGACY_DNS_LABELS.map((m) => (
                      <div key={m.key} className="flex justify-between border-b border-border/40 pb-1">
                        <dt>{m.label}</dt>
                        <dd className="font-mono">{formatNullableMetric(trialDetail.metrics[m.key], m.unit, trialDetail.null_reasons[m.key])}</dd>
                      </div>
                    ))}
                    <div className="flex justify-between border-b border-border/40 pb-1">
                      <dt>browser_harness_duration_ms (operational)</dt>
                      <dd className="font-mono">{formatNullableMetric(trialDetail.metrics.browser_harness_duration_ms, 'ms', trialDetail.null_reasons.browser_harness_duration_ms)}</dd>
                    </div>
                    <div className="flex justify-between border-b border-border/40 pb-1">
                      <dt>syn_to_synack_ms</dt>
                      <dd className="font-mono">{formatNullableMetric(trialDetail.metrics.syn_to_synack_ms, 'ms', trialDetail.null_reasons.syn_to_synack_ms)}</dd>
                    </div>
                  </dl>
                </div>
              </div>

              {/* Restored Scrollable Recorded TCP Connection Attempts & N1.2-C Stream Evidence */}
              <div className="rounded-lg border bg-card p-5 space-y-3" data-testid="tcp-attempts-panel">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-2">
                  <div>
                    <h4 className="font-semibold text-base text-foreground">
                      Recorded TCP Connection Attempts &amp; N1.2-C Stream Evidence ({trialDetail.streams.length} flows)
                    </h4>
                    <p className="text-xs text-foreground/80">
                      PCAP span: {trialDetail.observation_window.pcap_span_ms ?? 'Unavailable'} ms · Exact recorder cutoff unavailable (<code>recorder_cutoff_known=false</code>)
                    </p>
                  </div>
                  <span className="text-xs font-mono text-foreground/75">sanitized client vantage</span>
                </div>

                <div className="text-xs text-foreground/80 bg-muted/25 p-2.5 rounded border">
                  <strong>N1.2-C Scientific Guard:</strong> Absence of observed SYN/ACK does not prove transport failure outside the capture window, and RST/FIN termination does not prove browser-internal abandonment. Original client/server IPs and absolute epoch timestamps are redacted per N2 privacy policy.
                </div>

                <div className="overflow-x-auto max-h-[380px]">
                  <table className="w-full text-xs">
                    <thead className="sticky top-0 bg-card border-b z-10">
                      <tr className="text-left font-medium text-foreground">
                        <th className="p-2.5">Stream ID</th>
                        <th className="p-2.5">Family</th>
                        <th className="p-2.5">Client / Server Role</th>
                        <th className="p-2.5 text-right">SYN Offset</th>
                        <th className="p-2.5 text-right">Packet Span</th>
                        <th className="p-2.5">Handshake &amp; SYN/ACK</th>
                        <th className="p-2.5">Pre-Est. Follow-up &amp; Term.</th>
                        <th className="p-2.5">Observed Outcome</th>
                        <th className="p-2.5 text-center">Primary</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y font-mono">
                      {trialDetail.streams.map((s) => (
                        <tr key={s.stream_id} className="hover:bg-muted/20">
                          <td className="p-2.5 font-bold text-foreground">#{s.stream_id}</td>
                          <td className="p-2.5">
                            {s.family === 'IPv6' ? (
                              <span className="px-2 py-0.5 rounded bg-blue-500/20 text-blue-900 dark:text-blue-200 border border-blue-500/70">
                                IPv6
                              </span>
                            ) : (
                              <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-900 dark:text-emerald-200 border border-emerald-500/70">
                                IPv4
                              </span>
                            )}
                          </td>
                          <td className="p-2.5 font-sans text-foreground/85">{s.role} (endpoints redacted)</td>
                          <td className="p-2.5 text-right">
                            {s.initial_syn_offset_ms !== null && s.initial_syn_offset_ms !== undefined
                              ? `+${s.initial_syn_offset_ms.toFixed(2)} ms`
                              : '—'}
                          </td>
                          <td className="p-2.5 text-right">
                            {s.stream_packet_span_ms !== null && s.stream_packet_span_ms !== undefined
                              ? `${s.stream_packet_span_ms.toFixed(2)} ms`
                              : '—'}
                          </td>
                          <td className="p-2.5">
                            {s.handshake} ({s.matching_synack_observed ? 'SYN/ACK' : 'No SYN/ACK'})
                          </td>
                          <td className="p-2.5">
                            {s.pre_establishment_followup} · {s.termination_kinds.join('/') || 'NONE'}
                          </td>
                          <td className="p-2.5 font-semibold text-foreground">{s.legacy_classification}</td>
                          <td className="p-2.5 text-center">
                            {s.is_primary ? (
                              <span className="px-1.5 py-0.5 rounded bg-primary/20 text-primary font-bold">PRIMARY</span>
                            ) : (
                              <span className="text-foreground/75">ANCILLARY</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Restored Chronological Multi-Source Event Timeline + Authentic Replay Controls */}
              <div className="rounded-lg border bg-card p-5 space-y-4" data-testid="timeline-panel">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b pb-3">
                  <div>
                    <h4 className="font-semibold text-base text-foreground flex items-center gap-2">
                      <Activity className="size-4 text-[#097009]" />
                      Chronological Multi-Source Event Timeline ({filteredTimelineEvents.length} / {trialDetail.timeline_events.length} events)
                    </h4>
                    <p className="text-xs text-foreground/80">
                      Synchronized HARNESS, PCAP, and BROWSER_TELEMETRY sequence with step-by-step offline replay controls.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={timelineSourceFilter}
                      onChange={(e) => setTimelineSourceFilter(e.target.value)}
                      aria-label="Filter events by source"
                      className="px-2.5 py-1 text-xs rounded border bg-background text-foreground"
                    >
                      <option value="ALL">All Sources</option>
                      <option value="HARNESS">HARNESS</option>
                      <option value="PCAP">PCAP</option>
                      <option value="BROWSER_TELEMETRY">BROWSER_TELEMETRY</option>
                    </select>

                    <input
                      type="text"
                      aria-label="Filter events"
                      placeholder="Filter events..."
                      value={timelineSearch}
                      onChange={(e) => setTimelineSearch(e.target.value)}
                      className="px-2.5 py-1 text-xs rounded border bg-background text-foreground placeholder:text-foreground/60 w-36"
                    />

                    <div className="flex items-center gap-1 border-l border-border pl-2">
                      <button
                        type="button"
                        aria-label="Replay step back"
                        onClick={() => { setIsPlaying(false); setReplayIndex((i) => Math.max(0, i - 1)); }}
                        className="rounded border border-border bg-background p-1 cursor-pointer"
                      >
                        <SkipBack className="size-3.5" />
                      </button>
                      <button
                        type="button"
                        aria-label={isPlaying ? 'Pause replay' : 'Play replay'}
                        onClick={() => setIsPlaying((p) => !p)}
                        className="inline-flex items-center gap-1 rounded bg-primary px-2.5 py-1 text-xs font-medium text-primary-foreground cursor-pointer"
                      >
                        {isPlaying ? <Pause className="size-3" /> : <Play className="size-3" />}
                        {isPlaying ? 'Pause' : 'Play'}
                      </button>
                      <button
                        type="button"
                        aria-label="Replay step forward"
                        onClick={() => { setIsPlaying(false); setReplayIndex((i) => Math.min(trialDetail.timeline_events.length - 1, i + 1)); }}
                        className="rounded border border-border bg-background p-1 cursor-pointer"
                      >
                        <SkipForward className="size-3.5" />
                      </button>
                      <button
                        type="button"
                        aria-label="Reset replay"
                        onClick={() => { setIsPlaying(false); setReplayIndex(0); }}
                        className="rounded border border-border bg-background p-1 cursor-pointer"
                      >
                        <RotateCcw className="size-3.5" />
                      </button>
                    </div>

                    <div className="flex items-center gap-1.5 border-l border-border pl-2">
                      <select
                        value={String(playbackSpeed)}
                        onChange={(e) => setPlaybackSpeed(Number(e.target.value) as 0.25 | 0.5 | 1 | 2)}
                        aria-label="Replay playback speed"
                        data-testid="replay-speed-select"
                        className="px-2 py-1 text-xs rounded border bg-background text-foreground font-mono"
                      >
                        <option value="0.25">0.25x (4s)</option>
                        <option value="0.5">0.5x (2s)</option>
                        <option value="1">1x (1s)</option>
                        <option value="2">2x (0.5s)</option>
                      </select>

                      <button
                        type="button"
                        aria-pressed={followActiveEvent}
                        data-testid="follow-active-event-toggle"
                        onClick={() => setFollowActiveEvent((v) => !v)}
                        className={`px-2 py-1 text-xs rounded border font-medium cursor-pointer transition-colors ${
                          followActiveEvent
                            ? 'bg-primary/15 text-primary border-primary/40'
                            : 'bg-background text-foreground/75 border-border hover:bg-muted/40'
                        }`}
                      >
                        Follow Active Event: {followActiveEvent ? 'On' : 'Off'}
                      </button>
                    </div>
                  </div>
                </div>

                {/* Display Notice & Active Replay Bar */}
                <div className="text-xs text-foreground/85 bg-muted/20 p-2.5 rounded border space-y-1">
                  <div>
                    <strong>Display Notice:</strong>{' '}
                    {trialDetail.timeline_events.some((e) => e.relative_ms !== null) ? (
                      <>
                        Relative offsets (<code>Δt (ms)</code>) are derived from authoritative epoch timestamps relative to this trial&apos;s first chronological event (
                        <code>{trialDetail.time_origin || 'TRIAL_FIRST_EVENT'}</code>). Absolute epoch timestamps remain redacted. Replay stepping advances at the selected fixed presentation rate ({playbackSpeed}x, {({ 0.25: 4000, 0.5: 2000, 1: 1000, 2: 500 } as const)[playbackSpeed]} ms/event; not live network simulation).
                      </>
                    ) : (
                      <>
                        Relative offsets (<code>relative_ms</code>) and absolute epoch timestamps are unavailable in this v1 bundle; source badges are derived from event types.
                      </>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-primary" data-testid="active-replay-status">
                    Active Replay Event {replayIndex + 1} / {trialDetail.timeline_events.length} ({playbackSpeed}x):{' '}
                    {trialDetail.timeline_events[replayIndex]
                      ? `[${trialDetail.timeline_events[replayIndex].relative_ms !== null ? `+${trialDetail.timeline_events[replayIndex].relative_ms.toFixed(3)} ms` : '—'}] ${resolveTimelineEventSource(trialDetail.timeline_events[replayIndex]).source} · ${trialDetail.timeline_events[replayIndex].event_type} — ${trialDetail.timeline_events[replayIndex].details}`
                      : 'None'}
                  </div>
                  {(() => {
                    const activeEv = trialDetail.timeline_events[replayIndex];
                    if (!activeEv) return null;
                    const visible = filteredTimelineEvents.some((e) => e.event_index === activeEv.event_index);
                    if (visible) return null;
                    return (
                      <div
                        data-testid="replay-filtered-notice"
                        className="mt-1 rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-900 dark:text-amber-200"
                      >
                        Active replay event #{activeEv.event_index} ({activeEv.event_type}) is currently hidden by the active source/search filter.
                      </div>
                    );
                  })()}
                </div>

                <div
                  ref={timelineContainerRef}
                  data-testid="timeline-scroll-container"
                  className="overflow-x-auto overflow-y-auto max-h-[500px]"
                >
                  <table className="w-full text-xs" data-testid="timeline-events-table">
                    <thead className="sticky top-0 bg-card border-b z-10">
                      <tr className="text-left font-medium text-foreground">
                        <th className="p-2 w-12">#</th>
                        <th className="p-2 w-24">Δt (ms)</th>
                        <th className="p-2 w-28">Source</th>
                        <th className="p-2 w-44">Event Type</th>
                        <th className="p-2 w-16">Family</th>
                        <th className="p-2 w-16">Stream</th>
                        <th className="p-2 w-16">Frame</th>
                        <th className="p-2">Details &amp; Provenance</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y font-mono">
                      {filteredTimelineEvents.map((ev) => {
                        const resolved = resolveTimelineEventSource(ev);
                        const isCurrentReplay = ev.event_index === trialDetail.timeline_events[replayIndex]?.event_index;
                        return (
                          <tr
                            key={ev.event_index}
                            ref={isCurrentReplay ? activeTimelineRowRef : undefined}
                            data-active-replay={isCurrentReplay ? 'true' : undefined}
                            data-event-index={ev.event_index}
                            className={`hover:bg-muted/20 ${isCurrentReplay ? 'bg-primary/15 ring-1 ring-inset ring-primary/40' : ''}`}
                          >
                            <td className="p-2 text-foreground/80">{ev.event_index}</td>
                            <td className="p-2 font-semibold text-primary">
                              {ev.relative_ms !== null && ev.relative_ms !== undefined ? `+${ev.relative_ms.toFixed(3)} ms` : '—'}
                            </td>
                            <td className="p-2">
                              {resolved.source === 'HARNESS' ? (
                                <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-500/30">
                                  HARNESS
                                </span>
                              ) : resolved.source === 'PCAP' ? (
                                <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-sky-500/15 text-sky-800 dark:text-sky-300 border border-sky-500/30">
                                  PCAP
                                </span>
                              ) : resolved.source === 'BROWSER_TELEMETRY' ? (
                                <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-purple-500/15 text-purple-800 dark:text-purple-300 border border-purple-500/30">
                                  TELEMETRY
                                </span>
                              ) : (
                                <span className="px-1.5 py-0.5 rounded text-[11px] font-bold bg-muted text-foreground/80 border border-border">
                                  UNKNOWN
                                </span>
                              )}
                            </td>
                            <td className="p-2 font-semibold text-foreground">{ev.event_type}</td>
                            <td className="p-2">{ev.family || '—'}</td>
                            <td className="p-2">{ev.stream_id !== null && ev.stream_id !== undefined && ev.stream_id !== '' ? `#${ev.stream_id}` : '—'}</td>
                            <td className="p-2 text-foreground/80">
                              {ev.frame_number !== null && ev.frame_number !== undefined ? `#${ev.frame_number}` : '—'}
                            </td>
                            <td className="p-2 font-sans text-foreground max-w-md">{ev.details}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          ) : null}
        </div>
      )}

      {/* Exclusions Tab */}
      {activeTab === 'exclusions' && (
        <div className="rounded-xl border border-border bg-card/70 p-4 space-y-3">
          <h3 className="font-semibold text-foreground">Incomplete Attempts ({summaryBundle.incomplete_attempts_count})</h3>
          {summaryBundle.incomplete_attempts.length === 0 ? (
            <p className="text-sm text-foreground/80">Zero incomplete attempts in {activeEntry.label}.</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {summaryBundle.incomplete_attempts.map((inc) => (
                <li key={inc.public_trial_id} className="rounded-md border border-border bg-background/70 p-3">
                  <span className="font-mono font-semibold">{inc.public_trial_id}</span> — {inc.scenario_id} / {inc.browser} ·{' '}
                  {inc.validity_category} ({inc.status}, {inc.event_count} events)
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Provenance Tab */}
      {activeTab === 'provenance' && (
        <div className="space-y-4" data-testid="provenance-panel">
          <div className="rounded-xl border border-border bg-card/70 p-4 space-y-4 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
              <div>
                <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
                  <Lock className="size-4 text-[#097009]" />
                  Cryptographic Provenance Verification ({activeEntry.label})
                </h3>
                <p className="text-xs text-foreground/80 mt-0.5">
                  Live client-side WebCrypto <code>SHA-256</code> verification of public sanitized JSON artifacts against{' '}
                  <code>/data/n2/SHA256SUMS</code>.
                </p>
              </div>
              <button
                type="button"
                data-testid="reverify-provenance-btn"
                disabled={isVerifyingProvenance}
                onClick={() => runProvenanceVerification(activeEntry.campaign_id, selectedTrialId)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-border bg-background hover:bg-muted/40 text-foreground cursor-pointer disabled:opacity-50"
              >
                <RefreshCw className={`size-3.5 ${isVerifyingProvenance ? 'animate-spin' : ''}`} />
                {isVerifyingProvenance ? 'Verifying…' : 'Re-Verify SHA-256'}
              </button>
            </div>

            <div className="grid sm:grid-cols-3 gap-3 text-xs">
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">1. Public Sanitized Integrity</div>
                <p className="text-foreground/80">
                  Browser computes <code>crypto.subtle.digest(&apos;SHA-256&apos;, …)</code> over fetched public JSON bytes and compares directly against <code>/data/n2/SHA256SUMS</code>.
                </p>
              </div>
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">2. Offline Source-to-Output &amp; Acquisition</div>
                <p className="text-foreground/80">
                  Raw PCAP, <code>MOZ_LOG</code>, NetLog, and unredacted acquisition manifests are verified offline outside the public bundle under N2 privacy boundaries.
                </p>
              </div>
              <div className="rounded-lg border border-border bg-background/70 p-3 space-y-1">
                <div className="font-semibold text-foreground">3. On-Demand Trial Verification</div>
                <p className="text-foreground/80">
                  Individual trial JSON payloads remain <code>NOT_YET_LOADED</code> until opened so the browser never preloads all 560 trials unnecessarily.
                </p>
              </div>
            </div>

            <div
              data-testid="manifest-trust-anchor-card"
              className={`rounded-lg border p-3 text-xs space-y-1.5 ${
                provenanceReport?.manifestTrustStatus === 'MANIFEST_TRUST_MISMATCH'
                  ? 'border-red-500/60 bg-red-500/10'
                  : provenanceReport?.manifestTrustStatus === 'TRUSTED_ANCHOR_MATCH'
                  ? 'border-emerald-600/50 bg-emerald-500/10'
                  : 'border-border bg-background/70'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-foreground">
                  Manifest Trust-Anchor Validation (<code>/data/n2/SHA256SUMS</code> vs Trusted <code>v1.2</code> Anchor)
                </span>
                <span
                  data-testid="manifest-trust-status"
                  className={`px-2 py-0.5 rounded font-mono text-[11px] font-bold border ${
                    provenanceReport?.manifestTrustStatus === 'TRUSTED_ANCHOR_MATCH'
                      ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40'
                      : provenanceReport?.manifestTrustStatus === 'MANIFEST_TRUST_MISMATCH'
                      ? 'bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/50'
                      : 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40'
                  }`}
                >
                  {isVerifyingProvenance
                    ? 'VERIFICATION_PENDING'
                    : provenanceReport?.manifestTrustStatus ?? 'MANIFEST_UNAVAILABLE'}
                </span>
              </div>
              {provenanceReport?.manifestError && (
                <p className="text-red-700 dark:text-red-300 font-medium">{provenanceReport.manifestError}</p>
              )}
              <div className="grid gap-1 font-mono text-[11px] text-foreground/80">
                <div className="break-all">
                  Trusted Anchor SHA-256: <code className="text-foreground">{provenanceReport?.expectedManifestSha256 ?? '—'}</code>
                </div>
                <div className="break-all">
                  Downloaded SHA256SUMS SHA-256: <code className="text-foreground">{provenanceReport?.actualManifestSha256 ?? '—'}</code>
                </div>
              </div>
            </div>

            <div className="space-y-2.5">
              {(provenanceReport?.rows ?? []).map((row) => {
                const badgeStyle =
                  row.status === 'VERIFIED_MATCH'
                    ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-300 border-emerald-500/40'
                    : row.status === 'HASH_MISMATCH'
                    ? 'bg-red-500/15 text-red-800 dark:text-red-300 border-red-500/50'
                    : row.status === 'NOT_YET_LOADED'
                    ? 'bg-muted text-foreground/80 border-border'
                    : row.status === 'VERIFICATION_PENDING'
                    ? 'bg-sky-500/15 text-sky-800 dark:text-sky-300 border-sky-500/40'
                    : 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40';

                const copyHash = (key: string, value: string | null) => {
                  if (!value || !navigator?.clipboard) return;
                  navigator.clipboard.writeText(value).then(() => {
                    setCopiedHashKey(key);
                    window.setTimeout(() => setCopiedHashKey((cur) => (cur === key ? null : cur)), 1500);
                  });
                };

                return (
                  <div
                    key={row.id}
                    data-testid={`provenance-row-${row.id}`}
                    className={`rounded-lg border p-3 space-y-2 ${
                      row.status === 'HASH_MISMATCH'
                        ? 'border-red-500/50 bg-red-500/5'
                        : 'border-border bg-background/70'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                      <div className="min-w-0">
                        <span className="font-semibold text-foreground">{row.label}</span>
                        <span className="ml-2 font-mono text-[11px] text-foreground/75 break-all">{row.relativePath}</span>
                        {row.byteLength !== null && (
                          <span className="ml-2 font-mono text-[11px] text-foreground/65">
                            ({(row.byteLength / 1024).toFixed(1)} KiB)
                          </span>
                        )}
                      </div>
                      <span
                        data-testid={`provenance-status-${row.id}`}
                        className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${badgeStyle}`}
                      >
                        {isVerifyingProvenance ? 'VERIFICATION_PENDING' : row.status}
                      </span>
                    </div>

                    <p className="text-xs text-foreground/80">{row.detail}</p>

                    {(row.expectedSha256 || row.actualSha256) && (
                      <div className="grid min-w-0 gap-1.5 text-[11px] font-mono bg-muted/25 p-2 rounded border border-border/70">
                        <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                          <span className="text-foreground/75 min-w-0 break-all">
                            Expected ({provenanceReport?.manifestUrl ?? '/data/n2/SHA256SUMS'}):{' '}
                            <code className="text-foreground break-all">{row.expectedSha256 ?? '—'}</code>
                          </span>
                          {row.expectedSha256 && (
                            <button
                              type="button"
                              onClick={() => copyHash(`${row.id}-expected`, row.expectedSha256)}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-border bg-background hover:bg-muted text-[10px] cursor-pointer"
                            >
                              {copiedHashKey === `${row.id}-expected` ? <Check className="size-3 text-emerald-600" /> : <Copy className="size-3" />}
                              {copiedHashKey === `${row.id}-expected` ? 'Copied' : 'Copy'}
                            </button>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
                          <span className="text-foreground/75 min-w-0 break-all">
                            Client Computed (WebCrypto):{' '}
                            <code className="text-foreground break-all">{row.actualSha256 ?? '—'}</code>
                          </span>
                          {row.actualSha256 && (
                            <button
                              type="button"
                              onClick={() => copyHash(`${row.id}-actual`, row.actualSha256)}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-border bg-background hover:bg-muted text-[10px] cursor-pointer"
                            >
                              {copiedHashKey === `${row.id}-actual` ? <Check className="size-3 text-emerald-600" /> : <Copy className="size-3" />}
                              {copiedHashKey === `${row.id}-actual` ? 'Copied' : 'Copy'}
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-border bg-card/70 p-4 space-y-2 text-sm">
            <h4 className="font-semibold text-foreground flex items-center gap-2">
              <CheckCircle2 className="size-4 text-[#097009]" />
              Sanitized Campaign Provenance &amp; Limitations
            </h4>
            <p className="text-xs text-foreground/80">
              Public ID: <code>{activeEntry.campaign_id}</code> · Evidence Class: <code>{activeEntry.evidence_class}</code> · Schema: <code>{activeEntry.schema_version}</code>
              {provenanceReport ? ` · Verified at: ${provenanceReport.verifiedAtIso}` : ''}
            </p>
            <ul className="list-disc pl-5 text-xs space-y-1 text-foreground/85">
              {activeEntry.provenance_limitations.map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* RFC Checks Tab */}
      {activeTab === 'rfc' && (
        <div className="space-y-4" data-testid="rfc-panel">
          <div className="p-4 rounded-lg border border-border bg-muted/20 text-xs sm:text-sm space-y-2">
            <h4 className="font-semibold text-foreground">
              RFC 8305 &amp; Happy Eyeballs v3 (draft -04) Observable Alignment ({activeEntry.label})
            </h4>
            <p className="text-xs text-foreground/85">
              Evaluated dynamically from {activeEntry.label} ({activeEntry.acquisition_period_utc}) sanitized evidence.
              These checks summarize observable laboratory alignment and <strong>do not constitute comprehensive browser conformance certification</strong>.
              Published RFC 8305 recommendations, historical pinned Internet-Draft references, observed experimental behaviour, insufficient evidence, and out-of-scope features remain strictly separated.
            </p>
            <ul
              data-testid="rfc-status-legend"
              className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 pt-2 border-t border-border text-[11px] text-foreground/80"
            >
              <li>
                <strong>Not tested:</strong> feature outside the experimental design.
              </li>
              <li>
                <strong>Not verified:</strong> available evidence does not establish the specific requirement.
              </li>
              <li>Neither status constitutes a failed experiment.</li>
              <li>Observed alignment is not comprehensive conformance certification.</li>
            </ul>
          </div>

          <div className="space-y-3">
            {rfcChecks.map((check) => (
              <div key={check.check_id} data-testid={`rfc-card-${check.check_id}`} className="p-4 rounded-lg border border-border bg-card space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-xs px-2 py-0.5 rounded bg-primary/10 text-primary border border-primary/20">
                      {check.check_id}
                    </span>
                    <span className="text-xs text-foreground/80">({check.scenario_id})</span>
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded border border-border bg-muted/40 text-foreground">
                      {check.reference_kind === 'PINNED_INTERNET_DRAFT' ? 'Pinned Internet-Draft (Historical)' : 'Published RFC 8305'}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 text-xs font-mono">
                    <span className="px-2 py-0.5 rounded border border-border bg-background text-foreground/80 text-[11px]">
                      {check.assessment_category}
                    </span>
                    <span
                      data-testid={`rfc-status-${check.check_id}`}
                      data-status={check.recommendation_alignment_status}
                      className={`px-2 py-0.5 rounded text-xs font-semibold border ${
                        check.recommendation_alignment_status === 'ALIGNED'
                          ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/80'
                          : check.recommendation_alignment_status === 'OUTSIDE_RECOMMENDED_RANGE'
                          ? 'bg-red-500/10 text-red-700 dark:text-red-400 border-red-500/80'
                          : 'bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-500/50'
                      }`}
                    >
                      {check.display_status} ({check.recommendation_alignment_status})
                    </span>
                  </div>
                </div>

                <div className="text-xs text-foreground font-semibold">{check.rfc_specification_requirement}</div>
                <p className="text-xs text-foreground/90 leading-relaxed">{check.observable_behavior_summary}</p>
                <p className="text-[11px] text-foreground/75 italic">{check.caveat}</p>

                <div className="flex flex-wrap gap-4 text-[11px] text-foreground/80 pt-1 border-t border-border font-mono">
                  <span>Section: {check.rfc_section}</span>
                  <span>Recommended: {check.rfc_recommended_range}</span>
                  {check.observed_median_ms !== null && (
                    <span>Observed Median: {check.observed_median_ms.toFixed(3)} ms</span>
                  )}
                  <span>
                    Observed Sample: {check.observed_sample_size} / {check.total_scenario_trials} trials
                  </span>
                  <span>
                    Normative Eligibility: {check.normative_eligible_sample_size} / {check.total_scenario_trials} trials
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
