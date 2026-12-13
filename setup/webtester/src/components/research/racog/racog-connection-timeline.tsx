import React, { useState } from 'react';
import type {
  RacogRetrospectiveTrial,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import { AlertCircle, Clock } from 'lucide-react';

interface RacogConnectionTimelineProps {
  confirmatoryTrial: RacogValidationTrial | null;
  retrospectiveTrial: RacogRetrospectiveTrial | null;
  timelineSourceMode: 'CONFIRMATORY' | 'RETROSPECTIVE';
  onChangeSourceMode: (mode: 'CONFIRMATORY' | 'RETROSPECTIVE') => void;
  retrospectiveTrials: RacogRetrospectiveTrial[];
  onSelectRetroTrialId: (id: string) => void;
  retroLoading?: boolean;
}

export const RacogConnectionTimeline: React.FC<RacogConnectionTimelineProps> = ({
  confirmatoryTrial,
  retrospectiveTrial,
  timelineSourceMode,
  onChangeSourceMode,
  retrospectiveTrials,
  onSelectRetroTrialId,
  retroLoading = false,
}) => {
  const [hoveredMarker, setHoveredMarker] = useState<{ label: string; tMs: number; detail: string } | null>(null);

  const eligibleRetroPresets = retrospectiveTrials.filter((t) => t.racog_p_eligibility === 'ELIGIBLE');
  const activeRetro = retrospectiveTrial ?? eligibleRetroPresets[0] ?? null;

  const canRenderRetroTimeline =
    timelineSourceMode === 'RETROSPECTIVE' &&
    activeRetro !== null &&
    activeRetro.racog_p_eligibility === 'ELIGIBLE' &&
    activeRetro.timeline.cw_ms !== null &&
    activeRetro.timeline.c_pi_ms !== null;

  // Build authentic markers when retrospective trial has verified timestamps
  const markers: Array<{
    lane: 'dns' | 'ipv4' | 'ipv6' | 'ref' | 'oracle';
    label: string;
    tMs: number;
    color: string;
    shape: 'circle' | 'diamond' | 'square';
    detail: string;
  }> = [];

  if (canRenderRetroTimeline && activeRetro) {
    const tl = activeRetro.timeline;
    if (tl.q_ms !== null) {
      markers.push({ lane: 'dns', label: 'Q', tMs: tl.q_ms, color: '#475569', shape: 'circle', detail: 'Earliest relevant DNS query (origin 0.0 ms)' });
    }
    if (tl.qh_ms !== null) {
      markers.push({ lane: 'dns', label: 'QH', tMs: tl.qh_ms, color: '#64748b', shape: 'circle', detail: 'HTTPS/SVCB service-record DNS query' });
    }
    if (tl.a4_ms !== null) {
      markers.push({ lane: 'dns', label: 'A4', tMs: tl.a4_ms, color: '#0284c7', shape: 'circle', detail: 'Positive IPv4 A address availability' });
    }
    if (tl.a6_ms !== null) {
      markers.push({ lane: 'dns', label: 'A6', tMs: tl.a6_ms, color: '#097009', shape: 'circle', detail: 'Positive IPv6 AAAA address availability' });
    }
    if (tl.bh_ms !== null) {
      markers.push({ lane: 'dns', label: 'BH', tMs: tl.bh_ms, color: '#7c3aed', shape: 'diamond', detail: 'Service-record (HTTPS/SVCB) readiness settled' });
    }

    // Observed IPv4 / IPv6 lane markers using actual S0, Sw, Cw + family attributions
    const firstObsLane = activeRetro.actual_first_family === 'IPv4' ? 'ipv4' : 'ipv6';
    const winObsLane = activeRetro.actual_primary_family === 'IPv4' ? 'ipv4' : 'ipv6';
    if (tl.s0_ms !== null) {
      markers.push({
        lane: firstObsLane,
        label: 'S0',
        tMs: tl.s0_ms,
        color: '#b45309',
        shape: 'square',
        detail: `Initial observed SYN (${activeRetro.actual_first_family ?? 'Unknown'})`,
      });
    }
    if (tl.sw_ms !== null) {
      markers.push({
        lane: winObsLane,
        label: 'Sw',
        tMs: tl.sw_ms,
        color: '#d97706',
        shape: 'square',
        detail: `Primary connection SYN (${activeRetro.actual_primary_family ?? 'Unknown'})`,
      });
    }
    if (tl.cw_ms !== null) {
      markers.push({
        lane: winObsLane,
        label: 'Cw',
        tMs: tl.cw_ms,
        color: '#dc2626',
        shape: 'diamond',
        detail: `Sequence-validated final TCP ACK (${activeRetro.actual_primary_family ?? 'Unknown'})`,
      });
    }

    // Reference policy lane markers
    if (tl.l0_ms !== null) {
      markers.push({
        lane: 'ref',
        label: 'L0',
        tMs: tl.l0_ms,
        color: '#097009',
        shape: 'square',
        detail: `Reference policy first launch (${activeRetro.reference_first_family ?? '—'})`,
      });
    }
    if (tl.lp_ms !== null) {
      markers.push({
        lane: 'ref',
        label: 'Lp',
        tMs: tl.lp_ms,
        color: '#15803d',
        shape: 'square',
        detail: `Reference policy winning launch (${activeRetro.reference_primary_family ?? '—'})`,
      });
    }
    if (tl.c_pi_ms !== null) {
      markers.push({
        lane: 'ref',
        label: 'Cπ',
        tMs: tl.c_pi_ms,
        color: '#097009',
        shape: 'diamond',
        detail: `Reference completion (${activeRetro.policy_id})`,
      });
    }

    // Estimated oracle lane
    if (tl.c_o_ms !== null) {
      markers.push({
        lane: 'oracle',
        label: 'CO',
        tMs: tl.c_o_ms,
        color: '#0369a1',
        shape: 'diamond',
        detail: `Estimated clairvoyant oracle completion (${activeRetro.oracle_family ?? '—'}, omits SVCB/HTTPS gating)`,
      });
    }
  }

  const maxT = markers.length > 0 ? Math.max(...markers.map((m) => m.tMs), 30) * 1.1 : 100;
  const w = 780;
  const h = 300;
  const margin = { top: 28, right: 32, bottom: 44, left: 155 };
  const iw = w - margin.left - margin.right;
  const xOf = (t: number) => margin.left + Math.max(0, Math.min(1, t / maxT)) * iw;

  const lanes: Array<{ id: 'dns' | 'ipv4' | 'ipv6' | 'ref' | 'oracle'; title: string; y: number }> = [
    { id: 'dns', title: 'DNS Readiness', y: 54 },
    { id: 'ipv6', title: 'Observed IPv6', y: 102 },
    { id: 'ipv4', title: 'Observed IPv4', y: 150 },
    { id: 'ref', title: 'Reference Policy (Cπ)', y: 198 },
    { id: 'oracle', title: 'Estimated Oracle (CO)', y: 246 },
  ];

  return (
    <div className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs" data-testid="racog-connection-timeline">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border pb-3">
        <div>
          <h3 className="text-base font-bold text-foreground flex items-center gap-2">
            <Clock className="size-4 text-[#097009] dark:text-[#86EFAC]" />
            5-Lane Protocol &amp; Reference Connection Timeline
          </h3>
          <p className="text-xs text-black/80 dark:text-[#B5C9BC] mt-0.5">
            Displays genuine trial-relative timestamps across DNS readiness, observed IPv4/IPv6 connections, declared reference policy, and estimated oracle. Never fabricates packet timestamps from aggregate durations.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex rounded-md border border-border overflow-hidden">
            <button
              type="button"
              data-testid="timeline-mode-retro"
              onClick={() => onChangeSourceMode('RETROSPECTIVE')}
              className={`px-2.5 py-1 font-medium cursor-pointer ${
                timelineSourceMode === 'RETROSPECTIVE' ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-background text-foreground'
              }`}
            >
              Retrospective Browser Trace
            </button>
            <button
              type="button"
              data-testid="timeline-mode-conf"
              onClick={() => onChangeSourceMode('CONFIRMATORY')}
              className={`px-2.5 py-1 font-medium cursor-pointer ${
                timelineSourceMode === 'CONFIRMATORY' ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-background text-foreground'
              }`}
            >
              Confirmatory Trial
            </button>
          </div>

          {timelineSourceMode === 'RETROSPECTIVE' && retrospectiveTrials.length > 0 && (
            <select
              aria-label="Select retrospective trial for timeline"
              data-testid="timeline-retro-select"
              value={activeRetro?.public_retro_id ?? ''}
              onChange={(e) => onSelectRetroTrialId(e.target.value)}
              className="px-2 py-1 rounded border border-border bg-background text-xs font-mono max-w-[260px]"
            >
              {retrospectiveTrials.slice(0, 120).map((t) => (
                <option key={t.public_retro_id} value={t.public_retro_id}>
                  {t.public_retro_id} ({t.racog_p_eligibility === 'ELIGIBLE' ? `GP=${t.gp_ms?.toFixed(1)}ms` : t.racog_p_eligibility})
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {timelineSourceMode === 'CONFIRMATORY' ? (
        confirmatoryTrial ? (
            <div
              data-testid="confirmatory-interval-summary"
              className="rounded-lg border border-border bg-background/70 p-4 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
                <div>
                  <div className="text-xs font-bold text-foreground">
                    Verified interval summary — individual event timestamps unavailable.
                  </div>
                  <div className="text-[11px] font-mono text-muted-foreground">
                    {confirmatoryTrial.public_trial_id} · {confirmatoryTrial.experiment_id} · {confirmatoryTrial.variant_id} · {confirmatoryTrial.condition_label} · First SYN: {confirmatoryTrial.first_syn_family ?? 'UNAVAILABLE'} · DNS: {confirmatoryTrial.dns_service_state ?? 'UNAVAILABLE'}
                  </div>
                </div>
                <span className="rounded bg-[#097009]/15 dark:bg-[#86EFAC]/15 px-2 py-0.5 text-[11px] font-mono font-semibold text-[#097009] dark:text-[#86EFAC]">
                  RACOG-P = {confirmatoryTrial.gp_ms !== null ? `${confirmatoryTrial.gp_ms.toFixed(2)} ms` : 'UNAVAILABLE'}
                </span>
              </div>

              {(() => {
                const obs = confirmatoryTrial.cw_minus_q_ms;
                const refDur = obs !== null && confirmatoryTrial.gp_ms !== null ? obs - confirmatoryTrial.gp_ms : null;
                const oraDur = obs !== null && confirmatoryTrial.go_ms !== null ? obs - confirmatoryTrial.go_ms : null;
                const maxBar = Math.max(1, obs ?? 0, refDur ?? 0, oraDur ?? 0);
                const rows = [
                  { label: 'Observed Total (Cw − Q)', val: obs, color: '#0284c7' },
                  { label: 'Declared Reference Policy (Cπ − Q)', val: refDur, color: '#16a34a' },
                  { label: 'Estimated Oracle (Co − Q)', val: oraDur, color: '#9333ea' },
                ];
                return (
                  <div className="space-y-2">
                    {rows.map((r) => (
                      <div key={r.label} className="space-y-1">
                        <div className="flex justify-between text-[11px] font-mono text-foreground">
                          <span>{r.label}</span>
                          <span>{r.val !== null ? `${r.val.toFixed(3)} ms` : 'UNAVAILABLE'}</span>
                        </div>
                        <div className="h-2.5 w-full rounded bg-muted overflow-hidden">
                          <div
                            className="h-full rounded"
                            style={{
                              width: r.val !== null ? `${Math.max(2, Math.min(100, (r.val / maxBar) * 100))}%` : '0%',
                              backgroundColor: r.color,
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                );
              })()}

              <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6 text-[11px] font-mono">
                {[
                  ['ΔI (Info)', confirmatoryTrial.delta_i_ms],
                  ['ΔF (Friction)', confirmatoryTrial.delta_f_ms],
                  ['ΔS (Safety)', confirmatoryTrial.delta_s_ms],
                  ['ΔT (Timing)', confirmatoryTrial.delta_t_ms],
                  ['Kπ (Kernel)', confirmatoryTrial.k_pi_ms],
                  ['RACOG-O (GO)', confirmatoryTrial.go_ms],
                ].map(([k, v]) => (
                  <div key={String(k)} className="rounded border border-border bg-card p-2">
                    <div className="text-[10px] text-muted-foreground">{k}</div>
                    <div className="font-semibold text-foreground">
                      {typeof v === 'number' ? `${v.toFixed(3)} ms` : 'UNAVAILABLE'}
                    </div>
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap gap-4 text-[11px] font-mono text-muted-foreground pt-1">
                <span>A RTT: {confirmatoryTrial.matched_a_rtt_ms !== null ? `${confirmatoryTrial.matched_a_rtt_ms.toFixed(3)} ms` : 'N/A'}</span>
                <span>AAAA RTT: {confirmatoryTrial.matched_aaaa_rtt_ms !== null ? `${confirmatoryTrial.matched_aaaa_rtt_ms.toFixed(3)} ms` : 'N/A'}</span>
                <span>HTTPS RTT: {confirmatoryTrial.matched_https_rtt_ms !== null ? `${confirmatoryTrial.matched_https_rtt_ms.toFixed(3)} ms` : 'N/A'}</span>
                <span>B6 − A0: {confirmatoryTrial.b6_minus_a0_ms !== null ? `${confirmatoryTrial.b6_minus_a0_ms.toFixed(3)} ms` : 'N/A'}</span>
                <span>
                  Cπ 95% CI:{' '}
                  {confirmatoryTrial.c_pi_ci_low_ms !== null && confirmatoryTrial.c_pi_ci_high_ms !== null
                    ? `[${confirmatoryTrial.c_pi_ci_low_ms.toFixed(2)}, ${confirmatoryTrial.c_pi_ci_high_ms.toFixed(2)}] ms`
                    : 'UNAVAILABLE'}
                </span>
              </div>
            </div>
        ) : null
      ) : retroLoading ? (
        <div className="rounded-lg border border-border bg-background/70 p-6 text-center text-xs text-muted-foreground">
          Loading verified retrospective browser traces…
        </div>
      ) : !canRenderRetroTimeline || !activeRetro ? (
        <div
          data-testid="timeline-unavailable-state"
          className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs space-y-1 text-amber-950 dark:text-[#FCD34D]"
        >
          <div className="font-semibold flex items-center gap-1.5">
            <AlertCircle className="size-4 text-amber-700 dark:text-[#FCD34D] shrink-0" />
            Timeline Unavailable for Selected Trial ({activeRetro?.public_retro_id ?? 'None'})
          </div>
          <p>
            Eligibility status: <code>{activeRetro?.racog_p_eligibility ?? 'UNAVAILABLE'}</code> — {activeRetro?.racog_p_reason ?? 'Insufficient trial-relative packet timestamps.'}
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {/* Gap Banner */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#097009]/30 bg-[#097009]/5 px-3 py-2 text-xs font-mono">
            <span>
              Trial: <strong>{activeRetro.public_retro_id}</strong> ({activeRetro.campaign_id} · {activeRetro.scenario_id} · {activeRetro.browser})
            </span>
            <span className="font-bold text-[#097009] dark:text-[#86EFAC]" data-testid="timeline-racog-gap">
              RACOG-P = Cw − Cπ = {(activeRetro.timeline.cw_ms ?? 0).toFixed(2)} − {(activeRetro.timeline.c_pi_ms ?? 0).toFixed(2)} = {activeRetro.gp_ms?.toFixed(2)} ms
            </span>
          </div>

          <div className="overflow-x-auto rounded-lg border border-border bg-background/80 p-2">
            <svg viewBox={`0 0 ${w} ${h}`} className="w-full min-w-[600px] h-auto" role="img" aria-label="5-lane RACOG connection timeline">
              {/* Highlighted GP interval between C_pi and C_w */}
              {activeRetro.timeline.c_pi_ms !== null && activeRetro.timeline.cw_ms !== null && (
                <g>
                  <rect
                    x={Math.min(xOf(activeRetro.timeline.c_pi_ms), xOf(activeRetro.timeline.cw_ms))}
                    y={32}
                    width={Math.max(2, Math.abs(xOf(activeRetro.timeline.cw_ms) - xOf(activeRetro.timeline.c_pi_ms)))}
                    height={h - 78}
                    className={(activeRetro.gp_ms ?? 0) >= 0 ? 'fill-[#dc2626] dark:fill-[#F87171]' : 'fill-[#097009] dark:fill-[#86EFAC]'}
                    fillOpacity={0.18}
                  />
                  <text
                    x={(xOf(activeRetro.timeline.c_pi_ms) + xOf(activeRetro.timeline.cw_ms)) / 2}
                    y={24}
                    textAnchor="middle"
                    className="fill-[#13381e] dark:fill-[#EDF5EF] text-[10px] font-mono font-bold"
                  >
                    RACOG-P = {activeRetro.gp_ms?.toFixed(2)} ms
                  </text>
                </g>
              )}

              {/* Horizontal Lanes */}
              {lanes.map((lane) => (
                <g key={lane.id}>
                  <text x={margin.left - 10} y={lane.y + 4} textAnchor="end" className="fill-slate-800 dark:fill-[#EDF5EF] text-[11px] font-semibold">
                    {lane.title}
                  </text>
                  <line x1={margin.left} y1={lane.y} x2={w - margin.right} y2={lane.y} className="stroke-border" strokeWidth={1.2} />
                </g>
              ))}

              {/* X-axis ticks */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const tVal = frac * maxT;
                const x = xOf(tVal);
                return (
                  <g key={frac}>
                    <line x1={x} y1={32} x2={x} y2={h - 46} className="stroke-border" strokeDasharray="2 3" strokeWidth={0.8} />
                    <text x={x} y={h - 26} textAnchor="middle" className="fill-slate-600 dark:fill-[#B5C9BC] text-[10px] font-mono">
                      {tVal.toFixed(1)} ms
                    </text>
                  </g>
                );
              })}
              <text x={margin.left + iw / 2} y={h - 8} textAnchor="middle" className="fill-slate-700 dark:fill-[#B5C9BC] text-[10px] font-semibold">
                Trial-Relative Time Since Earliest DNS Query Q (ms)
              </text>

              {/* Event Markers (with smart label de-overlapping on dense lanes) */}
              {lanes.flatMap((laneObj) => {
                const laneMarkers = markers
                  .filter((m) => m.lane === laneObj.id)
                  .sort((a, b) => a.tMs - b.tMs);
                // Merge exact coincident markers like L0 and Lp or S0 and Sw when within 0.05 ms
                const merged: typeof laneMarkers = [];
                for (const m of laneMarkers) {
                  const prev = merged[merged.length - 1];
                  if (prev && Math.abs(prev.tMs - m.tMs) < 0.05) {
                    prev.label = `${prev.label}=${m.label}`;
                    prev.detail = `${prev.detail} / ${m.detail}`;
                  } else {
                    merged.push({ ...m });
                  }
                }
                let lastX = -999;
                let stagger = false;
                return merged.map((m, idx) => {
                  const cx = xOf(m.tMs);
                  const cy = laneObj.y;
                  if (cx - lastX < 34) {
                    stagger = !stagger;
                  } else {
                    stagger = false;
                  }
                  lastX = cx;
                  const labelY = stagger ? cy + 17 : cy - 10;
                  return (
                    <g
                      key={`${m.lane}-${m.label}-${idx}`}
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredMarker({ label: m.label, tMs: m.tMs, detail: m.detail })}
                      onMouseLeave={() => setHoveredMarker(null)}
                    >
                      {m.shape === 'circle' && (
                        <circle cx={cx} cy={cy} r={5.5} fill={m.color} stroke="#ffffff" strokeWidth={1.5} />
                      )}
                      {m.shape === 'square' && (
                        <rect x={cx - 5} y={cy - 5} width={10} height={10} rx={1.5} fill={m.color} stroke="#ffffff" strokeWidth={1.5} />
                      )}
                      {m.shape === 'diamond' && (
                        <polygon points={`${cx},${cy - 6.5} ${cx + 6.5},${cy} ${cx},${cy + 6.5} ${cx - 6.5},${cy}`} fill={m.color} stroke="#ffffff" strokeWidth={1.5} />
                      )}
                      <text x={cx} y={labelY} textAnchor="middle" className="fill-slate-900 dark:fill-[#EDF5EF] text-[9.5px] font-mono font-bold">
                        {m.label}
                      </text>
                    </g>
                  );
                });
              })}
            </svg>
          </div>

          <div className="text-xs font-mono bg-muted/25 rounded border border-border px-3 py-2 flex flex-wrap justify-between gap-2">
            {hoveredMarker ? (
              <span>
                <strong>{hoveredMarker.label}</strong> @ {hoveredMarker.tMs.toFixed(3)} ms — {hoveredMarker.detail}
              </span>
            ) : (
              <span className="text-muted-foreground">
                Hover over any timeline marker (Q, QH, A4, A6, BH, S0, Sw, Cw, L0, Lp, Cπ, CO) for exact trial-relative timestamps.
              </span>
            )}
            <span>
              Policy: {activeRetro.policy_id} · First/Win Obs: {activeRetro.actual_first_family}/{activeRetro.actual_primary_family}
            </span>
          </div>
        </div>
      )}
    </div>
  );
};
