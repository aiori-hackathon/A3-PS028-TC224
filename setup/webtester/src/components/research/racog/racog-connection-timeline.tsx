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
            <Clock className="size-4 text-[#097009]" />
            5-Lane Protocol &amp; Reference Connection Timeline
          </h3>
          <p className="text-xs text-black/80 mt-0.5">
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
                timelineSourceMode === 'RETROSPECTIVE' ? 'bg-[#097009] text-white' : 'bg-background text-foreground'
              }`}
            >
              Retrospective Browser Trace
            </button>
            <button
              type="button"
              data-testid="timeline-mode-conf"
              onClick={() => onChangeSourceMode('CONFIRMATORY')}
              className={`px-2.5 py-1 font-medium cursor-pointer ${
                timelineSourceMode === 'CONFIRMATORY' ? 'bg-[#097009] text-white' : 'bg-background text-foreground'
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
        <div
          data-testid="timeline-unavailable-state"
          className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs space-y-1.5 text-amber-950"
        >
          <div className="font-semibold flex items-center gap-1.5">
            <AlertCircle className="size-4 text-amber-700 shrink-0" />
            Per-Packet Event Timestamps Unavailable in Confirmatory Acceptance Export
          </div>
          <p>
            The selected confirmatory trial (<code>{confirmatoryTrial?.public_trial_id ?? 'None'}</code>) records authenticated interval summaries (<code>Cw − Q = {confirmatoryTrial?.cw_minus_q_ms ?? 'null'} ms</code>, <code>GP = {confirmatoryTrial?.gp_ms ?? 'null'} ms</code>, <code>ΔI..ΔT</code>, and matched DNS RTTs) without individual packet timestamps (<code>Q, A4, A6, BH, S0, Sw, Cw, L0, Lp, Cπ</code>). To preserve scientific integrity, packet events are never reconstructed from aggregate durations.
          </p>
          <p>
            Switch to <strong>Retrospective Browser Trace</strong> above to inspect authentic trial-relative 5-lane timestamps across eligible browser trials.
          </p>
        </div>
      ) : retroLoading ? (
        <div className="rounded-lg border border-border bg-background/70 p-6 text-center text-xs text-muted-foreground">
          Loading verified retrospective browser traces…
        </div>
      ) : !canRenderRetroTimeline || !activeRetro ? (
        <div
          data-testid="timeline-unavailable-state"
          className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-xs space-y-1 text-amber-950"
        >
          <div className="font-semibold flex items-center gap-1.5">
            <AlertCircle className="size-4 text-amber-700 shrink-0" />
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
            <span className="font-bold text-[#097009]" data-testid="timeline-racog-gap">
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
                    fill={(activeRetro.gp_ms ?? 0) >= 0 ? '#dc2626' : '#097009'}
                    fillOpacity={0.12}
                  />
                  <text
                    x={(xOf(activeRetro.timeline.c_pi_ms) + xOf(activeRetro.timeline.cw_ms)) / 2}
                    y={24}
                    textAnchor="middle"
                    className="fill-[#13381e] text-[10px] font-mono font-bold"
                  >
                    RACOG-P = {activeRetro.gp_ms?.toFixed(2)} ms
                  </text>
                </g>
              )}

              {/* Horizontal Lanes */}
              {lanes.map((lane) => (
                <g key={lane.id}>
                  <text x={margin.left - 10} y={lane.y + 4} textAnchor="end" className="fill-slate-800 text-[11px] font-semibold">
                    {lane.title}
                  </text>
                  <line x1={margin.left} y1={lane.y} x2={w - margin.right} y2={lane.y} stroke="#cbd5e1" strokeWidth={1.2} />
                </g>
              ))}

              {/* X-axis ticks */}
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const tVal = frac * maxT;
                const x = xOf(tVal);
                return (
                  <g key={frac}>
                    <line x1={x} y1={32} x2={x} y2={h - 46} stroke="#e2e8f0" strokeDasharray="2 3" strokeWidth={0.8} />
                    <text x={x} y={h - 26} textAnchor="middle" className="fill-slate-600 text-[10px] font-mono">
                      {tVal.toFixed(1)} ms
                    </text>
                  </g>
                );
              })}
              <text x={margin.left + iw / 2} y={h - 8} textAnchor="middle" className="fill-slate-700 text-[10px] font-semibold">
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
                      <text x={cx} y={labelY} textAnchor="middle" className="fill-slate-900 text-[9.5px] font-mono font-bold">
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
