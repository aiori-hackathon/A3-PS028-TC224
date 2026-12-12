import type { N3Cell, N3ObservatoryBundle, N3TimingSummary } from '@/lib/n3-data-contracts.ts';

export type ProbabilityMetricKey = 'ipv4_prob' | 'fallback_prob';

export interface MetricBindingResult {
  metric: ProbabilityMetricKey;
  label: string;
  numerator: number;
  denominator: number;
  probability: number | null;
  ci: [number | null, number | null];
}

export function getCellMetricBinding(
  cell: N3Cell,
  metric: ProbabilityMetricKey
): MetricBindingResult {
  if (metric === 'ipv4_prob') {
    return {
      metric,
      label: 'IPv4 Selection Probability',
      numerator: cell.ipv4_count,
      denominator: cell.eligible,
      probability: cell.ipv4_prob,
      ci: cell.ipv4_wilson_95ci,
    };
  }
  return {
    metric,
    label: 'Qualified Fallback Probability',
    numerator: cell.qualified_fallback,
    denominator: cell.eligible,
    probability: cell.fallback_prob,
    ci: cell.fallback_wilson_95ci,
  };
}

export function doMetricsCoincideAcrossCells(cells: N3Cell[]): boolean {
  if (cells.length === 0) return false;
  return cells.every(
    (c) =>
      c.ipv4_count === c.qualified_fallback &&
      c.ipv4_prob === c.fallback_prob &&
      c.direct_ipv4 === 0 &&
      c.other_valid === 0
  );
}

export function fmtTimingSummary(t: N3TimingSummary | null | undefined, unit = 'ms'): string {
  if (!t || t.n === 0) return 'UNAVAILABLE (n=0)';
  return `${t.median.toFixed(2)} ${unit} (IQR ${t.iqr.toFixed(2)} ${unit}, n=${t.n})`;
}

export function fmtPct(p: number | null | undefined): string {
  if (typeof p !== 'number' || !Number.isFinite(p)) return 'UNAVAILABLE';
  return `${(p * 100).toFixed(2)}%`;
}

export function fmtCiPct(ci: [number | null, number | null]): string {
  if (ci[0] === null || ci[1] === null) return 'UNAVAILABLE';
  return `[${(ci[0] * 100).toFixed(2)}%, ${(ci[1] * 100).toFixed(2)}%]`;
}

export function getBrowserVersionLabel(
  bundle: N3ObservatoryBundle,
  browser: 'google-chrome' | 'firefox'
): string {
  const found = bundle.provenance_and_observability.browser_cohort.find(
    (b) => b.browser === browser
  );
  return found ? `${found.version} (${found.runtime_identity_status})` : browser;
}

export function buildN33ScientificInterpretation(
  cell: N3Cell,
  bundle: N3ObservatoryBundle
): string {
  const bInfo = bundle.n33_crossover.browsers[cell.browser];
  const [bLo, bHi] = bInfo.observed_discrete_bracket_ms;
  const rtt = cell.ipv6_rtt_ms;
  const fb = cell.qualified_fallback;
  const n = cell.eligible;
  const brName = cell.browser === 'google-chrome' ? 'Google Chrome' : 'Mozilla Firefox';

  if (fb === 0) {
    return `${brName} at ${rtt} ms IPv6 RTT completed ${cell.direct_ipv6}/${n} eligible trials via DIRECT_IPV6 with 0/${n} qualified fallback selections (below its observed crossover bracket [${bLo}, ${bHi}] ms). Reporting 0/${n} qualified fallback does not imply that no competing IPv4 connection attempt occurred; rather, IPv6 completed before any IPv4 race could win.`;
  }
  if (fb === n) {
    return `${brName} at ${rtt} ms IPv6 RTT transitioned completely to IPv4 fallback (${fb}/${n} qualified fallback, 0/${n} direct IPv6), above its observed crossover bracket [${bLo}, ${bHi}] ms (linearly interpolated crossover ${bInfo.linear_interp_crossover_ms.toFixed(2)} ms; not a directly measured internal timer constant).`;
  }
  return `${brName} at ${rtt} ms IPv6 RTT exhibits mixed transition behavior (${fb}/${n} qualified fallback, ${cell.direct_ipv6}/${n} direct IPv6) near its observed crossover bracket [${bLo}, ${bHi}] ms.`;
}

export function buildN34ScientificInterpretation(
  cell: N3Cell,
  zeroDelayControl: N3Cell | undefined
): string {
  const brName = cell.browser === 'google-chrome' ? 'Google Chrome' : 'Mozilla Firefox';
  const ctrlText = zeroDelayControl
    ? ` Compared with the 0 ms AAAA-delay control at ${cell.ipv6_rtt_ms} ms RTT (${zeroDelayControl.qualified_fallback}/${zeroDelayControl.eligible} fallback),`
    : '';
  const gapText =
    cell.a_to_aaaa_gap_ms && cell.a_to_aaaa_gap_ms.n > 0
      ? ` Observed A-to-AAAA response arrival gap median is ${cell.a_to_aaaa_gap_ms.median.toFixed(2)} ms (distinct from configured ${cell.dns_aaaa_delay_ms} ms delay).`
      : '';

  if (cell.qualified_fallback === 0) {
    return `${brName} at ${cell.ipv6_rtt_ms} ms IPv6 RTT with ${cell.dns_aaaa_delay_ms} ms configured AAAA delay produced 0/${cell.eligible} qualified fallback selections.${ctrlText} IPv6 remained preferred within the browser's resolution and connection attempt budget.${gapText}`;
  }
  if (cell.qualified_fallback === cell.eligible) {
    return `${brName} at ${cell.ipv6_rtt_ms} ms IPv6 RTT with ${cell.dns_aaaa_delay_ms} ms configured AAAA delay produced ${cell.qualified_fallback}/${cell.eligible} (100%) qualified IPv4 fallback.${ctrlText} Setup completed via IPv4 within the Happy Eyeballs budget.${gapText}`;
  }
  return `${brName} at ${cell.ipv6_rtt_ms} ms IPv6 RTT with ${cell.dns_aaaa_delay_ms} ms configured AAAA delay produced ${cell.qualified_fallback}/${cell.eligible} (${fmtPct(cell.fallback_prob)}) qualified fallback.${ctrlText} This intermediate regime demonstrates sensitivity to asymmetric DNS AAAA arrival timing.${gapText}`;
}

export function buildN35ScientificInterpretation(cell: N3Cell): string {
  const brName = cell.browser === 'google-chrome' ? 'Google Chrome' : 'Mozilla Firefox';
  const rc = cell.router_counters;
  const pktSummary = rc
    ? `${rc.syn_dropped_sum}/${rc.syn_total_sum} counted IPv6 SYN packets dropped (${fmtPct(rc.empirical_packet_drop_prop)} empirical router packet-drop frequency; counter conservation=${rc.conserved_all_trials})`
    : 'router counter evidence unavailable';

  return `${brName} at ${cell.ipv6_rtt_ms} ms IPv6 RTT with ${cell.ipv6_syn_loss_pct}% configured SYN loss recorded ${cell.qualified_fallback}/${cell.eligible} qualified fallback (${fmtPct(cell.fallback_prob)}, Wilson 95% CI ${fmtCiPct(cell.fallback_wilson_95ci)}) while router counters observed ${pktSummary}. Configured packet-loss probability, observed router packet-drop frequency, and browser connection-level fallback probability are scientifically distinct quantities because TCP SYN retransmissions and Happy Eyeballs timers race concurrently.`;
}
