/**
 * PS-028 N2.4 Comparative Research Professional Multipage PDF Generator.
 *
 * Reuses the established jsPDF visual identity (deep green header/accent, clean slate tables,
 * vector plots, running headers/footers, and Page X of Y numbering).
 * Keeps Report Scope, Provenance, and Essential Limitations mandatory.
 */

import { jsPDF } from 'jspdf';
import type {
  CampaignRegistry,
  ComparativeResearchDataset,
  EmpiricalCdfDataset,
} from '../n2-data-contracts.ts';
import { N11_CORRELATED_DNS_LABELS } from '../n2-evidence-adapter.ts';
import {
  buildCampaignAccountingSummary,
  buildFourteenCellMatrix,
  extractEcdfOverlay,
} from './comparative-research-adapter.ts';

export type ComparativePdfSectionId =
  | 'fallback'
  | 'matrix'
  | 's4_racing'
  | 'ecdf'
  | 'tail_uncertainty'
  | 'dns'
  | 'tcp_evidence'
  | 'obs_window'
  | 's5_bounds'
  | 'n13_probe';

export interface ComparativePdfConfig {
  scenarios: string[];
  browser: 'ALL' | 'google-chrome' | 'firefox';
  metrics: string[];
  sections: ComparativePdfSectionId[];
  ecdfMetricId?: string;
  ecdfData?: EmpiricalCdfDataset | null;
  horizonMs?: number;
}

export function buildComparativePdfFilename(config: ComparativePdfConfig): string {
  const scTag = config.scenarios.length === 7 ? 'all-scenarios' : config.scenarios.join('-').toLowerCase();
  const brTag = config.browser === 'ALL' ? 'all-browsers' : config.browser === 'google-chrome' ? 'chrome' : 'firefox';
  return `ps028-comparative-oct-vs-dec-${scTag}-${brTag}.pdf`;
}

function fmtNum(v: unknown, digits = 2, suffix = ''): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(digits)}${suffix}` : 'Unavailable';
}

export function buildComparativeResearchPdfDocument(
  registry: CampaignRegistry,
  comparative: ComparativeResearchDataset,
  config: ComparativePdfConfig,
): jsPDF {
  if (!config.scenarios || config.scenarios.length === 0) {
    throw new Error('At least one scenario must be selected to generate a comparative PDF report.');
  }

  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = 210;
  const pageHeight = 297;
  const margin = 14;
  const contentWidth = pageWidth - margin * 2;

  const COLOR_PRIMARY: [number, number, number] = [19, 56, 30];
  const COLOR_ACCENT: [number, number, number] = [9, 112, 9];
  const COLOR_TEXT: [number, number, number] = [30, 41, 59];
  const COLOR_MUTED: [number, number, number] = [100, 116, 139];
  const COLOR_BORDER: [number, number, number] = [203, 213, 225];
  const COLOR_BG: [number, number, number] = [248, 250, 252];

  const accounting = buildCampaignAccountingSummary(registry);
  const allCells = buildFourteenCellMatrix(comparative);
  const selectedCells = allCells.filter(
    (c) =>
      config.scenarios.includes(c.scenarioId) &&
      (config.browser === 'ALL' || c.browserId === config.browser),
  );
  const hasSection = (id: ComparativePdfSectionId) => config.sections.includes(id);

  let y = 18;
  const generatedUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';

  const drawHeaderBar = () => {
    doc.setFillColor(...COLOR_PRIMARY);
    doc.rect(0, 0, pageWidth, 12, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(255, 255, 255);
    doc.text('AIORI PS-028 · N2.4 Comparative Research Report (October vs December 2026)', margin, 8);
  };

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageHeight - 16) {
      doc.addPage();
      drawHeaderBar();
      y = 18;
    }
  };

  const addSectionTitle = (title: string) => {
    ensureSpace(14);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11.5);
    doc.setTextColor(...COLOR_ACCENT);
    doc.text(title, margin, y);
    y += 2;
    doc.setDrawColor(...COLOR_ACCENT);
    doc.setLineWidth(0.35);
    doc.line(margin, y, pageWidth - margin, y);
    y += 5;
  };

  const addParagraph = (text: string, fontSize = 8.5, color: [number, number, number] = COLOR_TEXT) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(...color);
    const lines = doc.splitTextToSize(text, contentWidth) as string[];
    for (const ln of lines) {
      ensureSpace(4.5);
      doc.text(ln, margin, y);
      y += 4;
    }
    y += 1.5;
  };

  const addKeyValueTable = (rows: Array<[string, string]>) => {
    const col1 = 68;
    for (let i = 0; i < rows.length; i++) {
      const [k, v] = rows[i]!;
      const valLines = doc.splitTextToSize(v, contentWidth - col1 - 4) as string[];
      const rowH = Math.max(5.5, valLines.length * 4 + 1.5);
      ensureSpace(rowH + 1);
      if (i % 2 === 0) {
        doc.setFillColor(...COLOR_BG);
        doc.rect(margin, y - 3.8, contentWidth, rowH, 'F');
      }
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8);
      doc.setTextColor(...COLOR_TEXT);
      doc.text(k, margin + 2, y);
      doc.setFont('helvetica', 'normal');
      doc.text(valLines, margin + col1, y);
      y += rowH;
    }
    y += 2.5;
  };

  const addTable = (headers: string[], colWidths: number[], bodyRows: string[][]) => {
    ensureSpace(12);
    doc.setFillColor(...COLOR_PRIMARY);
    doc.rect(margin, y - 4, contentWidth, 6, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.2);
    doc.setTextColor(255, 255, 255);
    let x = margin + 1.5;
    headers.forEach((h, idx) => {
      doc.text(h, x, y);
      x += colWidths[idx] ?? 20;
    });
    y += 5.5;

    for (let rIdx = 0; rIdx < bodyRows.length; rIdx++) {
      const row = bodyRows[rIdx]!;
      ensureSpace(6);
      if (rIdx % 2 === 0) {
        doc.setFillColor(...COLOR_BG);
        doc.rect(margin, y - 3.6, contentWidth, 5.2, 'F');
      }
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7);
      doc.setTextColor(...COLOR_TEXT);
      let cx = margin + 1.5;
      row.forEach((cell, cIdx) => {
        const w = (colWidths[cIdx] ?? 20) - 2;
        const clipped = doc.splitTextToSize(cell, Math.max(8, w))[0] ?? '';
        doc.text(clipped, cx, y);
        cx += colWidths[cIdx] ?? 20;
      });
      y += 5.2;
    }
    y += 3;
  };

  // Cover Header
  drawHeaderBar();
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(...COLOR_PRIMARY);
  doc.text('Dual-Campaign Comparative Research Report', margin, y);
  y += 6;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(...COLOR_MUTED);
  doc.text(
    `October Campaign (${accounting.october.acquisition_period_utc}) vs December Campaign (${accounting.december.acquisition_period_utc})`,
    margin,
    y,
  );
  y += 6;

  // 1. Mandatory Executive Scope, Provenance & Accounting
  addSectionTitle('1. Mandatory Report Scope, Scientific Provenance & Campaign Accounting');
  addKeyValueTable([
    ['Selected Scenarios', config.scenarios.join(', ')],
    ['Selected Browser Scope', config.browser === 'ALL' ? 'Google Chrome & Mozilla Firefox' : config.browser],
    ['Selected Metrics', config.metrics.join(', ')],
    ['Comparative Schema', comparative.schema_version],
    ['Trusted v1.2 Manifest SHA-256', 'ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3'],
    ['Generated At', generatedUtc],
    ['October Campaign', `${accounting.october.valid_trial_count} valid trials, ${accounting.october.incomplete_attempt_count} incomplete, ${accounting.october.stream_count} streams, ${accounting.october.validEvents} valid-trial events (+${accounting.october.exclusionEvents} exclusion = ${accounting.october.packet_event_count})`],
    ['December Campaign', `${accounting.december.valid_trial_count} valid trials, ${accounting.december.incomplete_attempt_count} incomplete, ${accounting.december.stream_count} streams, ${accounting.december.validEvents} valid-trial events`],
    ['Combined Totals', `${accounting.combined.validTrials} valid trials (${accounting.combined.recordedAttempts} recorded attempts), ${accounting.combined.streams} streams, ${accounting.combined.totalEvents} timeline records`],
  ]);

  // 2. Overall Fallback Reproducibility
  if (hasSection('fallback')) {
    addSectionTitle('2. Overall Fallback Reproducibility (Descriptive & Newcombe 95% CI)');
    const ov = comparative.r3_binary.find((r) => r.group_type === 'OVERALL') as Record<string, any> | undefined;
    if (ov) {
      addKeyValueTable([
        ['October Fallback', `${ov.hist_k}/${ov.hist_n} (${ov.hist_pct}%, Wilson 95% [${ov.hist_wilson_95_low_pct}%, ${ov.hist_wilson_95_high_pct}%])`],
        ['December Fallback', `${ov.part_k}/${ov.part_n} (${ov.part_pct}%, Wilson 95% [${ov.part_wilson_95_low_pct}%, ${ov.part_wilson_95_high_pct}%])`],
        ['Difference (Dec - Oct)', `${ov.diff_part_minus_hist_pp} pp (Newcombe 95% CI [${ov.newcombe_95_low_pp}, ${ov.newcombe_95_high_pp}] pp)`],
        ['Eligibility & Interpretation', `${ov.eligibility_status} (Fisher p=${ov.fisher_exact_p}). Nonsignificant difference does not prove equivalence; overall interval does not apply to filtered subsets.`],
      ]);
      // Vector Newcombe CI bar
      ensureSpace(22);
      const barY = y + 4;
      const midX = margin + contentWidth / 2;
      const scale = 3.5; // 1 pp = 3.5 mm
      doc.setDrawColor(...COLOR_BORDER);
      doc.line(margin, barY, pageWidth - margin, barY);
      doc.line(midX, barY - 4, midX, barY + 4);
      const loX = midX + Number(ov.newcombe_95_low_pp) * scale;
      const hiX = midX + Number(ov.newcombe_95_high_pp) * scale;
      const ptX = midX + Number(ov.diff_part_minus_hist_pp) * scale;
      doc.setDrawColor(...COLOR_ACCENT);
      doc.setLineWidth(1.2);
      doc.line(loX, barY, hiX, barY);
      doc.setFillColor(...COLOR_PRIMARY);
      doc.circle(ptX, barY, 1.5, 'F');
      doc.setFontSize(7);
      doc.setTextColor(...COLOR_MUTED);
      doc.text(`${ov.newcombe_95_low_pp} pp`, loX - 4, barY + 6);
      doc.text('0 pp', midX - 3, barY - 5);
      doc.text(`+${ov.newcombe_95_high_pp} pp`, hiX - 4, barY + 6);
      y += 15;
    }
  }

  // 3. Scenario-by-Browser Matched Comparison Matrix
  if (hasSection('matrix')) {
    addSectionTitle('3. Matched Scenario-by-Browser Matrix & B1 Operational Classification');
    addParagraph(
      `Showing ${selectedCells.length} matched cohort cell(s) for the selected scope. B1 operational equivalence classification (${String((comparative.b1_campaign_comparison as any)?.overall_classification ?? 'SYSTEMATIC_SHIFT')}) is distinct from Mann-Whitney / Fisher significance testing.`,
    );
    addTable(
      ['Cell', 'Oct FB', 'Dec FB', 'Oct Med (ms)', 'Dec Med (ms)', 'Diff', 'B1 Class'],
      [26, 22, 22, 26, 26, 20, 40],
      selectedCells.map((c) => [
        `${c.scenarioId} ${c.browserId === 'google-chrome' ? 'Chrome' : 'Firefox'}`,
        `${c.histFallbackK}/${c.histValidTrials} (${c.histFallbackPct}%)`,
        `${c.partFallbackK}/${c.partValidTrials} (${c.partFallbackPct}%)`,
        fmtNum(c.tSetupHistMedian, 2),
        fmtNum(c.tSetupPartMedian, 2),
        fmtNum(c.tSetupDiffMs, 2),
        c.b1Classification,
      ]),
    );
  }

  // 4. S4 Browser-Specific Racing Analysis
  if (hasSection('s4_racing')) {
    addSectionTitle('4. Scenario S4 Browser-Specific Racing Analysis (Pre-Primary-ACK SYN Offset)');
    if (!config.scenarios.includes('S4')) {
      addParagraph('Out of selected report scope: S4 was not included in the selected scenarios.');
    } else {
      const s4Rows = comparative.r3_continuous.filter(
        (r) =>
          r.scenario_id === 'S4' &&
          r.metric_id === 'cad_ms' &&
          (config.browser === 'ALL' || r.browser === config.browser || r.browser === 'ALL'),
      ) as Array<Record<string, any>>;
      addTable(
        ['Cohort', 'Oct Median', 'Dec Median', 'Diff (Dec-Oct)', 'Cliffs Delta', 'BH q (adj_n)', 'Note'],
        [24, 24, 24, 26, 22, 28, 34],
        s4Rows.map((r) => [
          String(r.browser),
          fmtNum(r.hist_median, 3, ' ms'),
          fmtNum(r.part_median, 3, ' ms'),
          fmtNum(r.median_diff_part_minus_hist, 2, ' ms'),
          fmtNum(r.cliffs_delta, 4),
          r.bh_fdr_q_within_cells !== null ? `${Number(r.bh_fdr_q_within_cells).toFixed(6)} (n=${r.adjustment_hypotheses_count})` : `N/A (n=${r.adjustment_hypotheses_count})`,
          String(r.eligibility_status),
        ]),
      );
      addParagraph(
        'Qualification: S4 offsets are reported as PRE_PRIMARY_ACK_FAMILY_SYN_OFFSET rather than verified logical CAD; the observed Firefox shift (+85.10 ms, Cliff\'s delta=0.5158, BH q=0.016408 across 8 BH hypotheses) does not prove an internal browser algorithm change.',
        8,
        COLOR_MUTED,
      );
    }
  }

  // 5. Empirical Distributions (ECDF)
  if (hasSection('ecdf')) {
    addSectionTitle('5. Empirical Cumulative Distribution Summary (Non-Interpolated Step Coordinates)');
    const metricId = config.ecdfMetricId || config.metrics[0] || 't_setup_total_ms';
    const scForEcdf = config.scenarios.length === 1 ? config.scenarios[0]! : 'ALL';
    const overlay = extractEcdfOverlay(config.ecdfData ?? null, scForEcdf, config.browser);
    if (!overlay.available) {
      addParagraph(
        `ECDF step overlay for metric=${metricId}, scenario=${scForEcdf}, browser=${config.browser}: unavailable or not loaded in the current scope (no synthetic curves generated).`,
      );
    } else {
      addKeyValueTable([
        ['Metric & Filter', `${metricId} · Scenario=${scForEcdf} · Browser=${config.browser}`],
        ['October Empirical', `n=${overlay.october.usableN}, min=${fmtNum(overlay.october.min, 2, ' ms')}, p50=${fmtNum(overlay.october.median, 2, ' ms')}, p90=${fmtNum(overlay.october.p90, 2, ' ms')}, p95=${fmtNum(overlay.october.p95, 2, ' ms')}, max=${fmtNum(overlay.october.max, 2, ' ms')}`],
        ['December Empirical', `n=${overlay.december.usableN}, min=${fmtNum(overlay.december.min, 2, ' ms')}, p50=${fmtNum(overlay.december.median, 2, ' ms')}, p90=${fmtNum(overlay.december.p90, 2, ' ms')}, p95=${fmtNum(overlay.december.p95, 2, ' ms')}, max=${fmtNum(overlay.december.max, 2, ' ms')}`],
      ]);
    }
  }

  // 6. Tail Uncertainty & Applicability
  if (hasSection('tail_uncertainty')) {
    addSectionTitle('6. Tail Uncertainty & Order-Statistic Applicability');
    const tailRows = comparative.tail_uncertainty.filter(
      (r) =>
        config.metrics.includes(String(r.metric_id)) &&
        (config.scenarios.includes(String(r.scenario_id)) || r.scenario_id === 'ALL') &&
        (config.browser === 'ALL' || r.browser === config.browser) &&
        r.quantile_name === 'p95',
    ).slice(0, 14) as Array<Record<string, any>>;
    addTable(
      ['Camp', 'Metric', 'Scope', 'p95', 'Order-Stat CI', 'Status'],
      [20, 34, 28, 22, 36, 42],
      tailRows.map((r) => [
        String(r.campaign),
        String(r.metric_id),
        `${r.scenario_id}/${r.browser}`,
        fmtNum(r.point_estimate, 2),
        `[${r.order_stat_ci_low ?? 'null (unbounded)'}, ${r.order_stat_ci_high ?? 'null (unbounded)'}]`,
        String(r.order_stat_ci_status),
      ]),
    );
  }

  // 7. Transaction-Correlated DNS (N1.1)
  if (hasSection('dns')) {
    addSectionTitle('7. Transaction-Correlated DNS Comparison (N1.1 — S6 Focus)');
    if (!config.scenarios.includes('S6')) {
      addParagraph('Out of selected report scope: Scenario S6 was not included in the selected scenarios.');
    } else {
      const dnsRows = N11_CORRELATED_DNS_LABELS.map((m) => {
        const row = comparative.n11_dns_comparison.find(
          (r) =>
            r.metric_id === m.key &&
            r.scenario_id === 'S6' &&
            (config.browser === 'ALL' ? r.group_type === 'SCENARIO' : r.browser === config.browser),
        ) as Record<string, any> | undefined;
        return [
          m.key,
          fmtNum(row?.hist_median, 3, ' ms'),
          fmtNum(row?.part_median, 3, ' ms'),
          fmtNum(row?.median_diff_part_minus_hist, 3, ' ms'),
          `${row?.hist_n ?? 0} / ${row?.part_n ?? 0}`,
        ];
      });
      addTable(['DNS Metric (S6)', 'October Med', 'December Med', 'Diff', 'n (Oct/Dec)'], [66, 28, 28, 28, 32], dnsRows);
      addParagraph(
        'Note: Imposed AAAA arrival delay (~500 ms in S6) reflects controlled lab impairment, not an internal browser resolution-delay timer or RFC noncompliance.',
        8,
        COLOR_MUTED,
      );
    }
  }

  // 8. TCP Evidence & Observation-Window Sensitivity
  if (hasSection('tcp_evidence') || hasSection('obs_window')) {
    addSectionTitle('8. Evidence-Aware TCP Summary & S4 Observation-Window Sensitivity');
    const horizon = config.horizonMs ?? 400;
    const obsRows = comparative.observation_window_sensitivity.filter(
      (r) =>
        config.scenarios.includes(String(r.scenario_id)) &&
        (config.browser === 'ALL' ? r.browser === 'ALL' : r.browser === config.browser) &&
        Number(r.horizon_ms) === horizon,
    ) as Array<Record<string, any>>;
    if (obsRows.length === 0) {
      addParagraph(`No observation-window sensitivity rows apply to scenarios=[${config.scenarios.join(', ')}] at H=${horizon} ms.`);
    } else {
      addTable(
        ['Camp', 'Scope', 'H (ms)', 'Eligible/App', 'Verified', 'Unresolved'],
        [24, 34, 20, 34, 34, 36],
        obsRows.map((r) => [
          String(r.campaign),
          `${r.scenario_id}/${r.browser}`,
          String(r.horizon_ms),
          `${r.eligible_horizon_streams}/${r.applicable_streams}`,
          String(r.verified_handshake_within_horizon),
          String(r.unresolved_within_horizon),
        ]),
      );
      addParagraph(
        'Exact recorder cutoff remains unknown; packet-span eligibility conditions retrospectively on capture duration and does not treat excluded streams as failures.',
        8,
        COLOR_MUTED,
      );
    }
  }

  // 9. S5 Partial Identification & Independent N1.3 Socket Validation
  if (hasSection('s5_bounds') || hasSection('n13_probe')) {
    addSectionTitle('9. S5 Partial-Identification Bounds & Independent N1.3 Impairment Validation');
    if (!config.scenarios.includes('S5')) {
      addParagraph('S5 browser bounds are out of selected scenario scope; independent N1.3 probe summary is shown for methodological context.');
    } else {
      const s5Bounds = comparative.missingness_sensitivity.filter(
        (r) => r.scenario_id === 'S5' && r.worst_case_low !== null,
      ) as Array<Record<string, any>>;
      addTable(
        ['Campaign', 'Verified / Applicable Streams', 'Partial-Identification Bounds (%)'],
        [40, 62, 80],
        s5Bounds.map((r) => [
          String(r.campaign),
          `${r.complete_case_n} / ${r.applicable_denominator}`,
          `[${r.worst_case_low}%, ${r.worst_case_high}%] (bounds, not confidence intervals)`,
        ]),
      );
    }
    const n13 = comparative.n13_socket_probe_validation;
    addKeyValueTable([
      ['N1.3 Experiment ID (Non-Pooled)', `${n13.experiment_id} (pooled_with_browser_campaigns=${String(n13.pooled_with_browser_campaigns)})`],
      ['Probes / Forwarded / Dropped', `${n13.initial_syn_probes} planned/matched · ${n13.verified_forwarded_syns} forwarded · ${n13.verified_router_drops} dropped`],
      ['Loss & 99% Clopper-Pearson CI', `${n13.observed_initial_syn_loss_pct}% · [${n13.clopper_pearson_99_ci_pct[0]}%, ${n13.clopper_pearson_99_ci_pct[1]}%]`],
      ['Amendment & Disclosure', `Original V5=${n13.original_v5_status} -> Amended V6=${n13.amended_v6_status}; interface_drops=null`],
    ]);
  }

  // 10. Mandatory Essential Limitations & Future Work
  addSectionTitle('10. Essential Research Limitations & Future Work');
  addParagraph(
    '1. Controlled laboratory topology does not represent general Indian or global Internet measurements.\n' +
    '2. Physical-host identity and acquisition release SHA remain unresolved for October raw schema 1.0.0 records.\n' +
    '3. Nonsignificant differences or REPLICATED classifications do not prove identical internal browser algorithms.\n' +
    '4. Future empirical delay sweeps, multi-vantage acquisition, adaptive racing fingerprints, and HEv3 simulations are reserved for later phases.',
    8,
    COLOR_TEXT,
  );

  // Add Page X of Y footers
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(...COLOR_MUTED);
    doc.text(
      `PS-028 Comparative Research · Sanitized v1.2 · ${generatedUtc}`,
      margin,
      pageHeight - 6,
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin - 20, pageHeight - 6);
  }

  return doc;
}
