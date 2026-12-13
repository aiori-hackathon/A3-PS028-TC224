import React, { useState } from 'react';
import type {
  RacogExperimentId,
  RacogPublicSummary,
  RacogValidationTrial,
} from '@/lib/research/racog-data-contracts';
import type { RacogVerificationReport } from '@/lib/research/racog-research-adapter';
import {
  type RacogPdfSectionId,
  buildRacogPdfFilename,
  buildRacogScientificPdfDocument,
} from '@/lib/research/racog-pdf-generator';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileText,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';

interface RacogProvenancePanelProps {
  summary: RacogPublicSummary;
  trials: RacogValidationTrial[];
  selectedTrial: RacogValidationTrial | null;
  provReport: RacogVerificationReport | null;
  provLoading: boolean;
  onRefreshVerification: () => void;
}

const ALL_EXPERIMENTS: RacogExperimentId[] = ['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8'];
const ALL_PDF_SECTIONS: Array<{ id: RacogPdfSectionId; label: string }> = [
  { id: 'overview', label: 'Selected Experimental Population Breakdown' },
  { id: 'metric_comparison', label: 'Conventional Metrics vs RACOG Taxonomy' },
  { id: 'e7_invariance', label: 'E7 Common-Mode DNS Delay Invariance' },
  { id: 'decomposition', label: 'Signed 4-Component Decomposition' },
  { id: 'policy_sensitivity', label: 'E6 Policy Sensitivity Matrix (270 rows)' },
  { id: 'validation_matrix', label: 'Corrected Mandatory Acceptance Matrix (12/12)' },
];

export const RacogProvenancePanel: React.FC<RacogProvenancePanelProps> = ({
  summary,
  trials,
  selectedTrial,
  provReport,
  provLoading,
  onRefreshVerification,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [pdfExperiments, setPdfExperiments] = useState<RacogExperimentId[]>(ALL_EXPERIMENTS);
  const [pdfSections, setPdfSections] = useState<RacogPdfSectionId[]>(ALL_PDF_SECTIONS.map((s) => s.id));
  const [includeSelectedTrial, setIncludeSelectedTrial] = useState<boolean>(false);
  const [pdfGenerating, setPdfGenerating] = useState<boolean>(false);

  const copyText = (key: string, val: string) => {
    if (!navigator?.clipboard) return;
    navigator.clipboard.writeText(val).then(() => {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1500);
    });
  };

  const orig = summary.evaluations.original_frozen;
  const corr = summary.evaluations.corrected_reanalysis;

  return (
    <div className="space-y-6" data-testid="racog-provenance-panel">
      {/* Original vs Corrected Evaluation Side-by-Side */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="border-b border-border pb-3">
          <h2 className="text-lg font-bold text-foreground">
            Scientific Provenance &amp; Audit History (Original vs Post-Confirmatory Reanalysis)
          </h2>
          <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
            Both the original frozen evaluation and the corrected authenticated reanalysis are preserved side-by-side without rewriting or obscuring the original failure record.
          </p>
        </div>

        <div className="grid md:grid-cols-2 gap-4 text-xs">
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 space-y-2" data-testid="prov-original-verdict">
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold text-destructive">ORIGINAL FROZEN EVALUATION</span>
              <span className="px-2 py-0.5 rounded bg-destructive text-white font-mono font-semibold">
                {orig.passed_count}/{orig.total_count} PASSED
              </span>
            </div>
            <div className="font-mono font-bold text-sm text-foreground">{orig.verdict}</div>
            <div className="font-mono text-[11px] text-muted-foreground break-all">
              Commit: {orig.source_commit} · Tree: {orig.source_tree}
            </div>
            <p className="text-black/80 dark:text-[#B5C9BC]">
              Original prospective evaluation failed 2 of 12 mandatory criteria (<code>E5_SERVICE_RECORD_AND_SVCB_CONTROL</code> and <code>E6_EXPLICIT_REJECTION_FT_FR</code>) due to E5 metadata/DNS-responder matching and E6 FR simulator timer defects.
            </p>
          </div>

          <div className="rounded-lg border border-[#097009]/40 bg-[#097009]/5 p-4 space-y-2" data-testid="prov-corrected-verdict">
            <div className="flex items-center justify-between">
              <span className="font-mono font-bold text-[#097009] dark:text-[#86EFAC]">CORRECTED AUTHENTICATED REANALYSIS</span>
              <span className="px-2 py-0.5 rounded bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713] font-mono font-semibold">
                {corr.passed_count}/{corr.total_count} PASSED
              </span>
            </div>
            <div className="font-mono font-bold text-sm text-foreground">{corr.verdict}</div>
            <div className="font-mono text-[11px] text-muted-foreground break-all">
              Commit: {corr.source_commit} · Tree: {corr.source_tree}
            </div>
            <p className="text-black/80 dark:text-[#B5C9BC]">
              Evidence class: <code>{corr.evidence_class}</code> · Synthetic: <code>{String(corr.is_synthetic_software_verification)}</code>. Verified via two-tier isolated authentication of original <code>53311a7</code> inputs and corrected <code>d632cc5</code> closure.
            </p>
          </div>
        </div>

        {/* Remediation Notes */}
        <div className="space-y-2">
          <h3 className="text-sm font-bold text-foreground">Verified Scientific Corrections (F1–F4 &amp; G1–G4)</h3>
          <div className="grid md:grid-cols-2 gap-3 text-xs">
            {summary.evaluations.remediation_notes.map((note) => (
              <div key={note.id} className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
                <div className="font-semibold text-[#097009] dark:text-[#86EFAC]">{note.area}</div>
                <p className="text-black/80 dark:text-[#B5C9BC]">{note.summary}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Full 12/12 Mandatory Acceptance Matrix */}
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full text-xs">
            <thead className="bg-muted/40 border-b border-border text-left">
              <tr>
                <th className="p-2">Criterion ID</th>
                <th className="p-2">Original (53311a7)</th>
                <th className="p-2">Corrected (d632cc5)</th>
                <th className="p-2">Authenticated Details</th>
              </tr>
            </thead>
            <tbody className="divide-y font-mono">
              {corr.mandatory_acceptance_matrix.map((row) => {
                const origRow = orig.mandatory_acceptance_matrix.find(
                  (o) => o.criterion_id === row.criterion_id,
                );
                return (
                  <tr key={row.criterion_id} className="align-top">
                    <td className="p-2 font-bold">{row.criterion_id}</td>
                    <td className="p-2">
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          origRow?.passed ? 'bg-[#097009]/15 text-[#097009] dark:text-[#86EFAC]' : 'bg-destructive/15 text-destructive'
                        }`}
                      >
                        {origRow?.status ?? '—'}
                      </span>
                    </td>
                    <td className="p-2">
                      <span
                        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          row.passed ? 'bg-[#097009] text-white dark:bg-[#86EFAC] dark:text-[#101713]' : 'bg-destructive text-white'
                        }`}
                      >
                        {row.passed ? <CheckCircle2 className="size-3" /> : <XCircle className="size-3" />}
                        {row.status}
                      </span>
                    </td>
                    <td className="p-2 font-sans text-black/85 dark:text-[#EDF5EF]/90">{row.details}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Cryptographic Hashes, Contract Parameters & Live WebCrypto Browser Verification */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-3">
          <div>
            <h3 className="text-base font-bold text-foreground flex items-center gap-2">
              <ShieldCheck className="size-4 text-[#097009] dark:text-[#86EFAC]" />
              Cryptographic Provenance &amp; Runtime Browser Verification
            </h3>
            <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
              Separates original acquisition hashes, authoritative reanalysis hashes, and sanitized public release digests.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshVerification}
            disabled={provLoading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-background hover:bg-muted text-xs font-medium cursor-pointer"
          >
            <RefreshCw className={`size-3.5 ${provLoading ? 'animate-spin' : ''}`} />
            Re-verify WebCrypto SHA-256
          </button>
        </div>

        <div className="grid md:grid-cols-2 gap-3 text-xs font-mono">
          {([
            ['Accepted Source Commit', summary.provenance.accepted_commit],
            ['Accepted Git Tree', summary.provenance.accepted_tree],
            ['Original Acquisition Commit', summary.provenance.original_commit],
            ['Frozen Acceptance Contract SHA-256', summary.provenance.frozen_contract_sha256],
            ['Accepted Transfer Archive SHA-256', summary.provenance.archive_sha256],
            ['Original Outputs SHA256SUMS SHA-256', summary.provenance.original_sha256sums_sha256],
          ] as Array<[string, string]>).map(([label, val]) => (
            <div key={label} className="rounded-lg border border-border bg-background/80 p-3 space-y-1">
              <div className="font-sans font-semibold text-muted-foreground">{label}</div>
              <div className="flex items-center justify-between gap-2 break-all">
                <span>{val}</span>
                <button
                  type="button"
                  onClick={() => copyText(label, val)}
                  className="px-1.5 py-0.5 rounded border border-border bg-card shrink-0 cursor-pointer"
                  aria-label={`Copy ${label}`}
                >
                  {copiedKey === label ? <Check className="size-3 text-[#097009] dark:text-[#86EFAC]" /> : <Copy className="size-3" />}
                </button>
              </div>
            </div>
          ))}
        </div>

        <div className="grid sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded-lg border border-border bg-background/80 p-3">
            <div className="text-muted-foreground">Frozen Margin &amp; Uncertainty</div>
            <div className="font-mono font-bold mt-0.5">
              M_eq = ±{summary.contract.frozen_m_eq_ms.toFixed(2)} ms · u_c = {summary.contract.u_c_ms.toFixed(4)} ms
            </div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-3">
            <div className="text-muted-foreground">Bootstrap Settings</div>
            <div className="font-mono font-bold mt-0.5">
              {summary.contract.bootstrap_iters} iters (cap {summary.contract.per_analysis_bootstrap_cap}) · seed {summary.contract.seed}
            </div>
          </div>
          <div className="rounded-lg border border-border bg-background/80 p-3">
            <div className="text-muted-foreground">Computational Repeatability</div>
            <div className="font-mono font-bold text-[#097009] dark:text-[#86EFAC] mt-0.5">
              {summary.provenance.repeatability.csv_files_byte_identical}/{summary.provenance.repeatability.total_csv_files} CSVs byte-identical across runs
            </div>
          </div>
        </div>

        {/* Live WebCrypto verification status */}
        {provReport && (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono bg-background/80 rounded-lg border border-border px-3 py-2">
              <span>
                Manifest Trust Status:{' '}
                <strong
                  data-testid="racog-manifest-trust-status"
                  className={provReport.manifestTrustStatus === 'TRUSTED_ANCHOR_MATCH' ? 'text-[#097009] dark:text-[#86EFAC]' : 'text-destructive'}
                >
                  {provReport.manifestTrustStatus}
                </strong>
              </span>
              <span className="text-muted-foreground truncate max-w-md">
                SHA256SUMS: {provReport.actualManifestSha256 ?? 'Unavailable'}
              </span>
            </div>

            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full text-xs">
                <thead className="bg-muted/40 border-b border-border text-left">
                  <tr>
                    <th className="p-2">Public Export Asset</th>
                    <th className="p-2">WebCrypto Status</th>
                    <th className="p-2">Expected SHA-256</th>
                  </tr>
                </thead>
                <tbody className="divide-y font-mono">
                  {provReport.rows.map((r) => (
                    <tr key={r.id}>
                      <td className="p-2 font-sans font-medium">{r.label} (<code>{r.relativePath}</code>)</td>
                      <td className="p-2 font-bold">{r.status}</td>
                      <td className="p-2 text-[11px] break-all">{r.expectedSha256 ?? '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Mandatory Scientific Disclosures */}
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 space-y-1.5 text-xs text-amber-950 dark:text-[#FCD34D]" data-testid="racog-disclosures-box">
          <div className="font-bold flex items-center gap-1.5">
            <AlertTriangle className="size-4 text-amber-700 dark:text-[#FCD34D] shrink-0" />
            Mandatory Scope &amp; Future Research Disclosures
          </div>
          <ul className="list-disc pl-5 space-y-1">
            {summary.provenance.disclosures.map((d, i) => (
              <li key={i}>{d}</li>
            ))}
          </ul>
        </div>
      </section>

      {/* Section 17: Customizable RACOG Scientific Report PDF Export */}
      <section className="rounded-xl border border-border bg-card p-5 space-y-4 text-sm shadow-xs" data-testid="racog-pdf-panel">
        <div className="border-b border-border pb-3">
          <h3 className="font-semibold text-base text-foreground flex items-center gap-2">
            <FileText className="size-4 text-[#097009] dark:text-[#86EFAC]" />
            Customizable RACOG v0.3 Scientific Report (PDF Export)
          </h3>
          <p className="text-xs text-black/80 dark:text-[#B5C9BC]">
            Generated dynamically from the selected experimental populations and authenticated figures. Mandatory limitations and provenance remain locked on in every export.
          </p>
        </div>

        <div className="grid md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-2">
            <div className="font-semibold text-foreground">Selected Experiments (E1–E8)</div>
            <div className="flex flex-wrap gap-2">
              {ALL_EXPERIMENTS.map((exp) => {
                const active = pdfExperiments.includes(exp);
                return (
                  <label key={exp} className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-border bg-background cursor-pointer">
                    <input
                      type="checkbox"
                      checked={active}
                      onChange={() =>
                        setPdfExperiments((prev) =>
                          prev.includes(exp) ? prev.filter((x) => x !== exp) : [...prev, exp].sort(),
                        )
                      }
                    />
                    <span className="font-mono font-bold">{exp}</span>
                  </label>
                );
              })}
            </div>

            {selectedTrial && (
              <label className="inline-flex items-center gap-2 pt-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeSelectedTrial}
                  onChange={(e) => setIncludeSelectedTrial(e.target.checked)}
                />
                <span>Include active trial decomposition (<code>{selectedTrial.public_trial_id}</code>)</span>
              </label>
            )}
          </div>

          <div className="space-y-1.5">
            <div className="font-semibold text-foreground">Report Sections (Limitations &amp; Provenance Locked On)</div>
            <div className="grid gap-1">
              {ALL_PDF_SECTIONS.map((sec) => (
                <label key={sec.id} className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={pdfSections.includes(sec.id)}
                    onChange={() =>
                      setPdfSections((prev) =>
                        prev.includes(sec.id) ? prev.filter((s) => s !== sec.id) : [...prev, sec.id],
                      )
                    }
                  />
                  <span>{sec.label}</span>
                </label>
              ))}
            </div>
          </div>
        </div>

        <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-border">
          <span className="text-xs font-mono text-muted-foreground">
            Output: {buildRacogPdfFilename({ experiments: pdfExperiments.length ? pdfExperiments : ['E1'], sections: pdfSections })}
          </span>
          <button
            type="button"
            data-testid="download-racog-pdf-btn"
            disabled={pdfGenerating || pdfExperiments.length === 0 || trials.length === 0}
            onClick={() => {
              setPdfGenerating(true);
              try {
                const cfg = {
                  experiments: pdfExperiments,
                  sections: pdfSections,
                  selectedTrial: includeSelectedTrial ? selectedTrial : null,
                };
                const doc = buildRacogScientificPdfDocument(summary, trials, cfg);
                doc.save(buildRacogPdfFilename(cfg));
              } finally {
                setPdfGenerating(false);
              }
            }}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#097009] hover:bg-[#075807] text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
          >
            <Download className="size-4" />
            {pdfGenerating ? 'Generating RACOG PDF…' : 'Download RACOG Scientific PDF'}
          </button>
        </div>
      </section>
    </div>
  );
};
