#!/usr/bin/env node
/**
 * Safe Static Asset Preparation for PS-028 RACOG v0.3 Scientific Research Studio.
 *
 * Reads validated sanitized RACOG v0.3 release assets from PS028_RACOG_DATA_DIR
 * (or the tracked repository export research/release-data/racog-v0.3/),
 * verifies SHA256SUMS, trusted manifest digest, exact manifest membership,
 * schema versions, and population invariants, rejects symlinks, unsafe paths,
 * and private files, and atomically stages approved assets into
 * setup/webtester/public/data/racog/.
 *
 * Fails closed when PS028_RELEASE_BUILD=1 and assets are missing or untrusted.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const TRUSTED_RACOG_MANIFEST_SHA256 =
  '792c100581c0080c92e0f448570d6a0e11591581d215a2f96c16563302b359db';

export const REQUIRED_RACOG_FILES = [
  'racog_summary.json',
  'racog_validation_trials.json',
  'racog_calibration_trials.json',
  'racog_e6_sensitivity.json',
];

const PROHIBITED_FILES = new Set([
  'private_identity_map.json',
  'MAINTAINER_APPROVED_AUTHORIZATION.json',
  '.DS_Store',
]);

function collectRegularFiles(dirPath, rootDir = dirPath, acc = []) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`Symlink rejected in RACOG directory: ${path.relative(rootDir, full)}`);
    }
    if (entry.isDirectory()) {
      collectRegularFiles(full, rootDir, acc);
    } else if (entry.isFile()) {
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      if (rel !== 'SHA256SUMS') {
        acc.push(rel);
      }
    }
  }
  return acc;
}

export function clearStaleRacogOutputs(dataRoot, distDataRoot) {
  for (const root of [dataRoot, distDataRoot].filter(Boolean)) {
    const p = path.join(root, 'racog');
    if (fs.existsSync(p)) {
      const st = fs.lstatSync(p);
      if (!st.isSymbolicLink()) {
        fs.rmSync(p, { recursive: true, force: true });
      }
    }
  }
}

function defaultRacogSourceDir() {
  return path.resolve(__dirname, '..', '..', '..', 'research', 'release-data', 'racog-v0.3');
}

export function prepareRacogData(
  sourceDir = process.env.PS028_RACOG_DATA_DIR,
  options = {},
) {
  const {
    expectedManifestSha256 = TRUSTED_RACOG_MANIFEST_SHA256,
    releaseMode = process.env.PS028_RELEASE_BUILD === '1',
    dataRoot: customDataRoot,
    distDataRoot: customDistDataRoot,
  } = options;

  const dataRoot = customDataRoot
    ? path.resolve(customDataRoot)
    : path.resolve(__dirname, '..', 'public', 'data');
  const distDataRoot = customDistDataRoot
    ? path.resolve(customDistDataRoot)
    : path.resolve(__dirname, '..', 'dist', 'data');
  const targetDir = path.join(dataRoot, 'racog');

  const failClosed = (msg) => {
    clearStaleRacogOutputs(dataRoot, distDataRoot);
    throw new Error(msg);
  };

  if (sourceDir === 'SKIP') {
    if (releaseMode) {
      failClosed('Fail-closed release admission error: PS028_RACOG_DATA_DIR=SKIP is forbidden when PS028_RELEASE_BUILD=1.');
    }
    clearStaleRacogOutputs(dataRoot, distDataRoot);
    console.log('[INFO] PS028_RACOG_DATA_DIR=SKIP; cleared staged RACOG assets.');
    return { staged: false, filesCopied: 0 };
  }

  if (!sourceDir && releaseMode) {
    failClosed(
      'Fail-closed release admission error: PS028_RACOG_DATA_DIR is required when PS028_RELEASE_BUILD=1.',
    );
  }

  const resolvedSource = sourceDir ? path.resolve(sourceDir) : defaultRacogSourceDir();
  if (!fs.existsSync(resolvedSource)) {
    if (releaseMode || sourceDir) {
      failClosed(`RACOG release directory does not exist: ${resolvedSource}`);
    }
    clearStaleRacogOutputs(dataRoot, distDataRoot);
    console.log(`[INFO] RACOG release directory not found (${resolvedSource}); skipping RACOG staging.`);
    return { staged: false, filesCopied: 0 };
  }

  const manifestPath = path.join(resolvedSource, 'SHA256SUMS');
  if (!fs.existsSync(manifestPath)) {
    failClosed(`Missing SHA256SUMS in ${resolvedSource}`);
  }
  if (fs.lstatSync(manifestPath).isSymbolicLink()) {
    failClosed(`Symlinked SHA256SUMS rejected in ${resolvedSource}`);
  }

  const manifestBytes = fs.readFileSync(manifestPath);
  const actualManifestSha256 = crypto.createHash('sha256').update(manifestBytes).digest('hex');
  if (expectedManifestSha256 && actualManifestSha256 !== expectedManifestSha256.toLowerCase()) {
    failClosed(
      `Untrusted RACOG SHA256SUMS manifest digest: expected ${expectedManifestSha256}, got ${actualManifestSha256}`,
    );
  }

  const lines = manifestBytes
    .toString('utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) {
    failClosed(`Empty SHA256SUMS manifest in ${resolvedSource}`);
  }

  const manifestSet = new Set();
  const verifiedFiles = [];
  for (const line of lines) {
    const sepIdx = line.indexOf('  ');
    if (sepIdx <= 0) {
      failClosed(`Malformed SHA256SUMS line: ${line}`);
    }
    const expectedHash = line.slice(0, sepIdx);
    const relPath = line.slice(sepIdx + 2);

    if (relPath.startsWith('/') || relPath.includes('..') || relPath.includes('\\')) {
      failClosed(`Unsafe relative path in RACOG manifest: ${relPath}`);
    }
    if (PROHIBITED_FILES.has(path.basename(relPath))) {
      failClosed(`Prohibited file in RACOG manifest: ${relPath}`);
    }

    const srcFile = path.resolve(resolvedSource, relPath);
    if (!srcFile.startsWith(resolvedSource + path.sep)) {
      failClosed(`Path traversal detected in RACOG manifest: ${relPath}`);
    }
    if (!fs.existsSync(srcFile)) {
      failClosed(`Missing RACOG manifest file: ${relPath}`);
    }
    const stat = fs.lstatSync(srcFile);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      failClosed(`Symlinks and non-regular files are rejected: ${relPath}`);
    }

    const bytes = fs.readFileSync(srcFile);
    const actualHash = crypto.createHash('sha256').update(bytes).digest('hex');
    if (actualHash !== expectedHash) {
      failClosed(`RACOG checksum mismatch for ${relPath}: expected ${expectedHash}, got ${actualHash}`);
    }
    manifestSet.add(relPath);
    verifiedFiles.push({ relPath, bytes });
  }

  for (const reqFile of REQUIRED_RACOG_FILES) {
    if (!manifestSet.has(reqFile)) {
      failClosed(`Missing mandatory RACOG asset in manifest: ${reqFile}`);
    }
  }

  const diskFiles = collectRegularFiles(resolvedSource);
  for (const rel of diskFiles) {
    if (!manifestSet.has(rel)) {
      failClosed(`Unexpected unmanifested file in RACOG directory: ${rel}`);
    }
  }

  // Validate JSON schemas & exact population counts
  const parsedByRel = new Map();
  for (const item of verifiedFiles) {
    if (item.relPath.endsWith('.json')) {
      parsedByRel.set(item.relPath, JSON.parse(item.bytes.toString('utf8')));
    }
  }

  const summary = parsedByRel.get('racog_summary.json');
  if (summary?.schema_version !== 'ps028-racog-public-summary-v1') {
    failClosed(`Unsupported racog_summary schema_version: ${summary?.schema_version}`);
  }
  if (
    summary.populations?.total_mandatory_acquisitions !== 2350 ||
    summary.populations?.pilot_observations !== 270 ||
    summary.populations?.calibration_observations !== 1120 ||
    summary.populations?.confirmatory_observations !== 960 ||
    summary.populations?.confirmatory_cells !== 38
  ) {
    failClosed('RACOG summary failed mandatory population count invariants');
  }
  if (!Array.isArray(summary.cell_accounting) || summary.cell_accounting.length !== 38) {
    failClosed('RACOG summary failed 38-cell accounting invariant');
  }

  const valTrials = parsedByRel.get('racog_validation_trials.json');
  if (
    valTrials?.schema_version !== 'ps028-racog-validation-trials-v1' ||
    !Array.isArray(valTrials.trials) ||
    valTrials.trials.length !== 960
  ) {
    failClosed('RACOG validation trials failed 960-trial schema/count invariant');
  }
  const seenTrialIds = new Set();
  for (const tr of valTrials.trials) {
    if (!tr.public_trial_id || seenTrialIds.has(tr.public_trial_id)) {
      failClosed(`Duplicate or missing public_trial_id in racog_validation_trials.json: ${tr.public_trial_id}`);
    }
    seenTrialIds.add(tr.public_trial_id);
  }

  const calTrials = parsedByRel.get('racog_calibration_trials.json');
  if (
    calTrials?.schema_version !== 'ps028-racog-calibration-trials-v1' ||
    !Array.isArray(calTrials.probes) ||
    calTrials.probes.length !== 1120
  ) {
    failClosed('RACOG calibration trials failed 1,120-probe schema/count invariant');
  }

  const e6Sens = parsedByRel.get('racog_e6_sensitivity.json');
  if (
    e6Sens?.schema_version !== 'ps028-racog-e6-sensitivity-v1' ||
    !Array.isArray(e6Sens.rows) ||
    e6Sens.rows.length !== 270
  ) {
    failClosed('RACOG E6 sensitivity failed 270-row schema/count invariant');
  }

  if (parsedByRel.has('racog_retrospective_browser.json')) {
    const retro = parsedByRel.get('racog_retrospective_browser.json');
    if (retro?.schema_version !== 'ps028-racog-retrospective-browser-v1') {
      failClosed(`Unsupported racog_retrospective_browser schema_version: ${retro?.schema_version}`);
    }
  }

  // Stage atomically
  fs.mkdirSync(dataRoot, { recursive: true });
  const tempStageDir = path.join(dataRoot, `.racog-staging-${process.pid}`);
  fs.rmSync(tempStageDir, { recursive: true, force: true });
  fs.mkdirSync(tempStageDir, { recursive: true });

  try {
    for (const item of verifiedFiles) {
      const dest = path.join(tempStageDir, item.relPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, item.bytes);
    }
    fs.writeFileSync(path.join(tempStageDir, 'SHA256SUMS'), manifestBytes);
    fs.rmSync(targetDir, { recursive: true, force: true });
    fs.renameSync(tempStageDir, targetDir);
  } catch (err) {
    fs.rmSync(tempStageDir, { recursive: true, force: true });
    throw err;
  }

  console.log(`[OK] Staged ${verifiedFiles.length} verified RACOG v0.3 assets into ${targetDir}`);
  return { staged: true, filesCopied: verifiedFiles.length, targetDir };
}

if (process.argv[1] === __filename) {
  try {
    prepareRacogData();
  } catch (err) {
    console.error(`[ERROR] RACOG data preparation failed: ${err.message}`);
    process.exit(1);
  }
}
