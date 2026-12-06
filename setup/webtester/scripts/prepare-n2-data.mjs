#!/usr/bin/env node
/**
 * Safe Static Asset Preparation for PS-028 N2 Dual-Campaign Integration.
 *
 * Reads validated sanitized candidate assets from PS028_N2_DATA_DIR (if provided),
 * verifies SHA256SUMS, exact manifest membership, rejects symlinks, unsafe paths,
 * and private identity maps, and atomically stages only approved public_candidate
 * assets into setup/webtester/public/data/n2/.
 *
 * When PS028_N2_DATA_DIR is unset, removes any previously staged public/data/n2/
 * directory (constrained strictly to public/data/n2) so subsequent legacy builds
 * cannot accidentally publish stale or unapproved N2 assets.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PROHIBITED_FILES = new Set(['private_identity_map.json', '.DS_Store']);

function collectRegularFiles(dirPath, rootDir = dirPath, acc = []) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) {
      throw new Error(`Symlink rejected in candidate directory: ${path.relative(rootDir, full)}`);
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

export const TRUSTED_V12_MANIFEST_SHA256 =
  'ed61435ffddce420d976323f5838b2e10806eae86aaa977e56a2b6a5281c12c3';

export const APPROVED_PUBLIC_RELEASE_SCHEMAS = new Set([
  'ps028-n2-sanitized-trial-bundle-v1.2',
]);

export function clearStaleReleaseOutputs(dataRoot, distDataRoot) {
  for (const root of [dataRoot, distDataRoot].filter(Boolean)) {
    for (const rel of ['demo_bundle.json', 'demo_bundle.json.provenance.json', 'n2']) {
      const p = path.join(root, rel);
      if (fs.existsSync(p)) {
        const st = fs.lstatSync(p);
        if (!st.isSymbolicLink()) {
          fs.rmSync(p, { recursive: true, force: true });
        }
      }
    }
  }
}

export function prepareN2Data(
  sourceDir = process.env.PS028_N2_DATA_DIR,
  options = {},
) {
  const {
    expectedManifestSha256 = TRUSTED_V12_MANIFEST_SHA256,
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
  const targetDir = path.join(dataRoot, 'n2');

  const failRelease = (msg) => {
    if (releaseMode) {
      clearStaleReleaseOutputs(dataRoot, distDataRoot);
    }
    throw new Error(msg);
  };

  if (!sourceDir) {
    if (releaseMode) {
      failRelease(
        'Fail-closed release admission error: PS028_N2_DATA_DIR is required when PS028_RELEASE_BUILD=1.',
      );
    }
    if (fs.existsSync(targetDir)) {
      const stat = fs.lstatSync(targetDir);
      if (stat.isSymbolicLink()) {
        throw new Error(`Refusing to remove symlinked N2 staging directory: ${targetDir}`);
      }
      fs.rmSync(targetDir, { recursive: true, force: true });
      console.log('[INFO] PS028_N2_DATA_DIR not set; cleared previously staged N2 assets (clean legacy build).');
    } else {
      console.log('[INFO] PS028_N2_DATA_DIR not set; skipping N2 sanitized bundle staging (legacy build preserved).');
    }
    return { staged: false, filesCopied: 0 };
  }

  // Defense-in-depth: ensure unsafe legacy bundles are never present alongside staged N2 assets
  for (const legacyName of ['demo_bundle.json', 'demo_bundle.json.provenance.json']) {
    const legacyPath = path.join(dataRoot, legacyName);
    if (fs.existsSync(legacyPath)) {
      const lstat = fs.lstatSync(legacyPath);
      if (lstat.isSymbolicLink()) {
        throw new Error(`Refusing to remove symlinked legacy file: ${legacyPath}`);
      }
      fs.rmSync(legacyPath, { force: true });
    }
  }

  const srcRoot = path.resolve(sourceDir);
  const manifestPath = path.join(srcRoot, 'SHA256SUMS');
  const registryPath = path.join(srcRoot, 'campaign_registry.json');

  if (!fs.existsSync(manifestPath) || !fs.existsSync(registryPath)) {
    failRelease(`Missing SHA256SUMS or campaign_registry.json in ${srcRoot}`);
  }

  const manifestBytes = fs.readFileSync(manifestPath);
  const actualManifestSha256 = crypto.createHash('sha256').update(manifestBytes).digest('hex');
  if (expectedManifestSha256 && actualManifestSha256 !== expectedManifestSha256.toLowerCase()) {
    failRelease(
      `Untrusted N2 candidate SHA256SUMS manifest digest: expected ${expectedManifestSha256}, got ${actualManifestSha256}`,
    );
  }

  const registry = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
  if (registry.schema_version !== 'ps028-n2-campaign-registry-v1') {
    failRelease(`Unsupported N2 registry schema_version: ${registry.schema_version}`);
  }
  for (const camp of registry.campaigns || []) {
    const sbPath = path.join(srcRoot, camp.bundle_summary_path || '');
    if (fs.existsSync(sbPath)) {
      const sb = JSON.parse(fs.readFileSync(sbPath, 'utf8'));
      if (!APPROVED_PUBLIC_RELEASE_SCHEMAS.has(sb.schema_version)) {
        failRelease(
          `Rejected unapproved/privacy-defective N2 summary schema_version in ${camp.campaign_id}: ${sb.schema_version}`,
        );
      }
    }
  }

  const lines = manifestBytes
    .toString('utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    throw new Error(`Empty SHA256SUMS manifest in ${srcRoot}`);
  }

  const manifestSet = new Set();
  const verifiedFiles = [];
  for (const line of lines) {
    const sepIdx = line.indexOf('  ');
    if (sepIdx <= 0) {
      throw new Error(`Malformed SHA256SUMS line: ${line}`);
    }
    const expectedHash = line.slice(0, sepIdx);
    const relPath = line.slice(sepIdx + 2);

    if (relPath.startsWith('/') || relPath.includes('..') || relPath.includes('\\')) {
      throw new Error(`Unsafe relative path in manifest: ${relPath}`);
    }
    const baseName = path.basename(relPath);
    if (PROHIBITED_FILES.has(baseName)) {
      throw new Error(`Prohibited private file in candidate manifest: ${relPath}`);
    }

    const srcFile = path.resolve(srcRoot, relPath);
    if (!srcFile.startsWith(srcRoot + path.sep)) {
      throw new Error(`Path traversal detected: ${relPath}`);
    }
    if (!fs.existsSync(srcFile)) {
      throw new Error(`Missing manifest file in candidate directory: ${relPath}`);
    }
    const stat = fs.lstatSync(srcFile);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Symlinks and non-regular files are rejected: ${relPath}`);
    }

    const bytes = fs.readFileSync(srcFile);
    const actualHash = crypto.createHash('sha256').update(bytes).digest('hex');
    if (actualHash !== expectedHash) {
      throw new Error(`Checksum mismatch for ${relPath}: expected ${expectedHash}, got ${actualHash}`);
    }
    manifestSet.add(relPath);
    verifiedFiles.push({ relPath, bytes });
  }

  // Exact manifest membership: reject unexpected files in source directory
  const diskFiles = collectRegularFiles(srcRoot);
  for (const rel of diskFiles) {
    if (!manifestSet.has(rel)) {
      throw new Error(`Unexpected unmanifested file in candidate directory: ${rel}`);
    }
  }

  // Stage atomically via temporary sibling directory so failed prep never activates partial assets
  fs.mkdirSync(dataRoot, { recursive: true });
  const tempStageDir = path.join(dataRoot, `.n2-staging-${process.pid}`);
  fs.rmSync(tempStageDir, { recursive: true, force: true });
  fs.mkdirSync(tempStageDir, { recursive: true });

  try {
    for (const item of verifiedFiles) {
      const dest = path.join(tempStageDir, item.relPath);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, item.bytes);
    }
    fs.writeFileSync(path.join(tempStageDir, 'SHA256SUMS'), fs.readFileSync(manifestPath));
    fs.rmSync(targetDir, { recursive: true, force: true });
    fs.renameSync(tempStageDir, targetDir);
  } catch (err) {
    fs.rmSync(tempStageDir, { recursive: true, force: true });
    throw err;
  }

  console.log(`[OK] Staged ${verifiedFiles.length} verified N2 sanitized assets into ${targetDir}`);
  return { staged: true, filesCopied: verifiedFiles.length, targetDir };
}

if (process.argv[1] === __filename) {
  try {
    prepareN2Data();
  } catch (err) {
    console.error(`[ERROR] N2 data preparation failed: ${err.message}`);
    process.exit(1);
  }
}
