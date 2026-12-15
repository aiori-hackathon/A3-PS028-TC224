#!/usr/bin/env node
/**
 * Safe Static Asset Preparation for PS-028 N3 Research Observatory.
 *
 * Verifies n3_manifest.json against TRUSTED_N3_MANIFEST_SHA256 (integrity anchor;
 * integrity verification is distinct from cryptographic signature authenticity),
 * checks SHA256SUMS, rejects symlinks and privacy-prohibited strings, and stages
 * sanitized N3 assets into setup/webtester/public/data/n3/.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const TRUSTED_N3_MANIFEST_SHA256 =
  '1c941e6bcd8177a0ef1346a3739c13cf0948ab7df2131c643375aaf7fe958d55';
export const TRUSTED_N3_V11_MANIFEST_SHA256 =
  '384a8c889aa07e3219926c44a8dd2cd879c8c1c3605b8592ac7d032c93b8fbc0';
export const TRUSTED_N3_V12_MANIFEST_SHA256 =
  '92514d94f12d58591bb428fe245b24d17f9b8d6b044982f87ac01b6a0566e1f2';
export const APPROVED_N3_SCHEMAS = new Set([
  'ps028-n37-public-dataset-v1.0',
  'ps028-n37-public-dataset-v1.1',
  'ps028-n37-public-dataset-v1.2',
]);

const TRUSTED_MANIFESTS_BY_SCHEMA = {
  'ps028-n37-public-dataset-v1.0': TRUSTED_N3_MANIFEST_SHA256,
  'ps028-n37-public-dataset-v1.1': TRUSTED_N3_V11_MANIFEST_SHA256,
  'ps028-n37-public-dataset-v1.2': TRUSTED_N3_V12_MANIFEST_SHA256,
};

const PRIVACY_PATTERNS = [
  /\/home\/[^\s"']+/i,
  /\/usr\/local\/[^\s"']+/i,
  /ps028-private-evidence/i,
  /promothesh/i,
  /DELLg15/i,
  /\.pcap\b/i,
  /172\.21\.\d+\.\d+/,
  /10\.0\.[12]\.\d+/,
  /2001:db8:[12]::\d+/i,
  /2026-12-1[12]T\d{2}:\d{2}:\d{2}/,
  /\bn3-(?:slot|val40-slot)-\d{4}\b/,
];

function sha256File(fp) {
  return crypto.createHash('sha256').update(fs.readFileSync(fp)).digest('hex');
}

function copyTreeVerified(srcDir, dstDir) {
  fs.rmSync(dstDir, { recursive: true, force: true });
  fs.mkdirSync(dstDir, { recursive: true });
  const walk = (cur, relBase = '') => {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      const s = path.join(cur, ent.name);
      const r = relBase ? `${relBase}/${ent.name}` : ent.name;
      if (ent.isSymbolicLink()) {
        throw new Error(`Symlink rejected in N3 dataset: ${r}`);
      }
      if (ent.isDirectory()) {
        fs.mkdirSync(path.join(dstDir, r), { recursive: true });
        walk(s, r);
      } else if (ent.isFile()) {
        const text = fs.readFileSync(s, 'utf-8');
        for (const pat of PRIVACY_PATTERNS) {
          if (pat.test(text)) {
            throw new Error(`Privacy scan failed on ${r}: matched ${pat}`);
          }
        }
        fs.copyFileSync(s, path.join(dstDir, r));
      }
    }
  };
  walk(srcDir);
}

export function stageN3Data() {
  const webtesterRoot = path.resolve(__dirname, '..');
  const repoRoot = path.resolve(webtesterRoot, '../..');
  const srcDir = process.env.PS028_N3_DATA_DIR
    ? path.resolve(process.env.PS028_N3_DATA_DIR)
    : path.join(repoRoot, 'research', 'release-data', 'n3-v1.2');
  const dstDir = path.join(webtesterRoot, 'public', 'data', 'n3');

  if (!fs.existsSync(srcDir)) {
    throw new Error(`N3 dataset source directory missing: ${srcDir}`);
  }

  const manPath = path.join(srcDir, 'n3_manifest.json');
  const manSha = sha256File(manPath);
  const manifest = JSON.parse(fs.readFileSync(manPath, 'utf-8'));
  if (!APPROVED_N3_SCHEMAS.has(manifest.schema_version)) {
    throw new Error(`Unexpected N3 schema_version: ${manifest.schema_version}`);
  }
  const expectedSha = TRUSTED_MANIFESTS_BY_SCHEMA[manifest.schema_version];
  if (manSha !== expectedSha) {
    throw new Error(`N3 manifest SHA-256 mismatch: ${manSha} !== ${expectedSha}`);
  }

  const sumsLines = fs
    .readFileSync(path.join(srcDir, 'SHA256SUMS'), 'utf-8')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  for (const line of sumsLines) {
    const [exp, rel] = line.split(/\s+/, 2);
    const act = sha256File(path.join(srcDir, rel));
    if (act !== exp) {
      throw new Error(`Checksum mismatch for ${rel}: ${act} !== ${exp}`);
    }
  }

  copyTreeVerified(srcDir, dstDir);
  console.log(
    `[OK] N3 Research Observatory dataset verified (${sumsLines.length} files, manifest=${manSha.slice(0, 12)}) -> ${dstDir}`
  );
}

if (process.argv[1] === __filename) {
  stageN3Data();
}
