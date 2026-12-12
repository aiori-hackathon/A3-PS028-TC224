import type { N3Manifest, N3ObservatoryBundle } from '@/lib/n3-data-contracts.ts';

async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function fetchVerifiedN3Bundle(): Promise<{
  bundle: N3ObservatoryBundle;
  manifest: N3Manifest;
  integrityVerified: boolean;
}> {
  const [manRes, bunRes] = await Promise.all([
    fetch('/data/n3/n3_manifest.json'),
    fetch('/data/n3/n3_observatory_bundle.json'),
  ]);
  if (!manRes.ok || !bunRes.ok) {
    throw new Error(`Failed to load N3 observatory dataset (${manRes.status}/${bunRes.status})`);
  }
  const manifest = (await manRes.json()) as N3Manifest;
  const buf = await bunRes.arrayBuffer();
  const actualSha = await sha256Hex(buf);
  const expectedSha = manifest.files['n3_observatory_bundle.json'];
  if (!expectedSha || actualSha !== expectedSha) {
    throw new Error(
      `N3 dataset integrity check failed: expected ${expectedSha ?? 'missing'}, got ${actualSha}`
    );
  }
  const bundle = JSON.parse(new TextDecoder().decode(buf)) as N3ObservatoryBundle;
  return { bundle, manifest, integrityVerified: true };
}
