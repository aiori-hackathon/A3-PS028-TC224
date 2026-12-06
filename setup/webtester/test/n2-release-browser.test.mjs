/**
 * Tracked Genuine Chromium Browser Acceptance Test for PS-028 Integrated v1.2 Release Build.
 *
 * Exercises the integrated production dist/ (built with PS028_N2_DATA_DIR=.../n2-v1.2)
 * using Playwright Chromium across /, /evidence, /analytics, /research, and /procedure.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DIST_DIR = path.resolve(__dirname, '../dist');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

const RAW_MOZ_RE = /\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|\[(?:Parent|\(null\))\s+\d+:|\bthis=[0-9a-f]{6,}\b/i;

function startServer() {
  if (!fs.existsSync(DIST_DIR)) {
    throw new Error(`Missing dist/ at ${DIST_DIR}`);
  }
  const server = http.createServer((req, res) => {
    const reqPath = decodeURIComponent(new URL(req.url || '/', 'http://127.0.0.1').pathname);
    let filePath = path.join(DIST_DIR, reqPath === '/' ? 'index.html' : reqPath);
    if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => resolve({ server, baseUrl: `http://127.0.0.1:${server.address().port}` })),
  );
}

async function main() {
  console.log('================================================================================');
  console.log('PS-028 Integrated v1.2 Release Browser Acceptance (Playwright Chromium)');
  console.log('================================================================================');

  const { server, baseUrl } = await startServer();
  const browser = await chromium.launch({ headless: true });
  const pageErrors = [];
  const consoleErrors = [];
  const n2ReqsByRoute = {};
  let currentRoute = 'init';

  try {
    // Legacy bundles must be absent (404)
    const rDemo = await fetch(`${baseUrl}/data/demo_bundle.json`);
    const rProv = await fetch(`${baseUrl}/data/demo_bundle.json.provenance.json`);
    assert.equal(rDemo.status, 404, `Expected 404 for /data/demo_bundle.json, got ${rDemo.status}`);
    assert.equal(rProv.status, 404, `Expected 404 for /data/demo_bundle.json.provenance.json, got ${rProv.status}`);

    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await context.route(/fonts\.(googleapis|gstatic)\.com/, (route) =>
      route.fulfill({ status: 200, contentType: 'text/css', body: '' }),
    );
    const page = await context.newPage();
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(`${m.text()} (${m.location()?.url || ''})`);
    });
    page.on('request', (req) => {
      if (req.url().includes('/data/n2/')) {
        n2ReqsByRoute[currentRoute] = n2ReqsByRoute[currentRoute] || [];
        n2ReqsByRoute[currentRoute].push(req.url().split('/data/n2/')[1]);
      }
    });

    // 1. Homepage (4 entry points)
    currentRoute = '/';
    await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    const homeText = await page.evaluate(() => document.body.innerText);
    for (const card of [
      'Historical Evidence Explorer',
      'Scenario Analytics Dashboard',
      'How to run your own tests?',
      'Comparative Research Dashboard',
    ]) {
      assert.ok(homeText.includes(card), `Missing home card: ${card}`);
    }

    // 2. Evidence Explorer (October & December, Provenance, RFC Checks, Clean v1.2 Timeline)
    currentRoute = '/evidence';
    for (const camp of ['october', 'december']) {
      await page.goto(`${baseUrl}/evidence/?campaign=${camp}`, { waitUntil: 'networkidle' });
      await page.waitForSelector('[data-testid="invariant-card-Chronological Timeline Integrity"]');
      const chrono = await page.locator('[data-testid="invariant-card-Chronological Timeline Integrity"]').innerText();
      assert.ok(chrono.includes('100% Chronologically Verified'));
      await page.getByRole('button', { name: 'Provenance' }).click();
      await page.waitForFunction(
        () => document.querySelector('[data-testid="manifest-trust-status"]')?.textContent?.trim() === 'TRUSTED_ANCHOR_MATCH',
      );
      await page.getByRole('button', { name: 'RFC Checks' }).click();
      await page.waitForSelector('[data-testid="rfc-panel"]');
      const legendText = await page.locator('[data-testid="rfc-status-legend"]').innerText();
      assert.ok(legendText.includes('Not tested:'));
      assert.ok(legendText.includes('Not verified:'));
      assert.ok(legendText.includes('Neither status constitutes a failed experiment.'));
      assert.ok(legendText.includes('Observed alignment is not comprehensive conformance certification.'));
      assert.equal(await page.locator('[data-testid^="rfc-card-"]').count(), 7);

      const quicCard = await page.locator('[data-testid="rfc-card-HEV3-DRAFT04-SEC6.1-QUIC"]').innerText();
      assert.ok(quicCard.includes('Not tested in this campaign'));
      assert.ok(quicCard.includes('OUT_OF_SCOPE'));
      assert.ok(quicCard.includes('HTTP/1.1 over TCP'));
      assert.ok(!quicCard.includes('HTTPS/TCP'));

      const histCard = await page.locator('[data-testid="rfc-card-RFC8305-SEC4-HISTORICAL-STATE"]').innerText();
      assert.ok(histCard.includes('Not verified by available evidence'));
      assert.ok(histCard.includes('NOT_ASSESSED'));

      const s2Card = await page.locator('[data-testid="rfc-card-RFC8305-SEC5-CAD-10MS-FLOOR"]').innerText();
      assert.ok(s2Card.includes('Observed; logical CAD not verified'));
      assert.ok(s2Card.includes('NOT_ASSESSED'));
      assert.ok(s2Card.includes(camp === 'october' ? '68.800 ms' : '74.805 ms'));
      assert.ok(s2Card.includes('Observed Sample: 40 / 40 trials'));
      assert.ok(s2Card.includes('Normative Eligibility: 0 / 40 trials'));

      const s6Card = await page.locator('[data-testid="rfc-card-RFC8305-SEC3-RESOLUTION-DELAY"]').innerText();
      assert.ok(s6Card.includes('Observed; timer not verified'));
      assert.ok(s6Card.includes('NOT_ASSESSED'));
      assert.ok(s6Card.includes(camp === 'october' ? '501.19' : '500.976'));
      assert.ok(s6Card.includes('40/40 DIRECT_IPV6'));
      assert.ok(s6Card.includes('Observed Sample: 40 / 40 trials'));
      assert.ok(s6Card.includes('Normative Eligibility: 0 / 40 trials'));

      const s0Card = await page.locator('[data-testid="rfc-card-RFC8305-SEC2-IPV6-PREFERENCE"]').innerText();
      assert.ok(s0Card.includes('Observed alignment'));
      assert.ok(s0Card.includes('ALIGNED'));

      await page.getByRole('button', { name: /Trial Explorer/i }).click();
      await page.waitForSelector('table tbody tr button');
      await page.locator('table tbody tr button').first().click();
      await page.waitForSelector('[data-testid="timeline-panel"]');
      const tText = await page.locator('[data-testid="timeline-panel"]').innerText();
      assert.equal(RAW_MOZ_RE.test(tText), false, `Raw MOZ_LOG pattern found in ${camp} timeline`);
    }
    assert.equal(
      (n2ReqsByRoute['/evidence'] || []).some((r) => r.includes('comparative_research.json')),
      false,
      '/evidence must not fetch comparative_research.json',
    );

    // 3. Analytics (October & December)
    currentRoute = '/analytics';
    for (const camp of ['october', 'december']) {
      await page.goto(`${baseUrl}/analytics/?campaign=${camp}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(300);
    }
    assert.equal(
      (n2ReqsByRoute['/analytics'] || []).some((r) => r.includes('comparative_research.json')),
      false,
      '/analytics must not fetch comparative_research.json',
    );

    // 4. Comparative Research Dashboard
    currentRoute = '/research';
    await page.goto(`${baseUrl}/research`, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="research-overview-panel"]');
    await page.getByTestId('research-tab-matrix').click();
    assert.equal(await page.locator('[data-testid^="comparative-cell-"]').count(), 14);
    await page.getByTestId('research-tab-provenance').click();
    await page.waitForFunction(
      () => document.querySelector('[data-testid="comparative-manifest-trust-status"]')?.textContent?.trim() === 'TRUSTED_ANCHOR_MATCH',
    );

    // 5. Procedure + Downloads HTTP 200
    currentRoute = '/procedure';
    await page.goto(`${baseUrl}/procedure`, { waitUntil: 'networkidle' });
    const hrefs = await page.evaluate(() =>
      Array.from(document.querySelectorAll('a[href^="/downloads/"]')).map((a) => a.getAttribute('href')),
    );
    assert.ok(hrefs.length >= 6);
    for (const href of hrefs) {
      const r = await fetch(`${baseUrl}${href}`);
      assert.equal(r.status, 200, `Download ${href} returned ${r.status}`);
    }

    // 6. Responsive 390x844 check
    for (const url of ['/evidence/?campaign=october', '/analytics/?campaign=october', '/research']) {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.goto(`${baseUrl}${url}`, { waitUntil: 'networkidle' });
      await page.waitForTimeout(150);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
      assert.equal(overflow, false, `Horizontal overflow at 390x844 on ${url}`);
    }

    assert.equal(pageErrors.length, 0, `Page errors: ${pageErrors.join('; ')}`);
    assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join('; ')}`);
    console.log('[PASS] Integrated v1.2 Chromium acceptance passed with 0 page/console errors');
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error('[FATAL] Integrated v1.2 browser acceptance failed:', err);
  process.exit(1);
});
