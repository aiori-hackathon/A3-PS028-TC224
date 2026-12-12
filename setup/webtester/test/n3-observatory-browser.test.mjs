import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { chromium } from 'playwright';

const distDir = path.resolve(process.cwd(), 'dist');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.csv': 'text/csv; charset=utf-8',
  '.woff2': 'font/woff2',
};

function startServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
      let fp = path.join(distDir, urlPath === '/' ? 'index.html' : urlPath);
      if (fs.existsSync(fp) && fs.statSync(fp).isDirectory()) {
        fp = path.join(fp, 'index.html');
      }
      if (!fs.existsSync(fp)) {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
      const ext = path.extname(fp);
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      fs.createReadStream(fp).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function run() {
  const { server, port } = await startServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/google-chrome',
  });
  const errors = [];
  const badResponses = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
    page.on('console', (m) => {
      if (m.type() === 'error') errors.push(`console.error: ${m.text()}`);
    });
    page.on('response', (res) => {
      if (res.status() >= 400 && !res.url().includes('favicon.ico')) {
        badResponses.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Homepage 5-card ordering (Desktop + Mobile) & Theme Toggle
    await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    const cardHrefs = await page.locator('main a[href]').evaluateAll((els) =>
      els
        .map((el) => el.getAttribute('href'))
        .filter((h) =>
          ['/evidence', '/analytics', '/n3-explorer', '/research', '/racog', '/procedure'].includes(h)
        )
    );
    assert.deepEqual(
      cardHrefs,
      ['/evidence', '/analytics', '/n3-explorer', '/research', '/racog', '/procedure'],
      `Expected unified 6-card homepage order, got ${JSON.stringify(cardHrefs)}`
    );

    // Check Dark Mode switch & persistence across all routes
    await page.click('[data-theme-option="dark"]');
    await page.reload({ waitUntil: 'networkidle' });
    assert.equal(
      await page.evaluate(() => document.documentElement.classList.contains('dark')),
      true,
      'Dark mode should persist across reload'
    );
    for (const route of ['/', '/research', '/evidence', '/analytics', '/procedure', '/n3-explorer', '/racog']) {
      await page.goto(`${baseUrl}${route}`, { waitUntil: 'networkidle' });
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
      assert.equal(bg, 'rgb(16, 23, 19)', `Dark background expected on ${route}, got ${bg}`);
    }
    await page.click('[data-theme-option="light"]');

    // 2. N3 Explorer: All 3 modes, metric binding, point & heatmap selection
    await page.goto(`${baseUrl}/n3-explorer`, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-testid="n3-research-explorer"]', { timeout: 15000 });

    // Metric coincidence notice + definition toggle
    assert.ok(
      (await page.locator('[data-testid="metric-coincidence-note"]').innerText()).includes(
        'Both metrics coincide for these measured conditions because every observed IPv4 selection satisfies the qualified fallback classification.'
      )
    );
    await page.click('[data-testid="metric-definition-toggle"]');
    await page.waitForSelector('[data-testid="metric-definition-panel"]');

    // Mode 1 (N3.3): Click Chrome 325ms, Firefox 400ms, coincident Side-by-Side 300ms, keyboard Enter
    await page.click('[data-testid="n33-point-google-chrome-325"]');
    let n33PanelText = await page.locator('[data-testid="n33-selected-point-panel"]').innerText();
    assert.ok(n33PanelText.includes('325 ms IPv6 RTT'), 'Chrome 325 ms selected');
    assert.ok(n33PanelText.includes('29/30'), 'Chrome 325 ms reports 29/30 fallback');

    await page.click('[data-testid="n33-point-firefox-400"]');
    n33PanelText = await page.locator('[data-testid="n33-selected-point-panel"]').innerText();
    assert.ok(n33PanelText.includes('400 ms IPv6 RTT'), 'Firefox 400 ms selected');
    assert.ok(n33PanelText.includes('0/30'), 'Firefox 400 ms reports 0/30 fallback');

    // Coincident point inspection via keyboard Enter + Side-by-Side
    await page.focus('[data-testid="n33-point-google-chrome-300"]');
    await page.keyboard.press('Enter');
    await page.click('[data-testid="n33-inspect-both"]');
    n33PanelText = await page.locator('[data-testid="n33-selected-point-panel"]').innerText();
    assert.ok(n33PanelText.includes('Google Chrome') && n33PanelText.includes('Mozilla Firefox'));

    // Verify timing scope sync toggle
    await page.click('[data-testid="timing-scope-toggle"]');
    assert.ok((await page.locator('[data-testid="timing-scope-toggle"]').innerText()).includes('Selected Cell'));

    // Mode 2 (N3.4): DNS-RTT Heatmap cell selection + metric toggle preservation
    await page.click('[data-mode="dns_rtt"]');
    await page.waitForSelector('#n34-heatmap-svg');
    await page.click('[data-testid="heatmap-cell-firefox-300-100"]');
    let hmPanel = await page.locator('[data-testid="n3-heatmap-selected-panel"]').innerText();
    assert.ok(hmPanel.includes('300 ms IPv6 RTT') && hmPanel.includes('100 ms configured AAAA delay'));
    assert.ok(hmPanel.includes('3/20 = 15.00%'));

    // Switch metric and ensure selected cell is preserved
    await page.click('button:has-text("Qualified Fallback Prob")');
    hmPanel = await page.locator('[data-testid="n3-heatmap-selected-panel"]').innerText();
    assert.ok(hmPanel.includes('300 ms IPv6 RTT') && hmPanel.includes('100 ms configured AAAA delay'));

    // Mode 3 (N3.5): SYN-Loss Heatmap cell selection (Firefox 300ms 50% SYN loss)
    await page.click('[data-mode="syn_loss"]');
    await page.waitForSelector('#n35-heatmap-svg');
    await page.focus('[data-testid="heatmap-cell-firefox-300-50"]');
    await page.keyboard.press('Enter');
    hmPanel = await page.locator('[data-testid="n3-heatmap-selected-panel"]').innerText();
    assert.ok(hmPanel.includes('50% configured SYN loss'));
    assert.ok(hmPanel.includes('11/20 = 55.00%'));
    assert.ok(hmPanel.includes('22 dropped / 41 counted'));
    assert.ok(hmPanel.includes('53.66%'));

    assert.deepEqual(errors, [], `Browser errors: ${errors.join('; ')}`);
    assert.deepEqual(badResponses, [], `Bad HTTP responses: ${badResponses.join('; ')}`);
    console.log('[PASS] N3 Final Owner-Directed Interaction, Homepage Order & Dark Mode Playwright suite passed!');
  } finally {
    await browser.close();
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
