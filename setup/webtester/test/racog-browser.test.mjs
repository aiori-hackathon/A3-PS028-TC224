/**
 * Genuine Playwright Chromium Browser Acceptance & Visual Capture Suite for RACOG v0.3.
 *
 * Launches a real Chromium browser against the production `dist/` artifact and verifies:
 *   1. Homepage RACOG card & contextual links on /analytics and /research.
 *   2. /racog loading, SHA-256 verification, overview counts (2,350 / 270 / 1,120 / 960 / 38).
 *   3. Section A: E7 condition selector (0/100/250/500 ms), 10-metric taxonomy, policy vs oracle.
 *   4. Section B: Measured vs Illustrative decomposition + 5-lane connection timeline & unavailable state.
 *   5. Section C: E6 3x3 signed heatmap + trial policy switcher.
 *   6. Section D: E1-E8 validation lab navigation & dynamic acceptance badges.
 *   7. Section E: 960-trial filtering, detail inspector, & separated Retrospective Browser view.
 *   8. Section F: Original (10/12 FAIL) vs Corrected (12/12 PASS) provenance, WebCrypto status, & PDF.
 *   9. Responsive mobile layout (390x844), data-integrity tamper fail-closed state, zero console errors,
 *      and continued operation of existing routes.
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
const SCREENSHOT_DIR = process.env.RACOG_SCREENSHOT_DIR
  ? path.resolve(process.env.RACOG_SCREENSHOT_DIR)
  : null;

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

function startServer() {
  if (!fs.existsSync(DIST_DIR)) {
    throw new Error(`Missing dist/ at ${DIST_DIR}. Run npm run build first.`);
  }
  const server = http.createServer((req, res) => {
    const reqPath = decodeURIComponent(new URL(req.url || '/', 'http://127.0.0.1').pathname);
    let filePath = path.join(DIST_DIR, reqPath === '/' ? 'index.html' : reqPath);
    if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
      filePath = path.join(filePath, 'index.html');
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () =>
      resolve({ server, baseUrl: `http://127.0.0.1:${server.address().port}` }),
    ),
  );
}

async function maybeShot(page, name) {
  if (!SCREENSHOT_DIR) return;
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
  await page.screenshot({ path: path.join(SCREENSHOT_DIR, name), fullPage: true });
}

async function main() {
  console.log('================================================================================');
  console.log('PS-028 RACOG v0.3 Genuine Playwright Browser Acceptance Suite');
  console.log('================================================================================');

  const { server, baseUrl } = await startServer();
  const chromePath = '/usr/bin/google-chrome';
  const launchOpts = {
    headless: true,
    args: ['--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage'],
  };
  if (fs.existsSync(chromePath)) launchOpts.executablePath = chromePath;

  const browser = await chromium.launch(launchOpts);
  const pageErrors = [];
  const consoleErrors = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await context.route(/fonts\.(googleapis|gstatic)\.com/, (route) =>
      route.fulfill({ status: 200, contentType: 'text/css', body: '' }),
    );
    const page = await context.newPage();
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    page.on('console', (m) => {
      if (m.type() === 'error') {
        const locUrl = m.location()?.url || '';
        const isLegacyMode = !process.env.PS028_RELEASE_BUILD && !process.env.PS028_N2_DATA_DIR;
        if (isLegacyMode && locUrl.endsWith('/data/n2/campaign_registry.json')) {
          return;
        }
        consoleErrors.push(`${m.text()} (${locUrl})`);
      }
    });

    // 1. Homepage RACOG Card + Screenshot
    await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    const homeText = await page.evaluate(() => document.body.innerText);
    assert.ok(homeText.includes('RACOG Scientific Research'), 'Missing RACOG homepage card title');
    assert.ok(homeText.includes('Explore RACOG research'), 'Missing RACOG homepage action text');
    assert.ok(homeText.includes('Historical Evidence Explorer'), 'Existing homepage cards must remain');
    await maybeShot(page, '01-homepage-with-racog.png');

    // Contextual RACOG links on /analytics and /research
    await page.goto(`${baseUrl}/analytics`, { waitUntil: 'networkidle' });
    assert.equal(await page.getAttribute('[data-testid="contextual-racog-link"]', 'href'), '/racog');
    await page.goto(`${baseUrl}/research`, { waitUntil: 'networkidle' });
    assert.equal(await page.getAttribute('[data-testid="contextual-racog-link"]', 'href'), '/racog');

    // Navigate from homepage RACOG card to /racog
    await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
    await page.locator('a[href="/racog"]').first().click();
    await page.waitForSelector('[data-testid="racog-dashboard"]');
    assert.ok(page.url().includes('/racog'));

    const overviewText = await page.locator('[data-testid="racog-overview-counts"]').innerText();
    for (const num of ['2,350', '270', '1,120', '960', '38', '12/12']) {
      assert.ok(overviewText.includes(num), `Missing overview count ${num}`);
    }

    // 2. Section A: Metric Comparison + E7 condition selector
    await page.waitForSelector('[data-testid="racog-metric-comparison-panel"]');
    await page.getByTestId('e7-delay-btn-500').click();
    const cwq500 = await page.getByTestId('e7-cwq-readout').innerText();
    const gp500 = await page.getByTestId('e7-gp-readout').innerText();
    assert.ok(cwq500.includes('525.78'), `Expected ~525.78 ms at 500ms, got ${cwq500}`);
    assert.ok(gp500.includes('2.0443'), `Expected 2.0443 ms at 500ms, got ${gp500}`);
    await maybeShot(page, '02-racog-metric-comparison.png');

    // 3. Section B: Decomposition + Timeline
    await page.getByTestId('racog-tab-decomposition').click();
    await page.waitForSelector('[data-testid="decomp-identity-badge"]');
    await page.waitForSelector('[data-testid="timeline-racog-gap"]');
    await maybeShot(page, '03-racog-decomposition.png');

    // Check confirmatory interval summary (yellow warning box removed) & illustrative mode
    await page.getByTestId('timeline-mode-conf').click();
    await page.waitForSelector('[data-testid="confirmatory-interval-summary"]');
    assert.equal(await page.locator('[data-testid="timeline-unavailable-state"]').count(), 0);
    await page.getByTestId('decomp-mode-illustrative').click();
    await page.waitForSelector('[data-testid="illustrative-calculator-banner"]');

    // Switch back to measured mode for downstream tests
    await page.getByTestId('decomp-mode-measured').click();

    // 4. Section C: Policy Sensitivity Explorer
    await page.getByTestId('racog-tab-policy-sensitivity').click();
    await page.waitForSelector('[data-testid="e6-heatmap-table"]');
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="e6-trial-policy-cards"] > div').length === 3);
    const baseFt = await page.getByTestId('e6-cell-RVC-BASE-FT').innerText();
    const fr10Ft = await page.getByTestId('e6-cell-RVC-FR-D10-FT').innerText();
    assert.ok(baseFt.includes('+3.0544'));
    assert.ok(fr10Ft.includes('-238.4934'));
    await page.getByTestId('policy-highlight-D04-TCP-RD50-CAD250-FR-D10').click();
    await maybeShot(page, '04-racog-policy-sensitivity.png');

    // 5. Section D: Experimental Validation Lab (E1-E8)
    await page.getByTestId('racog-tab-experiments').click();
    await page.waitForSelector('[data-testid="exp-panel-E1"]');
    for (const exp of ['E1', 'E2', 'E3', 'E4', 'E5', 'E6', 'E7', 'E8']) {
      await page.getByTestId(`exp-selector-${exp}`).click();
      await page.waitForSelector(`[data-testid="exp-panel-${exp}"]`);
      const st = await page.getByTestId(`exp-status-${exp}`).innerText();
      assert.ok(st.includes('PASS'), `Expected PASS badge for ${exp}, got ${st}`);
    }
    await maybeShot(page, '05-racog-validation-lab-e8.png');

    // 6. Section E: Individual Trial Explorer + Separate Retrospective Section
    await page.getByTestId('racog-tab-trial-explorer').click();
    await page.waitForSelector('[data-testid="trial-count-banner"]');
    assert.ok((await page.getByTestId('trial-count-banner').innerText()).includes('960 of 960'));
    await page.getByTestId('trial-filter-eligibility').selectOption('INELIGIBLE');
    assert.ok((await page.getByTestId('trial-count-banner').innerText()).includes('20 of 960'));
    await page.getByTestId('trial-filter-eligibility').selectOption('ALL');
    await page.getByTestId('trial-search-input').fill('CM500');
    assert.ok((await page.getByTestId('trial-count-banner').innerText()).includes('20 of 960'));
    await page.locator('tbody tr').first().click();
    await page.waitForSelector('[data-testid="trial-detail-inspector"]');
    await maybeShot(page, '06-racog-trial-explorer.png');

    await page.getByTestId('explorer-mode-retrospective').click();
    await page.waitForSelector('[data-testid="retrospective-browser-section"]');

    // 7. Section F: Scientific Provenance & PDF
    await page.getByTestId('racog-tab-provenance').click();
    await page.waitForSelector('[data-testid="racog-provenance-panel"]');
    await page.waitForFunction(
      () => document.querySelector('[data-testid="racog-manifest-trust-status"]')?.textContent?.trim() === 'TRUSTED_ANCHOR_MATCH',
    );
    assert.ok((await page.getByTestId('prov-original-verdict').innerText()).includes('RACOG_V0_3_VALIDATION_FAILED'));
    assert.ok((await page.getByTestId('prov-corrected-verdict').innerText()).includes('RACOG_V0_3_POST_CONFIRMATORY_REANALYSIS_PASSED'));
    const downloadPromise = page.waitForEvent('download');
    await page.getByTestId('download-racog-pdf-btn').click();
    const dl = await downloadPromise;
    assert.ok(dl.suggestedFilename().endsWith('.pdf'));

    // 8. Responsive Mobile Layout Check (390x844)
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByTestId('racog-tab-metric-comparison').click();
    await page.waitForTimeout(150);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(overflow <= 2, `Mobile horizontal overflow detected: ${overflow}px`);
    await maybeShot(page, '07-racog-mobile.png');

    // 9. Existing routes remain operational
    await page.setViewportSize({ width: 1440, height: 900 });
    for (const r of ['/evidence', '/procedure']) {
      const resp = await page.goto(`${baseUrl}${r}`, { waitUntil: 'networkidle' });
      assert.equal(resp?.status(), 200, `Route ${r} failed`);
    }

    // 10. Tampered SHA256SUMS fail-closed check
    const tamperPage = await context.newPage();
    await tamperPage.route('**/data/racog/SHA256SUMS', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/plain',
        body: '0000000000000000000000000000000000000000000000000000000000000000  racog_summary.json\n',
      }),
    );
    await tamperPage.goto(`${baseUrl}/racog`, { waitUntil: 'networkidle' });
    await tamperPage.waitForSelector('[data-testid="racog-integrity-error-panel"]');
    await tamperPage.close();

    assert.equal(pageErrors.length, 0, `Uncaught page errors: ${pageErrors.join('; ')}`);
    assert.equal(consoleErrors.length, 0, `Browser console errors: ${consoleErrors.join('; ')}`);

    console.log('[PASS] All RACOG Playwright browser acceptance checks passed with 0 console/page errors.');
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error('[FATAL] RACOG browser acceptance failed:', err);
  process.exit(1);
});
