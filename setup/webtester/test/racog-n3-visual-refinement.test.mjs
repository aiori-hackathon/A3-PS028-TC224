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
      resolve({ server, port: server.address().port });
    });
  });
}

function parseRgb(str) {
  const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  return m ? [+m[1], +m[2], +m[3]] : [0, 0, 0];
}
function relLum([r, g, b]) {
  const [rs, gs, bs] = [r, g, b].map((v) => {
    v /= 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}
function contrast(c1, c2) {
  const l1 = relLum(c1), l2 = relLum(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

async function run() {
  const { server, port } = await startServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/google-chrome',
  });
  const errors = [];

  try {
    for (const theme of ['light', 'dark']) {
      const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      await ctx.addInitScript((t) => localStorage.setItem('ps028-theme', t), theme);
      const page = await ctx.newPage();
      page.on('pageerror', (e) => errors.push(`${theme} pageerror: ${e.message}`));
      page.on('console', (m) => {
        if (m.type() === 'error') errors.push(`${theme} console.error: ${m.text()}`);
      });

      // 1. RACOG E7 persistent synchronized selection (all 4 delays)
      await page.goto(`${baseUrl}/racog`, { waitUntil: 'networkidle' });
      await page.waitForSelector('[data-testid="racog-metric-comparison-panel"]');

      for (const ms of [0, 100, 250, 500]) {
        await page.click(`[data-testid="e7-point-${ms}"]`);
        await page.mouse.move(10, 10);
        assert.equal(await page.getAttribute(`[data-testid="e7-bar-${ms}"]`, 'aria-pressed'), 'true');
        assert.equal(await page.getAttribute(`[data-testid="e7-point-${ms}"]`, 'aria-pressed'), 'true');
        assert.equal(await page.getAttribute(`[data-testid="e7-delay-btn-${ms}"]`, 'aria-pressed'), 'true');
        const barStroke = await page.locator(`[data-testid="e7-bar-${ms}"] rect`).getAttribute('stroke-width');
        assert.equal(barStroke, '2.5', `Selected bar ${ms} ms must keep stroke-width=2.5`);

        // Hover a different delay, then leave
        const other = ms === 0 ? 500 : 0;
        await page.hover(`[data-testid="e7-point-${other}"]`);
        await page.mouse.move(10, 10);
        assert.equal(await page.getAttribute(`[data-testid="e7-bar-${ms}"]`, 'aria-pressed'), 'true');
        assert.equal(await page.getAttribute(`[data-testid="e7-point-${ms}"]`, 'aria-pressed'), 'true');
      }

      // Reciprocal bar click & keyboard Enter
      await page.click('[data-testid="e7-bar-100"]');
      assert.equal(await page.getAttribute('[data-testid="e7-point-100"]', 'aria-pressed'), 'true');
      await page.focus('[data-testid="e7-bar-500"]');
      await page.keyboard.press('Enter');
      assert.equal(await page.getAttribute('[data-testid="e7-point-500"]', 'aria-pressed'), 'true');

      // Check SVG text contrast in E7
      const e7AxisColor = await page.evaluate(() => {
        const t = document.querySelector('[data-testid="racog-metric-comparison-panel"] svg text');
        return { fg: getComputedStyle(t).fill, bg: getComputedStyle(document.body).backgroundColor };
      });
      const e7Ratio = contrast(parseRgb(e7AxisColor.fg), parseRgb(e7AxisColor.bg));
      assert.ok(e7Ratio >= 4.5, `E7 SVG tick contrast < 4.5 in ${theme}: ${e7Ratio.toFixed(2)}`);

      // 2. RACOG Tab B 5-lane retrospective timeline & confirmatory summary
      await page.click('[data-testid="racog-tab-decomposition"]');
      await page.waitForSelector('[data-testid="racog-connection-timeline"]');
      await page.waitForSelector('[data-testid="timeline-racog-gap"]');
      const tlLabelColor = await page.evaluate(() => {
        const lbl = document.querySelector('[data-testid="racog-connection-timeline"] svg text');
        return { fg: getComputedStyle(lbl).fill, bg: getComputedStyle(document.body).backgroundColor };
      });
      const tlRatio = contrast(parseRgb(tlLabelColor.fg), parseRgb(tlLabelColor.bg));
      assert.ok(tlRatio >= 4.5, `RACOG timeline label contrast < 4.5 in ${theme}: ${tlRatio.toFixed(2)}`);

      // Verify confirmatory mode shows verified interval summary without yellow warning box
      await page.click('[data-testid="timeline-mode-conf"]');
      await page.waitForSelector('[data-testid="confirmatory-interval-summary"]');
      assert.equal(await page.locator('[data-testid="timeline-unavailable-state"]').count(), 0);
      const confText = await page.locator('[data-testid="confirmatory-interval-summary"]').innerText();
      assert.ok(confText.includes('Verified interval summary — individual event timestamps unavailable.'));

      // 3. RACOG Tab D Validation Lab (E1 forest plot)
      await page.click('[data-testid="racog-tab-experiments"]');
      await page.waitForSelector('[data-testid="racog-validation-lab"]');
      const e1LabelColor = await page.evaluate(() => {
        const lbl = document.querySelector('[data-testid="racog-validation-lab"] svg text');
        return { fg: getComputedStyle(lbl).fill, bg: getComputedStyle(document.body).backgroundColor };
      });
      const e1Ratio = contrast(parseRgb(e1LabelColor.fg), parseRgb(e1LabelColor.bg));
      assert.ok(e1Ratio >= 4.5, `E1 forest plot label contrast < 4.5 in ${theme}: ${e1Ratio.toFixed(2)}`);

      // 4. N3 Representative Packet Timeline layout & getBBox geometry (no overlap, no right-edge clipping)
      await page.goto(`${baseUrl}/n3-explorer`, { waitUntil: 'networkidle' });
      await page.waitForSelector('[data-testid="n3-research-explorer"]');
      for (const mode of ['rtt_crossover', 'dns_rtt', 'syn_loss']) {
        await page.click(`[data-mode="${mode}"]`);
        if (mode === 'rtt_crossover') {
          await page.click('[data-testid="n33-point-google-chrome-325"]');
        }
        await page.waitForSelector('[data-testid="n3-packet-timeline-svg"]');
        const geom = await page.evaluate(() => {
          const svg = document.querySelector('[data-testid="n3-packet-timeline-svg"]');
          const labels = Array.from(svg.querySelectorAll('[data-testid^="n3-timeline-label-"]'));
          const lines = Array.from(svg.querySelectorAll('line'));
          return labels.map((el, idx) => {
            const bb = el.getBBox();
            const lineY = Number(lines[idx]?.getAttribute('y1') ?? 0);
            return { idx, x: bb.x, y: bb.y, width: bb.width, height: bb.height, lineY, text: el.textContent };
          });
        });
        for (const item of geom) {
          assert.ok(item.x + item.width <= 760, `Right-edge clipping in ${mode} (${theme}): ${item.text} ends at ${item.x + item.width}`);
          assert.ok(item.y + item.height <= item.lineY, `Label overlaps lane line in ${mode} (${theme}): ${item.text}`);
        }
      }
      await ctx.close();
    }
    assert.deepEqual(errors, [], `Browser errors: ${errors.join('; ')}`);
    console.log('[PASS] RACOG Persistent Selection, Dark-Mode SVG Contrast & N3 Timeline Geometry verified!');
  } finally {
    await browser.close();
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
