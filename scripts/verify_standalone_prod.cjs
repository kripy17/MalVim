/**
 * Wave 28 Standalone Production Mode Verification (:8000 Single-Origin SPA & Assets)
 * Validates that FastAPI (`backend/app/main.py`) serves `frontend/dist/index.html`,
 * compiled `/assets/*` bundles, and client-side SPA routes directly on http://127.0.0.1:8000
 * with 200 OK responses, 0 asset 404s, 0 horizontal scroll bleed, and 0 console errors.
 */

const { chromium } = require('playwright');
const http = require('http');

const PROD_ORIGIN = 'http://127.0.0.1:8000';
const ROUTES = [
  '/',
  '/welcome',
  '/vault',
  '/sandbox',
  '/report',
  '/differential',
  '/tools/retro-hunt',
  '/tools/purple-team',
  '/tools/cluster',
  '/cyberchef',
  '/intel',
  '/settings',
];

function httpGetStatus(urlPath) {
  return new Promise((resolve, reject) => {
    http
      .get(`${PROD_ORIGIN}${urlPath}`, (res) => {
        let body = '';
        res.on('data', (chunk) => {
          if (body.length < 4096) body += chunk.toString('utf8');
        });
        res.on('end', () => resolve({ status: res.statusCode, contentType: res.headers['content-type'] || '', body }));
      })
      .on('error', reject);
  });
}

(async () => {
  // 1. Direct HTTP checks for /health, API boundary 404, and SPA index HTML delivery
  const health = await httpGetStatus('/health');
  if (health.status !== 200 || !health.body.includes('"status":"ok"')) {
    throw new Error(`/health check failed: ${health.status} ${health.body}`);
  }
  console.log('[*] GET /health -> 200 OK');

  const apiMissing = await httpGetStatus('/api/v1/nonexistent_endpoint_check');
  if (apiMissing.status !== 404) {
    throw new Error(`Expected 404 for unknown /api route, got ${apiMissing.status}`);
  }
  console.log('[*] GET /api/v1/nonexistent_endpoint_check -> 404 (not swallowed by SPA fallback)');

  for (const route of ROUTES) {
    const res = await httpGetStatus(route);
    if (res.status !== 200 || !res.body.toLowerCase().includes('<div id="root">')) {
      throw new Error(`SPA route ${route} failed HTTP check: status=${res.status}`);
    }
  }
  console.log(`[*] All ${ROUTES.length} SPA routes returned 200 OK with frontend/dist/index.html`);

  // 2. Real Chromium Playwright check across key standalone routes directly on :8000
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const consoleErrors = [];
  const failedAssets = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('favicon.ico') && !txt.includes('WebSocket')) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on('pageerror', (err) => consoleErrors.push(err.message));
  page.on('response', (res) => {
    const url = res.url();
    if (url.startsWith(PROD_ORIGIN) && !url.includes('favicon.ico') && res.status() >= 400) {
      failedAssets.push({ url, status: res.status() });
    }
  });

  const browserRoutes = [
    '/welcome',
    '/vault',
    '/sandbox',
    '/report',
    '/tools/purple-team',
    '/cyberchef',
    '/settings',
  ];

  for (const route of browserRoutes) {
    await page.goto(`${PROD_ORIGIN}${route}`, { waitUntil: 'networkidle', timeout: 30000 });
    await page.waitForTimeout(600);
    const metrics = await page.evaluate(() => ({
      rootLen: (document.querySelector('#root')?.innerHTML || '').length,
      scrollBleed: document.documentElement.scrollWidth > window.innerWidth,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    if (metrics.rootLen === 0) {
      throw new Error(`Empty #root on standalone route ${route}`);
    }
    if (metrics.scrollBleed) {
      throw new Error(`Horizontal scroll bleed on standalone ${route}: ${metrics.scrollWidth} > ${metrics.innerWidth}`);
    }
    console.log(`[✓] Standalone ${PROD_ORIGIN}${route} mounted (${metrics.rootLen} chars, 0 scroll bleed)`);
  }

  await browser.close();

  if (failedAssets.length > 0) {
    throw new Error(`Standalone :8000 asset/API HTTP errors detected: ${JSON.stringify(failedAssets)}`);
  }
  if (consoleErrors.length > 0) {
    throw new Error(`Standalone :8000 console errors detected: ${JSON.stringify(consoleErrors)}`);
  }
  console.log('[✓] Wave 28 Standalone Production Mode (:8000) Verification PASSED (0 404s, 0 console errors)!');
})();
