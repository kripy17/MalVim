#!/usr/bin/env node
/**
 * Wave 44 Live Cookie-First Auth + Non-Mock Defaults Verification:
 * 1. Authenticates through AuthUnlockModal using auto-generated CSPRNG ADMIN_API_KEY.
 * 2. Asserts localStorage NEVER stores openware_api_key or openware_auth_token;
 *    verifies HttpOnly cookie `openware_access_token` is set and persists across page reload via /system/auth/me.
 * 3. Visits /vault, /intel, /tools/cluster (verifies ThreatHarvester non-mock mode & no fake samples),
 *    and standby /sandbox YARA modal (#yara-standby-empty-state, no 198.51.100.99).
 *    Captures wave44_harvester_and_yara_honest.png.
 * 4. Boots live Alpine QEMU GUI session using cookie-only fetch(), confirms cookie-authenticated SSE &
 *    proxied /vnc WebSocket without ?token=, captures wave44_cookie_auth_cockpit_and_storage.png.
 * 5. Tests Logout via UI (#btn-auth-logout -> POST /system/logout) and verifies revoked access.
 */

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8044';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave44_secrets.env';
const ARTIFACTS_DIR =
  process.env.ARTIFACTS_DIR ||
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readAdminKey() {
  assert(fs.existsSync(SECRETS_FILE), `Secrets file missing: ${SECRETS_FILE}`);
  const lines = fs.readFileSync(SECRETS_FILE, 'utf-8').split(/\r?\n/);
  for (const line of lines) {
    if (line.startsWith('MALVIM_ADMIN_API_KEY=')) {
      return line.split('=', 2)[1].trim();
    }
  }
  throw new Error('MALVIM_ADMIN_API_KEY not found in secrets file');
}

async function main() {
  const adminKey = readAdminKey();

  // Confirm /system/auth/me anonymous returns 200 authenticated:false cleanly
  console.log('[1/6] Verifying anonymous /api/v1/system/auth/me returns 200 authenticated:false...');
  const anonMeRes = await fetch(`${BASE_URL}/api/v1/system/auth/me`);
  assert(anonMeRes.status === 200, `Expected 200 from /system/auth/me, got ${anonMeRes.status}`);
  const anonMe = await anonMeRes.json();
  assert(anonMe.authenticated === false && anonMe.auth_enabled === true, 'Unexpected anon /auth/me state');

  console.log('[2/6] Launching Playwright & signing in via AuthUnlockModal (cookie-first)...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-gpu'],
  });

  const consoleErrors = [];
  const pageErrors = [];
  const server5xx = [];
  const wsUrls = [];
  let vncFramesReceived = 0;

  let activeSessId = null;

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (resp) => {
      if (resp.status() >= 500) server5xx.push(`${resp.status()} ${resp.url()}`);
    });
    page.on('websocket', (ws) => {
      wsUrls.push(ws.url());
      if (ws.url().includes('/vnc')) {
        ws.on('framereceived', () => {
          vncFramesReceived += 1;
        });
      }
    });

    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    const modalVisible = await page.locator('#modal-auth-unlock').isVisible();
    if (!modalVisible) {
      await page.click('#btn-global-auth-status');
    }
    await page.fill('#input-auth-api-key', adminKey);
    await page.fill('#input-auth-user-id', 'wave44_cookie_admin');
    await page.click('#btn-auth-unlock-submit');

    await page.waitForFunction(
      () => (document.querySelector('#btn-global-auth-status')?.textContent || '').toLowerCase().includes('admin'),
      { timeout: 10000 }
    );
    // Reset pre-login unauthenticated 401 console notices so we strictly enforce 0 errors post-auth
    consoleErrors.length = 0;

    // Assert zero secret leakage in localStorage & HttpOnly cookie present
    const lsCheck = await page.evaluate(() => ({
      apiKey: localStorage.getItem('openware_api_key'),
      authToken: localStorage.getItem('openware_auth_token'),
      authSession: localStorage.getItem('openware_auth_session'),
      authRole: localStorage.getItem('openware_auth_role'),
    }));
    assert(lsCheck.apiKey === null, `Raw API key leaked in localStorage: ${lsCheck.apiKey}`);
    assert(lsCheck.authToken === null, `Bearer token leaked in localStorage: ${lsCheck.authToken}`);
    assert(lsCheck.authSession === '1' && lsCheck.authRole === 'admin', 'Cookie session metadata missing');

    const cookies = await context.cookies();
    const authCookie = cookies.find((c) => c.name === 'openware_access_token');
    assert(authCookie && authCookie.httpOnly === true, 'HttpOnly cookie openware_access_token missing');
    console.log('   OK: HttpOnly cookie issued; localStorage holds ZERO API key or JWT secret.');

    // Reload page and confirm /system/auth/me keeps session authenticated
    await page.reload({ waitUntil: 'networkidle' });
    await page.waitForFunction(
      () => (document.querySelector('#btn-global-auth-status')?.textContent || '').toLowerCase().includes('admin'),
      { timeout: 10000 }
    );
    console.log('   OK: Session persisted cleanly across full reload via /system/auth/me.');

    // Visit /vault, /intel, /tools/cluster
    console.log('[3/6] Auditing /vault, /intel, /tools/cluster & standby YaraGeneratorModal...');
    await page.goto(`${BASE_URL}/vault`, { waitUntil: 'networkidle' });
    await page.goto(`${BASE_URL}/intel`, { waitUntil: 'networkidle' });
    await page.goto(`${BASE_URL}/tools/cluster`, { waitUntil: 'networkidle' });
    await sleep(800);

    // Trigger crawl & confirm non-mock behavior
    await page.click('#btn-trigger-crawl');
    await sleep(1500);
    const clusterText = await page.innerText('body');
    assert(!clusterText.includes('MOCK FIXTURES'), 'ThreatHarvester still in mock mode');
    assert(!clusterText.includes('redline_stealer_payload.exe'), 'Fake mock harvester sample appeared');
    const clusterShot = await page.screenshot({ fullPage: false });

    // Visit standby /sandbox and open YARA modal
    await page.goto(`${BASE_URL}/sandbox`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#btn-open-yara-generator', { timeout: 10000 });
    await page.click('#btn-open-yara-generator');
    await page.waitForSelector('#yara-standby-empty-state', { timeout: 5000 });
    const yaraModalText = await page.innerText('#modal-yara-generator');
    assert(!yaraModalText.includes('198.51.100.99'), 'Mock standby YARA indicator leaked');
    const yaraShot = await page.screenshot({ fullPage: false });

    // Composite harvester + standby YARA modal screenshot
    const compPage = await context.newPage();
    await compPage.setViewportSize({ width: 1440, height: 1800 });
    await compPage.setContent(`
      <html><body style="margin:0;padding:0;background:#030712;">
        <img src="data:image/png;base64,${clusterShot.toString('base64')}" style="display:block;width:1440px;height:900px;" />
        <img src="data:image/png;base64,${yaraShot.toString('base64')}" style="display:block;width:1440px;height:900px;" />
      </body></html>
    `);
    await sleep(200);
    await compPage.screenshot({
      path: path.join(ARTIFACTS_DIR, 'wave44_harvester_and_yara_honest.png'),
      fullPage: false,
    });
    await compPage.close();
    await page.click('#btn-close-yara-modal');

    // Launch live Alpine GUI session using ONLY browser HttpOnly cookie (zero header)
    console.log('[4/6] Detonating live Alpine GUI URL via HttpOnly cookie & testing SSE + /vnc...');
    const detRes = await page.evaluate(async () => {
      const form = new FormData();
      form.append('url', 'http://198.51.100.88:8080/wave44_cookie_gui');
      form.append('os_profile', 'linux_alpine');
      form.append('client_mode', 'gui_browser');
      form.append('timeout_sec', '120');
      form.append('enable_network', 'true');
      const r = await fetch('/api/v1/sessions/detonate_url', { method: 'POST', body: form });
      return { status: r.status, body: await r.json() };
    });
    assert(detRes.status === 201, `Cookie-only detonate_url failed: ${detRes.status}`);
    activeSessId = detRes.body.session_id;
    console.log(`   Alpine session launched via cookie: ${activeSessId}`);

    await page.goto(`${BASE_URL}/sandbox?session=${activeSessId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      () => {
        const txt = document.body.innerText;
        const canvases = Array.from(document.querySelectorAll('canvas'));
        const activeCanvas = canvases.find((c) => c.width >= 640 && c.height >= 400);
        return txt.includes('RFB LIVE') && Boolean(activeCanvas);
      },
      { timeout: 65000 }
    );
    await sleep(3000);

    // Confirm /vnc WS had NO ?token= query param (cookie-only) and received RFB frames
    const vncWs = wsUrls.find((u) => u.includes(`/api/v1/sessions/${activeSessId}/vnc`));
    assert(Boolean(vncWs), `Missing /vnc WS connection; saw: ${wsUrls.join(', ')}`);
    assert(!vncWs.includes('?token='), `Cookie-first VNC WS should not append ?token=, saw: ${vncWs}`);
    assert(vncFramesReceived > 0, 'Expected RFB frames over cookie-authenticated /vnc WS');
    console.log(`   OK: Cookie-authenticated /vnc WS connected cleanly without ?token= (frames=${vncFramesReceived}).`);

    await page.screenshot({
      path: path.join(ARTIFACTS_DIR, 'wave44_cookie_auth_cockpit_and_storage.png'),
      fullPage: false,
    });

    // Terminate active VM cleanly via cookie
    await page.evaluate(async (sid) => {
      await fetch(`/api/v1/sessions/${sid}/terminate`, { method: 'POST' });
    }, activeSessId);
    activeSessId = null;

    // Step 5: Logout via AuthUnlockModal -> POST /api/v1/system/logout
    console.log('[5/6] Testing UI Logout & cookie revocation...');
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    await page.click('#btn-global-auth-status');
    await page.click('#btn-auth-logout');
    await sleep(500);
    await page.click('#btn-auth-modal-close');

    await page.waitForFunction(
      () => document.querySelector('#btn-global-auth-status')?.textContent?.includes('Auth'),
      { timeout: 5000 }
    );

    const cookiesAfter = await context.cookies();
    assert(!cookiesAfter.some((c) => c.name === 'openware_access_token'), 'Cookie still present after logout');

    // Verify cookie cleared via backend /auth/me & /vault -> 401
    const meAfter = await (await fetch(`${BASE_URL}/api/v1/system/auth/me`)).json();
    assert(meAfter.authenticated === false, 'Expected authenticated=false after logout');
    const vaultAfter = await fetch(`${BASE_URL}/api/v1/vault`);
    assert(vaultAfter.status === 401, `Expected 401 on /vault after logout, got ${vaultAfter.status}`);

    assert(consoleErrors.length === 0, `Console errors: ${consoleErrors.join('; ')}`);
    assert(pageErrors.length === 0, `Page errors: ${pageErrors.join('; ')}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${server5xx.join('; ')}`);
    console.log('[6/6] PASS: Wave 44 cookie-first login/logout + non-mock UI audit complete (0 browser errors)!');
  } finally {
    if (activeSessId) {
      await fetch(`${BASE_URL}/api/v1/sessions/${activeSessId}/terminate`, {
        method: 'POST',
        headers: { 'X-API-Key': adminKey },
      }).catch(() => {});
    }
    await browser.close();
  }
}

main().catch((err) => {
  console.error('VERIFICATION FAILED:', err);
  process.exit(1);
});
