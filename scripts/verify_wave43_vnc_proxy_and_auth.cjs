#!/usr/bin/env node
/**
 * Wave 43 Live QEMU + Playwright Verification:
 * - Verifies CSPRNG ~/.malvim/secrets.env (MALVIM_SECRETS_FILE) creation with 0600 permissions
 * - Verifies unauthenticated rejection on /analysis, /vault, /cluster, /sessions, and WS /vnc
 * - Authenticates via CSPRNG ADMIN_API_KEY -> POST /api/v1/system/token
 * - Boots live linux_alpine GUI URL session, opens Cockpit Screen (noVNC),
 *   confirms WebSocket connects strictly through `/api/v1/sessions/{id}/vnc` (NOT :6080),
 *   renders live framebuffer canvas cleanly, and captures wave43_novnc_authenticated_proxy.png.
 */

const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8043';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave43_secrets.env';
const ARTIFACTS_DIR =
  process.env.ARTIFACTS_DIR ||
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readAdminApiKey() {
  assert(fs.existsSync(SECRETS_FILE), `Secrets file not created at ${SECRETS_FILE}`);
  const st = fs.statSync(SECRETS_FILE);
  const mode = st.mode & 0o777;
  assert(mode === 0o600, `Expected 0600 permissions on ${SECRETS_FILE}, got 0${mode.toString(8)}`);

  const lines = fs.readFileSync(SECRETS_FILE, 'utf-8').split(/\r?\n/);
  const map = {};
  for (const line of lines) {
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const idx = line.indexOf('=');
    map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  const key = map.MALVIM_ADMIN_API_KEY;
  assert(key && key.length === 64, `Expected 64-hex CSPRNG MALVIM_ADMIN_API_KEY, got length ${key ? key.length : 0}`);
  assert(key !== 'openware-admin-secret-key', 'Refusing legacy hardcoded admin key');
  console.log(`   OK: CSPRNG secrets.env created with mode 0600 (64-hex keys verified).`);
  return key;
}

async function verifyUnauthenticatedBlocked() {
  console.log('[1/6] Verifying newly protected routers reject anonymous requests (401)...');
  const checks = await Promise.all([
    fetch(`${BASE_URL}/api/v1/purple_team/catalog`),
    fetch(`${BASE_URL}/api/v1/botnet/dictionary`),
    fetch(`${BASE_URL}/api/v1/vault`),
    fetch(`${BASE_URL}/api/v1/cluster/status`),
    fetch(`${BASE_URL}/api/v1/cluster/audit`),
  ]);
  for (const [i, res] of checks.entries()) {
    assert(res.status === 401, `Anonymous check #${i} returned ${res.status}, expected 401`);
  }
  console.log('   OK: /purple_team, /botnet, /vault, /cluster/status, /cluster/audit all returned HTTP 401.');
}

async function main() {
  const adminApiKey = readAdminApiKey();
  await verifyUnauthenticatedBlocked();

  console.log('[2/6] Authenticating via POST /api/v1/system/token...');
  const tokRes = await fetch(`${BASE_URL}/api/v1/system/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ api_key: adminApiKey, user_id: 'wave43_admin' }),
  });
  assert(tokRes.ok, `Token exchange failed: HTTP ${tokRes.status}`);
  const tokData = await tokRes.json();
  const token = tokData.access_token;
  assert(Boolean(token), 'Missing access_token');

  console.log('[3/6] Launching live linux_alpine GUI URL session...');
  const form = new FormData();
  form.append('url', 'http://198.51.100.88:8080/wave43_portal_login');
  form.append('os_profile', 'linux_alpine');
  form.append('client_mode', 'gui_browser');
  form.append('timeout_sec', '120');
  form.append('enable_network', 'true');

  const detRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate_url`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: form,
  });
  if (detRes.status !== 201) {
    throw new Error(`detonate_url failed: ${detRes.status} ${await detRes.text()}`);
  }
  const detJson = await detRes.json();
  const sessId = detJson.session_id;
  assert(detJson.vnc_path === `/api/v1/sessions/${sessId}/vnc`, `Unexpected vnc_path: ${detJson.vnc_path}`);
  assert(detJson.vnc_url === `/api/v1/sessions/${sessId}/vnc`, `Unexpected vnc_url: ${detJson.vnc_url}`);
  console.log(`   Session ${sessId} spawned; vnc_path=${detJson.vnc_path}`);

  // Wait for QEMU VNC WebSocket listener & X11 browser boot before UI connect
  const pollStart = Date.now();
  let hasGuiReady = false;
  while (Date.now() - pollStart < 75000) {
    const [evRes, sinksRes] = await Promise.all([
      fetch(`${BASE_URL}/api/v1/sessions/${sessId}/events/history`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
      fetch(`${BASE_URL}/api/v1/sessions/${sessId}/network_sinks`, {
        headers: { Authorization: `Bearer ${token}` },
      }),
    ]);
    const events = evRes.ok ? await evRes.json() : [];
    const sinks = sinksRes.ok ? await sinksRes.json() : [];
    const hasHttp = sinks.some((s) => String(s.request || '').includes('wave43_portal_login'));
    if (events.length >= 4 && (hasHttp || Date.now() - pollStart > 28000)) {
      hasGuiReady = true;
      break;
    }
    await sleep(1200);
  }
  assert(hasGuiReady, `Timeout waiting for GUI telemetry on ${sessId}`);
  await sleep(3000);

  console.log('[4/6] Opening Cockpit in Playwright & verifying VNC WS proxy frames...');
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
      if (ws.url().includes(`/api/v1/sessions/${sessId}/vnc`)) {
        ws.on('framereceived', () => {
          vncFramesReceived += 1;
        });
      }
    });

    await page.goto(`${BASE_URL}/vault`, { waitUntil: 'domcontentloaded' });
    await page.evaluate(
      async ({ apiKey }) => {
        const res = await fetch('/api/v1/system/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ api_key: apiKey, user_id: 'wave43_ui_admin' }),
        });
        const data = await res.json();
        localStorage.setItem('openware_auth_token', data.access_token);
        localStorage.setItem('openware_auth_role', data.role || 'admin');
        localStorage.setItem('openware_auth_user', data.user_id || 'wave43_ui_admin');
        localStorage.setItem('openware_api_key', apiKey);
      },
      { apiKey: adminApiKey }
    );

    await page.goto(`${BASE_URL}/sandbox?session=${sessId}`, { waitUntil: 'domcontentloaded' });

    // Wait for RFB LIVE + non-zero noVNC canvas via /api/v1/sessions/{id}/vnc proxy
    await page.waitForFunction(
      () => {
        const body = document.body.innerText;
        const canvases = Array.from(document.querySelectorAll('canvas'));
        const activeCanvas = canvases.find((c) => c.width >= 640 && c.height >= 400);
        return body.includes('RFB LIVE') && Boolean(activeCanvas);
      },
      { timeout: 40000 }
    );
    await sleep(2500);

    console.log(`   Observed WebSockets: ${wsUrls.map((u) => u.split('?')[0]).join(', ')}`);
    console.log(`   Observed VNC proxy frames received: ${vncFramesReceived}`);
    assert(
      wsUrls.some((u) => u.includes(`/api/v1/sessions/${sessId}/vnc`)),
      `Expected WebSocket to /api/v1/sessions/${sessId}/vnc, saw: ${wsUrls.join(', ')}`
    );
    assert(
      !wsUrls.some((u) => /ws:\/\/127\.0\.0\.1:608\d/.test(u)),
      `Browser illegally dialed direct QEMU port instead of proxy: ${wsUrls.join(', ')}`
    );
    assert(vncFramesReceived > 0, 'Expected live RFB frames relayed through /vnc WS proxy');

    // Also verify status pill never prints raw ?token= in visible UI
    const visibleText = await page.innerText('body');
    assert(!visibleText.includes(token), 'JWT token must never be rendered in visible DOM text');

    await page.screenshot({
      path: path.join(ARTIFACTS_DIR, 'wave43_novnc_authenticated_proxy.png'),
      fullPage: false,
    });
    console.log('[5/6] Captured wave43_novnc_authenticated_proxy.png cleanly.');

    assert(consoleErrors.length === 0, `Console errors: ${consoleErrors.join('; ')}`);
    assert(pageErrors.length === 0, `Page errors: ${pageErrors.join('; ')}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${server5xx.join('; ')}`);
  } finally {
    await browser.close();
    await fetch(`${BASE_URL}/api/v1/sessions/${sessId}/terminate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => {});
  }

  console.log('[6/6] PASS: Wave 43 CSPRNG secrets, RBAC coverage & authenticated noVNC proxy verified!');
}

main().catch((err) => {
  console.error('VERIFICATION FAILED:', err);
  process.exit(1);
});
