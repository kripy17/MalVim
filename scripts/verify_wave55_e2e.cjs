#!/usr/bin/env node
/**
 * Wave 55 Live E2E Verification:
 * 1. Detonates a live Alpine sample uploaded with path-prefixed filename `nested/subdir/w55_probe.sh`.
 * 2. Confirms strict containment on disk (`/tmp/wave55_sessions/${sid}/w55_probe.sh`), zero writes outside session_dir.
 * 3. Observes live VM telemetry in Cockpit (`/sandbox?session=${sid}`), drops auxiliary payload via `/drop` with traversal filename.
 * 4. Verifies `GET /api/v1/sessions/${sid}/sample` returns defanged `.malware` download.
 * 5. Confirms live `413 Payload Too Large` on oversized uploads (`MALVIM_MAX_SAMPLE_UPLOAD_BYTES=65536`) and `400` on invalid session_id.
 */

const fs = require('fs');
const path = require('path');

let chromium;
for (const modPath of [
  '/home/kripy/.claude/skills/playwright-skill/node_modules/playwright',
  '/home/kripy/.local/share/mise/installs/npm-playwright/latest/node_modules/playwright',
]) {
  if (fs.existsSync(modPath)) {
    ({ chromium } = require(modPath));
    break;
  }
}
if (!chromium) ({ chromium } = require('playwright'));

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8055';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave55_secrets.env';
const SESSIONS_DIR = process.env.MALVIM_SESSIONS_DIR || '/tmp/wave55_sessions';
const ARTIFACTS_DIR =
  process.env.ARTIFACTS_DIR ||
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const assert = (cond, msg) => {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
};

function readSecrets() {
  assert(fs.existsSync(SECRETS_FILE), `Missing secrets file: ${SECRETS_FILE}`);
  const out = {};
  for (const line of fs.readFileSync(SECRETS_FILE, 'utf-8').split(/\r?\n/)) {
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const i = line.indexOf('=');
    out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

async function waitAgentReady(cookie, sid, timeoutMs = 100000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const r = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/events/history`, {
      headers: { Cookie: cookie },
    });
    if (r.ok) {
      const data = await r.json();
      const events = Array.isArray(data) ? data : data.events || [];
      if (events.some((e) => e.action === 'ready' || (e.tags || []).includes('agent:ready'))) {
        return events;
      }
    }
    await sleep(600);
  }
  throw new Error(`agent:ready timeout on ${sid}`);
}

async function main() {
  const secrets = readSecrets();
  const adminKey = secrets.MALVIM_ADMIN_API_KEY;
  assert(adminKey, 'MALVIM_ADMIN_API_KEY missing');

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-gpu'],
  });

  const consoleErrors = [];
  const pageErrors = [];
  const server5xx = [];
  let activeSid = null;

  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 500) server5xx.push(`${r.status()} ${r.url()}`);
    });

    console.log('[1/5] Authenticating via Web Unlock modal...');
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    try {
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 3000 });
    } catch {
      await page.click('#btn-global-auth-status');
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 5000 });
    }
    await page.fill('#input-auth-api-key', adminKey);
    await page.fill('#input-auth-user-id', 'wave55_analyst');
    await page.click('#btn-auth-unlock-submit');
    await page.waitForFunction(
      () => (document.querySelector('#btn-global-auth-status')?.textContent || '').toLowerCase().includes('admin'),
      { timeout: 10000 }
    );
    consoleErrors.length = 0;
    pageErrors.length = 0;
    server5xx.length = 0;

    const accessCookie = (await context.cookies()).find((c) => c.name === 'openware_access_token');
    assert(accessCookie && accessCookie.value, 'HttpOnly cookie openware_access_token required');
    const cookieHeader = `openware_access_token=${accessCookie.value}`;

    console.log('[2/5] Detonating path-prefixed nested/subdir/w55_probe.sh & verifying containment...');
    const probeScript = `#!/bin/sh
cat /root/.aws/credentials >/dev/null 2>&1 || true
curl -s http://198.51.100.88:8080/w55_probe >/dev/null 2>&1 || true
sleep 8
`;
    const form = new FormData();
    form.append('file', new Blob([probeScript], { type: 'text/x-shellscript' }), 'nested/subdir/w55_probe.sh');
    form.append('os_profile', 'linux_alpine');
    form.append('timeout_sec', '120');

    const detRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: form,
    });
    if (!detRes.ok) throw new Error(`Detonate failed: ${detRes.status} ${await detRes.text()}`);
    const detJson = await detRes.json();
    const sid = detJson.session_id;
    activeSid = sid;
    assert(detJson.sample_metadata?.name === 'w55_probe.sh', `Expected sanitized sample name w55_probe.sh, got ${detJson.sample_metadata?.name}`);
    assert(fs.existsSync(path.join(SESSIONS_DIR, sid, 'w55_probe.sh')), 'Contained sample missing inside session_dir');
    assert(!fs.existsSync(path.join(SESSIONS_DIR, 'nested')), 'Path prefix escaped into SESSIONS_DIR');
    assert(!fs.existsSync(path.join(SESSIONS_DIR, sid, 'nested')), 'Nested subdir leaked inside session_dir');

    await waitAgentReady(cookieHeader, sid, 90000);
    await sleep(5000);

    await page.goto(`${BASE_URL}/sandbox?session=${sid}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      () => (document.body.innerText || '').includes('w55_probe.sh'),
      { timeout: 15000 }
    );
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave55_cockpit_nested_detonation.png') });

    console.log('[3/5] Dropping auxiliary payload via /drop & verifying defanged .malware download...');
    const auxDrop = `#!/bin/sh
echo "w55 aux drop" > /tmp/w55_aux_marker.txt
`;
    const dropForm = new FormData();
    dropForm.append('file', new Blob([auxDrop], { type: 'text/x-shellscript' }), 'dir_a/../../w55_aux_drop.sh');
    dropForm.append('auto_execute', 'true');
    const dropRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/drop`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: dropForm,
    });
    assert(dropRes.ok, `Auxiliary drop failed: ${dropRes.status}`);
    await sleep(3000);

    const sampleRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/sample`, {
      headers: { Cookie: cookieHeader },
    });
    assert(sampleRes.ok, `Defanged sample download failed: ${sampleRes.status}`);
    const disp = sampleRes.headers.get('content-disposition') || '';
    assert(disp.endsWith('.malware"') || disp.includes('w55_probe.sh.malware'), `Unexpected Content-Disposition: ${disp}`);
    const sampleText = await sampleRes.text();
    assert(sampleText.includes('w55_probe'), 'Downloaded sample content mismatch');

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave55_cockpit_after_drop.png') });

    console.log('[4/5] Verifying live HTTP 413 oversize upload blocks & HTTP 400 invalid session_id...');
    const oversizeBlob = new Blob([Buffer.alloc(70000, 0x41)], { type: 'application/octet-stream' });
    const bigDetForm = new FormData();
    bigDetForm.append('file', oversizeBlob, 'oversize.bin');
    bigDetForm.append('os_profile', 'linux_alpine');
    const bigDetRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: bigDetForm,
    });
    assert(bigDetRes.status === 413, `Expected HTTP 413 on oversized detonate, got ${bigDetRes.status}`);

    const bigDropForm = new FormData();
    bigDropForm.append('file', oversizeBlob, 'oversize_drop.bin');
    const bigDropRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/drop`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: bigDropForm,
    });
    assert(bigDropRes.status === 413, `Expected HTTP 413 on oversized drop, got ${bigDropRes.status}`);

    const badSidRes = await fetch(`${BASE_URL}/api/v1/sessions/bad$id/report.pdf`, {
      headers: { Cookie: cookieHeader },
    });
    assert(badSidRes.status === 400, `Expected HTTP 400 on invalid session_id, got ${badSidRes.status}`);

    const badArtRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/artifacts/..%5C..%5Cetc%5Cpasswd`, {
      headers: { Cookie: cookieHeader },
    });
    assert(badArtRes.status === 400, `Expected HTTP 400 on backslash traversal artifact, got ${badArtRes.status}`);

    console.log('[5/5] Terminating session & checking browser/server logs...');
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert(termRes.ok, `Terminate failed: ${termRes.status}`);
    activeSid = null;

    assert(consoleErrors.length === 0, `Console errors: ${JSON.stringify(consoleErrors)}`);
    assert(pageErrors.length === 0, `Page errors: ${JSON.stringify(pageErrors)}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${JSON.stringify(server5xx)}`);
    console.log('ALL WAVE 55 LIVE CHECKS PASSED CLEANLY');
  } finally {
    if (activeSid) {
      try {
        const secrets = readSecrets();
        await fetch(`${BASE_URL}/api/v1/sessions/${activeSid}`, {
          method: 'DELETE',
          headers: { 'X-API-Key': secrets.MALVIM_ADMIN_API_KEY },
        });
      } catch {}
    }
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
