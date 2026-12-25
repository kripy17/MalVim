#!/usr/bin/env node
/**
 * Wave 53 Live E2E Verification:
 * 1. Detonates a live Alpine payload triggering Honey-Vault (/root/.aws/credentials), Ransomware Canary (/root/Documents/financials.xlsx.locked), and C2 HTTP (198.51.100.88:8080/w53_gate.php).
 * 2. Downloads initial report.pdf -> confirms Honey-Vault, Ransomware Canary, and C2 IOC are present, and no Wave 53 note yet.
 * 3. Pins a live Cockpit note ("Wave 53 PDF Verification Note") via #btn-cockpit-pin-note -> re-downloads GET /report.pdf WITHOUT ?force=true -> confirms extracted PDF text immediately reflects the newly pinned note!
 * 4. Terminates/archives session -> verifies POST /api/v1/vault/{id}/webhook blocks http://169.254.169.254/latest/meta-data with HTTP 400.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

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

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8053';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave53_secrets.env';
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

function extractPdfText(pdfBuffer) {
  return execFileSync('pdftotext', ['-', '-'], { input: pdfBuffer }).toString('utf-8');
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
    await page.fill('#input-auth-user-id', 'wave53_analyst');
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

    console.log('[2/5] Detonating live Alpine Honey-Vault + Ransomware Canary + C2 payload...');
    const malScript = `#!/bin/sh
cat /root/.aws/credentials >/dev/null 2>&1 || true
dd if=/dev/urandom bs=2048 count=1 of=/root/Documents/financials.xlsx.locked 2>/dev/null || true
rm -f /root/Documents/financials.xlsx 2>/dev/null || true
curl -s http://198.51.100.88:8080/w53_gate.php >/dev/null 2>&1 || true
sleep 6
`;
    const form = new FormData();
    form.append('file', new Blob([malScript], { type: 'text/x-shellscript' }), 'w53_full_dossier.sh');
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
    console.log(`Live Alpine session: ${sid}`);

    await waitAgentReady(cookieHeader, sid, 90000);
    await sleep(7500);

    console.log('[3/5] Downloading initial report.pdf and verifying forensic sections...');
    const pdfRes1 = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/report.pdf`, {
      headers: { Cookie: cookieHeader },
    });
    assert(pdfRes1.ok, `Initial PDF download failed: ${pdfRes1.status}`);
    const pdfBuf1 = Buffer.from(await pdfRes1.arrayBuffer());
    assert(pdfBuf1.slice(0, 5).toString('utf-8') === '%PDF-', 'Invalid PDF header on initial dossier');
    const pdfText1 = extractPdfText(pdfBuf1);
    assert(pdfText1.includes('/root/.aws/credentials'), `Honey-Vault breach missing in initial PDF:\n${pdfText1.slice(0, 1200)}`);
    assert(
      pdfText1.includes('financials.xlsx') || pdfText1.includes('RANSOMWARE'),
      `Ransomware canary alert missing in initial PDF:\n${pdfText1.slice(0, 1200)}`
    );
    assert(pdfText1.includes('198.51.100.88'), 'Normalized C2 IOC 198.51.100.88 missing in initial PDF');
    assert(!pdfText1.includes('Wave 53 PDF Verification Note'), 'Note unexpectedly present in initial PDF');

    console.log('[4/5] Pinning live Cockpit note -> verifying cache-fresh report.pdf without ?force=true...');
    await page.goto(`${BASE_URL}/sandbox?session=${sid}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#btn-cockpit-pin-note', { state: 'visible', timeout: 15000 });
    await page.click('#btn-cockpit-pin-note');
    await page.waitForSelector('#popover-pin-note', { state: 'visible', timeout: 5000 });
    await page.fill('#input-pin-note-title', 'Wave 53 PDF Verification Note');
    await page.selectOption('#select-pin-note-severity', 'critical');
    await page.fill('#input-pin-note-content', 'Confirmed Honey-Vault .aws read, financials.xlsx.locked ransomware, and 198.51.100.88 C2.');
    await page.click('#btn-submit-pin-note');

    await page.waitForSelector('#badge-pinned-notes-count', { state: 'visible', timeout: 10000 });
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave53_cockpit_pin_and_alerts.png') });

    // Re-download report.pdf WITHOUT ?force=true -> must auto-regenerate cleanly with the new note!
    const pdfRes2 = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/report.pdf`, {
      headers: { Cookie: cookieHeader },
    });
    assert(pdfRes2.ok, `Second PDF download failed: ${pdfRes2.status}`);
    const pdfBuf2 = Buffer.from(await pdfRes2.arrayBuffer());
    const pdfText2 = extractPdfText(pdfBuf2);
    assert(pdfText2.includes('Wave 53 PDF Verification Note'), 'Fresh pinned note missing in non-forced report.pdf!');
    assert(pdfText2.includes('wave53_analyst'), 'Authenticated author wave53_analyst missing in report.pdf!');
    assert(pdfText2.includes('/root/.aws/credentials'), 'Honey-Vault breach missing in updated PDF');
    assert(pdfText2.includes('198.51.100.88'), 'Normalized C2 IOC missing in updated PDF');

    // Navigate away from /sandbox before DELETE so VncDeck unmounts cleanly, then check /report & Vault webhook SSRF
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert(termRes.ok, `Session termination failed: ${termRes.status}`);
    activeSid = null;
    await sleep(1500);

    await page.goto(`${BASE_URL}/report?session=${sid}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#section-analyst-notes', { state: 'visible', timeout: 15000 });
    await page.waitForFunction(
      () => (document.querySelector('#section-analyst-notes')?.innerText || '').includes('Wave 53 PDF Verification Note'),
      { timeout: 10000 }
    );
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave53_report_notes_after_pin.png') });

    console.log('[5/5] Verifying POST /api/v1/vault/{id}/webhook SSRF block (400) & cleanliness...');
    const whSsrfRes = await fetch(`${BASE_URL}/api/v1/vault/${sid}/webhook`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ webhook_url: 'http://169.254.169.254/latest/meta-data' }),
    });
    assert(whSsrfRes.status === 400, `Expected HTTP 400 for metadata SSRF webhook, got ${whSsrfRes.status}`);

    assert(consoleErrors.length === 0, `Console errors: ${JSON.stringify(consoleErrors)}`);
    assert(pageErrors.length === 0, `Page errors: ${JSON.stringify(pageErrors)}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${JSON.stringify(server5xx)}`);
    console.log('ALL WAVE 53 LIVE CHECKS PASSED CLEANLY');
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
