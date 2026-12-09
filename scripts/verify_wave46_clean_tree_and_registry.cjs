#!/usr/bin/env node
/**
 * Wave 46 Live Verification:
 * 1. Controlled Egress Fail-Closed Check: rejects network_mode="controlled_egress" (403)
 *    for both admin and analyst under default server config (MALVIM_ALLOW_CONTROLLED_EGRESS=0).
 * 2. Live Ubuntu Clean Interactive (tracerless):
 *    - Verifies active_sessions SQLite table holds live lease while QEMU runs,
 *      and removes it cleanly after /terminate.
 *    - Verifies ProcessTreeDag renders CLEAN 0/100, Malware Tree Only = 0,
 *      and ZERO "SAMPLE ROOT" or "SUSPICIOUS 60" badges on cloud-init/python3.12!
 *    - Captures wave46_ubuntu_clean_tree_fixed.png.
 * 3. Active-Sessions Reconciliation:
 *    - Inserts synthetic stale lease row into active_sessions, verifies analyst gets 403
 *      on POST /api/v1/system/reconcile and admin gets 200 cleaning stale row cleanly.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { chromium } = require('playwright');

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8046';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave46_secrets.env';
const VAULT_DB_PATH = process.env.MALVIM_VAULT_DB_PATH || '/tmp/wave46_vault.db';
const ARTIFACTS_DIR =
  process.env.ARTIFACTS_DIR ||
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function readSecrets() {
  assert(fs.existsSync(SECRETS_FILE), `Secrets file missing: ${SECRETS_FILE}`);
  const out = {};
  for (const line of fs.readFileSync(SECRETS_FILE, 'utf-8').split(/\r?\n/)) {
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const idx = line.indexOf('=');
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

async function apiFetch(cookieHeader, urlPath, opts = {}) {
  const headers = { ...(opts.headers || {}), Cookie: cookieHeader };
  return fetch(`${BASE_URL}${urlPath}`, { ...opts, headers });
}

function queryActiveSessions() {
  const py = `
import json, sqlite3
conn = sqlite3.connect(${JSON.stringify(VAULT_DB_PATH)})
conn.row_factory = sqlite3.Row
rows = [dict(r) for r in conn.execute("SELECT * FROM active_sessions").fetchall()]
print(json.dumps(rows))
`;
  const out = execFileSync('.venv/bin/python', ['-c', py], { encoding: 'utf-8' });
  return JSON.parse(out.trim() || '[]');
}

function insertStaleLease(sid) {
  const py = `
import sqlite3, time
conn = sqlite3.connect(${JSON.stringify(VAULT_DB_PATH)})
conn.execute(
    "INSERT OR REPLACE INTO active_sessions (session_id, qemu_pid, os_profile, network_mode, vnc_display, ws_port, qmp_socket_path, session_dir, started_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    (${JSON.stringify(sid)}, 999999, "linux_ubuntu", "airgapped", 29, 6099, "", "", time.time(), "interacting")
)
conn.commit()
`;
  execFileSync('.venv/bin/python', ['-c', py], { encoding: 'utf-8' });
}

async function waitForAgentReady(cookieHeader, sid, timeoutMs = 75000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await apiFetch(cookieHeader, `/api/v1/sessions/${sid}/events/history`);
    if (r.ok) {
      const data = await r.json();
      const events = Array.isArray(data) ? data : data.events || [];
      const ready = events.find(
        (e) => e.action === 'ready' || (Array.isArray(e.tags) && e.tags.includes('agent:ready'))
      );
      if (ready) return { ready, events };
    }
    await sleep(600);
  }
  throw new Error(`Timed out waiting for agent:ready on ${sid}`);
}

async function main() {
  const secrets = readSecrets();
  const adminKey = secrets.MALVIM_ADMIN_API_KEY;
  const analystKey = secrets.MALVIM_ANALYST_API_KEY;
  assert(adminKey && analystKey, 'Expected both ADMIN and ANALYST API keys in secrets file');

  console.log('[1/5] Checking controlled_egress fails closed (403) for admin & analyst...');
  for (const [label, key] of [
    ['admin', adminKey],
    ['analyst', analystKey],
  ]) {
    const res = await fetch(`${BASE_URL}/api/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': key },
      body: JSON.stringify({ os_profile: 'linux_alpine', network_mode: 'controlled_egress' }),
    });
    assert(res.status === 403, `Expected 403 for ${label} controlled_egress when disabled, got ${res.status}`);
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-gpu'],
  });

  const consoleErrors = [];
  const pageErrors = [];
  const server5xx = [];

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

    console.log('[2/5] Signing in as admin via AuthUnlockModal...');
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    const modalVisible = await page.locator('#modal-auth-unlock').isVisible();
    if (!modalVisible) await page.click('#btn-global-auth-status');
    await page.fill('#input-auth-api-key', adminKey);
    await page.fill('#input-auth-user-id', 'wave46_admin');
    await page.click('#btn-auth-unlock-submit');
    await page.waitForFunction(
      () => (document.querySelector('#btn-global-auth-status')?.textContent || '').toLowerCase().includes('admin'),
      { timeout: 10000 }
    );
    consoleErrors.length = 0;
    pageErrors.length = 0;
    server5xx.length = 0;

    const accessCookie = (await context.cookies()).find((c) => c.name === 'openware_access_token');
    assert(accessCookie && accessCookie.value, 'HttpOnly cookie must be set');
    const cookieHeader = `openware_access_token=${accessCookie.value}`;

    console.log('[3/5] Booting live Ubuntu clean_interactive_vm (tracerless) & checking active_sessions lease...');
    const createRes = await apiFetch(cookieHeader, '/api/v1/sessions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        os_profile: 'linux_ubuntu',
        trace_mode: 'tracerless',
        network_mode: 'airgapped',
        ram_mb: 1024,
        smp_cores: 2,
        timeout_sec: 120,
      }),
    });
    if (createRes.status !== 201) {
      throw new Error(`Ubuntu create failed: ${createRes.status} ${await createRes.text()}`);
    }
    const created = await createRes.json();
    const sid = created.session_id;
    assert(created.network_mode === 'airgapped', `Expected network_mode=airgapped, got ${created.network_mode}`);

    // Verify active_sessions table has live lease while QEMU runs
    const liveLeases = queryActiveSessions();
    const matchLease = liveLeases.find((r) => r.session_id === sid);
    assert(matchLease && matchLease.qemu_pid > 1, `Expected live active_sessions lease for ${sid}, got ${JSON.stringify(liveLeases)}`);
    console.log('   active_sessions live lease verified:', JSON.stringify(matchLease));

    const { ready } = await waitForAgentReady(cookieHeader, sid, 75000);
    console.log('   Ubuntu ready sensors:', JSON.stringify(ready?.target?.details?.sensors || {}));

    await page.goto(`${BASE_URL}/sandbox?session=${sid}`, { waitUntil: 'networkidle' });
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('Ubuntu') &&
        document.querySelector('#btn-tree-malware-only') !== null,
      { timeout: 15000 }
    );
    await sleep(1800);

    const treeInspection = await page.evaluate(() => {
      const txt = document.body.innerText || '';
      const malwareBtnText = document.querySelector('#btn-tree-malware-only')?.textContent?.trim() || '';
      const allBtnText = document.querySelector('#btn-tree-all-procs')?.textContent?.trim() || '';
      const daemonsBtnText = document.querySelector('#btn-toggle-system-daemons')?.textContent?.trim() || '';
      return {
        hasSampleRootBadge: txt.includes('SAMPLE ROOT'),
        hasSuspicious60Badge: txt.includes('SUSPICIOUS 60'),
        hasClean0Verdict: txt.includes('CLEAN') && txt.includes('0/100'),
        malwareBtnText,
        allBtnText,
        daemonsBtnText,
      };
    });
    console.log('   Ubuntu Cockpit tree inspection:', JSON.stringify(treeInspection));
    assert(!treeInspection.hasSampleRootBadge, 'clean_interactive_vm must NEVER render SAMPLE ROOT badge');
    assert(!treeInspection.hasSuspicious60Badge, 'clean_interactive_vm must NEVER render SUSPICIOUS 60 badge');
    assert(treeInspection.hasClean0Verdict, 'Header must show CLEAN 0/100 verdict');
    assert(
      treeInspection.malwareBtnText.includes('0'),
      `Expected Malware Tree Only 0, got "${treeInspection.malwareBtnText}"`
    );

    await page.screenshot({
      path: path.join(ARTIFACTS_DIR, 'wave46_ubuntu_clean_tree_fixed.png'),
      fullPage: false,
    });

    // Leave Cockpit cleanly before terminating VM, then confirm lease removal
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await apiFetch(cookieHeader, `/api/v1/sessions/${sid}/terminate`, { method: 'POST' });
    assert(termRes.ok, `Terminate failed: ${termRes.status}`);

    const postLeases = queryActiveSessions();
    assert(!postLeases.some((r) => r.session_id === sid), `Lease for ${sid} must be removed on terminate`);
    console.log('   active_sessions lease cleanly removed after terminate.');

    console.log('[4/5] Verifying POST /api/v1/system/reconcile RBAC & stale lease cleanup...');
    insertStaleLease('sess_stale_w46');
    const recAnalyst = await fetch(`${BASE_URL}/api/v1/system/reconcile`, {
      method: 'POST',
      headers: { 'X-API-Key': analystKey },
    });
    assert(recAnalyst.status === 403, `Expected 403 for analyst on /reconcile, got ${recAnalyst.status}`);

    const recAdmin = await apiFetch(cookieHeader, '/api/v1/system/reconcile', { method: 'POST' });
    assert(recAdmin.status === 200, `Expected 200 for admin on /reconcile, got ${recAdmin.status}`);
    const recJson = await recAdmin.json();
    console.log('   Reconcile summary:', JSON.stringify(recJson));
    assert(recJson.cleaned_rows.includes('sess_stale_w46'), 'Stale test lease must be cleaned by /reconcile');
    assert(queryActiveSessions().length === 0, 'active_sessions table must be clean after reconcile');

    console.log('[5/5] Checking zero console/page/5xx errors...');
    assert(consoleErrors.length === 0, `Console errors: ${consoleErrors.join(' | ')}`);
    assert(pageErrors.length === 0, `Page errors: ${pageErrors.join(' | ')}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${server5xx.join(' | ')}`);

    console.log('ALL WAVE 46 LIVE CHECKS PASSED!');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
