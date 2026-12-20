#!/usr/bin/env node
/**
 * Wave 51 Live E2E Verification:
 * 1. Isolated authenticated uvicorn (MALVIM_AUTH_ENABLED=true, MALVIM_TEST_AUTH_BYPASS=0).
 * 2. Live Alpine QEMU detonation producing C2 telemetry + Honey-Vault access + live Python worker.
 * 3. Honest zero-dump state initially (0 dumps, POST /memory/scan returns 404, POST /memory/dump synthetic=false fails cleanly on inactive / traversal rejected 400/403).
 * 4. Two real in-guest /proc/<pid>/mem dumps (PID A & PID B, or repeated dumps of live Python worker) -> GET /memory/dumps shows >=2 guest_proc_mem .bin dumps.
 * 5. In Cockpit UI: pin a timestamped analyst note via #btn-cockpit-pin-note -> badge increments, author == admin_api_user (or JWT sub), open Forensics -> Memory Vol3 -> Temporal Diff (T1 <-> T2) comparing real .bin dumps -> screenshot captured.
 * 6. Terminate & archive -> open /report?session=... -> pinned note renders in ReportView, Synthesized Rules modal shows YARA Compiled / YAML Validated / Verified FP% + Re-Benchmark button passes 100% -> screenshot captured.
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

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8051';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave51_secrets.env';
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
  let sid = null;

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
    await page.fill('#input-auth-user-id', 'wave51_analyst');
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

    console.log('[2/5] Launching live Alpine detonation...');
    const sampleScript = `#!/bin/sh
cat /root/.aws/credentials >/dev/null 2>&1 || true
curl -s http://198.51.100.88:8080/gate.php >/dev/null 2>&1 || true
python3 - <<'PY' &
import ctypes, mmap, os, time
m = mmap.mmap(-1, 16384, prot=mmap.PROT_READ | mmap.PROT_WRITE)
m.write(b"W51_BASELINE_LOW_ENTROPY" + b"\\x00" * (16384 - 24))
m.seek(0)
addr = ctypes.addressof(ctypes.c_char.from_buffer(m))
open("/tmp/w51_worker.pid", "w").write(f"{os.getpid()}\\n")
open("/tmp/w51_mmap.addr", "w").write(hex(addr) + "\\n")
for _ in range(120):
    if os.path.exists("/tmp/w51_mutate"):
        m.seek(0)
        m.write(os.urandom(16384))
        break
    time.sleep(0.2)
time.sleep(30)
PY
sleep 30
`;
    const form = new FormData();
    form.append('file', new Blob([sampleScript], { type: 'text/x-shellscript' }), 'w51_mem_beacon.sh');
    form.append('os_profile', 'linux_alpine');
    form.append('timeout_sec', '120');

    const detRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: form,
    });
    if (!detRes.ok) {
      throw new Error(`Detonate failed: ${detRes.status} ${await detRes.text()}`);
    }
    const detJson = await detRes.json();
    sid = detJson.session_id;
    console.log(`Live Alpine session: ${sid}`);

    await waitAgentReady(cookieHeader, sid, 90000);
    await sleep(6000);

    // Verify 0 dumps initially and honest 404 on POST /memory/scan
    const initDumpsRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/memory/dumps`, {
      headers: { Cookie: cookieHeader },
    });
    assert(initDumpsRes.ok, 'GET /memory/dumps failed');
    const initDumps = await initDumpsRes.json();
    assert(Array.isArray(initDumps) && initDumps.length === 0, `Expected 0 initial dumps, got ${initDumps.length}`);

    const emptyScanRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/memory/scan`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ synthetic: false }),
    });
    assert(emptyScanRes.status === 404, `Expected honest 404 when no dumps exist, got ${emptyScanRes.status}`);

    // Find live python3 worker PID + mmap address inside guest
    let workerPid = 0;
    let mmapAddr = '';
    for (let i = 0; i < 15; i++) {
      const execRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/control`, {
        method: 'POST',
        headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'exec', command: 'cat /tmp/w51_worker.pid /tmp/w51_mmap.addr 2>/dev/null', timeout_sec: 10 }),
      });
      if (execRes.ok) {
        const execJson = await execRes.json();
        const lines = String(execJson.stdout || '').trim().split(/\s+/);
        if (lines.length >= 2 && /^\d+$/.test(lines[0]) && /^0x[0-9a-fA-F]+$/.test(lines[1])) {
          workerPid = Number(lines[0]);
          mmapAddr = lines[1];
          break;
        }
      }
      await sleep(500);
    }
    assert(workerPid > 0 && mmapAddr, 'Could not resolve live guest worker PID and mmap address');
    console.log(`Live guest worker PID=${workerPid}, mmap=${mmapAddr}; capturing T1 and T2 /proc/<pid>/mem dumps...`);

    const dumpT1Res = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/processes/${workerPid}/dump`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ start_addr: mmapAddr, size_bytes: 16384 }),
    });
    assert(dumpT1Res.ok, `T1 /proc/${workerPid}/mem dump failed: ${dumpT1Res.status}`);
    const dumpT1Json = await dumpT1Res.json();
    assert(dumpT1Json.source === 'guest_proc_mem', `Expected guest_proc_mem T1 source, got ${dumpT1Json.source}`);

    // Trigger in-memory high-entropy unpacking inside the guest worker before T2 snapshot
    await fetch(`${BASE_URL}/api/v1/sessions/${sid}/control`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'exec', command: 'touch /tmp/w51_mutate', timeout_sec: 10 }),
    });
    await sleep(1000);

    const dumpT2Res = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/processes/${workerPid}/dump`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ start_addr: mmapAddr, size_bytes: 16384 }),
    });
    assert(dumpT2Res.ok, `T2 /proc/${workerPid}/mem dump failed: ${dumpT2Res.status}`);
    const dumpT2Json = await dumpT2Res.json();
    assert(dumpT2Json.source === 'guest_proc_mem', `Expected guest_proc_mem T2 source, got ${dumpT2Json.source}`);

    // Verify GET /memory/dumps returns both real .bin dumps & path traversal returns 400/403
    const listRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/memory/dumps`, {
      headers: { Cookie: cookieHeader },
    });
    const listJson = await listRes.json();
    assert(listJson.length >= 2, `Expected >=2 captured .bin dumps, got ${listJson.length}`);

    const travRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/memory/diff`, {
      method: 'POST',
      headers: { Cookie: cookieHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ dump_t1: '../../../etc/passwd', dump_t2: listJson[0].relative_path }),
    });
    assert(travRes.status === 400 || travRes.status === 403, `Expected 400/403 on path traversal, got ${travRes.status}`);

    console.log('[3/5] Opening Cockpit -> Pin Note + Memory Vol3 Temporal Diff UI...');
    await page.goto(`${BASE_URL}/sandbox?session=${sid}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#btn-cockpit-pin-note', { state: 'visible', timeout: 15000 });
    await page.click('#btn-cockpit-pin-note');
    await page.waitForSelector('#popover-pin-note', { state: 'visible', timeout: 5000 });
    await page.fill('#input-pin-note-title', 'W51 Live C2 + Mem Observation');
    await page.selectOption('#select-pin-note-severity', 'critical');
    await page.fill('#input-pin-note-content', 'Pinned live in Cockpit while Alpine worker spawned and streamed /proc/<pid>/mem.');
    await page.click('#btn-submit-pin-note');

    await page.waitForSelector('#badge-pinned-notes-count', { state: 'visible', timeout: 10000 });
    const pinBadge = (await page.locator('#badge-pinned-notes-count').innerText()).trim();
    assert(pinBadge === '1', `Expected pinned note badge == 1, got "${pinBadge}"`);

    // Open Forensics -> Memory Vol3 -> Temporal Diff (T1 <-> T2)
    await page.click('#btn-causality-forensics-menu');
    await page.waitForSelector('#tab-causality-memory', { state: 'visible', timeout: 5000 });
    await page.click('#tab-causality-memory');
    await page.waitForSelector('button:has-text("Temporal Diff")', { state: 'visible', timeout: 5000 });
    await page.click('button:has-text("Temporal Diff")');
    await page.waitForSelector('#select-memory-diff-t1', { state: 'visible', timeout: 5000 });

    const t1Opts = await page.locator('#select-memory-diff-t1 option').allInnerTexts();
    assert(t1Opts.some((o) => o.startsWith('dumps/pid_')), `Expected dumps/pid_*.bin in T1 dropdown, got ${JSON.stringify(t1Opts)}`);
    await page.click('button:has-text("Compare Memory Snapshots")');
    await page.waitForFunction(
      () => document.body.innerText.includes('FORENSIC VERDICT IMPACT:'),
      { timeout: 15000 }
    );
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave51_cockpit_pin_note_and_memdiff.png') });

    console.log('[4/5] Terminating session cleanly & verifying /report Vault notes + Rule Benchmark...');
    // Unmount Cockpit VNC viewer cleanly before external DELETE so RFB does not race a reconnect on closed session
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert(termRes.ok, `Session terminate failed: ${termRes.status}`);
    sid = null;
    await sleep(1500);

    // Verify note persisted cleanly into ThreatVault with wave51_analyst attribution
    const notesCheck = await fetch(`${BASE_URL}/api/v1/sessions/${detJson.session_id}/notes`, {
      headers: { Cookie: cookieHeader },
    });
    assert(notesCheck.ok, 'GET /notes after terminate failed');
    const notesJson = await notesCheck.json();
    assert(notesJson.count === 1, `Expected 1 archived note, got ${notesJson.count}`);
    assert(notesJson.notes[0].author === 'wave51_analyst', `Expected author wave51_analyst, got ${notesJson.notes[0].author}`);

    await page.goto(`${BASE_URL}/report?session=${detJson.session_id}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#section-analyst-notes', { state: 'visible', timeout: 15000 });
    await page.waitForFunction(
      () => (document.querySelector('#section-analyst-notes')?.innerText || '').includes('W51 Live C2 + Mem Observation'),
      { timeout: 10000 }
    );
    const reportNotesText = await page.locator('#section-analyst-notes').innerText();
    assert(reportNotesText.includes('W51 Live C2 + Mem Observation'), 'Pinned note missing on ReportView');
    assert(reportNotesText.includes('wave51_analyst'), 'Authenticated author missing on ReportView note');

    // Open Synthesized Rules modal -> switch to YARA -> run live Re-Benchmark
    await page.click('button:has-text("Synthesized Rules")');
    await page.waitForSelector('#btn-rerun-rule-benchmark', { state: 'visible', timeout: 10000 });
    await page.click('button:has-text("YARA Rules")');
    await page.waitForFunction(
      () => document.body.innerText.includes('YARA Compiled') && document.body.innerText.includes('Verified FP:'),
      { timeout: 10000 }
    );
    await page.click('#btn-rerun-rule-benchmark');
    await sleep(800);
    const passText = await page.locator('#badge-rule-pass-rate').innerText();
    assert(passText.includes('100'), `Expected 100% pass rate, got ${passText}`);

    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave51_report_notes_and_benchmark.png') });

    console.log('[5/5] Checking console/page/5xx cleanliness...');
    assert(consoleErrors.length === 0, `Console errors: ${JSON.stringify(consoleErrors)}`);
    assert(pageErrors.length === 0, `Page errors: ${JSON.stringify(pageErrors)}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${JSON.stringify(server5xx)}`);
    console.log('ALL WAVE 51 LIVE CHECKS PASSED CLEANLY');
  } finally {
    if (sid) {
      try {
        const secrets = readSecrets();
        await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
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
