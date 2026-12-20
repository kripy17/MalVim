#!/usr/bin/env node
/**
 * Wave 50 Live Verification: Real Cluster Execution, Honest VM Pool & Multi-Session Differential / Retro-Hunt / Purple-Team
 * 1. Verifies GET /cluster/status before runs: accurate image_installed, zero fake 10000+ PIDs, avg_time_to_detonation_ms === null.
 * 2. Uploads & dispatches a real Alpine sample via POST /api/v1/cluster/tasks/upload -> ClusterTaskWorker -> real QEMU VM.
 * 3. Detonates a second real Ubuntu session (linux_ubuntu) via POST /api/v1/sessions/detonate, archives both in ThreatVault.
 * 4. Verifies /tools/cluster, /differential, /tools/retro-hunt, and /tools/purple-team at 1440x900 with 0 console/page/5xx errors.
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

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8050';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave50_secrets.env';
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

async function waitAgentReady(cookie, sid, timeoutMs = 110000) {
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

async function waitClusterTaskCompleted(cookie, taskId, timeoutMs = 45000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const r = await fetch(`${BASE_URL}/api/v1/cluster/tasks/${taskId}`, {
      headers: { Cookie: cookie },
    });
    if (r.ok) {
      const data = await r.json();
      if (data.status === 'completed' && data.session_id) return data;
      if (data.status === 'failed') {
        throw new Error(`Cluster task ${taskId} failed: ${data.error}`);
      }
    }
    await sleep(400);
  }
  throw new Error(`Cluster task ${taskId} completion timeout`);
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
  const createdSessions = [];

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

    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    try {
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 3000 });
    } catch {
      await page.click('#btn-global-auth-status');
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 5000 });
    }
    await page.fill('#input-auth-api-key', adminKey);
    await page.fill('#input-auth-user-id', 'wave50_admin');
    await page.click('#btn-auth-unlock-submit');
    await page.waitForFunction(
      () => (document.querySelector('#btn-global-auth-status')?.textContent || '').toLowerCase().includes('admin'),
      { timeout: 10000 }
    );
    consoleErrors.length = 0;
    pageErrors.length = 0;
    server5xx.length = 0;

    const accessCookie = (await context.cookies()).find((c) => c.name === 'openware_access_token');
    assert(accessCookie && accessCookie.value, 'HttpOnly cookie required');
    const cookieHeader = `openware_access_token=${accessCookie.value}`;

    // [1/4] Verify initial cluster status (zero fake PIDs, accurate image_installed, null avg_time_to_detonation_ms)
    console.log('[1/4] Checking initial GET /api/v1/cluster/status...');
    const initClusterRes = await fetch(`${BASE_URL}/api/v1/cluster/status`, {
      headers: { Cookie: cookieHeader },
    });
    assert(initClusterRes.ok, `GET /cluster/status failed: ${initClusterRes.status}`);
    const initCluster = await initClusterRes.json();
    const poolMap = Object.fromEntries(initCluster.prewarmed_pools.map((p) => [p.profile, p]));
    assert(poolMap.linux_alpine?.image_installed === true, 'linux_alpine image_installed should be true');
    assert(poolMap.linux_ubuntu?.image_installed === true, 'linux_ubuntu image_installed should be true');
    assert(poolMap.linux_mips?.image_installed === true, 'linux_mips image_installed should be true');
    assert(initCluster.pool_telemetry.avg_time_to_detonation_ms === null, 'avg_time_to_detonation_ms should be null when idle');
    for (const p of initCluster.prewarmed_pools) {
      assert(Array.isArray(p.live_pids) && p.live_pids.length === 0, `Unexpected placeholder PIDs in ${p.profile}: ${JSON.stringify(p.live_pids)}`);
    }
    assert('feed_mode' in initCluster.harvester && 'last_error' in initCluster.harvester, 'Harvester status fields missing');

    // [2/4] Upload & dispatch Session A (Alpine) through real ClusterTaskWorker
    console.log('[2/4] Enqueueing real Alpine sample via POST /api/v1/cluster/tasks/upload...');
    const alpScript = `#!/bin/sh
echo "w50_alpha_marker" > /tmp/w50_drop.txt
cat /root/.aws/credentials >/dev/null 2>&1 || true
curl -s http://198.51.100.88/w50_alpha_gate.php >/dev/null 2>&1 || true
sleep 2
`;
    const upForm = new FormData();
    upForm.append('file', new Blob([alpScript], { type: 'text/x-shellscript' }), 'w50_alpine_beacon.sh');
    upForm.append('profile', 'linux_alpine');
    upForm.append('priority', 'high');
    upForm.append('timeout_sec', '90');
    upForm.append('auto_dispatch', 'true');

    const taskRes = await fetch(`${BASE_URL}/api/v1/cluster/tasks/upload`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: upForm,
    });
    assert(taskRes.ok, `Cluster task upload failed: ${taskRes.status}`);
    const taskCreated = await taskRes.json();
    const taskDone = await waitClusterTaskCompleted(cookieHeader, taskCreated.task_id, 30000);
    const alpSid = taskDone.session_id;
    createdSessions.push(alpSid);
    console.log(`Cluster worker spawned Alpine session: ${alpSid}`);

    await waitAgentReady(cookieHeader, alpSid, 90000);
    await sleep(6000);

    // Verify live pool status shows real PID and measured avg_time_to_detonation_ms
    const liveClusterRes = await fetch(`${BASE_URL}/api/v1/cluster/status`, {
      headers: { Cookie: cookieHeader },
    });
    const liveCluster = await liveClusterRes.json();
    const livePoolMap = Object.fromEntries(liveCluster.prewarmed_pools.map((p) => [p.profile, p]));
    assert(liveCluster.active_sessions >= 1, 'Expected >=1 active session while Alpine runs');
    assert(livePoolMap.linux_alpine.live_pids.length >= 1, 'Expected real QEMU PID on linux_alpine slot');
    assert(typeof liveCluster.pool_telemetry.avg_time_to_detonation_ms === 'number' && liveCluster.pool_telemetry.avg_time_to_detonation_ms > 0, 'Expected real avg_time_to_detonation_ms');

    // Open /tools/cluster while live VM is active and capture screenshot
    await page.goto(`${BASE_URL}/tools/cluster`, { waitUntil: 'networkidle' });
    await sleep(1000);
    const clusterBody = await page.locator('body').innerText();
    assert(clusterBody.includes(taskCreated.task_id), 'Cluster dashboard missing task ID');
    assert(clusterBody.includes('w50_alpine_beacon.sh'), 'Cluster dashboard missing task filename');
    assert(clusterBody.includes('COMPLETED'), 'Cluster dashboard missing COMPLETED status');
    assert(clusterBody.includes('Avg Spawn:'), 'Cluster dashboard missing measured Avg Spawn pill');
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave50_cluster_dashboard.png') });

    // Terminate Alpine cleanly so ThreatVault archives it
    await fetch(`${BASE_URL}/api/v1/sessions/${alpSid}`, { method: 'DELETE', headers: { Cookie: cookieHeader } });
    createdSessions.pop();
    await sleep(2000);

    // [3/4] Detonate real Ubuntu session (linux_ubuntu) & archive into ThreatVault
    console.log('[3/4] Launching live Ubuntu session for multi-session differential...');
    const ubScript = `#!/bin/bash
uname -a
id
echo "ubuntu_benign_probe" > /tmp/w50_ub_note.txt
sleep 2
`;
    const ubForm = new FormData();
    ubForm.append('file', new Blob([ubScript], { type: 'text/x-shellscript' }), 'w50_ubuntu_probe.sh');
    ubForm.append('os_profile', 'linux_ubuntu');
    ubForm.append('timeout_sec', '120');

    const ubDetRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: ubForm,
    });
    assert(ubDetRes.ok, `Ubuntu detonate failed: ${ubDetRes.status}`);
    const ubData = await ubDetRes.json();
    const ubSid = ubData.session_id;
    createdSessions.push(ubSid);
    await waitAgentReady(cookieHeader, ubSid, 110000);
    await sleep(6000);

    await fetch(`${BASE_URL}/api/v1/sessions/${ubSid}`, { method: 'DELETE', headers: { Cookie: cookieHeader } });
    createdSessions.pop();
    await sleep(2500);

    // [4/4] Verify /differential, /tools/retro-hunt, and /tools/purple-team with real archived sessions
    console.log('[4/4] Verifying /differential, /tools/retro-hunt, and /tools/purple-team...');

    await page.goto(`${BASE_URL}/differential?session_a=${alpSid}&session_b=${ubSid}`, { waitUntil: 'networkidle' });
    await page.waitForFunction(
      () => (document.body.innerText || '').includes('198.51.100.88') || (document.body.innerText || '').includes('Discrepancy Score Delta'),
      { timeout: 15000 }
    );
    await sleep(700);
    const diffBody = await page.locator('body').innerText();
    assert(diffBody.includes('linux_alpine') && diffBody.includes('linux_ubuntu'), 'Differential missing Alpine/Ubuntu profiles');
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave50_differential_live_sessions.png') });

    await page.goto(`${BASE_URL}/tools/retro-hunt`, { waitUntil: 'networkidle' });
    await page.click('#btn-rule-type-yara');
    const yaraText = `rule Wave50_Alpha_Gate {
    strings:
        $c2 = "198.51.100.88" ascii
    condition:
        $c2
}`;
    await page.fill('#retro-rule-textarea', yaraText);
    const huntBtn = page.locator('button', { hasText: 'Scan Historical Vault' });
    await huntBtn.click();
    await page.waitForFunction(
      (sid) => (document.body.innerText || '').includes(sid) || (document.body.innerText || '').includes('w50_alpine_beacon.sh'),
      alpSid,
      { timeout: 15000 }
    );
    await sleep(500);
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave50_retro_hunt_live_match.png') });

    await page.goto(`${BASE_URL}/tools/purple-team`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#select-purple-target-session', { timeout: 10000 });
    await page.selectOption('#select-purple-target-session', alpSid);
    await sleep(1000);
    const ptCoverage = await page.locator('#metric-purple-coverage').innerText();
    console.log('Purple-Team coverage on real Alpine session:', ptCoverage);
    assert(ptCoverage.includes('%'), `Invalid Purple-Team coverage metric: ${ptCoverage}`);
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave50_purple_team_live.png') });

    assert(consoleErrors.length === 0, `Console errors: ${consoleErrors.join('; ')}`);
    assert(pageErrors.length === 0, `Page errors: ${pageErrors.join('; ')}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${server5xx.join('; ')}`);
    console.log('ALL WAVE 50 LIVE CHECKS PASSED!');
  } finally {
    const secrets2 = readSecrets();
    const tokRes = await fetch(`${BASE_URL}/api/v1/system/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: secrets2.MALVIM_ADMIN_API_KEY, user_id: 'cleanup' }),
    }).catch(() => null);
    const cookie = tokRes?.headers.get('set-cookie')?.split(';')[0] || '';
    for (const sid of createdSessions) {
      await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
        method: 'DELETE',
        headers: cookie ? { Cookie: cookie } : {},
      }).catch(() => null);
    }
    await browser.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
