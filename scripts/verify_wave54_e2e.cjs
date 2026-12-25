#!/usr/bin/env node
/**
 * Wave 54 Live E2E Verification:
 * 1. Detonates live Alpine sample hitting Honey-Vault + HTTP C2.
 * 2. Pins live Cockpit note ("Wave 54 Portable Bundle Note"), terminates/archives session.
 * 3. Downloads signed .openware bundle via VaultView UI (downloadAuthenticatedUrl).
 * 4. Deletes session from Vault & disk, re-imports via VaultView #input-import-bundle.
 * 5. Verifies AuditLogger recorded import_case_bundle, and /report?session=... + report.pdf preserve the pinned note, Honey-Vault, and IOCs.
 * 6. Uploads a malicious symlink .openware via VaultView #input-import-bundle -> verifies HTTP 400 + error toast, zero 5xx, zero pageErrors.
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

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8054';
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '/tmp/wave54_secrets.env';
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
  let allowExpected400Log = false;
  let activeSid = null;
  const tempFiles = [];

  try {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: true,
    });
    const page = await context.newPage();
    page.on('console', (m) => {
      if (m.type() === 'error') {
        const txt = m.text();
        if (allowExpected400Log && txt.includes('400')) return;
        consoleErrors.push(txt);
      }
    });
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('response', (r) => {
      if (r.status() >= 500) server5xx.push(`${r.status()} ${r.url()}`);
    });

    console.log('[1/6] Authenticating via Web Unlock modal...');
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle' });
    try {
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 3000 });
    } catch {
      await page.click('#btn-global-auth-status');
      await page.waitForSelector('#input-auth-api-key', { state: 'visible', timeout: 5000 });
    }
    await page.fill('#input-auth-api-key', adminKey);
    await page.fill('#input-auth-user-id', 'wave54_analyst');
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

    console.log('[2/6] Detonating live Alpine payload & pinning live Cockpit note...');
    const malScript = `#!/bin/sh
cat /root/.aws/credentials >/dev/null 2>&1 || true
curl -s http://198.51.100.88:8080/w54_gate.php >/dev/null 2>&1 || true
sleep 6
`;
    const form = new FormData();
    form.append('file', new Blob([malScript], { type: 'text/x-shellscript' }), 'w54_portable.sh');
    form.append('os_profile', 'linux_alpine');
    form.append('timeout_sec', '120');

    const detRes = await fetch(`${BASE_URL}/api/v1/sessions/detonate`, {
      method: 'POST',
      headers: { Cookie: cookieHeader },
      body: form,
    });
    if (!detRes.ok) throw new Error(`Detonate failed: ${detRes.status} ${await detRes.text()}`);
    const sid = (await detRes.json()).session_id;
    activeSid = sid;
    console.log(`Live Alpine session: ${sid}`);

    await waitAgentReady(cookieHeader, sid, 90000);
    await sleep(7000);

    await page.goto(`${BASE_URL}/sandbox?session=${sid}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#btn-cockpit-pin-note', { state: 'visible', timeout: 15000 });
    await page.click('#btn-cockpit-pin-note');
    await page.waitForSelector('#popover-pin-note', { state: 'visible', timeout: 5000 });
    await page.fill('#input-pin-note-title', 'Wave 54 Portable Bundle Note');
    await page.selectOption('#select-pin-note-severity', 'high');
    await page.fill('#input-pin-note-content', 'Portable roundtrip note archived via .openware export and re-import.');
    await page.click('#btn-submit-pin-note');
    await page.waitForSelector('#badge-pinned-notes-count', { state: 'visible', timeout: 10000 });

    // Terminate & archive cleanly
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert(termRes.ok, `Terminate failed: ${termRes.status}`);
    activeSid = null;
    await sleep(1500);

    console.log('[3/6] Downloading signed .openware bundle via VaultView UI...');
    await page.goto(`${BASE_URL}/vault`, { waitUntil: 'networkidle' });
    await page.waitForSelector(`#btn-export-bundle-${sid}`, { state: 'visible', timeout: 15000 });

    const bundleDownloadPath = `/tmp/wave54_downloaded_${sid}.openware`;
    tempFiles.push(bundleDownloadPath);
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 20000 }),
      page.click(`#btn-export-bundle-${sid}`),
    ]);
    await download.saveAs(bundleDownloadPath);
    const downloadedSize = fs.statSync(bundleDownloadPath).size;
    assert(downloadedSize > 500, `Downloaded bundle too small: ${downloadedSize}`);
    console.log(`Downloaded ${bundleDownloadPath} (${downloadedSize} bytes)`);

    console.log('[4/6] Deleting session from Vault & disk, then re-importing via VaultView UI...');
    const delVaultRes = await fetch(`${BASE_URL}/api/v1/vault/${sid}`, {
      method: 'DELETE',
      headers: { Cookie: cookieHeader },
    });
    assert(delVaultRes.ok, `Vault delete failed: ${delVaultRes.status}`);
    await page.reload({ waitUntil: 'networkidle' });
    const existsBeforeImport = await page.locator(`#btn-export-bundle-${sid}`).count();
    assert(existsBeforeImport === 0, 'Deleted session still visible in Vault before import');

    const [importApiResp] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/vault/import/bundle') && r.request().method() === 'POST',
        { timeout: 20000 }
      ),
      page.setInputFiles('#input-import-bundle', bundleDownloadPath),
    ]);
    assert(importApiResp.status() === 200, `UI bundle import failed: ${importApiResp.status()}`);
    const importPayload = await importApiResp.json();
    assert(importPayload.vault_indexed === true, `Expected vault_indexed=true, got ${JSON.stringify(importPayload)}`);
    await page.waitForSelector(`#btn-export-bundle-${sid}`, { state: 'visible', timeout: 15000 });
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave54_vault_reimported.png') });

    console.log('[5/6] Verifying AuditLogger attribution & ReportView/PDF note preservation...');
    const auditRes = await fetch(`${BASE_URL}/api/v1/system/audit_logs?limit=30`, {
      headers: { Cookie: cookieHeader },
    });
    assert(auditRes.ok, `Audit query failed: ${auditRes.status}`);
    const auditJson = await auditRes.json();
    const auditEntries = auditJson.audit_logs || [];
    assert(
      Array.isArray(auditEntries) &&
        auditEntries.some(
          (row) => row.action === 'import_case_bundle' && row.user_id === 'wave54_analyst'
        ),
      `AuditLogger missing import_case_bundle with wave54_analyst: ${JSON.stringify(auditEntries.slice(0, 5))}`
    );

    await page.goto(`${BASE_URL}/report?session=${sid}`, { waitUntil: 'networkidle' });
    await page.waitForSelector('#section-analyst-notes', { state: 'visible', timeout: 15000 });
    await page.waitForFunction(
      () => (document.querySelector('#section-analyst-notes')?.innerText || '').includes('Wave 54 Portable Bundle Note'),
      { timeout: 10000 }
    );
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave54_report_imported_notes.png') });

    const pdfRes = await fetch(`${BASE_URL}/api/v1/sessions/${sid}/report.pdf`, {
      headers: { Cookie: cookieHeader },
    });
    assert(pdfRes.ok, `Report PDF failed: ${pdfRes.status}`);
    const pdfText = extractPdfText(Buffer.from(await pdfRes.arrayBuffer()));
    assert(pdfText.includes('Wave 54 Portable Bundle Note'), 'Imported note missing from report.pdf');
    assert(pdfText.includes('/root/.aws/credentials'), 'Honey-Vault breach missing from imported report.pdf');
    assert(pdfText.includes('198.51.100.88'), 'C2 IOC missing from imported report.pdf');

    console.log('[6/6] Verifying malicious symlink .openware upload returns HTTP 400 + UI error toast...');
    const maliciousBundlePath = `/tmp/wave54_evil_symlink_${sid}.openware`;
    tempFiles.push(maliciousBundlePath);
    execFileSync(
      '/home/kripy/Projects/MalVim/.venv/bin/python',
      [
        '-c',
        `import io, json, tarfile
buf = io.BytesIO(b'{"session_id":"sess_evil"}')
with tarfile.open(${JSON.stringify(maliciousBundlePath)}, "w:gz") as t:
    m = tarfile.TarInfo("manifest.json"); m.size = len(buf.getvalue()); t.addfile(m, io.BytesIO(buf.getvalue()))
    s = tarfile.TarInfo("artifacts/evil_sym"); s.type = tarfile.SYMTYPE; s.linkname = "/etc/passwd"; t.addfile(s)
`,
      ],
      { stdio: 'pipe' }
    );

    await page.goto(`${BASE_URL}/vault`, { waitUntil: 'networkidle' });
    allowExpected400Log = true;
    const [badImportResp] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes('/api/v1/vault/import/bundle') && r.request().method() === 'POST',
        { timeout: 15000 }
      ),
      page.setInputFiles('#input-import-bundle', maliciousBundlePath),
    ]);
    assert(badImportResp.status() === 400, `Expected HTTP 400 on symlink bundle, got ${badImportResp.status()}`);
    await page.waitForFunction(
      () => document.body.innerText.includes('Import failed'),
      { timeout: 10000 }
    );
    allowExpected400Log = false;
    await page.screenshot({ path: path.join(ARTIFACTS_DIR, 'wave54_vault_symlink_blocked.png') });

    assert(consoleErrors.length === 0, `Console errors: ${JSON.stringify(consoleErrors)}`);
    assert(pageErrors.length === 0, `Page errors: ${JSON.stringify(pageErrors)}`);
    assert(server5xx.length === 0, `Server 5xx errors: ${JSON.stringify(server5xx)}`);
    console.log('ALL WAVE 54 LIVE CHECKS PASSED CLEANLY');
  } finally {
    for (const tf of tempFiles) {
      try { fs.unlinkSync(tf); } catch {}
    }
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
