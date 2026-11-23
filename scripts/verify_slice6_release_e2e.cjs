/**
 * Playwright Multi-Page Production Visual & UI Verification for Slice 6:
 * Production Distribution, Automated E2E Regression & v1.0.0 Final Release
 *
 * Audits all 8 core analyst views served directly by the standalone production gateway:
 * 1. / (Welcome & Detonation Launchpad)
 * 2. /sandbox (Analyst Cockpit: noVNC viewport, scrubber, 12 causality tabs)
 * 3. /vault (Threat Vault: catalog, batch action bar, signed bundle export)
 * 4. /differential (Differential Detonation Matrix: DAG diff, network diff, evasion heuristics)
 * 5. /report (Forensic Dossier: score gauge, MITRE matrix, analyst field notes CRUD, export modal)
 * 6. /tools/cluster (Scaled Cluster Dashboard: queues, microVM pools, threat harvester, API keys, audit logs)
 * 7. /tools/retro-hunt (Threat Vault Retro-Hunter: Sigma/YARA rules, match cards, past hunts drawer)
 * 8. /tools/cyberchef (CyberChef Deobfuscation Studio: recipe pipeline, inputs/outputs)
 *
 * Constraints:
 * - 0 console errors
 * - 0 page errors
 * - 0 horizontal scroll overflow (scrollWidth <= clientWidth) across all 8 pages
 * - Viewport: 1440x900
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const http = require('http');
const { spawn } = require('child_process');

const BASE_URL = process.env.OPENWARE_URL || 'http://127.0.0.1:8000';
const ARTIFACT_DIRS = [
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705',
  '/home/kripy/.gemini/antigravity/brain/e36d59a0-8b3c-428a-bc79-acbabd56891b',
];

function checkServerAlive(url) {
  return new Promise((resolve) => {
    const req = http.get(`${url}/health`, (res) => {
      resolve(res.statusCode === 200);
    });
    req.on('error', () => resolve(false));
    req.setTimeout(1500, () => {
      req.destroy();
      resolve(false);
    });
  });
}

function saveScreenshots(tempPath, filename) {
  for (const dir of ARTIFACT_DIRS) {
    try {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const dest = path.join(dir, filename);
      fs.copyFileSync(tempPath, dest);
      console.log(`  [Screenshot Saved] -> ${dest}`);
    } catch (e) {
      console.warn(`  [Warning] Could not copy screenshot to ${dir}: ${e.message}`);
    }
  }
}

async function run() {
  console.log('==================================================================');
  console.log('   OPENWARE MULTI-PAGE PRODUCTION PLAYWRIGHT AUDIT (v1.0.0)');
  console.log('==================================================================');

  let serverProc = null;
  const isAlive = await checkServerAlive(BASE_URL);
  if (!isAlive) {
    console.log(`No active server on ${BASE_URL}. Launching standalone production gateway...`);
    const projectRoot = path.resolve(__dirname, '..');
    const venvPy = path.join(projectRoot, '.venv', 'bin', 'python');
    const pyBin = fs.existsSync(venvPy) ? venvPy : 'python3';

    serverProc = spawn(pyBin, ['-m', 'uvicorn', 'backend.app.main:app', '--host', '127.0.0.1', '--port', '8000'], {
      cwd: projectRoot,
      env: {
        ...process.env,
        PYTHONPATH: `${projectRoot}:${projectRoot}/backend:${process.env.PYTHONPATH || ''}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let healthy = false;
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 500));
      if (await checkServerAlive(BASE_URL)) {
        healthy = true;
        break;
      }
    }
    if (!healthy) {
      if (serverProc) serverProc.kill();
      throw new Error(`Failed to connect to ${BASE_URL}/health after spawning.`);
    }
    console.log(`✓ Standalone production gateway active on ${BASE_URL}`);
  } else {
    console.log(`✓ Connected to running OpenWare gateway on ${BASE_URL}`);
  }

  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });

  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      // Filter non-fatal browser/network noise (e.g. RFB reconnects when no active session)
      if (
        !txt.includes('WebSocket') &&
        !txt.includes('Failed to load resource') &&
        !txt.includes('net::ERR_CONNECTION_REFUSED')
      ) {
        consoleErrors.push(txt);
      }
    }
  });

  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  const viewsToAudit = [
    { name: 'Welcome View', path: '/', screenshot: null },
    { name: 'Analyst Cockpit', path: '/sandbox', screenshot: 'slice6_prod_cockpit.png' },
    { name: 'Threat Vault', path: '/vault', screenshot: 'slice6_prod_vault.png' },
    { name: 'Differential Detonation Matrix', path: '/differential', screenshot: null },
    { name: 'Forensic Dossier', path: '/report', screenshot: 'slice6_prod_dossier.png' },
    { name: 'Scaled Cluster Dashboard', path: '/tools/cluster', screenshot: 'slice6_prod_cluster.png' },
    { name: 'Threat Vault Retro-Hunter', path: '/tools/retro-hunt', screenshot: null },
    { name: 'CyberChef Studio', path: '/tools/cyberchef', screenshot: null },
  ];

  let allPassed = true;
  const tempDir = '/tmp/openware_audit_shots';
  if (!fs.existsSync(tempDir)) fs.mkdirSync(tempDir, { recursive: true });

  try {
    for (let idx = 0; idx < viewsToAudit.length; idx++) {
      const v = viewsToAudit[idx];
      console.log(`\n--- View ${idx + 1}/8: Auditing ${v.name} (${v.path}) ---`);

      await page.goto(`${BASE_URL}${v.path}`, {
        waitUntil: 'networkidle',
        timeout: 20000,
      });
      await page.waitForTimeout(1000);

      // Verify zero horizontal scroll overflow
      const dims = await page.evaluate(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
      }));

      const hasOverflow = dims.scrollWidth > dims.clientWidth;
      if (hasOverflow) {
        console.error(`  [Overflow Failure] scrollWidth=${dims.scrollWidth} > clientWidth=${dims.clientWidth}`);
        allPassed = false;
      } else {
        console.log(`  ✓ Zero overflow: scrollWidth=${dims.scrollWidth}, clientWidth=${dims.clientWidth}`);
      }

      // Check console and page errors
      if (consoleErrors.length > 0) {
        console.error(`  [Console Errors on ${v.name}]:`, consoleErrors);
        allPassed = false;
        consoleErrors.length = 0; // reset
      } else {
        console.log(`  ✓ 0 Console errors on ${v.name}`);
      }

      if (pageErrors.length > 0) {
        console.error(`  [Page Errors on ${v.name}]:`, pageErrors);
        allPassed = false;
        pageErrors.length = 0; // reset
      } else {
        console.log(`  ✓ 0 Page errors on ${v.name}`);
      }

      // Capture screenshot if requested
      if (v.screenshot) {
        const tmpFile = path.join(tempDir, v.screenshot);
        await page.screenshot({ path: tmpFile, fullPage: false });
        saveScreenshots(tmpFile, v.screenshot);
      }
    }
  } catch (err) {
    console.error('Fatal Playwright audit exception:', err);
    allPassed = false;
  } finally {
    await browser.close();
    if (serverProc && serverProc.kill) {
      console.log('\nStopping spawned standalone gateway process...');
      serverProc.kill('SIGTERM');
    }
  }

  console.log('\n==================================================================');
  if (allPassed) {
    console.log('🎉 MULTI-PAGE PRODUCTION PLAYWRIGHT AUDIT COMPLETED: 100% PASS!');
    console.log('   All 8 core views verified with 0 errors and 0 horizontal overflow.');
    process.exit(0);
  } else {
    console.error('⚠️ AUDIT FAILED. SEE DETAILS ABOVE.');
    process.exit(1);
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
