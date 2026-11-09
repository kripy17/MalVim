const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const OUT_DIR = path.resolve(__dirname, 'anyrun_recreation');

async function run() {
  console.log('1. Starting Vite preview server on port 4173...');
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  let ready = false;
  for (let i = 0; i < 30; i++) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get('http://127.0.0.1:4173/', (res) => {
          if (res.statusCode === 200) resolve();
          else reject(new Error('Status: ' + res.statusCode));
        });
        req.on('error', reject);
      });
      ready = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }

  if (!ready) {
    viteProcess.kill();
    throw new Error('Vite preview server failed to start');
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();

  try {
    console.log('2. Navigating to Cockpit (/sandbox)...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    // =========================================================
    // 1. Verify Persistent Bottom Bar
    // =========================================================
    console.log('3. Verifying persistent Cockpit bottom bar...');
    const bottomBar = await page.evaluate(() => {
      const bar = document.querySelector('.cockpit-bottom-bar');
      if (!bar) return null;
      const text = bar.innerText;
      return {
        hasSys: text.includes('SYS'),
        hasMicroVm: text.includes('MicroVM #34182'),
        hasUnlockedPro: text.includes('LOCAL ENGINE: UNLOCKED PRO'),
        hasVaultDb: text.includes('SQLite: vault.db'),
        hasProvenance: text.includes('Threat Provenance: 100/100 ⓘ'),
      };
    });
    console.log('✓ Bottom bar check:', bottomBar);
    if (!bottomBar || !bottomBar.hasSys || !bottomBar.hasProvenance) {
      throw new Error('Cockpit bottom bar missing required telemetry elements!');
    }

    // =========================================================
    // 2. Test Get Report Modal
    // =========================================================
    console.log('4. Testing [📑 Get report] button...');
    const getReportBtn = page.locator('button:has-text("Get report")');
    await getReportBtn.click();
    await page.waitForTimeout(300);

    const exportModalVisible = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="export-modal-title"]');
      return !!modal && modal.innerText.includes('Export Analysis Report & Artifacts');
    });
    console.log('✓ ExportReportModal visible:', exportModalVisible);
    if (!exportModalVisible) throw new Error('ExportReportModal failed to open!');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_export.png') });

    // Close via Escape
    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 3. Test ATT&CK Matrix Modal
    // =========================================================
    console.log('5. Testing [🎯 ATT&CK] button...');
    const attackBtn = page.locator('button:has-text("ATT&CK")').first();
    await attackBtn.click();
    await page.waitForTimeout(300);

    const mitreMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="mitre-modal-title"]');
      if (!modal) return null;
      const tacticCols = modal.querySelectorAll('.bg-\\[\\#0a1b2d\\]');
      return {
        visible: true,
        tacticCount: tacticCols.length,
        hasPowerShell: modal.innerText.includes('PowerShell'),
      };
    });
    console.log('✓ MitreMatrixModal metrics:', mitreMetrics);
    if (!mitreMetrics?.visible || mitreMetrics.tacticCount < 12) {
      throw new Error(`MitreMatrixModal tactics count ${mitreMetrics?.tacticCount} < 12!`);
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_mitre.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 4. Test IOCs Modal
    // =========================================================
    console.log('6. Testing [🔍 IOCs] button...');
    const iocsBtn = page.locator('button:has-text("IOCs")').first();
    await iocsBtn.click();
    await page.waitForTimeout(300);

    const iocMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="ioc-modal-title"]');
      if (!modal) return null;
      const rows = modal.querySelectorAll('tbody tr');
      return {
        visible: true,
        rowCount: rows.length,
        hasSha: modal.innerText.includes('7a8f942b'),
        hasIp: modal.innerText.includes('103.224.182.251'),
      };
    });
    console.log('✓ IocModal metrics:', iocMetrics);
    if (!iocMetrics?.visible || iocMetrics.rowCount === 0) {
      throw new Error('IocModal failed to open or table is empty!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_iocs.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 5. Test Download Sample Modal
    // =========================================================
    console.log('7. Testing [⬇ Get sample] button...');
    const sampleBtn = page.locator('button:has-text("Get sample")');
    await sampleBtn.click();
    await page.waitForTimeout(300);

    const sampleModalMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="download-sample-modal-title"]');
      if (!modal) return null;
      return {
        visible: true,
        hasInfectedPassword: modal.innerText.includes('infected'),
        hasWarning: modal.innerText.includes('WARNING'),
      };
    });
    console.log('✓ DownloadSampleModal metrics:', sampleModalMetrics);
    if (!sampleModalMetrics?.visible || !sampleModalMetrics.hasInfectedPassword) {
      throw new Error('DownloadSampleModal missing or password "infected" not found!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_download_sample.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 6. Test Restart Modal
    // =========================================================
    console.log('8. Testing [🔄 Restart] button...');
    const restartBtn = page.locator('button:has-text("Restart")');
    await restartBtn.click();
    await page.waitForTimeout(300);

    const restartModalMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="restart-task-modal-title"]');
      if (!modal) return null;
      return {
        visible: true,
        hasWin10: modal.innerText.includes('Windows 10'),
        hasUbuntu: modal.innerText.includes('Ubuntu'),
      };
    });
    console.log('✓ RestartTaskModal metrics:', restartModalMetrics);
    if (!restartModalMetrics?.visible || !restartModalMetrics.hasWin10) {
      throw new Error('RestartTaskModal failed to open!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_restart.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 7. Test License Info Modal (via SYS button in bottom bar)
    // =========================================================
    console.log('9. Testing [SYS] license button in bottom bar...');
    const sysBtn = page.locator('.cockpit-bottom-bar button:has-text("SYS")');
    await sysBtn.click();
    await page.waitForTimeout(300);

    const licenseModalMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="license-info-modal-title"]');
      if (!modal) return null;
      return {
        visible: true,
        hasEnterprise: modal.innerText.includes('Enterprise'),
        hasHealthy: modal.innerText.includes('HEALTHY'),
      };
    });
    console.log('✓ LicenseInfoModal metrics:', licenseModalMetrics);
    if (!licenseModalMetrics?.visible || !licenseModalMetrics.hasEnterprise) {
      throw new Error('LicenseInfoModal failed to open!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_license.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    // =========================================================
    // 8. Test Advanced Process Modal (via Process Details Drawer)
    // =========================================================
    console.log('10. Testing [Advanced details of process ›] in Process Details Drawer...');
    // Click on a tree row to open the Process Details Drawer
    const treeRow = page.locator('.tree-row').first();
    await treeRow.click();
    await page.waitForTimeout(400);

    const drawerOpen = await page.evaluate(() => !!document.getElementById('proc-details-drawer'));
    console.log('✓ Process Details Drawer open:', drawerOpen);
    if (!drawerOpen) throw new Error('Process Details Drawer failed to open on tree-row click!');

    // Click Advanced details of process button
    const advBtn = page.locator('button:has-text("Advanced details of process")');
    await advBtn.click();
    await page.waitForTimeout(300);

    const advProcMetrics = await page.evaluate(() => {
      const modal = document.querySelector('[aria-labelledby="adv-proc-modal-title"]');
      if (!modal) return null;
      const timelineItems = modal.querySelectorAll('.bg-\\[\\#0d2238\\]');
      return {
        visible: true,
        hasPid: modal.innerText.includes('PID:'),
        hasTimeline: modal.innerText.includes('PROCESS EXECUTION TIMELINE'),
        timelineEventCount: timelineItems.length,
      };
    });
    console.log('✓ AdvancedProcessModal metrics:', advProcMetrics);
    if (!advProcMetrics?.visible || !advProcMetrics.hasTimeline) {
      throw new Error('AdvancedProcessModal failed to open with execution timeline!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_modal_adv_process.png') });

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    console.log('======================================================');
    console.log('ALL PHASE 11E MODAL & ACTION TESTS PASSED (100%)!');
    console.log('======================================================');
  } finally {
    await browser.close();
    viteProcess.kill();
  }
}

run().catch((err) => {
  console.error('FATAL 11E MODALS ERROR:', err);
  process.exit(1);
});
