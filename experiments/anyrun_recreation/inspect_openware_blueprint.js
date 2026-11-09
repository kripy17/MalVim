const { chromium } = require('playwright');
const path = require('path');

(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });
  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();

  let errorCount = 0;
  page.on('console', msg => {
    if (msg.type() === 'error') {
      console.error('[BROWSER ERROR]', msg.text());
      errorCount++;
    } else {
      console.log('[BROWSER LOG]', msg.text());
    }
  });

  page.on('pageerror', err => {
    console.error('[PAGE EXCEPTION]', err.message);
    errorCount++;
  });

  const fileUrl = 'file:///home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html';
  console.log(`[OpenWare Playwright] Navigating to ${fileUrl}...`);
  await page.goto(fileUrl, { waitUntil: 'networkidle' });

  // 1. Welcome Screen (Rebranded OPENWARE v0.1-pro)
  console.log('[OpenWare Playwright] 1. Capturing Welcome Screen (pw_openware_welcome.png)...');
  await page.evaluate(() => showPage('welcome'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_welcome.png' });

  // 2. Local Threat Vault Screen (SQLite vault.db)
  console.log('[OpenWare Playwright] 2. Capturing Local Threat Vault (pw_openware_vault.png)...');
  await page.evaluate(() => showPage('submissions'));
  await page.waitForTimeout(200);
  const vaultTitle = await page.evaluate(() => document.querySelector('.sub-header-title')?.textContent);
  console.log(`[OpenWare Check] Vault Header Title: "${vaultTitle?.trim()}"`);
  if (!vaultTitle || !vaultTitle.includes('THREAT VAULT')) {
    console.error('[OpenWare FAIL] Threat Vault header missing!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_vault.png' });

  // 3. Cockpit Main Screen with Emergency Panic Kill (<10ms SIGKILL)
  console.log('[OpenWare Playwright] 3. Capturing Cockpit with Panic Kill button (pw_openware_cockpit.png)...');
  await page.evaluate(() => {
    showPage('cockpit');
    applyTimelineSlicing(120);
  });
  await page.waitForTimeout(200);
  const hasPanicKill = await page.evaluate(() => {
    const btns = Array.from(document.querySelectorAll('.vm-guest-btn'));
    return btns.some(b => b.textContent.includes('Panic Kill'));
  });
  console.log(`[OpenWare Check] Emergency Panic Kill button present: ${hasPanicKill}`);
  if (!hasPanicKill) {
    console.error('[OpenWare FAIL] Emergency Panic Kill button missing!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_cockpit.png' });

  // 4. Process Drawer -> Script Peel View
  console.log('[OpenWare Playwright] 4. Capturing Process Drawer Script Peel View (pw_openware_script_peel.png)...');
  await page.evaluate(() => {
    const firstRow = document.querySelector('.tree-row');
    if (firstRow) firstRow.click();
    switchProcDrawerTab('script');
  });
  await page.waitForTimeout(200);
  const scriptViewVisible = await page.evaluate(() => {
    const v = document.getElementById('pdrview-script');
    return v && v.style.display !== 'none';
  });
  console.log(`[OpenWare Check] Script Peel View visible: ${scriptViewVisible}`);
  if (!scriptViewVisible) {
    console.error('[OpenWare FAIL] Script Peel View not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_script_peel.png' });

  // 5. Process Drawer -> RWX Memory Map
  console.log('[OpenWare Playwright] 5. Capturing Process Drawer RWX Memory Map (pw_openware_rwx.png)...');
  await page.evaluate(() => switchProcDrawerTab('rwx'));
  await page.waitForTimeout(200);
  const rwxViewVisible = await page.evaluate(() => {
    const v = document.getElementById('pdrview-rwx');
    return v && v.style.display !== 'none';
  });
  console.log(`[OpenWare Check] RWX Memory Map View visible: ${rwxViewVisible}`);
  if (!rwxViewVisible) {
    console.error('[OpenWare FAIL] RWX Memory Map not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_rwx.png' });
  await page.evaluate(() => closeProcessDrawer());

  // 6. Mathematical Score Provenance Popover
  console.log('[OpenWare Playwright] 6. Capturing Mathematical Score Provenance (pw_openware_provenance.png)...');
  await page.evaluate(() => openScoreProvenanceModal());
  await page.waitForTimeout(200);
  const provenanceVisible = await page.evaluate(() => {
    const m = document.getElementById('score-provenance-modal');
    return m && m.style.display === 'flex';
  });
  console.log(`[OpenWare Check] Score Provenance Modal visible: ${provenanceVisible}`);
  if (!provenanceVisible) {
    console.error('[OpenWare FAIL] Score Provenance Modal not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_provenance.png' });
  await page.evaluate(() => closeScoreProvenanceModal());

  // 7. Full-Screen CyberChef Studio View
  console.log('[OpenWare Playwright] 7. Capturing CyberChef Studio (pw_openware_cyberchef.png)...');
  await page.evaluate(() => showPage('cyberchef'));
  await page.waitForTimeout(200);
  const cyberChefVisible = await page.evaluate(() => {
    const p = document.getElementById('page-cyberchef');
    return p && p.style.display === 'flex';
  });
  console.log(`[OpenWare Check] CyberChef Studio visible: ${cyberChefVisible}`);
  if (!cyberChefVisible) {
    console.error('[OpenWare FAIL] CyberChef Studio page not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_cyberchef.png' });

  // 8. Emergency Panic Kill Dispatch Simulation
  console.log('[OpenWare Playwright] 8. Capturing Emergency Panic Kill in Action (pw_openware_panic_kill.png)...');
  await page.evaluate(() => {
    showPage('cockpit');
    triggerEmergencyPanicKill();
  });
  await page.waitForTimeout(300);
  const haltedText = await page.evaluate(() => document.querySelector('.vm-live-indicator')?.textContent);
  console.log(`[OpenWare Check] VM status after Panic Kill: "${haltedText}"`);
  if (!haltedText || !haltedText.includes('HALTED')) {
    console.error('[OpenWare FAIL] Panic Kill did not update status to HALTED!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_panic_kill.png' });

  // 9. Executive Forensic Dossier
  console.log('[OpenWare Playwright] 9. Capturing Forensic Dossier (pw_openware_report.png)...');
  await page.evaluate(() => showPage('report'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_report.png' });

  // 10. Dropped Files Tab
  console.log('[OpenWare Playwright] 10. Capturing Dropped Files Tab (pw_openware_files.png)...');
  await page.evaluate(() => {
    showPage('cockpit');
    switchDeckTab('files');
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_files.png' });

  // 11. Hypervisor Debug Log Tab
  console.log('[OpenWare Playwright] 11. Capturing Debug Log Tab (pw_openware_debug.png)...');
  await page.evaluate(() => switchDeckTab('debug'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_debug.png' });

  // 12. VM Clipboard Paste Popover
  console.log('[OpenWare Playwright] 12. Capturing Paste Popover (pw_openware_paste_popover.png)...');
  await page.evaluate(() => toggleVmPastePopover());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_openware_paste_popover.png' });
  await page.evaluate(() => toggleVmPastePopover());

  await browser.close();

  if (errorCount > 0) {
    console.error(`[OpenWare Playwright FAIL] Encountered ${errorCount} errors!`);
    process.exit(1);
  } else {
    console.log('[OpenWare Playwright SUCCESS] All 12 OpenWare views captured with ZERO browser errors!');
  }
})();
