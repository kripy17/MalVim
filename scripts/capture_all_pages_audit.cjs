/**
 * Wave 27 Exhaustive 11-Page Visual & Health Audit Sweep (1440x900)
 * Captures empty/standby, populated/output, and modal/popup states for every page.
 * Validates 0 console errors and 0 horizontal scroll bleed across all routes.
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const BASE_URL = 'http://127.0.0.1:5173';
const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';
const SAMPLE_SESSION = 'sess_det_1a2270f5c07';

async function checkScrollBleed(page, label) {
  const res = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  if (res.scrollWidth > res.innerWidth) {
    throw new Error(`[${label}] Horizontal scroll bleed detected: ${res.scrollWidth} > ${res.innerWidth}`);
  }
}

async function dismissModals(page) {
  for (let i = 0; i < 3; i++) {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);
    const closeBtn = await page.$(
      'div[role="dialog"] button:has-text("Cancel"), div[role="dialog"] button:has-text("Close"), div[id*="overlay"] button[aria-label*="Close"], div[id*="overlay"] button:has-text("Cancel"), div[id*="overlay"] button:has-text("✕"), div[id*="modal"] button[aria-label*="Close"]'
    );
    if (closeBtn) {
      await closeBtn.click().catch(() => {});
      await page.waitForTimeout(200);
    }
    const stillOpen = await page.$('div[role="dialog"], div[id*="modal"][id*="overlay"]');
    if (!stillOpen) break;
  }
}

async function shot(page, filename) {
  const full = path.join(ARTIFACT_DIR, filename);
  await page.screenshot({ path: full, fullPage: false });
  console.log(`[*] Captured ${filename}`);
}

(async () => {
  if (!fs.existsSync(ARTIFACT_DIR)) {
    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('favicon.ico') && !txt.includes('WebSocket')) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on('pageerror', (err) => consoleErrors.push(err.message));

  // Page 1: Welcome / Dashboard + SampleUploadModal (File, URL, Archive)
  console.log('--- Page 1: Welcome ---');
  await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Welcome');
  await shot(page, 'audit_p01_welcome_dashboard.png');

  const openDetonateTrigger =
    (await page.$('aside button[title*="New"]')) ||
    (await page.$('button:has-text("Submit Binary")')) ||
    (await page.$('button:has-text("Analyze File")'));
  if (openDetonateTrigger) {
    await openDetonateTrigger.click();
    await page.waitForTimeout(450);
  } else {
    await page.keyboard.press('+');
    await page.waitForTimeout(450);
  }
  await shot(page, 'audit_p01_upload_file.png');
  const urlTab = await page.$('div[role="dialog"] button:has-text("URL")');
  if (urlTab) {
    await urlTab.click();
    await page.waitForTimeout(300);
    await shot(page, 'audit_p01_upload_url.png');
  }
  await dismissModals(page);

  // Page 2: Threat Vault + Prune Modal + Filter Flyout
  console.log('--- Page 2: Vault ---');
  await page.goto(`${BASE_URL}/vault`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Vault');
  await shot(page, 'audit_p02_vault_populated.png');

  const pruneBtn = await page.$('button:has-text("Prune Vault")');
  if (pruneBtn) {
    await pruneBtn.click();
    await page.waitForTimeout(350);
    await shot(page, 'audit_p02_vault_prune_modal.png');
    await dismissModals(page);
  }
  const filterBtn = await page.$('#sub-funnel-toggle');
  if (filterBtn) {
    await filterBtn.click();
    await page.waitForTimeout(350);
    await shot(page, 'audit_p02_vault_filter_flyout.png');
    await filterBtn.click();
    await page.waitForTimeout(200);
  }

  // Page 3: Sandbox Cockpit (ProcessDetailsDrawer + Memory Replay Guard)
  console.log('--- Page 3: Sandbox Cockpit ---');
  await page.goto(`${BASE_URL}/sandbox/${SAMPLE_SESSION}`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1500);
  await dismissModals(page);
  await checkScrollBleed(page, 'Sandbox Cockpit');

  const treeRow = (await page.$('.tree-row:has-text("credential_stealer.sh")')) || (await page.$('.tree-row'));
  if (treeRow) {
    await treeRow.click();
    await page.waitForTimeout(450);
    await shot(page, 'audit_p03_cockpit_drawer.png');
    await page.keyboard.press('Escape');
    await page.waitForTimeout(250);
  }
  await page.click('#tab-causality-memory');
  await page.waitForTimeout(450);
  await shot(page, 'audit_p03_cockpit_memory_replay.png');

  // Page 4: Executive Report (Standby + Populated + SOC Ticket + Export)
  console.log('--- Page 4: Report ---');
  await page.goto(`${BASE_URL}/report?session=standby`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(900);
  await checkScrollBleed(page, 'Report Standby');
  await shot(page, 'audit_p04_report_standby.png');

  await page.goto(`${BASE_URL}/report/${SAMPLE_SESSION}`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1400);
  await checkScrollBleed(page, 'Report Populated');
  await shot(page, 'audit_p04_report_populated.png');

  const socBtn = await page.$('#btn-copy-soc-ticket');
  if (socBtn) {
    await socBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p04_report_soc_modal.png');
    await dismissModals(page);
  }
  const exportRepBtn = await page.$('button[title*="Export PDF"]');
  if (exportRepBtn) {
    await exportRepBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p04_report_export_modal.png');
    await dismissModals(page);
  }

  // Page 5: Differential Detonation (Standby + Launch Modal + Populated + Export)
  console.log('--- Page 5: Differential ---');
  await page.goto(`${BASE_URL}/differential`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Differential Standby');
  await shot(page, 'audit_p05_diff_standby.png');

  const launchDiffBtn = (await page.$('#btn-standby-launch-diff')) || (await page.$('#btn-launch-diff'));
  if (launchDiffBtn) {
    await launchDiffBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p05_diff_launch_modal.png');
    await dismissModals(page);
  }
  const loadDiffBtn = (await page.$('#btn-standby-load-recent')) || (await page.$('#btn-run-differential'));
  if (loadDiffBtn) {
    await loadDiffBtn.click();
    await page.waitForTimeout(1200);
    await checkScrollBleed(page, 'Differential Populated');
    await shot(page, 'audit_p05_diff_populated.png');
  }
  const exportDiffBtn = await page.$('#btn-export-diff');
  if (exportDiffBtn) {
    await exportDiffBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p05_diff_export_modal.png');
    await dismissModals(page);
  }

  // Page 6: Global Threat Intel Hub + Family Modal + Export Modal
  console.log('--- Page 6: Threat Intel ---');
  await page.goto(`${BASE_URL}/intel`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1200);
  await checkScrollBleed(page, 'Threat Intel');
  await shot(page, 'audit_p06_intel_populated.png');

  const familyPill = await page.$('button[title*="View campaign dossier"], button:has-text("ShellScript")');
  if (familyPill) {
    await familyPill.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p06_intel_family_modal.png');
    await dismissModals(page);
  }
  const exportIntelBtn = await page.$('#btn-export-intel-feed');
  if (exportIntelBtn) {
    await exportIntelBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p06_intel_export_modal.png');
    await dismissModals(page);
  }

  // Page 7: CyberChef Studio (Embedded Dark + Quick Decoder)
  console.log('--- Page 7: CyberChef ---');
  await page.goto(`${BASE_URL}/cyberchef`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(2600);
  await checkScrollBleed(page, 'CyberChef');
  await shot(page, 'audit_p07_cyberchef_embedded.png');

  const quickDecTab = await page.$('button:has-text("Quick Decoder")');
  if (quickDecTab) {
    await quickDecTab.click();
    await page.waitForTimeout(450);
    await shot(page, 'audit_p07_cyberchef_quickdecoder.png');
  }

  // Page 8: Retrospective Threat Hunter (Editor + Results + History Drawer)
  console.log('--- Page 8: Retro Hunt ---');
  await page.goto(`${BASE_URL}/tools/retro-hunt`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Retro Hunt');
  await shot(page, 'audit_p08_retro_editor.png');

  const runHuntBtn = await page.$('#btn-run-retro-hunt');
  if (runHuntBtn) {
    await runHuntBtn.click();
    await page.waitForTimeout(1200);
    await shot(page, 'audit_p08_retro_results.png');
  }
  const histBtn = await page.$('#btn-retro-history');
  if (histBtn) {
    await histBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p08_retro_history_drawer.png');
    await dismissModals(page);
  }

  // Page 9: Purple Team Benchmark (Scorecard + Expanded Technique Detail)
  console.log('--- Page 9: Purple Team ---');
  await page.goto(`${BASE_URL}/tools/purple-team`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Purple Team');
  await shot(page, 'audit_p09_purple_scorecard.png');

  const runPurpleBtn = await page.$('#btn-run-purple-benchmark');
  if (runPurpleBtn) {
    await runPurpleBtn.click();
    await page.waitForTimeout(1000);
  }
  const firstTechniqueHeader = await page.$('span:has-text("T1059.001"), span:has-text("T1059")');
  if (firstTechniqueHeader) {
    await firstTechniqueHeader.click();
    await page.waitForTimeout(450);
    await shot(page, 'audit_p09_purple_technique_detail.png');
  }

  // Page 10: Cluster Dashboard + Enqueue Task Modal
  console.log('--- Page 10: Cluster Dashboard ---');
  await page.goto(`${BASE_URL}/tools/cluster`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Cluster Dashboard');
  await shot(page, 'audit_p10_cluster_dashboard.png');

  const enqBtn = await page.$('#btn-enqueue-task');
  if (enqBtn) {
    await enqBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p10_cluster_enqueue_modal.png');
    await dismissModals(page);
  }

  // Page 11: Settings & Storage + Clear Vault Modal
  console.log('--- Page 11: Settings ---');
  await page.goto(`${BASE_URL}/settings`, { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1000);
  await checkScrollBleed(page, 'Settings');
  await shot(page, 'audit_p11_settings_diagnostics.png');

  const clearVaultBtn = await page.$('#btn-open-clear-vault');
  if (clearVaultBtn) {
    await clearVaultBtn.scrollIntoViewIfNeeded();
    await clearVaultBtn.click();
    await page.waitForTimeout(400);
    await shot(page, 'audit_p11_settings_clear_vault_modal.png');
    await dismissModals(page);
  }

  await browser.close();
  console.log(`[*] Total Console/Page Errors: ${consoleErrors.length}`);
  if (consoleErrors.length > 0) {
    console.error('Errors:', consoleErrors);
    process.exit(1);
  }
  console.log('[✓] Wave 27 11-Page Exhaustive Visual Capture Complete!');
})();
