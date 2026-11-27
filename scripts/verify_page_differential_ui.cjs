const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

(async () => {
  console.log('[*] Starting Page 5: Differential Detonation Matrix Visual & Functional E2E Verification...');

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu']
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 }
  });

  const page = await context.newPage();
  const consoleErrors = [];

  page.on('console', msg => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      // Ignore favicon or innocuous network noise if any
      if (!txt.includes('favicon.ico')) {
        consoleErrors.push(txt);
      }
    }
  });

  // First seed two differential sessions in ThreatVault via API if needed
  try {
    const seedResA = await page.request.post('http://127.0.0.1:8000/api/v1/sessions/differential_detonate', {
      data: {
        sample_sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
        profile_a: 'windows_10_us_admin',
        profile_b: 'windows_10_cis'
      }
    });
    console.log('[*] Seeded differential sessions via backend API:', seedResA.status());
  } catch (e) {
    console.warn('[!] Backend seed request notice:', e.message);
  }

  // Navigate to Differential view
  const targetUrl = 'http://127.0.0.1:5173/differential';
  console.log(`[*] Navigating to ${targetUrl}...`);
  await page.goto(targetUrl, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1000);

  // 1. Check Zero Horizontal Scroll Bleed
  const hasHorizontalScroll = await page.evaluate(() => {
    return document.documentElement.scrollWidth > window.innerWidth ||
           document.body.scrollWidth > window.innerWidth;
  });
  console.log(`[*] Zero Horizontal Scroll Bleed Check: ${!hasHorizontalScroll ? 'PASS' : 'FAIL'}`);

  // 2. Test Standby State & Launch Differential Detonation Modal
  console.log('[*] Testing Launch Differential Detonation Modal (#btn-launch-diff)...');
  await page.click('#btn-launch-diff');
  await page.waitForSelector('#modal-differential-launch', { timeout: 5000 });
  await page.waitForTimeout(300);

  // Capture Screenshot 1: Launch Modal Modernized
  const shotLaunchModal = path.join(ARTIFACT_DIR, 'diff_launch_modal_modernized.png');
  await page.screenshot({ path: shotLaunchModal });
  console.log('[*] Captured diff_launch_modal_modernized.png');

  // Close modal via Esc
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);

  // 3. Load Recent Sessions or Compare
  const loadRecentBtn = await page.$('#btn-standby-load-recent');
  if (loadRecentBtn) {
    console.log('[*] Clicking Load Recent Vault Sessions...');
    await loadRecentBtn.click();
    await page.waitForTimeout(1000);
  }

  // If report not yet loaded, click Run Differential
  const runDiffBtn = await page.$('#btn-run-differential');
  if (runDiffBtn && !(await page.$('text=Discrepancy Score Delta'))) {
    await runDiffBtn.click();
    await page.waitForTimeout(1500);
  }

  // 4. Capture Overview Screenshot: OLED Black Scoreboard & Evasion Alerts
  const shotOverview = path.join(ARTIFACT_DIR, 'diff_detonation_overview_oled.png');
  await page.screenshot({ path: shotOverview });
  console.log('[*] Captured diff_detonation_overview_oled.png');

  // 5. Test Swap Environments Button
  console.log('[*] Testing Swap Environments Button (#btn-swap-environments)...');
  const envABefore = await page.evaluate(() => document.querySelector('#select-env-a')?.value);
  await page.click('#btn-swap-environments');
  await page.waitForTimeout(500);
  const envAAfter = await page.evaluate(() => document.querySelector('#select-env-a')?.value);
  console.log(`[*] Swap check: before=${envABefore}, after=${envAAfter}`);

  // 6. Test Registry & Mutex Discrepancies Tab
  console.log('[*] Switching to Registry & Mutexes Tab (#tab-diff-registry-mutex)...');
  await page.click('#tab-diff-registry-mutex');
  await page.waitForTimeout(500);

  // Capture Screenshot 3: Registry & Mutex Tab + Evasion alerts
  const shotRegMutex = path.join(ARTIFACT_DIR, 'diff_tab_registry_mutex_evasion.png');
  await page.screenshot({ path: shotRegMutex });
  console.log('[*] Captured diff_tab_registry_mutex_evasion.png');

  // 7. Test Table Filter & Search Controls
  console.log('[*] Testing Search Input & Filter Pills...');
  await page.fill('#input-diff-search', 'malware');
  await page.waitForTimeout(300);
  await page.click('#filter-diff-unique-a');
  await page.waitForTimeout(300);

  // 8. Test Export Diff Report Modal
  console.log('[*] Testing Export Diff Report Modal (#btn-export-diff)...');
  const exportBtn = await page.$('#btn-export-diff');
  if (exportBtn) {
    await exportBtn.click();
    await page.waitForSelector('#modal-export-diff', { timeout: 5000 });
    await page.waitForTimeout(300);

    // Click Copy Markdown
    await page.click('#btn-copy-diff-markdown');
    await page.waitForTimeout(300);

    // Capture Screenshot 4: Filter & Export Modal
    const shotExport = path.join(ARTIFACT_DIR, 'diff_filter_and_export_modal.png');
    await page.screenshot({ path: shotExport });
    console.log('[*] Captured diff_filter_and_export_modal.png');

    await page.click('#btn-close-export-diff');
    await page.waitForTimeout(300);
  }

  // 9. Check Total Console Errors
  console.log(`[*] Total Captured Console Errors: ${consoleErrors.length}`);
  if (consoleErrors.length > 0) {
    console.warn('[!] Captured console errors:', consoleErrors);
  }

  await browser.close();
  console.log('[✓] Page 5 Differential Detonation View UI Verification Complete!');
})();
