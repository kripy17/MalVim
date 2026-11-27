const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

(async () => {
  console.log('[*] Starting Page 6: Global Threat Intel Hub Visual & Functional E2E Verification...');

  if (!fs.existsSync(ARTIFACT_DIR)) {
    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
  }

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
      if (!txt.includes('favicon.ico') && !txt.includes('WebSocket')) {
        consoleErrors.push(txt);
      }
    }
  });

  page.on('pageerror', err => {
    consoleErrors.push(err.message);
  });

  // Navigate to Threat Intel view
  const targetUrl = 'http://127.0.0.1:5173/intel';
  console.log(`[*] Navigating to ${targetUrl}...`);
  await page.goto(targetUrl, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1000);

  // 1. Check Zero Horizontal Scroll Bleed
  const hasHorizontalScroll = await page.evaluate(() => {
    return document.documentElement.scrollWidth > window.innerWidth ||
           document.body.scrollWidth > window.innerWidth;
  });
  console.log(`[*] Zero Horizontal Scroll Bleed Check: ${!hasHorizontalScroll ? 'PASS' : 'FAIL'}`);

  // 2. Capture Overview Screenshot (OLED Black Cards, Header, Metric Tickers)
  const shotOverview = path.join(ARTIFACT_DIR, 'intel_overview_oled.png');
  await page.screenshot({ path: shotOverview });
  console.log('[*] Captured intel_overview_oled.png');

  // 3. Test Malware Family Campaign Chip & Modal
  console.log('[*] Testing Malware Family Campaign Chip click...');
  const familyChip = await page.$('button[id^="chip-family-"]');
  if (familyChip) {
    await familyChip.click();
    await page.waitForSelector('#modal-malware-family', { timeout: 5000 });
    await page.waitForTimeout(400);

    // Capture Screenshot 2: Malware Family Modal
    const shotFamily = path.join(ARTIFACT_DIR, 'intel_malware_family_modal.png');
    await page.screenshot({ path: shotFamily });
    console.log('[*] Captured intel_malware_family_modal.png');

    // Close via Escape key
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  }

  // 4. Test Multi-Format Feed Export Modal (#btn-export-intel-feed)
  console.log('[*] Testing Multi-Format Feed Export Modal (#btn-export-intel-feed)...');
  await page.click('#btn-export-intel-feed');
  await page.waitForSelector('#modal-intel-export', { timeout: 5000 });
  await page.waitForTimeout(400);

  // Test Tab Switching: Suricata Drop Rules
  console.log('[*] Switching to Suricata Rules Tab (#tab-feed-suricata)...');
  await page.click('#tab-feed-suricata');
  await page.waitForTimeout(500);

  // Test Copy Feed Content
  await page.click('#btn-copy-feed-content');
  await page.waitForTimeout(300);

  // Capture Screenshot 3: Multi-Format Feed Export Modal
  const shotExport = path.join(ARTIFACT_DIR, 'intel_export_multi_format_modal.png');
  await page.screenshot({ path: shotExport });
  console.log('[*] Captured intel_export_multi_format_modal.png');

  // Close Export Modal
  await page.click('#btn-close-intel-export');
  await page.waitForTimeout(300);

  // 5. Test Table Pivots, Severity Filters & Pagination
  console.log('[*] Testing Severity Triage Filters & Table Pivots...');
  await page.click('#filter-severity-malicious');
  await page.waitForTimeout(400);
  await page.click('#filter-severity-all');
  await page.waitForTimeout(400);

  // Test External Pivot Dropdown
  const pivotBtn = await page.$('button:has-text("Pivot")');
  if (pivotBtn) {
    console.log('[*] Opening IntelPivotDropdown...');
    await pivotBtn.click();
    await page.waitForTimeout(300);
  }

  // Capture Screenshot 4: Table with Pivots and Pagination
  const shotTable = path.join(ARTIFACT_DIR, 'intel_table_pivots_and_pagination.png');
  await page.screenshot({ path: shotTable });
  console.log('[*] Captured intel_table_pivots_and_pagination.png');

  // Close any open pivot dropdown
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);

  // Test Pagination Buttons
  const nextBtn = await page.$('#btn-intel-page-next');
  if (nextBtn && !(await nextBtn.isDisabled())) {
    console.log('[*] Clicking next page button...');
    await nextBtn.click();
    await page.waitForTimeout(400);
  }

  // 6. Check Total Console Errors
  console.log(`[*] Total Captured Console Errors: ${consoleErrors.length}`);
  if (consoleErrors.length > 0) {
    console.warn('[!] Captured console errors:', consoleErrors);
  }

  await browser.close();
  console.log('[✓] Page 6 Threat Intel Hub UI Verification Complete!');
})();
