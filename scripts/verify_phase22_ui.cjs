const { chromium } = require('playwright');

async function run() {
  console.log('Starting Playwright Phase 22 Visual & UI Verification at 1440x900...');
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });
  const page = await context.newPage();

  const errors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      errors.push(`Console Error: ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => {
    errors.push(`Page Error: ${err.message}`);
  });

  const baseUrl = 'http://127.0.0.1:8000';
  const sessionId = 'sess_det_1a1c07ff458';

  // 1. Visit Sandbox Cockpit View
  console.log(`Navigating to ${baseUrl}/sandbox?session=${sessionId}...`);
  await page.goto(`${baseUrl}/sandbox?session=${sessionId}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // Check overflow on Cockpit View
  const cockpitOverflow = await page.evaluate(() => {
    const mainEl = document.querySelector('.analyst-cockpit-layout') || document.documentElement;
    return {
      scrollWidth: mainEl.scrollWidth,
      clientWidth: mainEl.clientWidth,
    };
  });
  console.log('Cockpit dimensions:', cockpitOverflow);
  if (cockpitOverflow.scrollWidth > cockpitOverflow.clientWidth) {
    throw new Error(`Cockpit horizontal overflow: scrollWidth ${cockpitOverflow.scrollWidth} > clientWidth ${cockpitOverflow.clientWidth}`);
  }

  // 2. Test Global Process-Scoped Click-to-Filter
  console.log('Testing process node click to filter...');
  const procRow = page.locator('.tree-row[data-pid]').first();
  await procRow.waitFor({ state: 'visible', timeout: 5000 });
  const pid = await procRow.getAttribute('data-pid');
  console.log(`Clicking process node with PID ${pid}...`);
  await procRow.click();
  await page.waitForTimeout(400);

  // Verify persistent filter banner appears
  const filterBanner = page.locator('text=FILTER ACTIVE:');
  await filterBanner.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Persistent process filter banner is visible');

  await page.screenshot({ path: '/tmp/phase22_filter_active.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase22_filter_active.png');

  // Dismiss filter via Clear Filter button
  const clearBtn = page.locator('button:has-text("Clear Filter")').first();
  await clearBtn.click();
  await page.waitForTimeout(300);
  const bannerCount = await page.locator('text=FILTER ACTIVE:').count();
  if (bannerCount !== 0) {
    throw new Error('Filter banner was not cleared when clicking Clear Filter');
  }
  console.log('✓ Clear filter button dismissed banner');

  // 3. Test Actions / Network Sinks & IntelPivotDropdown
  console.log('Switching to Actions / Network Sinks view (hotkey 3)...');
  await page.keyboard.press('3');
  await page.waitForTimeout(500);

  // Verify Network Sinks table
  const networkTable = page.locator('text=Destination Host / Target').first();
  await networkTable.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Actions / Network Sinks view active');

  // Verify IntelPivotDropdown is rendered in table
  const pivotTrigger = page.locator('button[aria-expanded]').first();
  await pivotTrigger.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ IntelPivotDropdown trigger found in network table');

  // Open dropdown
  await pivotTrigger.click();
  await page.waitForTimeout(300);

  // Verify dropdown popover opened with external links
  const pivotMenu = page.locator('text=Air-Gapped 1-Click Outbound').first();
  await pivotMenu.waitFor({ state: 'visible', timeout: 3000 });
  console.log('✓ Threat Intel Pivot menu opened with verified providers');

  await page.screenshot({ path: '/tmp/phase22_intel_pivot_menu.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase22_intel_pivot_menu.png');

  // Close dropdown via Escape
  await page.keyboard.press('Escape');
  await page.waitForTimeout(200);

  // 4. Test Report View & Malpedia Attribution
  console.log(`Navigating to ${baseUrl}/report?session=${sessionId}...`);
  await page.goto(`${baseUrl}/report?session=${sessionId}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // Check overflow on Report View
  const reportOverflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    };
  });
  console.log('Report dimensions:', reportOverflow);
  if (reportOverflow.scrollWidth > reportOverflow.clientWidth) {
    throw new Error(`Report horizontal overflow: scrollWidth ${reportOverflow.scrollWidth} > clientWidth ${reportOverflow.clientWidth}`);
  }

  // Verify SHA-256 IntelPivotDropdown is rendered
  const reportPivot = page.locator('.report-hash-grid button[aria-expanded]').first();
  await reportPivot.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ IntelPivotDropdown present in report hash grid');

  await page.screenshot({ path: '/tmp/phase22_report_view.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase22_report_view.png');

  // 5. Test Threat Vault View
  console.log(`Navigating to ${baseUrl}/vault...`);
  await page.goto(`${baseUrl}/vault`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // Check overflow on Vault View
  const vaultOverflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    };
  });
  console.log('Vault dimensions:', vaultOverflow);
  if (vaultOverflow.scrollWidth > vaultOverflow.clientWidth) {
    throw new Error(`Vault horizontal overflow: scrollWidth ${vaultOverflow.scrollWidth} > clientWidth ${vaultOverflow.clientWidth}`);
  }

  await page.screenshot({ path: '/tmp/phase22_vault_view.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase22_vault_view.png');

  await browser.close();

  if (errors.length > 0) {
    console.error('Errors encountered during verification:');
    errors.forEach((err) => console.error(' -', err));
    throw new Error(`${errors.length} error(s) logged during visual verification`);
  }

  console.log('================================================================');
  console.log('✓ Phase 22 Visual & UI Verification PASSED with 0 errors & 0 overflow!');
  console.log('================================================================');
}

run().catch((err) => {
  console.error('Verification failed:', err);
  process.exit(1);
});
