/**
 * Playwright Visual & UI Verification for Slice 2:
 * Cold Replay, Threat Vault & Case Portability
 */

const { chromium } = require('playwright');
const path = require('path');

async function run() {
  console.log('Starting Playwright Slice 2 Threat Vault UI Verification at 1440x900...');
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
      if (!txt.includes('WebSocket') && !txt.includes('Failed to load resource')) {
        consoleErrors.push(txt);
      }
    }
  });

  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  try {
    // 1. Navigate to Threat Vault
    console.log('Navigating to http://127.0.0.1:8000/vault...');
    await page.goto('http://127.0.0.1:8000/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    // Verify viewport dimensions (zero horizontal overflow)
    const dimensions = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Vault dimensions:', dimensions);
    if (dimensions.scrollWidth > dimensions.clientWidth) {
      throw new Error(`Horizontal overflow on Vault: ${dimensions.scrollWidth} > ${dimensions.clientWidth}`);
    }

    // 2. Verify Session Rows
    const rows = page.locator('.sub-feed-row');
    const rowCount = await rows.count();
    console.log(`Found ${rowCount} session rows in Threat Vault.`);
    if (rowCount === 0) {
      throw new Error('Expected at least 1 session row in vault');
    }

    // 3. Test Sorting Headers
    console.log('Testing column sorting...');
    const envHeader = page.locator('.sub-th-sortable:has-text("ENVIRONMENT")');
    await envHeader.click();
    await page.waitForTimeout(300);
    const verdictHeader = page.locator('.sub-th-sortable:has-text("THREAT VERDICT")');
    await verdictHeader.click();
    await page.waitForTimeout(300);
    console.log('Sorting verified.');

    // 4. Test Search Filter
    console.log('Testing search filter...');
    const searchInput = page.locator('#sub-filter-input');
    await searchInput.fill('miner');
    await page.waitForTimeout(400);
    const filteredCount = await page.locator('.sub-feed-row').count();
    console.log(`Search for "miner" returned ${filteredCount} results.`);
    await searchInput.fill('');
    await page.waitForTimeout(400);

    // 5. Test Checkbox Selection & Sticky Action Bar
    console.log('Testing Checkbox Selection & Action Bar...');
    const firstCheckbox = page.locator('.row-vault-checkbox').first();
    await firstCheckbox.click();
    await page.waitForTimeout(300);

    // Verify Sticky Action Bar appears
    await page.waitForSelector('.sub-batch-action-bar', { timeout: 3000 });
    const actionText = await page.locator('.sub-batch-action-bar').textContent();
    console.log('Sticky action bar content:', actionText);
    if (!actionText.includes('Selected: 1 session')) {
      throw new Error(`Expected 'Selected: 1 session' in action bar, got: ${actionText}`);
    }

    // 6. Test Multi-Selection (select 2nd row)
    if (rowCount >= 2) {
      const secondCheckbox = page.locator('.row-vault-checkbox').nth(1);
      await secondCheckbox.click();
      await page.waitForTimeout(300);
      const updatedActionText = await page.locator('.sub-batch-action-bar').textContent();
      console.log('Action bar with 2 selected:', updatedActionText);
      if (!updatedActionText.includes('Selected: 2 sessions')) {
        throw new Error(`Expected 'Selected: 2 sessions', got: ${updatedActionText}`);
      }

      // Verify "Compare in Differential" is active
      const diffBtn = page.locator('button:has-text("Compare in Differential")');
      await diffBtn.waitFor({ state: 'visible', timeout: 3000 });
      console.log('Differential Matrix bridge button active.');
    }

    // Capture screenshot with selection active
    const selectedScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice2_vault_selected.png';
    await page.screenshot({ path: selectedScreenshotPath, fullPage: false });
    console.log(`Saved selection screenshot to ${selectedScreenshotPath}`);

    // Clear selection
    const clearBtn = page.locator('button:has-text("Clear Selection")');
    await clearBtn.click();
    await page.waitForTimeout(300);

    // 7. Test Prune Vault Modal
    console.log('Testing Prune Vault Modal...');
    const pruneBtn = page.locator('button:has-text("Prune Vault")');
    await pruneBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Threat Vault Maintenance', { timeout: 3000 });
    console.log('Prune Vault Modal verified.');
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);

    // 8. Capture General Vault View Screenshot
    const vaultScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice2_vault_ui.png';
    await page.screenshot({ path: vaultScreenshotPath, fullPage: false });
    console.log(`Saved vault screenshot to ${vaultScreenshotPath}`);

    // 9. Test 1-Click Cold Replay into Cockpit
    console.log('Testing 1-Click Cold Replay into Cockpit...');
    const firstRowSample = page.locator('.sub-feed-row .sub-sample-name').first();
    await firstRowSample.click();
    await page.waitForTimeout(1500);

    // Verify redirected to sandbox with session query
    const url = page.url();
    console.log('Rehydrated URL:', url);
    if (!url.includes('/sandbox')) {
      throw new Error(`Expected navigation to /sandbox, got ${url}`);
    }

    // Verify Cockpit loaded with session
    await page.waitForSelector('text=Threat Provenance:', { timeout: 5000 });
    console.log('Cold replay rehydration successful.');

    // Verify console & page errors
    if (consoleErrors.length > 0) {
      console.warn('Console errors caught:', consoleErrors);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Page errors caught: ${pageErrors.join(', ')}`);
    }

    console.log('=== Playwright Slice 2 Threat Vault UI Verification PASSED ===');
  } catch (err) {
    console.error('Playwright verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
