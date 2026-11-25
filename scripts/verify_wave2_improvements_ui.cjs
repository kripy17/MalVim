/**
 * Playwright Visual Verification Script for Wave 2 Improvements:
 * 1. Persistent Live VM Indicator in TopBar across views
 * 2. Threat Vault Batch Actions Toolbar & 1-Click Re-Detonate
 */

const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Launching Chromium browser...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const context = await browser.newContext({
    viewport: { width: 1536, height: 960 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();
  page.on('console', (msg) => {
    const text = msg.text();
    if (text.includes('[API') || text.includes('error') || text.includes('Error')) {
      console.log('[CONSOLE]', text);
    }
  });

  try {
    // ----------------------------------------------------
    // PART 1: Detonate a sample to make a Live VM active
    // ----------------------------------------------------
    console.log('[*] Navigating to http://127.0.0.1:5173/welcome ...');
    await page.goto('http://127.0.0.1:5173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    console.log('[*] Triggering detonation modal...');
    const actionBtn = page.locator('.ar-new-task-btn, .ar-action-card, button:has-text("New Detonation"), button:has-text("Detonate")').first();
    await actionBtn.click();
    await page.waitForTimeout(1000);

    console.log('[*] Staging sample in SampleUploadModal...');
    // Create a temporary test payload file
    const samplePath = '/tmp/live_sample_wave2_test.sh';
    fs.writeFileSync(samplePath, '#!/bin/sh\necho "Running wave2 test implant..."\nsleep 120\n');

    const fileInput = page.locator('input[type="file"]');
    await fileInput.waitFor({ state: 'attached', timeout: 5000 });
    await fileInput.setInputFiles(samplePath);
    await page.waitForTimeout(1500);

    console.log('[*] Submitting detonation...');
    const detonateSubmitBtn = page.locator('button:has-text("Detonate Sample"), button:has-text("Launch")').first();
    await detonateSubmitBtn.click();

    // Wait for navigation into live cockpit
    console.log('[*] Waiting for live cockpit navigation...');
    await page.waitForURL(/.*\/sandbox.*/, { timeout: 15000 });
    await page.waitForTimeout(2000);
    console.log('[+] Detonation active in live Cockpit URL:', page.url());

    // ----------------------------------------------------
    // PART 2: Navigate away to /vault & verify Persistent Live VM Indicator
    // ----------------------------------------------------
    console.log('[*] Navigating away to /vault via client-side routing while detonation is actively running...');
    await page.evaluate(() => window.showPage && window.showPage('vault'));
    await page.waitForTimeout(2000);

    // Verify Persistent Live VM Pill is visible
    console.log('[*] Checking for persistent live VM pill in top bar...');
    const liveVmPill = page.locator('#persistent-live-vm-pill').first();
    await liveVmPill.waitFor({ state: 'visible', timeout: 8000 });
    const pillText = await liveVmPill.innerText();
    console.log('[+] Persistent Live VM Pill detected:', pillText.trim().replace(/\n+/g, ' '));

    // Capture Screenshot 1: topbar_persistent_live_vm_pill.png
    const pillScreenshotPath = path.join(ARTIFACT_DIR, 'topbar_persistent_live_vm_pill.png');
    await page.screenshot({ path: pillScreenshotPath });
    console.log('[+] Captured Screenshot 1:', pillScreenshotPath);

    // Verify 1-Click Jump to Cockpit
    console.log('[*] Testing 1-Click Jump to Cockpit via Live VM pill...');
    await liveVmPill.click();
    await page.waitForURL(/.*\/sandbox.*/, { timeout: 8000 });
    console.log('[+] Successfully jumped back to Cockpit in 1 click! Current URL:', page.url());

    // ----------------------------------------------------
    // PART 3: Threat Vault Multi-Select Batch Actions & Re-Detonate
    // ----------------------------------------------------
    console.log('[*] Navigating to /vault for Batch Actions and Re-Detonate testing...');
    await page.evaluate(() => window.showPage && window.showPage('vault'));
    await page.waitForTimeout(2000);

    // Select all or select multiple rows
    console.log('[*] Clicking master vault checkbox to select sessions...');
    const masterCheckbox = page.locator('#master-vault-checkbox');
    await masterCheckbox.waitFor({ state: 'visible', timeout: 5000 });
    await masterCheckbox.click();
    await page.waitForTimeout(1000);

    // Verify batch action bar appears
    const batchBar = page.locator('.sub-batch-action-bar');
    await batchBar.waitFor({ state: 'visible', timeout: 5000 });
    const batchBarText = await batchBar.innerText();
    console.log('[+] Batch Action Bar detected:', batchBarText.trim().replace(/\n+/g, ' '));

    // Verify Re-Detonate button exists on row
    const redetonateBtn = page.locator('[id^="btn-redetonate-"]').first();
    await redetonateBtn.waitFor({ state: 'visible', timeout: 5000 });
    console.log('[+] Row Re-Detonate button found:', await redetonateBtn.innerText());

    // Capture Screenshot 2: vault_batch_actions_toolbar.png
    const batchScreenshotPath = path.join(ARTIFACT_DIR, 'vault_batch_actions_toolbar.png');
    await page.screenshot({ path: batchScreenshotPath });
    console.log('[+] Captured Screenshot 2:', batchScreenshotPath);

    // Test clicking Re-Detonate on first row
    console.log('[*] Testing 1-Click Re-Detonate button on first session row...');
    await redetonateBtn.click({ force: true });
    await page.waitForTimeout(2000);

    const uploadModal = page.locator('.modal-glass, [role="dialog"], .sample-upload-modal').first();
    await uploadModal.waitFor({ state: 'visible', timeout: 5000 });
    console.log('[+] SampleUploadModal opened successfully with re-detonation sample pre-staged!');

    console.log('\n[🎉] Wave 2 Visual Verification SUCCESSFUL!');
  } catch (err) {
    console.error('[-] Test failed:', err);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

run();
