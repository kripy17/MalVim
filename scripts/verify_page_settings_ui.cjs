const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function main() {
  console.log('[*] Launching Playwright Chromium for Settings & Storage verification...');
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });

  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });

  try {
    // 1. Visit Settings & Platform Diagnostics
    console.log('[*] Navigating to http://127.0.0.1:5173/settings');
    await page.goto('http://127.0.0.1:5173/settings', {
      waitUntil: 'networkidle',
      timeout: 15000,
    });

    await page.waitForTimeout(1200);

    // Verify system status pill
    await page.waitForSelector('#system-status-pill');
    const systemStatus = await page.textContent('#system-status-pill');
    console.log('[*] System Status Pill:', systemStatus.trim());

    // Capture Artifact 1: Overview in OLED
    const art1Path = path.join(ARTIFACT_DIR, 'settings_overview_oled.png');
    await page.screenshot({ path: art1Path, fullPage: false });
    console.log('[+] Saved Artifact 1:', art1Path);

    // 2. Test SIEM Connections
    console.log('[*] Testing SIEM Test Connection buttons...');
    // Fill sample values for Splunk token to enable valid test
    const splunkTokenInput = page.locator('input[placeholder="HEC Token (GUID)"]');
    if (await splunkTokenInput.count() > 0) {
      await splunkTokenInput.fill('test-splunk-hec-guid-001');
    }
    await page.click('#btn-test-splunk');
    await page.waitForTimeout(800);

    // Test Sentinel
    await page.click('#btn-test-sentinel');
    await page.waitForTimeout(800);

    // Capture Artifact 2: SIEM Test Validation
    const art2Path = path.join(ARTIFACT_DIR, 'settings_siem_test_validation.png');
    await page.screenshot({ path: art2Path, fullPage: false });
    console.log('[+] Saved Artifact 2:', art2Path);

    // 3. Open Clear Threat Vault Confirmation Modal
    console.log('[*] Opening Clear Threat Vault confirmation modal...');
    await page.click('#btn-open-clear-vault');
    await page.waitForSelector('#clear-vault-modal-title');
    await page.waitForTimeout(500);

    // Capture Artifact 3: Modernized Clear Vault Modal
    const art3Path = path.join(ARTIFACT_DIR, 'settings_clear_vault_modal_modernized.png');
    await page.screenshot({ path: art3Path, fullPage: false });
    console.log('[+] Saved Artifact 3:', art3Path);

    // Cancel modal
    await page.click('#btn-cancel-clear-vault');
    await page.waitForTimeout(400);

    // 4. Test Clean Storage button
    console.log('[*] Testing clean storage button...');
    await page.click('#btn-clean-storage');
    await page.waitForTimeout(1000);

    // Capture Artifact 4: Storage & Diagnostics Dashboard
    const art4Path = path.join(ARTIFACT_DIR, 'settings_storage_and_diagnostics.png');
    await page.screenshot({ path: art4Path, fullPage: false });
    console.log('[+] Saved Artifact 4:', art4Path);

    // Check horizontal scroll bleed
    const scrollBleed = await page.evaluate(() => {
      return document.documentElement.scrollWidth > window.innerWidth;
    });
    console.log('[*] Horizontal scroll bleed detected:', scrollBleed);

    // Filter console errors
    const filteredErrors = consoleErrors.filter(
      (e) => !e.includes('favicon.ico')
    );
    console.log('[*] Filtered console errors count:', filteredErrors.length);
    if (filteredErrors.length > 0) {
      console.warn('[!] Console errors:', filteredErrors);
    }

    if (scrollBleed) {
      throw new Error('Horizontal scroll bleed detected on Settings page!');
    }
    if (filteredErrors.length > 0) {
      throw new Error(`Console errors encountered: ${filteredErrors.join('; ')}`);
    }

    console.log('[+] All Settings & Storage UI verifications PASSED flawlessly!');
  } catch (err) {
    console.error('[-] Error during Settings UI verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

main();
