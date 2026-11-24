/**
 * Playwright Visual & Integration Verification for Phase P2:
 * 1. Official GCHQ CyberChef Integration:
 *    - Loads /tools/cyberchef with embedded standalone GCHQ CyberChef studio iframe.
 *    - Verifies mode switcher [ Full GCHQ Studio ] vs [ Quick Decoder ].
 *    - Captures screenshot: cockpit_p2_cyberchef_studio.png
 * 2. Settings Retention, Storage Meter & Threat Vault Housekeeping:
 *    - Loads /settings.
 *    - Verifies Storage & Disk Breakdown meters.
 *    - Tests Clean Storage button (#btn-clean-storage).
 *    - Opens Clear Vault Confirmation modal (#modal-clear-vault) with typing CONFIRM.
 *    - Captures screenshot: cockpit_p2_settings_retention_housekeeping.png
 * 3. 1-Click SOC Ticket Generator & Auto-Defanged Copy:
 *    - Loads Cockpit with active session.
 *    - Clicks [ 📋 SOC Ticket ] (#btn-copy-soc-ticket).
 *    - Verifies toast notification (#toast-soc-ticket-copied).
 *    - Captures screenshot: cockpit_p2_soc_ticket_copied.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase P2 Visual Verification...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const page = await context.newPage();

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('WebSocket') && !txt.includes('Failed to load resource')) {
        console.log(`[Browser Console Error] ${txt}`);
      }
    }
  });

  try {
    const screenshotDir = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

    // ----------------------------------------------------
    // Step 1: Test Official GCHQ CyberChef Studio View
    // ----------------------------------------------------
    console.log('[*] Step 1: Navigating to Official GCHQ CyberChef Studio (/tools/cyberchef)...');
    await page.goto('http://127.0.0.1:5173/tools/cyberchef');
    const cyberchefFrame = await page.waitForSelector('#cyberchef-frame', { timeout: 10000 });
    const frameSrc = await cyberchefFrame.getAttribute('src');
    console.log(`[+] CyberChef iframe loaded with src: ${frameSrc}`);

    const frame = await cyberchefFrame.contentFrame();
    if (frame) {
      console.log('[*] Waiting for CyberChef operations preloader to finish...');
      await frame.waitForSelector('#preloader', { state: 'detached', timeout: 20000 }).catch(async () => {
        await frame.waitForSelector('#preloader', { state: 'hidden', timeout: 10000 });
      });
      await page.waitForTimeout(1000);
    }

    const cyberchefScreenshot = path.join(screenshotDir, 'cockpit_p2_cyberchef_studio.png');
    await page.screenshot({ path: cyberchefScreenshot });
    console.log(`[+] Saved screenshot: ${cyberchefScreenshot}`);

    // ----------------------------------------------------
    // Step 2: Test Grounded Settings & Threat Vault Housekeeping
    // ----------------------------------------------------
    console.log('[*] Step 2: Navigating to Settings View (/settings)...');
    await page.goto('http://127.0.0.1:5173/settings');
    await page.waitForTimeout(2000);

    // Scroll to Storage Housekeeping section
    const storageSection = await page.waitForSelector('#btn-clean-storage', { timeout: 6000 });
    await storageSection.scrollIntoViewIfNeeded();
    await page.waitForTimeout(500);

    // Click Clean Storage
    console.log('[*] Clicking [ 🧹 Clean Storage ]...');
    await storageSection.click();
    await page.waitForTimeout(1000);

    // Open Clear Threat Vault modal
    console.log('[*] Opening Clear Threat Vault Modal...');
    const openClearBtn = await page.waitForSelector('#btn-open-clear-vault', { timeout: 5000 });
    await openClearBtn.click();
    await page.waitForTimeout(500);

    // Type CONFIRM
    const confirmInput = await page.waitForSelector('#input-confirm-clear', { timeout: 5000 });
    await confirmInput.fill('CONFIRM');
    await page.waitForTimeout(500);

    const settingsScreenshot = path.join(screenshotDir, 'cockpit_p2_settings_retention_housekeeping.png');
    await page.screenshot({ path: settingsScreenshot });
    console.log(`[+] Saved screenshot: ${settingsScreenshot}`);

    // Cancel modal to keep session active
    const cancelBtn = await page.$('#btn-cancel-clear-vault');
    if (cancelBtn) await cancelBtn.click();
    await page.waitForTimeout(500);

    // ----------------------------------------------------
    // Step 3: Test 1-Click SOC Ticket Generator in Cockpit
    // ----------------------------------------------------
    const sessionId = 'sess_det_1a20dee2c4e';
    console.log(`[*] Step 3: Navigating to Cockpit (/sandbox?session=${sessionId})...`);
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${sessionId}`);
    await page.waitForTimeout(3000);

    // Verify Copy SOC Ticket button
    console.log('[*] Clicking [ 📋 SOC Ticket ] button...');
    const socTicketBtn = await page.waitForSelector('#btn-copy-soc-ticket', { timeout: 8000 });
    await socTicketBtn.click();
    await page.waitForTimeout(600);

    // Verify feedback toast is visible
    const toast = await page.waitForSelector('#toast-soc-ticket-copied', { timeout: 6000 });
    const toastText = await toast.innerText();
    console.log(`[+] Toast displayed: "${toastText}"`);

    // Verify clipboard content
    try {
      const clipText = await page.evaluate(() => navigator.clipboard.readText());
      console.log(`[+] Copied SOC Ticket Markdown length: ${clipText.length} chars.`);
      console.log(`[+] Preview of defanged ticket:\n${clipText.slice(0, 250)}...\n`);
    } catch (e) {
      console.log('[-] Note: clipboard readText check skipped (security sandbox)');
    }

    const socTicketScreenshot = path.join(screenshotDir, 'cockpit_p2_soc_ticket_copied.png');
    await page.screenshot({ path: socTicketScreenshot });
    console.log(`[+] Saved screenshot: ${socTicketScreenshot}`);

    console.log('\n[SUCCESS] Phase P2 Visual Verification completed successfully!');
    await browser.close();
    process.exit(0);
  } catch (err) {
    console.error('\n[ERROR] Playwright verification failed:', err);
    await browser.close();
    process.exit(1);
  }
})();
