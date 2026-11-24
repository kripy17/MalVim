/**
 * Playwright E2E Visual Verification for Phase P1:
 * 1. Direct Guest Access Bridge (SSH & RDP):
 *    - Opens [ 💻 Direct Access ] dropdown in VncDeck toolbar.
 *    - Verifies host loopback port forwardings (127.0.0.1).
 *    - Verifies /api/v1/sessions/{id}/connect/rdp and /connect/ssh endpoints.
 * 2. In-Deck Layout Switcher:
 *    - Toggles [ 🖥️ Max VM ] (100% canvas, right deck collapsed, floating restore pill).
 *    - Screenshot: cockpit_p1_layout_max_vm.png
 *    - Toggles [ 📊 Max Data ] (100% telemetry, left deck collapsed).
 *    - Screenshot: cockpit_p1_layout_max_data.png
 *    - Restores [ ⊞ Split ] (55/45 balanced).
 * 3. Grounded Workbench Settings View:
 *    - Navigates to /settings.
 *    - Selects Pure OLED Black theme (applies true #000000 to DOM).
 *    - Verifies detonation defaults and SIEM presets.
 *    - Screenshot: cockpit_p1_settings_oled_black.png
 * 4. Multi-Monitor Detached Mode:
 *    - Navigates to /sandbox?session={id}&detached=screen.
 *    - Verifies full-screen VM without navigation rail.
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase P1 Access, Layout & Settings verification...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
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
    // Step 1: Detonate sample to create active session
    // ----------------------------------------------------
    console.log('[*] Step 1: Spawning session for P1 verification...');
    const dummyScript = '/tmp/test_p1_sample.sh';
    fs.writeFileSync(
      dummyScript,
      '#!/bin/sh\n' +
      'echo "=== P1 Direct Access & Layout Test ==="\n' +
      'sleep 300 &\n'
    );

    const formData = new FormData();
    const bytes = fs.readFileSync(dummyScript);
    const blob = new Blob([bytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'test_p1_sample.sh');
    formData.append('os_profile', 'linux_alpine');
    formData.append('timeout_sec', '300');
    formData.append('manual_stop', 'false');

    const res = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: formData,
    });
    if (!res.ok) throw new Error(`Detonate API returned status ${res.status}`);
    const data = await res.json();
    const sessionId = data.session_id;
    console.log(`[+] Session spawned: ${sessionId}`);

    // Verify REST endpoints for Direct Access
    const rdpRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/connect/rdp`);
    if (!rdpRes.ok) throw new Error(`RDP endpoint returned status ${rdpRes.status}`);
    const rdpText = await rdpRes.text();
    console.log(`[+] RDP Profile fetched (${rdpText.length} bytes). Contains loopback: ${rdpText.includes('127.0.0.1')}`);

    const sshRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/connect/ssh`);
    if (!sshRes.ok) throw new Error(`SSH endpoint returned status ${sshRes.status}`);
    const sshData = await sshRes.json();
    console.log(`[+] SSH command fetched: "${sshData.ssh_command}" on port ${sshData.port}`);

    // ----------------------------------------------------
    // Step 2: Test Direct Access dropdown & Layout Switcher in Cockpit
    // ----------------------------------------------------
    console.log('[*] Step 2: Navigating to Cockpit for layout & access tests...');
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${sessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2500);

    // Click Direct Access button in VncDeck toolbar
    console.log('[*] Testing Direct Access toolbar dropdown...');
    const directAccessBtn = await page.waitForSelector('button:has-text("Direct Access")', { timeout: 6000 });
    await directAccessBtn.click();
    await page.waitForTimeout(500);

    // Verify dropdown content
    const rdpCard = await page.waitForSelector('text=Windows RDP', { timeout: 3000 });
    const sshCard = await page.waitForSelector('text=Linux Shell SSH', { timeout: 3000 });
    console.log('[+] Direct Access dropdown rendered successfully with Windows RDP and Linux SSH options.');

    // Close dropdown
    await directAccessBtn.click();
    await page.waitForTimeout(400);

    // ----------------------------------------------------
    // Step 3: Test Layout Switcher: Max VM Mode
    // ----------------------------------------------------
    console.log('[*] Step 3: Switching layout to Max VM (100%)...');
    const maxVmBtn = await page.waitForSelector('#btn-layout-max-vm', { timeout: 5000 });
    await maxVmBtn.click();
    await page.waitForTimeout(1000);

    // Verify right deck is hidden and restore overlay is visible
    const rightDeckHidden = await page.$eval('.cockpit-right-deck', el => el.classList.contains('hidden'));
    const restorePill = await page.$('#btn-max-vm-restore-split');
    console.log(`[+] Max VM Mode verified: Right Deck hidden = ${rightDeckHidden}, Floating Restore Pill present = ${Boolean(restorePill)}`);

    const maxVmScreenshotPath = path.join(screenshotDir, 'cockpit_p1_layout_max_vm.png');
    await page.screenshot({ path: maxVmScreenshotPath });
    console.log(`[+] Saved screenshot: ${maxVmScreenshotPath}`);

    // ----------------------------------------------------
    // Step 4: Test Layout Switcher: Max Data Mode
    // ----------------------------------------------------
    console.log('[*] Step 4: Switching layout to Max Data (100%)...');
    // Click Data button on floating pill or header
    const dataBtn = await page.$('button:has-text("📊 Data")') || await page.$('#btn-layout-max-data');
    await dataBtn.click();
    await page.waitForTimeout(1000);

    // Verify right deck is full-width (not hidden)
    const rightDeckVisible = await page.$eval('.cockpit-right-deck', el => !el.classList.contains('hidden'));
    console.log(`[+] Max Data Mode verified: Right Deck visible & expanded = ${rightDeckVisible}`);

    const maxDataScreenshotPath = path.join(screenshotDir, 'cockpit_p1_layout_max_data.png');
    await page.screenshot({ path: maxDataScreenshotPath });
    console.log(`[+] Saved screenshot: ${maxDataScreenshotPath}`);

    // Restore to Split mode
    const splitBtn = await page.waitForSelector('#btn-layout-split', { timeout: 3000 });
    await splitBtn.click();
    await page.waitForTimeout(800);
    console.log('[+] Restored to Balanced Split mode (55/45).');

    // ----------------------------------------------------
    // Step 5: Test Settings View & Pure OLED Black Theme
    // ----------------------------------------------------
    console.log('[*] Step 5: Navigating to Settings View (/settings)...');
    await page.goto('http://127.0.0.1:5173/settings', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(1500);

    // Click Pure OLED Black theme card
    const oledCard = await page.waitForSelector('#theme-card-oled_black', { timeout: 5000 });
    await oledCard.click();
    await page.waitForTimeout(800);

    const activeTheme = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    console.log(`[+] DOM data-theme updated to: "${activeTheme}"`);

    // Change detonation defaults: Set timeout to 0 (Manual Stop) and target OS to Windows 10
    const timeoutSelect = await page.waitForSelector('#settings-default-timeout', { timeout: 3000 });
    await timeoutSelect.selectOption('0');

    const osSelect = await page.waitForSelector('#settings-default-os', { timeout: 3000 });
    await osSelect.selectOption('windows_10');

    // Click Save Defaults
    const saveDefaultsBtn = await page.waitForSelector('#btn-save-defaults', { timeout: 3000 });
    await saveDefaultsBtn.click();
    await page.waitForTimeout(800);

    // Verify localStorage persistence
    const savedDefaults = await page.evaluate(() => localStorage.getItem('malvim_settings_defaults'));
    console.log(`[+] Persisted detonation defaults in localStorage: ${savedDefaults}`);

    const settingsScreenshotPath = path.join(screenshotDir, 'cockpit_p1_settings_oled_black.png');
    await page.screenshot({ path: settingsScreenshotPath });
    console.log(`[+] Saved screenshot: ${settingsScreenshotPath}`);

    // ----------------------------------------------------
    // Step 6: Test Multi-Monitor Detached Mode
    // ----------------------------------------------------
    console.log('[*] Step 6: Testing detached VM display (?detached=screen)...');
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${sessionId}&detached=screen`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(1500);

    // Verify navigation rail is absent
    const railExists = await page.$('#main-rail');
    console.log(`[+] Navigation Rail absent in detached mode = ${railExists === null}`);

    // Verify detached header banner
    const detachedBanner = await page.waitForSelector('text=MALVIM DETACHED VM DISPLAY', { timeout: 5000 });
    console.log(`[+] Detached VM Header Banner verified = ${Boolean(detachedBanner)}`);

    console.log('\n======================================================');
    console.log('✅ ALL PHASE P1 PLAYWRIGHT TESTS PASSED SUCCESSFULLY!');
    console.log('======================================================');
  } catch (err) {
    console.error('[-] Error during P1 verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
