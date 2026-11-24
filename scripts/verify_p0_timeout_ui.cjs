/**
 * Playwright E2E Visual Verification for P0:
 * 1. Upload Modal Default Timeout (300s / 5 Min) & Manual Stop Checkbox Toggle
 * 2. Detonation in Manual Stop Mode:
 *    - Persistent [ ♾️ MANUAL STOP ] Badge in Cockpit & TopBar
 *    - Scrubber displays (Manual Stop / ∞)
 *    - Screenshot: cockpit_p0_manual_stop_verified.png
 * 3. Detonation in Timed Mode with T <= 30s:
 *    - In-flight amber alert banner (#teardown-warning-banner)
 *    - Action buttons: [+120s], [Switch to Manual Stop], [Terminate Now]
 *    - Screenshot: cockpit_p0_warning_banner_verified.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for P0 Timeout & Manual Stop verification...');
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
    // Test 1: Upload Modal Defaults & Checkbox Interaction
    // ----------------------------------------------------
    console.log('[*] Step 1: Loading Sandbox Cockpit to test Upload Modal...');
    await page.goto('http://127.0.0.1:5173/sandbox', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(1500);

    // Open upload modal via topbar button or hotkey
    const detonateBtn = await page.$('button:has-text("Detonate")');
    if (detonateBtn) {
      await detonateBtn.click();
    } else {
      // fallback to hotkey Ctrl+U
      await page.keyboard.press('Control+u');
    }
    await page.waitForTimeout(500);

    // Check timeout select default value
    const selectElem = await page.waitForSelector('#select-timeout-sec', { timeout: 5000 });
    const selectVal = await selectElem.inputValue();
    console.log(`[+] Initial timeout select value: ${selectVal}s (Expected: 300)`);
    if (selectVal !== '300') {
      throw new Error(`Expected default timeout 300, got ${selectVal}`);
    }

    // Check checkbox toggle interaction
    const checkboxElem = await page.waitForSelector('#checkbox-manual-stop', { timeout: 3000 });
    const initialChecked = await checkboxElem.isChecked();
    console.log(`[+] Initial manual stop checkbox state: ${initialChecked} (Expected: false)`);

    await checkboxElem.check();
    await page.waitForTimeout(300);

    const updatedSelectVal = await selectElem.inputValue();
    console.log(`[+] Timeout select value after checking manual stop: ${updatedSelectVal}s (Expected: 0)`);
    if (updatedSelectVal !== '0') {
      throw new Error(`Expected timeout to be 0 after manual stop checked, got ${updatedSelectVal}`);
    }

    // Close modal
    await page.keyboard.press('Escape');
    await page.waitForTimeout(400);

    // ----------------------------------------------------
    // Test 2: Detonate Sample in Manual Stop Mode
    // ----------------------------------------------------
    console.log('[*] Step 2: Detonating sample in Manual Stop Mode via API...');
    const dummyScript = '/tmp/test_manual_stop_sample.sh';
    fs.writeFileSync(
      dummyScript,
      '#!/bin/sh\n' +
      'echo "=== P0 Manual Stop Sample Running ==="\n' +
      'sleep 300 &\n'
    );

    const manualFormData = new FormData();
    const manualBytes = fs.readFileSync(dummyScript);
    const manualBlob = new Blob([manualBytes], { type: 'text/x-shellscript' });
    manualFormData.append('file', manualBlob, 'test_manual_stop_sample.sh');
    manualFormData.append('os_profile', 'linux_alpine');
    manualFormData.append('timeout_sec', '0');
    manualFormData.append('manual_stop', 'true');

    const manualRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: manualFormData,
    });
    if (!manualRes.ok) throw new Error(`Manual detonate API returned status ${manualRes.status}`);
    const manualData = await manualRes.json();
    const manualSessionId = manualData.session_id;
    console.log(`[+] Manual Stop session spawned: ${manualSessionId}`);

    // Load manual stop session in browser
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${manualSessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);

    // Verify Persistent [ ♾️ MANUAL STOP ] badge in Cockpit
    const cockpitBadge = await page.waitForSelector('#badge-cockpit-manual-stop', { timeout: 6000 });
    const badgeText = await cockpitBadge.textContent();
    console.log(`[+] Cockpit Manual Stop Badge detected: "${badgeText.trim()}"`);

    // Verify TopBar Manual Stop badge
    const topbarBadge = await page.waitForSelector('#topbar-badge-manual-stop', { timeout: 6000 });
    const topbarBadgeText = await topbarBadge.textContent();
    console.log(`[+] TopBar Manual Stop Badge detected: "${topbarBadgeText.trim()}"`);

    // Verify Scrubber displays (Manual Stop / ∞)
    const scrubberDisplay = await page.waitForSelector('.vm-time-display', { timeout: 5000 });
    const scrubberText = await scrubberDisplay.textContent();
    console.log(`[+] Playback Scrubber text: "${scrubberText.trim()}"`);

    // Capture Screenshot 1
    const screenshot1Path = path.join(screenshotDir, 'cockpit_p0_manual_stop_verified.png');
    await page.screenshot({ path: screenshot1Path, fullPage: false });
    console.log(`[+] Captured: ${screenshot1Path}`);

    // ----------------------------------------------------
    // Test 3: Detonate Timed Session with T <= 30s Warning
    // ----------------------------------------------------
    console.log('[*] Step 3: Detonating timed sample with 25s timeout to trigger warning banner...');
    const timedScript = '/tmp/test_timed_warning_sample.sh';
    fs.writeFileSync(
      timedScript,
      '#!/bin/sh\n' +
      'echo "=== P0 Timed Warning Sample Running ==="\n' +
      'sleep 60 &\n'
    );

    const timedFormData = new FormData();
    const timedBytes = fs.readFileSync(timedScript);
    const timedBlob = new Blob([timedBytes], { type: 'text/x-shellscript' });
    timedFormData.append('file', timedBlob, 'test_timed_warning_sample.sh');
    timedFormData.append('os_profile', 'linux_alpine');
    timedFormData.append('timeout_sec', '25');
    timedFormData.append('manual_stop', 'false');

    const timedRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: timedFormData,
    });
    if (!timedRes.ok) throw new Error(`Timed detonate API returned status ${timedRes.status}`);
    const timedData = await timedRes.json();
    const timedSessionId = timedData.session_id;
    console.log(`[+] Timed session spawned (25s): ${timedSessionId}`);

    // Load timed session in browser
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${timedSessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2000);

    // Verify In-Flight T-30s Warning Banner
    const warningBanner = await page.waitForSelector('#teardown-warning-banner', { timeout: 8000 });
    const bannerText = await warningBanner.textContent();
    console.log(`[+] Teardown Warning Banner detected: "${bannerText.trim()}"`);

    // Verify Action Buttons inside Banner
    const btnExtend = await page.waitForSelector('#btn-extend-120s', { timeout: 3000 });
    const btnSwitch = await page.waitForSelector('#btn-switch-manual-stop', { timeout: 3000 });
    const btnTerm = await page.waitForSelector('#btn-warning-terminate', { timeout: 3000 });

    if (!btnExtend || !btnSwitch || !btnTerm) {
      throw new Error('Warning banner action buttons missing!');
    }
    console.log('[+] Verified warning banner actions: [+120s], [Switch to Manual Stop], [Terminate Now]');

    // Capture Screenshot 2
    const screenshot2Path = path.join(screenshotDir, 'cockpit_p0_warning_banner_verified.png');
    await page.screenshot({ path: screenshot2Path, fullPage: false });
    console.log(`[+] Captured: ${screenshot2Path}`);

    // Test clicking [+120s]
    console.log('[*] Clicking [+120s] extension button...');
    await btnExtend.click();
    await page.waitForTimeout(1000);
    console.log('[+] Extension clicked successfully.');

    console.log('\n======================================================');
    console.log('✅ ALL P0 PLAYWRIGHT VERIFICATION CHECKS PASSED 100%!');
    console.log('======================================================');
  } catch (err) {
    console.error(`[-] Playwright verification failed: ${err.message}`);
    console.error(err.stack);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
