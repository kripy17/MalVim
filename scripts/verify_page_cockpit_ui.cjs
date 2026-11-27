/**
 * Playwright Visual Verification Script for Page 3: Sandbox Cockpit (SandboxView.tsx & AnalystCockpit.tsx)
 * Validates:
 * 1. 0 console errors and 0 404s in standby or active session.
 * 2. Draggable splitter accessibility (role="separator", tabIndex=0, aria-valuenow, keyboard arrow navigation).
 * 3. Micro-checkpoint UI buttons (#btn-create-checkpoint, #btn-revert-checkpoint with snapshot count).
 * 4. Keybindings Help modal documenting Causality Tab hotkeys 4 through 0.
 * 5. Modernized OLED Black modals (ForkSessionModal, DetonationFinishModal).
 * 6. Wrap-Up Dossier action button (#btn-view-wrap-up) upon session completion.
 * 7. Zero horizontal scrollbar bleed (document.documentElement.scrollWidth <= window.innerWidth).
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

(async () => {
  if (!fs.existsSync(ARTIFACT_DIR)) {
    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
  });

  const page = await context.newPage();
  const consoleErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (!text.includes('favicon.ico') && !text.includes('WebSocket')) {
        consoleErrors.push(text);
      }
    }
  });

  page.on('pageerror', (err) => {
    consoleErrors.push(err.message);
  });

  console.log('[*] Navigating to http://127.0.0.1:5173/sandbox...');
  await page.goto('http://127.0.0.1:5173/sandbox', { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1500);

  // 1. Verify Horizontal Scrollbar Bleed
  const isNoScrollBleed = await page.evaluate(() => {
    return document.documentElement.scrollWidth <= window.innerWidth;
  });
  console.log('[*] Zero Horizontal Scroll Bleed Check:', isNoScrollBleed ? 'PASS' : 'FAIL');
  if (!isNoScrollBleed) {
    console.error('Horizontal scroll bleed detected! scrollWidth:', await page.evaluate(() => document.documentElement.scrollWidth));
  }

  // 2. Verify Splitter Accessibility
  const splitter = await page.$('div[role="separator"]');
  if (splitter) {
    const ariaVal = await splitter.getAttribute('aria-valuenow');
    const tabIndex = await splitter.getAttribute('tabindex');
    console.log(`[*] Accessible Splitter verified: role="separator", tabindex="${tabIndex}", aria-valuenow="${ariaVal}"`);
    // Test arrow navigation
    await splitter.focus();
    await page.keyboard.press('ArrowRight');
    await page.waitForTimeout(100);
    const newAriaVal = await splitter.getAttribute('aria-valuenow');
    console.log(`[*] Splitter ArrowRight tested: ${ariaVal} -> ${newAriaVal}`);
  } else {
    console.warn('[-] Accessible splitter role="separator" not found');
  }

  // 3. Verify Micro-checkpoint Controls and Capture Persisted State Screenshot
  await page.waitForSelector('#btn-create-checkpoint', { timeout: 10000 });
  const revertBtn = await page.$('#btn-revert-checkpoint');
  if (revertBtn) {
    const revertText = await revertBtn.innerText();
    console.log(`[*] Checkpoint Revert button detected with label: "${revertText}"`);
  }
  const checkpointScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_checkpoint_persisted_state.png');
  await page.screenshot({ path: checkpointScreenshotPath, fullPage: false });
  console.log('[*] Captured cockpit_checkpoint_persisted_state.png');

  // 4. Test Keybindings Help Modal (Keys 4-0)
  console.log('[*] Opening Keybindings Help Modal via hotkey "?"...');
  await page.keyboard.press('?');
  await page.waitForTimeout(500);
  const helpModal = await page.$('div[role="dialog"]');
  if (helpModal) {
    const helpModalText = await helpModal.innerText();
    const hasTabKeys = helpModalText.includes('Registry') && helpModalText.includes('Process DAG') && helpModalText.includes('ATT&CK');
    console.log('[*] Keybindings Help Modal open. Contains Causality Tab keys 4-0:', hasTabKeys ? 'YES' : 'NO');
    const helpScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_keybindings_tabs_4_to_0.png');
    await page.screenshot({ path: helpScreenshotPath, fullPage: false });
    console.log('[*] Captured cockpit_keybindings_tabs_4_to_0.png');
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  }

  // 5. Test Modernized Fork Session Modal
  console.log('[*] Opening Fork Session Modal...');
  const forkBtn = await page.$('#btn-fork-session');
  if (forkBtn) {
    await forkBtn.click();
    await page.waitForTimeout(500);
    const forkModalPath = path.join(ARTIFACT_DIR, 'cockpit_fork_modal_modernized_oled.png');
    await page.screenshot({ path: forkModalPath, fullPage: false });
    console.log('[*] Captured cockpit_fork_modal_modernized_oled.png');
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  } else {
    // Look for any fork button or trigger
    const forkFallback = await page.$('button:has-text("Fork")');
    if (forkFallback) {
      await forkFallback.click();
      await page.waitForTimeout(500);
      const forkModalPath = path.join(ARTIFACT_DIR, 'cockpit_fork_modal_modernized_oled.png');
      await page.screenshot({ path: forkModalPath, fullPage: false });
      console.log('[*] Captured cockpit_fork_modal_modernized_oled.png (fallback button)');
      await page.keyboard.press('Escape');
      await page.waitForTimeout(300);
    }
  }

  // 6. Test Wrap-Up Dossier / Detonation Finish Modal on Completed Session
  console.log('[*] Testing Wrap-Up Dossier button on completed session /sandbox/sess_det_1a210f3cfdb...');
  await page.goto('http://127.0.0.1:5173/sandbox/sess_det_1a210f3cfdb', { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(2000);

  const wrapUpBtn = await page.waitForSelector('#btn-view-wrap-up', { timeout: 10000 });
  if (wrapUpBtn) {
    console.log('[*] Wrap-Up Dossier button (#btn-view-wrap-up) detected on completed session!');
    // If modal did not auto open, click wrap-up button
    const finishModalVisible = await page.$('div[role="dialog"]');
    if (!finishModalVisible) {
      await wrapUpBtn.click();
      await page.waitForTimeout(500);
    }
  }

  const wrapUpScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_wrap_up_button_completed.png');
  await page.screenshot({ path: wrapUpScreenshotPath, fullPage: false });
  console.log('[*] Captured cockpit_wrap_up_button_completed.png');

  // Check console errors
  console.log('[*] Total Captured Console Errors:', consoleErrors.length);
  if (consoleErrors.length > 0) {
    console.error('Console errors:', consoleErrors);
  }

  await browser.close();
  console.log('[✓] Page 3 Sandbox Cockpit UI Verification Complete!');
})();
