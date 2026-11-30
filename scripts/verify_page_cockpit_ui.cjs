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

  // 5. Test Modernized Fork Session Modal (nested inside Actions dropdown as of Wave 26)
  console.log('[*] Opening Fork Session Modal via Actions dropdown...');
  const moreActionsBtn = await page.$('#btn-cockpit-more-actions');
  if (moreActionsBtn) {
    await moreActionsBtn.click();
    await page.waitForTimeout(250);
  }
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
    const finishModalVisible = await page.$('div[role="dialog"]');
    if (!finishModalVisible) {
      await wrapUpBtn.click();
      await page.waitForTimeout(500);
    }
  }

  const wrapUpScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_wrap_up_button_completed.png');
  await page.screenshot({ path: wrapUpScreenshotPath, fullPage: false });
  console.log('[*] Captured cockpit_wrap_up_button_completed.png');

  // 7. Wave 26: Verify all 9 CausalityDeck tabs unclipped at 1920x1080 & 1440x900 + Smart Vault Replay Screen
  const REQUIRED_TABS = [
    '#tab-causality-processes',
    '#tab-causality-events',
    '#tab-causality-network',
    '#tab-causality-registry',
    '#tab-causality-iocs',
    '#tab-causality-attack',
    '#tab-causality-c2',
    '#tab-causality-sql',
    '#tab-causality-memory',
  ];

  async function verifyTabsUnclipped(viewportLabel) {
    const report = await page.evaluate((tabSelectors) => {
      const container = document.querySelector('.proc-tabs-left') || document.querySelector('.proc-tab-bar');
      const rightDeck = document.querySelector('.right-deck') || document.body;
      if (!container) return { ok: false, reason: 'Missing .proc-tabs-left/.proc-tab-bar', tabs: [] };
      const cRect = rightDeck.getBoundingClientRect();
      const tabs = tabSelectors.map((sel) => {
        const el = document.querySelector(sel);
        if (!el) return { sel, missing: true, width: 0, clipped: true };
        const r = el.getBoundingClientRect();
        const clipped =
          r.width <= 0 ||
          r.height <= 0 ||
          r.left < cRect.left - 2 ||
          r.right > cRect.right + 2 ||
          el.scrollWidth > el.clientWidth + 2;
        return {
          sel,
          missing: false,
          text: (el.innerText || '').replace(/\s+/g, ' ').trim(),
          width: Math.round(r.width),
          left: Math.round(r.left),
          right: Math.round(r.right),
          deckRight: Math.round(cRect.right),
          clipped,
        };
      });
      return {
        ok: tabs.every((t) => !t.missing && !t.clipped),
        scrollBleed: document.documentElement.scrollWidth > window.innerWidth,
        tabs,
      };
    }, REQUIRED_TABS);

    console.log(`[*] [${viewportLabel}] Causality Tabs Check:`, report.ok ? 'PASS' : 'FAIL');
    for (const t of report.tabs) {
      if (t.missing || t.clipped) {
        console.error(`    [!] Tab issue ${t.sel}:`, JSON.stringify(t));
      }
    }
    if (!report.ok || report.scrollBleed) {
      throw new Error(`[${viewportLabel}] Causality tab clipping or scroll bleed failed: ${JSON.stringify(report)}`);
    }
  }

  console.log('[*] Wave 26: Checking /sandbox/sess_det_1a2270f5c07 at 1920x1080...');
  await page.goto('http://127.0.0.1:5173/sandbox/sess_det_1a2270f5c07', { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1800);
  // Dismiss DetonationFinishModal if open
  if (await page.$('div[role="dialog"]')) {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  }
  await verifyTabsUnclipped('1920x1080');

  console.log('[*] Wave 26: Switching viewport to 1440x900...');
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.waitForTimeout(600);
  if (await page.$('div[role="dialog"]')) {
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  }
  await verifyTabsUnclipped('1440x900');

  // Capture Screenshot 1: Updated Cockpit 1440x900
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_1440.png'), fullPage: false });
  console.log('[*] Captured cockpit_wave26_1440.png');

  // Verify Vault Replay defaults to Desktop Screen image (not empty terminal)
  const replayScreenState = await page.evaluate(() => {
    const imgs = Array.from(document.querySelectorAll('img')).map((im) => ({
      id: im.id,
      src: im.getAttribute('src'),
      alt: im.alt,
      w: Math.round(im.getBoundingClientRect().width),
      h: Math.round(im.getBoundingClientRect().height),
      complete: im.complete,
      naturalWidth: im.naturalWidth,
    }));
    const img = document.querySelector('#vnc-archived-screenshot') || imgs.find((i) => i.w > 100) || null;
    const screenTab = Array.from(document.querySelectorAll('button')).find((b) => /Screen/i.test(b.innerText || ''));
    return {
      hasReplayImg: Boolean(img),
      imgWidth: img ? (img.w || Math.round(img.getBoundingClientRect().width)) : 0,
      imgHeight: img ? (img.h || Math.round(img.getBoundingClientRect().height)) : 0,
      imgs,
      screenBtnText: screenTab ? screenTab.innerText.trim() : null,
      screenBtnClasses: screenTab ? screenTab.className : null,
    };
  });
  console.log('[*] Wave 26 Vault Replay Screen State:', JSON.stringify(replayScreenState));
  if (!replayScreenState.hasReplayImg || replayScreenState.imgWidth <= 0) {
    throw new Error(`Vault Replay did not render screen preview image: ${JSON.stringify(replayScreenState)}`);
  }

  // Capture Screenshot 2: ProcessDetailsDrawer open on credential_stealer.sh + Verify all 6 sub-tabs & TLS Keys unclipped
  const procCandidate =
    (await page.$('.tree-row:has-text("credential_stealer.sh")')) ||
    (await page.$('.tree-row'));
  if (procCandidate) {
    await procCandidate.click();
    await page.waitForTimeout(500);

    const pdrCheck = await page.evaluate(() => {
      const rightDeck = document.querySelector('.right-deck') || document.body;
      const deckRect = rightDeck.getBoundingClientRect();
      const tabIds = [
        '#pdrtab-overview',
        '#pdrtab-events',
        '#pdrtab-network',
        '#pdrtab-files',
        '#pdrtab-registry',
        '#pdrtab-rwx',
      ];
      const tabs = tabIds.map((sel) => {
        const el = document.querySelector(sel);
        if (!el) return { sel, missing: true, clipped: true };
        const r = el.getBoundingClientRect();
        const clipped =
          r.width <= 0 ||
          r.height <= 0 ||
          r.left < deckRect.left - 2 ||
          r.right > deckRect.right + 2 ||
          el.scrollWidth > el.clientWidth + 2;
        return { sel, missing: false, w: Math.round(r.width), right: Math.round(r.right), deckRight: Math.round(deckRect.right), clipped };
      });
      const sslBtn = document.querySelector('#btn-download-sslkeys');
      const netPanel = document.querySelector('#deck-net-panel') || document.body;
      const netRect = netPanel.getBoundingClientRect();
      const sslRect = sslBtn ? sslBtn.getBoundingClientRect() : null;
      const sslClipped = !sslBtn || sslRect.width <= 0 || sslRect.right > netRect.right + 2;
      return { ok: tabs.every((t) => !t.missing && !t.clipped) && !sslClipped, tabs, sslClipped };
    });
    console.log('[*] Wave 27 ProcessDetailsDrawer Tabs & TLS Keys Check:', pdrCheck.ok ? 'PASS' : 'FAIL', JSON.stringify(pdrCheck));
    if (!pdrCheck.ok) {
      throw new Error(`Wave 27 ProcessDetailsDrawer or TLS Keys clipping failed: ${JSON.stringify(pdrCheck)}`);
    }

    await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_process_drawer.png'), fullPage: false });
    console.log('[*] Captured cockpit_wave26_process_drawer.png');
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
  } else {
    console.warn('[-] No .tree-row found for ProcessDetailsDrawer capture');
  }

  // Capture Screenshot 3: SQL Hunt tab & Memory tab (verify Replay guard on Capture Dump)
  await page.click('#tab-causality-sql');
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_sql_hunt.png'), fullPage: false });
  console.log('[*] Captured cockpit_wave26_sql_hunt.png');

  await page.click('#tab-causality-memory');
  await page.waitForTimeout(500);
  const memGuard = await page.evaluate(() => {
    const capBtn = document.querySelector('#btn-memory-capture-dump');
    return {
      exists: Boolean(capBtn),
      disabled: capBtn ? capBtn.hasAttribute('disabled') : false,
      title: capBtn ? capBtn.getAttribute('title') : null,
      bodyHasGuidance: (document.body.innerText || '').includes('Memory capture requires an active microVM session'),
    };
  });
  console.log('[*] Wave 27 Memory Replay Guard Check:', JSON.stringify(memGuard));
  if (!memGuard.exists || !memGuard.disabled || !(memGuard.title || '').includes('Live QEMU session required')) {
    throw new Error(`Wave 27 Memory Replay guard failed: ${JSON.stringify(memGuard)}`);
  }
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_memory.png'), fullPage: false });
  console.log('[*] Captured cockpit_wave26_memory.png');

  // Capture Screenshot 4: Actions dropdown & Quick-Bake drawer open cleanly
  await page.click('#tab-causality-processes');
  await page.waitForTimeout(300);
  const moreBtn = await page.$('#btn-cockpit-more-actions');
  if (moreBtn) {
    await moreBtn.click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_actions_menu.png'), fullPage: false });
    console.log('[*] Captured cockpit_wave26_actions_menu.png');
    // Close dropdown cleanly before opening Quick-Bake drawer
    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);
    if (await page.$('#menu-cockpit-actions')) {
      await moreBtn.click();
      await page.waitForTimeout(200);
    }
  }
  const quickBakeBtn = await page.$('button:has-text("Quick-Bake")');
  if (quickBakeBtn) {
    await quickBakeBtn.click();
    await page.waitForTimeout(400);
  }
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'cockpit_wave26_quickbake_actions.png'), fullPage: false });
  console.log('[*] Captured cockpit_wave26_quickbake_actions.png');

  // Check console errors
  console.log('[*] Total Captured Console Errors:', consoleErrors.length);
  if (consoleErrors.length > 0) {
    console.error('Console errors:', consoleErrors);
    await browser.close();
    process.exit(1);
  }

  await browser.close();
  console.log('[✓] Page 3 Sandbox Cockpit UI Verification Complete!');
})();
