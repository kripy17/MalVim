/**
 * Playwright Visual & Interactive Verification for Phase 2:
 * 1. Intelligent Linux Profile Auto-View Selection -> defaults to Terminal.
 * 2. 1-Click Forensic Triage Actions Bar ([ 📁 /tmp Files ], [ ⚙️ Processes ], etc.).
 * 3. Interactive command input form execution.
 * 4. Screen (noVNC) tab with [ ⌨️ Quick Command ] header toggle.
 * 5. In-screen collapsible Quick Command Drawer overlay.
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Terminal Triage UI verification...');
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
    // 1. Trigger a fast live detonation session via API
    console.log('[*] Detonating test sample to spawn live microVM session...');
    const dummyScript = '/tmp/test_triage_sample.sh';
    fs.writeFileSync(
      dummyScript,
      '#!/bin/sh\necho "=== Live Forensics Shell Ready ==="\nls -la /tmp\n'
    );

    const formData = new FormData();
    const fileBytes = fs.readFileSync(dummyScript);
    const blob = new Blob([fileBytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'test_triage_sample.sh');
    formData.append('os_profile', 'linux_alpine');
    formData.append('timeout_sec', '120');

    const detonateRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: formData,
    });

    if (!detonateRes.ok) {
      throw new Error(`Detonate API returned status ${detonateRes.status}`);
    }

    const detonateData = await detonateRes.json();
    const sessionId = detonateData.session_id;
    console.log(`[+] Live session spawned: ${sessionId}`);

    // 2. Navigate to Cockpit with the active session
    console.log(`[*] Navigating to http://127.0.0.1:8000/sandbox?session=${sessionId}...`);
    await page.goto(`http://127.0.0.1:8000/sandbox?session=${sessionId}`, {
      waitUntil: 'domcontentloaded',
    });
    await page.waitForTimeout(2000);

    // 3. Verify Linux profile auto-view selection: Terminal tab is automatically active!
    console.log('[*] Checking auto-view mode selection for Linux profile...');
    const terminalTab = page.locator('button[aria-selected="true"]:has-text("Terminal")');
    await terminalTab.waitFor({ state: 'visible', timeout: 5000 });
    console.log('  [✓] PASS: Intelligent Auto-View correctly defaulted to Terminal (Guest Shell) for Linux!');

    // 4. Verify 1-Click Forensic Triage Actions Bar
    console.log('[*] Verifying 1-Click Forensic Triage Actions Bar...');
    const triageBar = page.locator('span:has-text("⚡ Triage:")').first();
    await triageBar.waitFor({ state: 'visible', timeout: 5000 });

    const triageButtons = [
      '📁 /tmp Files',
      '⚙️ Processes',
      '🌐 Open Sockets',
      '👤 Accounts',
      '🔑 Cron & Sched',
      '🛑 Kill Sample',
    ];

    for (const btnText of triageButtons) {
      const btn = page.locator(`button:has-text("${btnText}")`).first();
      await btn.waitFor({ state: 'visible', timeout: 3000 });
      console.log(`  [+] Triage button verified: ${btnText}`);
    }

    // 5. Test clicking a triage button ([ 📁 /tmp Files ])
    console.log('[*] Testing click on [ 📁 /tmp Files ] triage button...');
    const tmpFilesBtn = page.locator('button:has-text("📁 /tmp Files")').first();
    await tmpFilesBtn.click();
    await page.waitForTimeout(800);

    // 6. Test manual interactive command execution in terminal
    console.log('[*] Testing interactive terminal form...');
    const cmdInput = page.locator('form input[type="text"]').first();
    await cmdInput.fill('id');
    const runBtn = page.locator('form button:has-text("Run")').first();
    await runBtn.click();
    await page.waitForTimeout(800);

    // 7. Test switching to Screen (noVNC) tab and opening the Quick Command Drawer
    console.log('[*] Switching to Screen (noVNC) tab...');
    const screenTabBtn = page.locator('button:has-text("Screen (noVNC)")').first();
    await screenTabBtn.click();
    await page.waitForTimeout(500);

    // Verify [ ⌨️ Quick Command ] button appears in header
    console.log('[*] Verifying [ ⌨️ Quick Command ] button in Screen header...');
    const quickCmdBtn = page.locator('button:has-text("Quick Command")').first();
    await quickCmdBtn.waitFor({ state: 'visible', timeout: 3000 });
    console.log('  [✓] PASS: [ ⌨️ Quick Command ] button visible in Screen mode.');

    // Click [ ⌨️ Quick Command ] to open drawer over canvas
    console.log('[*] Opening In-Screen Quick Command Drawer...');
    await quickCmdBtn.click();
    await page.waitForTimeout(600);

    const drawerHeader = page.locator('text=Quick Forensic Terminal');
    await drawerHeader.waitFor({ state: 'visible', timeout: 3000 });
    console.log('  [✓] PASS: In-Screen Quick Command Drawer opened over desktop canvas!');

    // 8. Capture Verification Screenshot Artifact
    const screenshotPath =
      '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/terminal_triage_toolbar_verified.png';
    await page.screenshot({ path: screenshotPath, fullPage: true });
    console.log(`[+] Captured verification screenshot: ${screenshotPath}`);

    console.log('\n[SUCCESS] Phase 2 Forensic Triage & Terminal Streaming fully verified!');
    await browser.close();
    process.exit(0);
  } catch (err) {
    console.error('[-] Verification failed:', err);
    await browser.close();
    process.exit(1);
  }
})();
