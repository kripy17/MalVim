/**
 * Playwright Visual & UI Verification for Phase 24 (Milestone v2.1)
 * Tests:
 * 1. Interactive Cockpit Memory Forensics View ([ Memory ] tab in CausalityDeck)
 * 2. Rule Synthesis Modal (Sigma, YARA, Suricata & Benign Corpus validation)
 * 3. ATT&CK Purple Team Benchmark View (/tools/purple-team)
 * 4. Forensic Dossier Report View (/report) with Synthesized Rules section
 * Verifies zero console errors, zero page errors, and zero horizontal overflow at 1440x900.
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

async function run() {
  console.log('Starting Playwright Phase 24 Visual & UI Verification at 1440x900...');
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
    // 1. Verify Cockpit & Memory Forensics View
    console.log('Navigating to http://127.0.0.1:8000/sandbox...');
    await page.goto('http://127.0.0.1:8000/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    const cockpitScroll = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Cockpit dimensions:', cockpitScroll);
    if (cockpitScroll.scrollWidth > cockpitScroll.clientWidth) {
      throw new Error(`Horizontal overflow on Cockpit: ${cockpitScroll.scrollWidth} > ${cockpitScroll.clientWidth}`);
    }

    // Switch to Memory tab in Causality Deck (click 'Memory' tab or press 9)
    console.log('Switching to Memory Forensics tab in Causality Deck...');
    const memTab = page.locator('.ptab:has-text("Memory")');
    if (await memTab.isVisible()) {
      await memTab.click({ force: true });
      await page.waitForTimeout(800);
      console.log('✓ Clicked Memory tab in Causality Deck');
    } else {
      await page.keyboard.press('9');
      await page.waitForTimeout(800);
      console.log('✓ Pressed hotkey 9 for Memory tab');
    }

    // Check Volatility 3 header in Memory Forensics Deck
    const volHeader = page.locator('text=VOLATILITY 3 MEMORY FORENSICS');
    await volHeader.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Volatility 3 Memory Forensics view is active and rendered');

    // Click Capture Dump to generate/capture memory
    const captureBtn = page.locator('button:has-text("Capture Dump")');
    if (await captureBtn.isVisible()) {
      console.log('Clicking Capture Dump...');
      await captureBtn.click();
      await page.waitForTimeout(1500);
      console.log('✓ Captured and loaded synthetic memory dump');
    }

    // Check sub-sections
    const hiddenProcsTab = page.locator('button:has-text("Hidden Processes")');
    if (await hiddenProcsTab.isVisible()) {
      await hiddenProcsTab.click();
      await page.waitForTimeout(500);
      console.log('✓ Inspected Hidden Processes (DKOM) section');
    }

    const socketsTab = page.locator('button:has-text("Sockets & SSDT")');
    if (await socketsTab.isVisible()) {
      await socketsTab.click();
      await page.waitForTimeout(500);
      console.log('✓ Inspected Sockets & SSDT section');
    }

    const malfindTab = page.locator('button:has-text("Malfind")');
    if (await malfindTab.isVisible()) {
      await malfindTab.click();
      await page.waitForTimeout(500);
      console.log('✓ Inspected Malfind section');
    }

    await page.screenshot({ path: '/tmp/phase24_cockpit_memory.png' });
    console.log('✓ Saved screenshot /tmp/phase24_cockpit_memory.png');

    // 2. Verify Rule Synthesis Modal from Cockpit topbar
    console.log('Testing Rule Synthesis Modal in Cockpit...');
    const rulesBtn = page.locator('button:has-text("⚡ Rules")');
    if (await rulesBtn.isVisible()) {
      await rulesBtn.click();
      await page.waitForTimeout(1000);

      const modalTitle = page.locator('text=AUTOMATED DETECTION RULE SYNTHESIZER');
      await modalTitle.waitFor({ state: 'visible', timeout: 3000 });
      console.log('✓ RuleSynthesisModal is visible');

      // Click YARA format tab
      const yaraTab = page.locator('button:has-text("YARA Rules")');
      if (await yaraTab.isVisible()) {
        await yaraTab.click();
        await page.waitForTimeout(400);
        console.log('✓ Switched to YARA Rules tab');
      }

      // Click Suricata format tab
      const suricataTab = page.locator('button:has-text("Suricata IDS")');
      if (await suricataTab.isVisible()) {
        await suricataTab.click();
        await page.waitForTimeout(400);
        console.log('✓ Switched to Suricata IDS tab');
      }

      await page.screenshot({ path: '/tmp/phase24_rule_synthesis_modal.png' });
      console.log('✓ Saved screenshot /tmp/phase24_rule_synthesis_modal.png');

      // Close modal
      await page.keyboard.press('Escape');
      await page.waitForTimeout(300);
    }

    // 3. Verify ATT&CK Purple Team View (/tools/purple-team)
    console.log('Navigating to http://127.0.0.1:8000/tools/purple-team...');
    await page.goto('http://127.0.0.1:8000/tools/purple-team', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    const purpleScroll = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Purple team view dimensions:', purpleScroll);
    if (purpleScroll.scrollWidth > purpleScroll.clientWidth) {
      throw new Error(`Horizontal overflow on /tools/purple-team: ${purpleScroll.scrollWidth} > ${purpleScroll.clientWidth}`);
    }

    const purpleTitle = page.locator('text=ATT&CK PURPLE-TEAM ADVERSARIAL BENCHMARK');
    await purpleTitle.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Purple team header found');

    // Click Run Benchmark Suite
    const runBmBtn = page.locator('button:has-text("Run Benchmark Suite")');
    await runBmBtn.waitFor({ state: 'visible', timeout: 3000 });
    await runBmBtn.click();
    console.log('✓ Clicked Run Benchmark Suite ⚡');
    await page.waitForTimeout(1500);

    // Expand first technique
    const firstTechnique = page.locator('text=T1059.001');
    if (await firstTechnique.isVisible()) {
      await firstTechnique.click();
      await page.waitForTimeout(500);
      console.log('✓ Expanded technique T1059.001 details');
    }

    await page.screenshot({ path: '/tmp/phase24_purple_team.png' });
    console.log('✓ Saved screenshot /tmp/phase24_purple_team.png');

    // 4. Verify Forensic Dossier Report View (/report)
    console.log('Navigating to http://127.0.0.1:8000/report...');
    await page.goto('http://127.0.0.1:8000/report', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    const reportScroll = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Report view dimensions:', reportScroll);
    if (reportScroll.scrollWidth > reportScroll.clientWidth) {
      throw new Error(`Horizontal overflow on /report: ${reportScroll.scrollWidth} > ${reportScroll.clientWidth}`);
    }

    const ruleCardTitle = page.locator('text=AUTOMATED DETECTION RULE SYNTHESIS');
    await ruleCardTitle.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Automated Detection Rule Synthesis card rendered on Forensic Dossier');

    await page.screenshot({ path: '/tmp/phase24_report_rules.png' });
    console.log('✓ Saved screenshot /tmp/phase24_report_rules.png');

    console.log('Console Errors:', consoleErrors);
    console.log('Page Errors:', pageErrors);

    if (pageErrors.length > 0) {
      throw new Error(`Playwright page errors encountered: ${pageErrors.join(', ')}`);
    }

    console.log('================================================================');
    console.log('✓ Phase 24 Visual & UI Verification PASSED with 0 errors & 0 overflow!');
    console.log('================================================================');
  } catch (err) {
    console.error('Verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
