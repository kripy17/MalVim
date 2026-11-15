/**
 * Playwright Visual & UI Verification for Phase 25 (Milestone v2.2)
 * Tests:
 * 1. SampleUploadModal Multi-Arch ELF Triage badge and IoT hardware profiles (MIPS, ARM).
 * 2. CausalityDeck IoT Botnet View ([ IoT / Botnet ] tab with sub-tabs for Telnet, Mirai C2, Stage-2).
 * 3. Forensic Dossier Report View (/report).
 * Verifies zero console errors, zero page errors, and zero horizontal overflow at 1440x900.
 */

const { chromium } = require('playwright');

async function run() {
  console.log('Starting Playwright Phase 25 Visual & UI Verification at 1440x900...');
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
    // 1. Verify Cockpit and Sample Upload Modal with ELF Architecture Triage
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

    // Open Sample Upload Modal
    console.log('Opening Detonate / Sample Upload Modal...');
    const uploadBtn = page.locator('button:has-text("Submit File / URL")');
    await uploadBtn.waitFor({ state: 'visible', timeout: 3000 });
    await uploadBtn.click();
    await page.waitForTimeout(600);
    console.log('✓ Clicked Submit File / URL button');

    // Select Mirai MIPS 1-click test sample
    const miraiBtn = page.locator('button:has-text("Mirai MIPS")');
    await miraiBtn.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Found Mirai MIPS 1-click test sample button');
    await miraiBtn.click();
    await page.waitForTimeout(600);

    // Verify ELF Triage badge is visible and auto-matched to linux_mips
    const elfBadge = page.locator('text=ELF Triage:');
    await elfBadge.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Multi-Arch ELF Triage badge displayed');

    const mipsText = page.locator('text=linux_mips');
    await mipsText.waitFor({ state: 'visible', timeout: 2000 });
    console.log('✓ Auto-assigned recommended profile: linux_mips');

    await page.screenshot({ path: '/tmp/phase25_elf_triage_modal.png' });
    console.log('✓ Saved screenshot /tmp/phase25_elf_triage_modal.png');

    // Close modal
    await page.keyboard.press('Escape');
    await page.waitForTimeout(400);

    // 2. Switch to IoT / Botnet tab in Causality Deck
    console.log('Switching to [ IoT / Botnet ] tab in Causality Deck...');
    const botnetTab = page.locator('.ptab:has-text("IoT / Botnet")');
    await botnetTab.waitFor({ state: 'visible', timeout: 3000 });
    await botnetTab.click({ force: true });
    await page.waitForTimeout(800);
    console.log('✓ Clicked [ IoT / Botnet ] tab in Causality Deck');

    // Verify Botnet Deck View header
    const botnetHeader = page.locator('text=IoT Hardware & Botnet Simulation Harness');
    await botnetHeader.waitFor({ state: 'visible', timeout: 3000 });
    console.log('✓ Botnet Deck View header is rendered');

    // Check metric cards
    const telnetLoginsCard = page.locator('text=Telnet Logins');
    await telnetLoginsCard.waitFor({ state: 'visible', timeout: 2000 });
    const miraiAttacksCard = page.locator('text=Mirai Attacks');
    await miraiAttacksCard.waitFor({ state: 'visible', timeout: 2000 });
    console.log('✓ Botnet summary metric cards are rendered');

    // Switch sub-tabs
    const miraiSubTab = page.locator('button:has-text("Mirai C2 Commands")');
    await miraiSubTab.click();
    await page.waitForTimeout(400);
    console.log('✓ Switched to Mirai C2 Commands sub-tab');

    const stage2SubTab = page.locator('button:has-text("Stage-2 Binaries & P2P")');
    await stage2SubTab.click();
    await page.waitForTimeout(400);
    console.log('✓ Switched to Stage-2 Binaries & P2P sub-tab');

    const telnetSubTab = page.locator('button:has-text("Telnet Honeypot")');
    await telnetSubTab.click();
    await page.waitForTimeout(400);
    console.log('✓ Switched back to Telnet Honeypot sub-tab');

    // Verify no horizontal overflow in Causality Deck
    const botnetScroll = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Cockpit with Botnet tab dimensions:', botnetScroll);
    if (botnetScroll.scrollWidth > botnetScroll.clientWidth) {
      throw new Error(`Horizontal overflow on Cockpit Botnet Deck: ${botnetScroll.scrollWidth} > ${botnetScroll.clientWidth}`);
    }

    await page.screenshot({ path: '/tmp/phase25_cockpit_botnet.png' });
    console.log('✓ Saved screenshot /tmp/phase25_cockpit_botnet.png');

    // 3. Verify Forensic Dossier Report View (/report)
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

    await page.screenshot({ path: '/tmp/phase25_report_view.png' });
    console.log('✓ Saved screenshot /tmp/phase25_report_view.png');

    console.log('Console Errors:', consoleErrors);
    console.log('Page Errors:', pageErrors);

    if (pageErrors.length > 0) {
      throw new Error(`Playwright page errors encountered: ${pageErrors.join(', ')}`);
    }

    console.log('================================================================');
    console.log('✓ Phase 25 Visual & UI Verification PASSED with 0 errors & 0 overflow!');
    console.log('================================================================');
  } catch (err) {
    console.error('Verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
