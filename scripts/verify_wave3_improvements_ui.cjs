/**
 * Playwright Visual Verification Script for Wave 3 Improvements:
 * 1. Tactical Vim Keybindings & KeybindingsHelpModal
 * 2. In-Flight Carve to CyberChef Direct Pipe
 * 3. Network Traffic Deck Protocol Filters, Search & PCAP/Keylog Export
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
    viewport: { width: 1600, height: 960 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();
  page.on('console', (msg) => {
    const text = msg.text();
    if (text.includes('error') || text.includes('Error')) {
      console.log('[CONSOLE ERROR]', text);
    }
  });

  try {
    // ----------------------------------------------------
    // PART 1: Navigate to Cockpit
    // ----------------------------------------------------
    console.log('[*] Navigating to http://127.0.0.1:5173/sandbox ...');
    await page.goto('http://127.0.0.1:5173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1500);

    // ----------------------------------------------------
    // PART 2: Test Tactical Vim Keybindings Help Modal (?)
    // ----------------------------------------------------
    console.log('[*] Testing keybinding "?" to open Tactical Keybindings Help Modal...');
    // Focus page body and trigger '?'
    await page.keyboard.press('?');
    await page.waitForTimeout(600);

    const helpModal = page.locator('#tactical-keybindings-modal, [data-testid="hotkey-help-modal"]').first();
    const isVisible = await helpModal.isVisible();
    console.log(`[*] Keybindings modal visible: ${isVisible}`);

    if (isVisible) {
      const modalShotPath = path.join(ARTIFACT_DIR, 'cockpit_keybindings_help_modal.png');
      await page.screenshot({ path: modalShotPath, fullPage: false });
      console.log(`[+] Captured: ${modalShotPath}`);

      // Dismiss modal with Escape
      console.log('[*] Dismissing modal with Escape key...');
      await page.keyboard.press('Escape');
      await page.waitForTimeout(500);
    }

    // ----------------------------------------------------
    // PART 3: Test Layout Mode Keybindings (1, 2, 3)
    // ----------------------------------------------------
    console.log('[*] Testing layout hotkey "2" (Max VM)...');
    await page.keyboard.press('2');
    await page.waitForTimeout(500);

    console.log('[*] Testing layout hotkey "1" (Split Screen)...');
    await page.keyboard.press('1');
    await page.waitForTimeout(500);

    // ----------------------------------------------------
    // PART 4: Test Network Traffic Deck & Protocol Filters
    // ----------------------------------------------------
    console.log('[*] Navigating to Network Causality Tab...');
    const networkTab = page.locator('#tab-causality-network, .ptab:has-text("Network")').first();
    await networkTab.click();
    await page.waitForTimeout(1000);

    // Verify presence of protocol pills
    const allPill = page.locator('#btn-proto-all');
    const dnsPill = page.locator('#btn-proto-dns');
    const httpPill = page.locator('#btn-proto-http');
    const httpsPill = page.locator('#btn-proto-https');
    const pcapBtn = page.locator('#btn-download-pcap');
    const sslKeylogBtn = page.locator('#btn-export-sslkeylog');
    const searchInput = page.locator('#input-network-search');

    console.log(`[*] Protocol pills: ALL=${await allPill.count()}, DNS=${await dnsPill.count()}, PCAP=${await pcapBtn.count()}, Keylog=${await sslKeylogBtn.count()}`);

    // Click on DNS filter pill
    if (await dnsPill.count() > 0) {
      await dnsPill.click();
      await page.waitForTimeout(400);
      await allPill.click();
      await page.waitForTimeout(400);
    }

    // Capture Network Deck with Protocol Filters & Direct Download Actions
    const netShotPath = path.join(ARTIFACT_DIR, 'network_deck_protocol_filters.png');
    await page.screenshot({ path: netShotPath, fullPage: false });
    console.log(`[+] Captured: ${netShotPath}`);

    console.log('[✓] Wave 3 visual verification completed successfully.');
  } catch (err) {
    console.error('[-] Error during Playwright run:', err);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

run();
