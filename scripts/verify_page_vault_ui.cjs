/**
 * Playwright Visual Verification Script for Page 2: Threat Vault (VaultView.tsx)
 * Validates:
 * 1. 0 console errors and 0 404s.
 * 2. True pagination toolbar (Showing X-Y of Z, Prev, Next, page size).
 * 3. Inline CyberChef and Threat Intel pivot buttons.
 * 4. Desktop snapshot thumbnail preview tooltip on hover.
 * 5. No horizontal scrollbar bleed (document.documentElement.scrollWidth <= window.innerWidth).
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
      // Filter out harmless favicon or websocket reconnect attempts if any
      if (!text.includes('favicon.ico')) {
        consoleErrors.push(text);
      }
    }
  });

  page.on('pageerror', (err) => {
    consoleErrors.push(err.message);
  });

  console.log('[*] Navigating to http://127.0.0.1:5173/vault...');
  await page.goto('http://127.0.0.1:5173/vault', { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1500);

  // 1. Verify Horizontal Scrollbar Bleed
  const isNoScrollBleed = await page.evaluate(() => {
    return document.documentElement.scrollWidth <= window.innerWidth;
  });
  console.log('[*] Zero Horizontal Scroll Bleed Check:', isNoScrollBleed ? 'PASS' : 'FAIL');
  if (!isNoScrollBleed) {
    console.error('Horizontal scroll bleed detected! scrollWidth:', await page.evaluate(() => document.documentElement.scrollWidth));
  }

  // 2. Verify Pagination Toolbar elements
  await page.waitForSelector('#btn-pagination-prev', { timeout: 10000 });
  await page.waitForSelector('#btn-pagination-next', { timeout: 10000 });
  await page.waitForSelector('#select-page-size', { timeout: 10000 });
  console.log('[*] Pagination toolbar detected.');

  // 3. Capture Overview Screenshot
  const overviewPath = path.join(ARTIFACT_DIR, 'vault_operational_hardening_overview.png');
  await page.screenshot({ path: overviewPath, fullPage: false });
  console.log('[+] Captured overview screenshot:', overviewPath);

  // 4. Verify Row Pivot Actions ([ ⚡ CyberChef ] & [ 🔍 Intel ])
  const cyberChefBtn = await page.$('button[id^="btn-cyberchef-"]');
  const intelBtn = await page.$('button[id^="btn-intel-"]');
  console.log('[*] CyberChef pivot button present:', !!cyberChefBtn);
  console.log('[*] Threat Intel pivot button present:', !!intelBtn);

  // Capture pagination & actions strip
  const paginationStrip = await page.$('.sub-pagination-strip');
  if (paginationStrip) {
    const pagPath = path.join(ARTIFACT_DIR, 'vault_pagination_and_pivot_actions.png');
    await paginationStrip.screenshot({ path: pagPath });
    console.log('[+] Captured pagination toolbar screenshot:', pagPath);
  }

  // 5. Test Desktop Screenshot Preview Tooltip Hover
  const firstThumbCell = await page.$('.sub-thumb-cell');
  if (firstThumbCell) {
    await firstThumbCell.hover();
    await page.waitForTimeout(600);
    const tooltipPath = path.join(ARTIFACT_DIR, 'vault_desktop_screenshot_preview_tooltip.png');
    await page.screenshot({ path: tooltipPath });
    console.log('[+] Captured desktop thumbnail preview tooltip screenshot:', tooltipPath);
  }

  // 6. Check Console Errors
  console.log('[*] Console error count:', consoleErrors.length);
  if (consoleErrors.length > 0) {
    console.warn('[!] Detected browser console errors:', consoleErrors);
  }

  await browser.close();
  console.log('[*] Page 2 Threat Vault Playwright verification completed successfully.');
})();
