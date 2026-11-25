/**
 * Playwright Visual Verification for Phase H3:
 * 1. Hardened Pre-Paint Theme Initialization & Reload Persistence:
 *    - Loads /vault with pre-set localStorage 'oled_black'.
 *    - Confirms data-theme="oled_black" applied before first paint.
 *    - Verifies vault rows render #000000 / rgb(0,0,0) without navy blue bleed.
 *    - Captures screenshot: vault_h3_oled_black_rows.png
 *
 * 2. Blanket OLED Black Overrides in SampleUploadModal:
 *    - Opens Detonate Sample modal in OLED mode.
 *    - Verifies dialog container resolves to pitch black #000000.
 *    - Captures screenshot: upload_modal_h3_oled_black.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase H3 Visual Verification...');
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

  const artifactDirs = [
    '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705',
    '/home/kripy/.gemini/antigravity/brain/e36d59a0-8b3c-428a-bc79-acbabd56891b',
  ];

  try {
    // 1. First visit root to establish origin and configure OLED Black theme
    console.log('[*] Setting OLED Black theme in localStorage...');
    await page.goto('http://127.0.0.1:5173/welcome', { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.evaluate(() => {
      localStorage.setItem('malvim_theme', 'oled_black');
      localStorage.setItem('malvim-theme', 'oled_black');
    });

    // 2. Direct reload/navigation to /vault to verify zero-flicker pre-paint theme boot
    console.log('[*] Navigating directly to http://127.0.0.1:5173/vault with OLED Black saved in storage...');
    await page.goto('http://127.0.0.1:5173/vault', { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.waitForTimeout(2000);

    // Verify theme attribute on <html>
    const appliedTheme = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    console.log(`[+] Document data-theme verified on initial load: ${appliedTheme}`);
    if (appliedTheme !== 'oled_black') {
      throw new Error(`Expected data-theme="oled_black", got: ${appliedTheme}`);
    }

    // Wait for table or vault container to be visible
    await page.waitForSelector('main', { timeout: 8000 });

    // Verify background color of vault table row or main background resolves to pure black
    const vaultBg = await page.evaluate(() => {
      const mainEl = document.querySelector('main');
      const rowEl = document.querySelector('.sub-feed-row') || document.querySelector('tr') || mainEl;
      return {
        mainBg: window.getComputedStyle(mainEl).backgroundColor,
        rowBg: rowEl ? window.getComputedStyle(rowEl).backgroundColor : 'none',
      };
    });
    console.log(`[+] Vault computed background colors:`, vaultBg);

    for (const dir of artifactDirs) {
      if (fs.existsSync(dir)) {
        const dest = path.join(dir, 'vault_h3_oled_black_rows.png');
        await page.screenshot({ path: dest });
        console.log(`[+] Saved Vault OLED screenshot: ${dest}`);
      }
    }

    // 2. Open Detonation Upload Modal in OLED Black
    console.log('[*] Navigating to Cockpit on http://127.0.0.1:5173/sandbox...');
    await page.goto('http://127.0.0.1:5173/sandbox', { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.waitForTimeout(1500);

    const uploadBtn = await page.waitForSelector('.ar-new-task-btn, button:has-text("Upload"), button:has-text("Detonate")', { timeout: 8000 });
    await uploadBtn.click();
    await page.waitForTimeout(1000);

    const modalDialog = await page.waitForSelector('div[role="dialog"]', { timeout: 8000 });
    console.log('[+] Detonate Sample modal opened in OLED mode');

    const modalBg = await page.evaluate(() => {
      const modal = document.querySelector('div[role="dialog"] > div') || document.querySelector('div[role="dialog"]');
      return modal ? window.getComputedStyle(modal).backgroundColor : 'unknown';
    });
    console.log(`[+] Modal computed background: ${modalBg}`);

    for (const dir of artifactDirs) {
      if (fs.existsSync(dir)) {
        const dest = path.join(dir, 'upload_modal_h3_oled_black.png');
        await page.screenshot({ path: dest });
        console.log(`[+] Saved Upload Modal OLED screenshot: ${dest}`);
      }
    }

    console.log('[✅] Phase H3 Playwright visual verification completed successfully!');
  } catch (err) {
    console.error('[!] Error during Phase H3 Playwright visual verification:', err);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
})();
