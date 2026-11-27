const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function main() {
  console.log('[*] Launching Playwright Chromium for Retroactive Threat Hunter verification...');
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });

  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });

  try {
    // 1. Visit Retrospective Threat Hunter
    console.log('[*] Navigating to http://127.0.0.1:5173/tools/retro-hunt');
    await page.goto('http://127.0.0.1:5173/tools/retro-hunt', {
      waitUntil: 'networkidle',
      timeout: 15000,
    });

    await page.waitForTimeout(1000);

    // Verify editor presence
    await page.waitForSelector('#retro-rule-textarea');
    await page.waitForSelector('#btn-run-retro-hunt');

    // Capture Artifact 1: Overview in OLED
    const art1Path = path.join(ARTIFACT_DIR, 'retrohunt_overview_oled.png');
    await page.screenshot({ path: art1Path, fullPage: false });
    console.log('[+] Saved Artifact 1:', art1Path);

    // 2. Test Rule Type Switcher and Template Selection
    console.log('[*] Switching to YARA mode...');
    await page.click('#btn-rule-type-yara');
    await page.waitForTimeout(400);

    // Select Mimikatz YARA preset
    console.log('[*] Selecting Mimikatz YARA preset...');
    const mimikatzPreset = page.locator('#btn-preset-yara_mimikatz');
    if (await mimikatzPreset.count() > 0) {
      await mimikatzPreset.click();
      await page.waitForTimeout(400);
    }

    // Capture Artifact 2: Template Selection YARA
    const art2Path = path.join(ARTIFACT_DIR, 'retrohunt_template_selection_yara.png');
    await page.screenshot({ path: art2Path, fullPage: false });
    console.log('[+] Saved Artifact 2:', art2Path);

    // 3. Switch back to Sigma PowerShell and execute Retro Hunt
    console.log('[*] Switching to Sigma PowerShell and running hunt...');
    await page.click('#btn-rule-type-sigma');
    await page.waitForTimeout(300);
    const psPreset = page.locator('#btn-preset-sigma_powershell');
    if (await psPreset.count() > 0) {
      await psPreset.click();
      await page.waitForTimeout(300);
    }

    // Click scan button
    await page.click('#btn-run-retro-hunt');
    console.log('[*] Clicked Scan Historical Vault...');

    // Wait for hunt response or results summary bar
    await page.waitForTimeout(2000);

    // If matches exist, expand first row
    const chevron = page.locator('tbody tr').first();
    if (await chevron.count() > 0) {
      await chevron.click();
      await page.waitForTimeout(500);
    }

    // Capture Artifact 3: Scan Results and Snippets
    const art3Path = path.join(ARTIFACT_DIR, 'retrohunt_scan_results_and_snippets.png');
    await page.screenshot({ path: art3Path, fullPage: false });
    console.log('[+] Saved Artifact 3:', art3Path);

    // 4. Test Past Hunts History Drawer
    console.log('[*] Opening Past Hunts History Drawer...');
    await page.click('#btn-retro-history');
    await page.waitForTimeout(600);

    // Capture Artifact 4: History Drawer
    const art4Path = path.join(ARTIFACT_DIR, 'retrohunt_history_drawer.png');
    await page.screenshot({ path: art4Path, fullPage: false });
    console.log('[+] Saved Artifact 4:', art4Path);

    // Close History Drawer
    await page.click('#btn-close-hunt-history');
    await page.waitForTimeout(400);

    // Check horizontal scroll bleed
    const scrollBleed = await page.evaluate(() => {
      return document.documentElement.scrollWidth > window.innerWidth;
    });
    console.log('[*] Horizontal scroll bleed detected:', scrollBleed);

    // Filter out harmless network logs
    const filteredErrors = consoleErrors.filter(
      (e) => !e.includes('favicon.ico')
    );
    console.log('[*] Filtered console errors count:', filteredErrors.length);
    if (filteredErrors.length > 0) {
      console.warn('[!] Console errors:', filteredErrors);
    }

    if (scrollBleed) {
      throw new Error('Horizontal scroll bleed detected on Retroactive Hunter page!');
    }
    if (filteredErrors.length > 0) {
      throw new Error(`Console errors detected on Retroactive Hunter page: ${filteredErrors.join('; ')}`);
    }

    console.log('[✓] Retroactive Threat Hunter UI verification PASSED with 0 errors and 0 scroll bleed!');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('[!] Verification failed:', err);
  process.exit(1);
});
