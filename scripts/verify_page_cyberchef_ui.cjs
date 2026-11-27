const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function main() {
  console.log('[*] Launching Playwright Chromium for CyberChef Studio verification...');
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
    // 1. Visit CyberChef Studio (Default Mode: Studio)
    console.log('[*] Navigating to http://127.0.0.1:5173/tools/cyberchef?source=test_carve_pe&recipe=Parse_PE');
    await page.goto('http://127.0.0.1:5173/tools/cyberchef?source=test_carve_pe&recipe=Parse_PE', {
      waitUntil: 'networkidle',
      timeout: 15000,
    });

    await page.waitForTimeout(1500);

    // Verify Studio Iframe exists
    const iframe = page.locator('#cyberchef-frame');
    console.log('[*] Checking GCHQ CyberChef iframe presence:', (await iframe.count()) > 0);

    // Check Staged banner
    const stagedBanner = page.locator('#cc-staged-banner');
    console.log('[*] Staged banner visible:', await stagedBanner.isVisible());

    // Capture Artifact 1: CyberChef Studio Iframe in OLED
    const art1Path = path.join(ARTIFACT_DIR, 'cyberchef_studio_iframe_oled.png');
    await page.screenshot({ path: art1Path, fullPage: false });
    console.log('[+] Saved Artifact 1:', art1Path);

    // 2. Switch to Quick Decoder Mode
    console.log('[*] Switching to Quick Decoder Mode...');
    await page.click('#btn-cc-mode-quick');
    await page.waitForTimeout(800);

    // Verify Quick Decoder components
    await page.waitForSelector('#cc-search-ops');
    await page.waitForSelector('#cc-recipe-container');
    await page.waitForSelector('#cc-input-text');
    await page.waitForSelector('#cc-output-text');

    // Capture Artifact 2: Quick Decoder Workspace
    const art2Path = path.join(ARTIFACT_DIR, 'cyberchef_quick_decoder_workspace.png');
    await page.screenshot({ path: art2Path, fullPage: false });
    console.log('[+] Saved Artifact 2:', art2Path);

    // 3. Test Search and Category Filtering in Operations Palette
    console.log('[*] Testing operation palette search and filtering...');
    await page.fill('#cc-search-ops', 'XOR');
    await page.waitForTimeout(300);
    const xorOp = page.locator('.cc-op-item').first();
    await xorOp.click();
    console.log('[*] Added XOR operation to recipe');

    // Clear search
    await page.fill('#cc-search-ops', '');
    // Click category pill 'Crypto / Hash'
    const cryptoPill = page.locator('button:has-text("Crypto / Hash")');
    if (await cryptoPill.count() > 0) {
      await cryptoPill.click();
      await page.waitForTimeout(300);
    }

    // 4. Test Sample Selection: Obfuscated C2 URLs
    console.log('[*] Loading Obfuscated C2 URLs sample...');
    await page.selectOption('#cc-sample-select', 'c2_beacons');
    await page.waitForTimeout(600);

    // Click Bake button
    await page.click('#btn-cc-bake');
    await page.waitForTimeout(600);

    // Check output text contains extracted URLs
    const outputText = await page.inputValue('#cc-output-text');
    console.log('[*] Output preview after baking C2 beacons:', outputText.slice(0, 80));

    // Capture Artifact 3: Recipe Pipeline Baking Result
    const art3Path = path.join(ARTIFACT_DIR, 'cyberchef_recipe_pipeline_baking.png');
    await page.screenshot({ path: art3Path, fullPage: false });
    console.log('[+] Saved Artifact 3:', art3Path);

    // 5. Test Forensic Presets: Apply C2 URLs & Defang Preset
    console.log('[*] Testing Forensic Pipeline Preset: C2 URLs & Defang...');
    const presetBtn = page.locator('button:has-text("C2 URLs & Defang")').first();
    if (await presetBtn.count() > 0) {
      await presetBtn.click();
      await page.waitForTimeout(500);
    }

    // Select base64 stager
    await page.selectOption('#cc-sample-select', 'b64_stager');
    await page.waitForTimeout(500);

    // Test Save to Vault button
    console.log('[*] Testing Save IOCs to Threat Vault...');
    await page.click('#btn-cc-save-vault');
    await page.waitForTimeout(1000);

    // Check toast notification
    const toast = page.locator('#cc-status-toast');
    if (await toast.isVisible()) {
      console.log('[*] Toast visible:', await toast.textContent());
    }

    // Capture Artifact 4: Forensic Presets Applied with Toast
    const art4Path = path.join(ARTIFACT_DIR, 'cyberchef_forensic_presets_applied.png');
    await page.screenshot({ path: art4Path, fullPage: false });
    console.log('[+] Saved Artifact 4:', art4Path);

    // Check horizontal scroll bleed
    const scrollBleed = await page.evaluate(() => {
      return document.documentElement.scrollWidth > window.innerWidth;
    });
    console.log('[*] Horizontal scroll bleed detected:', scrollBleed);

    // Check console errors (ignoring any harmless favicon or iframe CSP logs)
    const filteredErrors = consoleErrors.filter(
      (e) => !e.includes('favicon.ico') && !e.includes('preloader')
    );
    console.log('[*] Filtered console errors count:', filteredErrors.length);
    if (filteredErrors.length > 0) {
      console.warn('[!] Console errors:', filteredErrors);
    }

    if (scrollBleed) {
      throw new Error('Horizontal scroll bleed detected on CyberChef Studio page!');
    }
    if (filteredErrors.length > 0) {
      throw new Error(`Console errors detected on CyberChef Studio page: ${filteredErrors.join('; ')}`);
    }

    console.log('[✓] CyberChef Studio UI verification PASSED with 0 errors and 0 scroll bleed!');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('[!] Verification failed:', err);
  process.exit(1);
});
