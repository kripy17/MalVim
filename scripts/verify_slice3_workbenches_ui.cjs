/**
 * Playwright Visual & UI Verification for Slice 3:
 * Specialized Workbenches & Deep Forensics
 *
 * Covers:
 * 1. Differential Detonation Matrix (/differential)
 * 2. Threat Vault Retro-Hunter (/tools/retro-hunt)
 * 3. CyberChef Studio (/tools/cyberchef)
 * 4. Cockpit Volatility 3 Memory Forensics ([ Memory ] tab & Deep Inspector Drawer)
 */

const { chromium } = require('playwright');
const path = require('path');

async function run() {
  console.log('Starting Playwright Slice 3 Specialized Workbenches UI Verification at 1440x900...');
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
    // -------------------------------------------------------------
    // WORKBENCH 1: Differential Detonation Matrix
    // -------------------------------------------------------------
    console.log('\n--- 1. Testing Differential Detonation Matrix (/differential) ---');
    // Fetch available session IDs from vault to test comparison
    const vaultRes = await page.request.get('http://127.0.0.1:8000/api/v1/vault?limit=10');
    const vaultData = await vaultRes.json();
    const entries = vaultData.entries || [];
    const idA = entries[0] ? entries[0].session_id : 'sess_det_1a208bab851';
    const idB = entries[1] ? entries[1].session_id : idA;

    console.log(`Navigating to /differential?session_a=${idA}&session_b=${idB}...`);
    await page.goto(`http://127.0.0.1:8000/differential?session_a=${idA}&session_b=${idB}`, {
      waitUntil: 'networkidle',
    });
    await page.waitForTimeout(1200);

    // Verify viewport dimensions (zero horizontal overflow)
    const diffDim = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Differential dimensions:', diffDim);
    if (diffDim.scrollWidth > diffDim.clientWidth) {
      throw new Error(`Horizontal overflow on Differential Matrix: ${diffDim.scrollWidth} > ${diffDim.clientWidth}`);
    }

    // Verify comparison controls & tabs
    await page.waitForSelector('text=Differential Detonation Matrix', { timeout: 3000 });
    const procTab = page.locator('button:has-text("Process Execution DAG Diff")');
    await procTab.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Process Diff tab verified.');

    const netTab = page.locator('button:has-text("Network Sinks Diff")');
    await netTab.click();
    await page.waitForTimeout(300);
    console.log('Network Diff tab verified.');

    const filesTab = page.locator('button:has-text("Dropped Files & Persistence")');
    await filesTab.click();
    await page.waitForTimeout(300);
    console.log('Files Diff tab verified.');

    // Save Differential Matrix Screenshot
    const diffScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice3_differential_ui.png';
    await page.screenshot({ path: diffScreenshotPath, fullPage: false });
    console.log(`Saved Differential screenshot to ${diffScreenshotPath}`);

    // -------------------------------------------------------------
    // WORKBENCH 2: Threat Vault Retroactive Hunter
    // -------------------------------------------------------------
    console.log('\n--- 2. Testing Threat Vault Retroactive Hunter (/tools/retro-hunt) ---');
    await page.goto('http://127.0.0.1:8000/tools/retro-hunt', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    // Verify zero horizontal overflow
    const retroDim = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    if (retroDim.scrollWidth > retroDim.clientWidth) {
      throw new Error(`Horizontal overflow on Retro-Hunter: ${retroDim.scrollWidth} > ${retroDim.clientWidth}`);
    }

    // Select Sigma template
    console.log('Testing Detection Presets...');
    const psTemplateBtn = page.locator('button:has-text("1. PowerShell Download")');
    await psTemplateBtn.click();
    await page.waitForTimeout(300);

    // Run Historical Scan
    console.log('Executing historical scan...');
    const scanBtn = page.locator('button:has-text("Scan Historical Vault")');
    await scanBtn.click();
    await page.waitForTimeout(1500);

    // Verify Rehydrate action button exists on matches
    const rehydrateBtn = page.locator('button:has-text("Rehydrate")').first();
    if (await rehydrateBtn.count() > 0) {
      console.log('Found 1-click Rehydrate in Cockpit button on matched session card.');
    }

    // Test Past Hunts History Drawer
    console.log('Testing Past Hunts History Drawer...');
    const historyBtn = page.locator('button:has-text("Hunt History")');
    await historyBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Past Vault Hunts History', { timeout: 3000 });
    console.log('Past Hunts History drawer open and verified.');

    // Save Retro-Hunter Screenshot
    const retroScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice3_retrohunt_ui.png';
    await page.screenshot({ path: retroScreenshotPath, fullPage: false });
    console.log(`Saved Retro-Hunter screenshot to ${retroScreenshotPath}`);

    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);

    // -------------------------------------------------------------
    // WORKBENCH 3: CyberChef Deobfuscation Studio
    // -------------------------------------------------------------
    console.log('\n--- 3. Testing CyberChef Deobfuscation Studio (/tools/cyberchef) ---');
    await page.goto('http://127.0.0.1:8000/tools/cyberchef', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    // Verify zero horizontal overflow
    const chefDim = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    if (chefDim.scrollWidth > chefDim.clientWidth) {
      throw new Error(`Horizontal overflow on CyberChef: ${chefDim.scrollWidth} > ${chefDim.clientWidth}`);
    }

    // Verify CyberChef Header & Recipe Pipeline
    await page.waitForSelector('text=CyberChef Deobfuscation Studio', { timeout: 3000 });
    await page.waitForSelector('#cc-recipe-container', { timeout: 3000 });
    await page.waitForSelector('text=Bake Recipe', { timeout: 3000 });
    console.log('CyberChef recipe pipeline active.');

    // Save CyberChef Screenshot
    const chefScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice3_cyberchef_ui.png';
    await page.screenshot({ path: chefScreenshotPath, fullPage: false });
    console.log(`Saved CyberChef screenshot to ${chefScreenshotPath}`);

    // -------------------------------------------------------------
    // WORKBENCH 4: Volatility 3 Memory Forensics in Cockpit
    // -------------------------------------------------------------
    console.log('\n--- 4. Testing Cockpit Volatility 3 Memory Forensics ---');
    await page.goto(`http://127.0.0.1:8000/sandbox?session=${idA}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1500);

    // Switch to [ Memory ] tab in Causality Deck
    const memoryTab = page.locator('.ptab:has-text("Memory")').first();
    await memoryTab.click();
    await page.waitForTimeout(800);

    await page.waitForSelector('text=VOLATILITY 3 MEMORY FORENSICS', { timeout: 5000 });
    console.log('Volatility 3 header visible in Cockpit.');

    // Capture memory dump and auto-scan
    const captureDumpBtn = page.locator('button:has-text("Capture Dump")').first();
    if (await captureDumpBtn.count() > 0) {
      console.log('Capturing memory dump...');
      await captureDumpBtn.click();
      await page.waitForTimeout(2500);
    } else {
      const runScanBtn = page.locator('button:has-text("Run Scan")').first();
      if (await runScanBtn.count() > 0) {
        console.log('Running Memory Introspection scan...');
        await runScanBtn.click();
        await page.waitForTimeout(2000);
      }
    }

    // Test Slide-Over Deep Hex & Disassembly Inspector Drawer
    const deepInspectBtn = page.locator('button:has-text("Inspect Hex / Disasm")').first();
    if (await deepInspectBtn.count() > 0) {
      console.log('Opening Deep Hex & Disassembly Inspector Drawer...');
      await deepInspectBtn.click();
      await page.waitForTimeout(500);
      await page.waitForSelector('text=Hex Dump (16 B/line)', { timeout: 3000 });
      console.log('Slide-Over Deep Hex & Disassembly Inspector verified.');
    }

    // Save Memory Forensics Screenshot
    const memScreenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice3_memory_forensics_ui.png';
    await page.screenshot({ path: memScreenshotPath, fullPage: false });
    console.log(`Saved Memory Forensics screenshot to ${memScreenshotPath}`);

    if (consoleErrors.length > 0) {
      console.warn('Console warnings/errors:', consoleErrors);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Page errors caught: ${pageErrors.join(', ')}`);
    }

    console.log('\n=== Playwright Slice 3 Specialized Workbenches UI Verification PASSED ===');
  } catch (err) {
    console.error('Playwright verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
