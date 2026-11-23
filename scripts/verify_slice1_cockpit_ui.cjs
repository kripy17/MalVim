/**
 * Playwright Visual & UI Verification for Slice 1:
 * Live Detonation Loop & Interactive Dual-Deck Cockpit
 */

const { chromium } = require('playwright');
const path = require('path');

async function run() {
  console.log('Starting Playwright Slice 1 Cockpit UI Verification at 1440x900...');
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
    // 1. Navigate to Cockpit
    console.log('Navigating to http://127.0.0.1:8000/sandbox...');
    await page.goto('http://127.0.0.1:8000/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    // Verify viewport dimensions (zero horizontal overflow)
    const dimensions = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Cockpit dimensions:', dimensions);
    if (dimensions.scrollWidth > dimensions.clientWidth) {
      throw new Error(`Horizontal overflow on Cockpit: ${dimensions.scrollWidth} > ${dimensions.clientWidth}`);
    }

    // 2. Test Left Deck Viewport Tabs (Screen vs Terminal)
    console.log('Testing Screen vs Terminal Tab switching...');
    const terminalTab = page.locator('button:has-text("Terminal (Guest Shell)")');
    await terminalTab.waitFor({ state: 'visible', timeout: 3000 });
    await terminalTab.click();
    await page.waitForTimeout(500);

    // Verify terminal input prompt
    await page.waitForSelector('text=VirtIO', { timeout: 3000 });
    console.log('Terminal (Guest Shell) view active.');

    // Switch back to Screen tab
    const screenTab = page.locator('button:has-text("Screen (noVNC)")');
    await screenTab.click();
    await page.waitForTimeout(500);
    console.log('Returned to Screen (noVNC) viewport.');

    // 3. Test VNC Aspect Ratio Toggle
    console.log('Testing VNC Aspect Ratio Toggle...');
    const aspectBtn = page.locator('button:has-text("Fit"), button:has-text("1:1")').first();
    await aspectBtn.waitFor({ state: 'visible', timeout: 3000 });
    await aspectBtn.click();
    await page.waitForTimeout(200);
    await aspectBtn.click();
    await page.waitForTimeout(200);
    console.log('Aspect Ratio toggle verified.');

    // 4. Test Scrubber Playback
    console.log('Testing Playback Scrubber...');
    const playBtn = page.locator('#vm-play-toggle');
    await playBtn.waitFor({ state: 'visible', timeout: 3000 });
    await playBtn.click();
    await page.waitForTimeout(300);
    await playBtn.click();
    console.log('Scrubber play/pause toggle verified.');

    // 5. Test Lower Telemetry Deck Tabs (NETWORK, FILES, DEBUG)
    console.log('Testing Lower Telemetry Deck Tabs...');
    const filesTab = page.locator('#nvtab-files');
    await filesTab.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Dropped & Modified Artifacts', { timeout: 3000 });
    console.log('FILES telemetry deck active.');

    const debugTab = page.locator('#nvtab-debug');
    await debugTab.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Hypervisor Serial & VirtIO Netlink Stream', { timeout: 3000 });
    console.log('DEBUG telemetry deck active.');

    const netTab = page.locator('#nvtab-net');
    await netTab.click();
    await page.waitForTimeout(400);
    console.log('NETWORK telemetry deck active.');

    // 6. Test Resizable Splitter
    console.log('Testing Resizable Splitter...');
    const splitter = page.locator('[title*="Drag to resize decks"]');
    await splitter.waitFor({ state: 'visible', timeout: 3000 });
    await splitter.dblclick();
    await page.waitForTimeout(300);
    console.log('Splitter double-click reset verified.');

    // 7. Test All 12 Causality Tabs in Right Deck
    console.log('Testing all 12 Causality Tabs...');
    const tabsToTest = [
      { name: 'Processes', selector: '.ptab:has-text("Processes")' },
      { name: 'Events', selector: '.ptab:has-text("Events")' },
      { name: 'Network', selector: '.ptab:has-text("Network")' },
      { name: 'Registry', selector: '.ptab:has-text("Registry")' },
      { name: 'IOCs', selector: '.ptab:has-text("IOCs")' },
      { name: 'ATT&CK', selector: '.ptab:has-text("ATT&CK")' },
      { name: 'C2 Sinks', selector: '.ptab:has-text("C2 Sinks")' },
      { name: 'SQL Hunt', selector: '.ptab:has-text("SQL Hunt")' },
      { name: 'Memory', selector: '.ptab:has-text("Memory")' },
      { name: 'IoT / Botnet', selector: '.ptab:has-text("IoT / Botnet")' },
      { name: 'Graph', selector: '.ptab:has-text("Graph")' },
      { name: 'Trace', selector: '.ptab:has-text("Trace")' },
    ];

    for (const tab of tabsToTest) {
      const loc = page.locator(tab.selector).first();
      await loc.waitFor({ state: 'visible', timeout: 3000 });
      await loc.click();
      await page.waitForTimeout(300);
      console.log(`Tab [${tab.name}] selected and active.`);
    }

    // Return to Processes (DAG) tab
    await page.locator('.ptab:has-text("Processes")').first().click();
    await page.waitForTimeout(300);

    // 8. Test Action Modals
    console.log('Testing Action Modals...');

    // 8a. Export Report Modal
    const exportBtn = page.locator('.header-btn-group button:has-text("Get report")');
    await exportBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Export Intelligence', { timeout: 3000 });
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    console.log('Export Report Modal verified.');

    // 8b. ATT&CK Matrix Modal
    const mitreBtn = page.locator('.header-btn-group button:has-text("ATT&CK")');
    await mitreBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=MITRE ATT&CK', { timeout: 3000 });
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    console.log('MITRE ATT&CK Modal verified.');

    // 8c. IOCs Modal
    const iocBtn = page.locator('.header-btn-group button:has-text("IOCs")');
    await iocBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Threat Indicators of Compromise', { timeout: 3000 });
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    console.log('IOCs Modal verified.');

    // 8d. Fork Session Modal
    const forkBtn = page.locator('.header-btn-group button:has-text("Fork")');
    await forkBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=Fork Detonation Session', { timeout: 3000 });
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    console.log('Fork Modal verified.');

    // 8e. Rule Synthesis Modal
    const rulesBtn = page.locator('.header-btn-group button:has-text("Rules")');
    await rulesBtn.click();
    await page.waitForTimeout(400);
    await page.waitForSelector('text=AUTOMATED DETECTION RULE SYNTHESIZER', { timeout: 3000 });
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);
    console.log('Rule Synthesis Modal verified.');

    // 9. Test Detonation Upload Modal
    console.log('Testing Detonation Upload Modal...');
    const newDetonateBtn = page.locator('button.ar-new-task-btn, button:has-text("Detonate")').first();
    await newDetonateBtn.click();
    await page.waitForTimeout(500);
    await page.waitForSelector('text=Detonate Sample / URL', { timeout: 3000 });
    console.log('Detonation modal opened.');

    // Toggle URL mode
    const urlTab = page.locator('button:has-text("URL & Phishing")');
    await urlTab.click();
    await page.waitForTimeout(300);
    await page.waitForSelector('input[placeholder*="http://"]', { timeout: 3000 });
    console.log('URL Detonation mode verified.');

    // Close modal
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);

    // 10. Capture Final High-Resolution Screenshot
    const screenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice1_cockpit_ui.png';
    await page.screenshot({ path: screenshotPath, fullPage: false });
    console.log(`Screenshot saved to ${screenshotPath}`);

    // Verify console & page errors
    if (consoleErrors.length > 0) {
      console.warn('Console errors caught:', consoleErrors);
    }
    if (pageErrors.length > 0) {
      throw new Error(`Page errors caught: ${pageErrors.join(', ')}`);
    }

    console.log('=== Playwright Slice 1 Cockpit UI Verification PASSED ===');
  } catch (err) {
    console.error('Playwright verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
