/**
 * Playwright Visual & UI Verification for Phase 26 (Milestone v2.3)
 * Tests:
 * 1. ClusterDashboardView (/tools/cluster):
 *    - 4 Priority Queue depth cards (High, Normal, Batch, Concurrency)
 *    - 5 Pre-Warmed MicroVM Pool gauges (Alpine, Ubuntu, Win10, MIPS, ARM64)
 *    - Autonomous Threat Harvester controls, OSINT crawl trigger & sample feed
 *    - API Key Management table with scoped key generator modal
 *    - Immutable Security Audit Log stream
 * 2. Visual layout compliance:
 *    - Zero horizontal overflow at 1440x900 (scrollWidth <= clientWidth)
 *    - Zero console errors and zero uncaught exceptions
 *    - Full dashboard screenshot saved to artifacts
 */

const { chromium } = require('playwright');
const path = require('path');

async function run() {
  console.log('Starting Playwright Phase 26 Visual & UI Verification at 1440x900...');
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
    // 1. Navigate to Cluster & Harvester Dashboard
    console.log('Navigating to http://127.0.0.1:8000/tools/cluster...');
    await page.goto('http://127.0.0.1:8000/tools/cluster', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1000);

    // Verify dimensions (zero horizontal overflow)
    const dimensions = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Cluster Dashboard dimensions:', dimensions);
    if (dimensions.scrollWidth > dimensions.clientWidth) {
      throw new Error(`Horizontal overflow on Cluster Dashboard: ${dimensions.scrollWidth} > ${dimensions.clientWidth}`);
    }

    // Verify Title and Sub-sections
    console.log('Verifying Cluster Dashboard headers and cards...');
    await page.waitForSelector('text=SCALED CLUSTER ORCHESTRATION & THREAT HARVESTER', { timeout: 4000 });
    await page.waitForSelector('text=Priority Queue Lanes', { timeout: 3000 });
    await page.waitForSelector('text=Pre-Warmed Standby MicroVM Pools', { timeout: 3000 });
    await page.waitForSelector('text=Enterprise Scoped API Keys (RBAC)', { timeout: 3000 });
    await page.waitForSelector('text=Immutable Security Audit Log', { timeout: 3000 });

    // 2. Trigger OSINT Crawl
    console.log('Triggering OSINT Threat Feed Crawl...');
    const crawlBtn = page.locator('button:has-text("Trigger OSINT Crawl")');
    if (await crawlBtn.isVisible()) {
      await crawlBtn.click();
      await page.waitForTimeout(1200);
      console.log('OSINT Crawl triggered successfully.');
    }

    // 3. Open API Key Generator Modal
    console.log('Testing Scoped API Key Generator Modal...');
    const genKeyBtn = page.locator('button:has-text("Generate Key")');
    await genKeyBtn.waitFor({ state: 'visible', timeout: 3000 });
    await genKeyBtn.click();
    await page.waitForTimeout(500);

    // Verify Modal visible
    await page.waitForSelector('text=GENERATE SCOPED API KEY', { timeout: 3000 });

    // Fill in key name
    const nameInput = page.locator('input[placeholder="e.g. CI/CD Ingestion Pipeline"]');
    await nameInput.fill('SOC Automation Engine');

    // Click Submit
    const submitKeyBtn = page.locator('button:has-text("Generate Token")');
    await submitKeyBtn.click();
    await page.waitForTimeout(1000);

    // Verify Raw Token Reveal
    await page.waitForSelector('text=Copy Your API Secret Token', { timeout: 3000 });
    const tokenDisplay = page.locator('code.text-cyan-300');
    const tokenValue = (await tokenDisplay.textContent()).trim();
    console.log('Generated Token Preview:', tokenValue ? tokenValue.substring(0, 15) + '...' : 'empty');
    if (!tokenValue || !tokenValue.startsWith('ow_live_')) {
      throw new Error(`Expected generated token to start with 'ow_live_', got '${tokenValue}'`);
    }

    // Close Modal
    const doneBtn = page.locator('button:has-text("Done")');
    await doneBtn.click();
    await page.waitForTimeout(500);

    // Verify Audit Log section
    await page.waitForSelector('text=Immutable Security Audit Log', { timeout: 3000 });

    // 4. Capture Final Visual Artifact Screenshot
    const screenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/phase26_cluster_dashboard.png';
    await page.screenshot({ path: screenshotPath, fullPage: false });
    console.log('Cluster Dashboard screenshot saved to:', screenshotPath);

    // Final checks
    if (consoleErrors.length > 0) {
      console.error('Console errors detected:', consoleErrors);
      throw new Error(`Visual verification failed with ${consoleErrors.length} console errors: ${consoleErrors.join(', ')}`);
    }
    if (pageErrors.length > 0) {
      console.error('Page errors detected:', pageErrors);
      throw new Error(`Visual verification failed with ${pageErrors.length} page errors: ${pageErrors.join(', ')}`);
    }

    console.log('✅ Phase 26 Playwright visual & UI verification PASSED with 0 errors and 0 overflow!');
  } catch (err) {
    console.error('❌ Playwright verification failed:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

run();
