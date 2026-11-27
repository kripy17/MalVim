const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function main() {
  console.log('[*] Launching Playwright Chromium for Cluster Dashboard verification...');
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
    // 1. Visit Cluster Dashboard
    console.log('[*] Navigating to http://127.0.0.1:5173/cluster');
    await page.goto('http://127.0.0.1:5173/cluster', {
      waitUntil: 'networkidle',
      timeout: 15000,
    });

    await page.waitForTimeout(1200);

    // Verify cluster status badge
    await page.waitForSelector('#cluster-status-badge');
    const clusterStatus = await page.textContent('#cluster-status-badge');
    console.log('[*] Cluster Status Badge:', clusterStatus.trim());

    // Capture Artifact 1: Overview in OLED
    const art1Path = path.join(ARTIFACT_DIR, 'cluster_overview_oled.png');
    await page.screenshot({ path: art1Path, fullPage: false });
    console.log('[+] Saved Artifact 1:', art1Path);

    // 2. Open Enqueue Task Modal
    console.log('[*] Opening Enqueue Task Modal...');
    await page.click('#btn-enqueue-task');
    await page.waitForSelector('#enqueue-modal-title');
    await page.waitForTimeout(600);

    // Capture Artifact 3: Modernized Enqueue Modal
    const art3Path = path.join(ARTIFACT_DIR, 'cluster_enqueue_modal_modernized.png');
    await page.screenshot({ path: art3Path, fullPage: false });
    console.log('[+] Saved Artifact 3:', art3Path);

    // Submit a task via modal
    console.log('[*] Submitting task via modal...');
    await page.click('#btn-submit-task');
    await page.waitForTimeout(1000);

    // 3. Test Task Filtering & Search
    console.log('[*] Testing task queue priority filters...');
    const highFilterBtn = page.locator('button:has-text("High Priority")').first();
    if (await highFilterBtn.count() > 0) {
      await highFilterBtn.click();
      await page.waitForTimeout(500);
    }

    // Capture Artifact 2: Filtered Task Queue
    const art2Path = path.join(ARTIFACT_DIR, 'cluster_task_queue_filtered.png');
    await page.screenshot({ path: art2Path, fullPage: false });
    console.log('[+] Saved Artifact 2:', art2Path);

    // Reset filter
    const allFilterBtn = page.locator('button:has-text("All Priorities")').first();
    if (await allFilterBtn.count() > 0) {
      await allFilterBtn.click();
      await page.waitForTimeout(400);
    }

    // 4. Open API Key Generation Modal and Create Key
    console.log('[*] Opening API Key Generation Modal...');
    await page.click('#btn-generate-key');
    await page.waitForSelector('#key-input-name');
    await page.waitForTimeout(400);

    console.log('[*] Creating key token...');
    await page.click('#btn-submit-key');
    await page.waitForSelector('#raw-token-display');
    await page.waitForTimeout(600);

    // Capture Artifact 4: API Key Generated Modal
    const art4Path = path.join(ARTIFACT_DIR, 'cluster_api_key_modal_generated.png');
    await page.screenshot({ path: art4Path, fullPage: false });
    console.log('[+] Saved Artifact 4:', art4Path);

    // Close key modal
    await page.click('#btn-done-token');
    await page.waitForTimeout(500);

    // Check horizontal scroll bleed
    const scrollBleed = await page.evaluate(() => {
      return document.documentElement.scrollWidth > window.innerWidth;
    });
    console.log('[*] Horizontal scroll bleed detected:', scrollBleed);

    // Filter console errors
    const filteredErrors = consoleErrors.filter(
      (e) => !e.includes('favicon.ico')
    );
    console.log('[*] Filtered console errors count:', filteredErrors.length);
    if (filteredErrors.length > 0) {
      console.warn('[!] Console errors:', filteredErrors);
    }

    if (scrollBleed) {
      throw new Error('Horizontal scroll bleed detected on Cluster Dashboard page!');
    }
    if (filteredErrors.length > 0) {
      throw new Error(`Console errors encountered: ${filteredErrors.join('; ')}`);
    }

    console.log('[+] All Cluster Dashboard UI verifications PASSED flawlessly!');
  } catch (err) {
    console.error('[-] Error during Cluster Dashboard UI verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
}

main();
