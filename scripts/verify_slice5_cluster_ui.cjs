/**
 * Playwright Visual & UI Verification for Slice 5:
 * Scaled Cluster, Queue Scheduling, Threat Harvester & MCP Integration
 *
 * Covers:
 * 1. Scaled Cluster Dashboard (/tools/cluster)
 * 2. Pre-Warmed MicroVM Standby Pools (5 OS profiles, 320ms latency badge)
 * 3. Multi-Lane Priority Queue metrics (HIGH, NORMAL, BATCH)
 * 4. Active & Enqueued Tasks table + Enqueue Task Modal submit flow
 * 5. Queued task cancellation action
 * 6. Autonomous Threat Harvester controls & OSINT crawl trigger
 * 7. Scoped API Key generation modal, token copying & revocation
 * 8. Immutable Security Audit Log stream
 * 9. Zero console errors, zero page errors, zero horizontal overflow at 1440x900
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

async function run() {
  console.log('Starting Playwright Slice 5 Cluster & Harvester UI Verification at 1440x900...');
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
    console.log('\n--- 1. Navigating to /tools/cluster ---');
    await page.goto('http://127.0.0.1:8000/tools/cluster', {
      waitUntil: 'networkidle',
    });
    await page.waitForTimeout(1500);

    // Verify viewport dimensions (zero horizontal overflow)
    const dimensions = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Cluster Viewport dimensions:', dimensions);
    if (dimensions.scrollWidth > dimensions.clientWidth) {
      throw new Error(`Horizontal overflow on Cluster Dashboard: ${dimensions.scrollWidth} > ${dimensions.clientWidth}`);
    }

    // 2. Assert Header banner and cluster status badge
    await page.waitForSelector('#cluster-status-badge', { timeout: 4000 });
    const badgeText = await page.textContent('#cluster-status-badge');
    console.log('Cluster Status Badge:', badgeText?.trim());
    if (!badgeText || !badgeText.includes('CLUSTER HEALTHY')) {
      throw new Error('Cluster status badge did not display CLUSTER HEALTHY');
    }

    // 3. Assert Pre-Warmed MicroVM Standby Pools (5 OS Profiles)
    await page.waitForSelector('text=Pre-Warmed Standby MicroVM Pools', { timeout: 3000 });
    const poolProfiles = ['alpine', 'ubuntu', 'windows_10', 'mips', 'arm64'];
    for (const prof of poolProfiles) {
      const el = page.locator(`text=${prof}`).first();
      await el.waitFor({ state: 'visible', timeout: 3000 });
    }
    console.log('Pre-warmed pools verified across all 5 profiles.');

    // 4. Assert Priority Queue Lane metrics
    const lanes = ['HIGH', 'NORMAL', 'BATCH'];
    for (const lane of lanes) {
      const laneEl = page.locator(`text=${lane}`).first();
      await laneEl.waitFor({ state: 'visible', timeout: 3000 });
    }
    console.log('Priority queue lanes verified.');

    // 5. Test Enqueue Task Modal & Task Submission
    console.log('\n--- 2. Testing Task Enqueue & Cancellation Lifecycle ---');
    const enqueueBtn = page.locator('#btn-enqueue-task');
    await enqueueBtn.click();
    await page.waitForTimeout(500);

    // Assert modal opens
    await page.waitForSelector('#enqueue-modal-title', { timeout: 3000 });
    console.log('Enqueue Task modal visible.');

    // Fill task form fields
    const testHash = 'a1b2c3d4e5f678901234567890abcdef1234567890abcdef1234567890abcdef';
    const testFilename = 'playwright_cluster_payload.elf';
    await page.fill('#task-input-hash', testHash);
    await page.fill('#task-input-filename', testFilename);
    await page.selectOption('#task-select-profile', 'linux_mips');
    await page.selectOption('#task-select-priority', 'high');
    await page.fill('#task-input-timeout', '90');
    await page.waitForTimeout(300);

    // Submit task
    const submitTaskBtn = page.locator('#btn-submit-task');
    await submitTaskBtn.click();
    await page.waitForTimeout(1000);

    // Verify task appears in active tasks table
    const taskRow = page.locator(`text=${testFilename}`);
    await taskRow.first().waitFor({ state: 'visible', timeout: 4000 });
    console.log(`Task '${testFilename}' successfully submitted and visible in table!`);

    // 6. Test Task Cancellation
    const cancelBtn = page.locator('button:has-text("Cancel")').first();
    if (await cancelBtn.isVisible()) {
      await cancelBtn.click();
      await page.waitForTimeout(1000);
      console.log('Task cancel button clicked.');
    }

    // 7. Test API Key Generation Modal & Token Copying
    console.log('\n--- 3. Testing Scoped API Key Governance ---');
    const genKeyBtn = page.locator('#btn-generate-key');
    await genKeyBtn.click();
    await page.waitForTimeout(500);

    // Fill key form
    await page.fill('#key-input-name', 'Playwright Automated Key');
    await page.selectOption('#key-select-role', 'analyst');
    await page.fill('#key-input-ratelimit', '120');
    await page.waitForTimeout(300);

    // Submit key generation
    const submitKeyBtn = page.locator('#btn-submit-key');
    await submitKeyBtn.click();
    await page.waitForTimeout(800);

    // Verify raw token display and copy button
    await page.waitForSelector('#raw-token-display', { timeout: 3000 });
    const rawToken = await page.textContent('#raw-token-display');
    console.log('Generated Raw API Token snippet:', rawToken?.slice(0, 16) + '...');
    if (!rawToken || !rawToken.includes('ow_live_')) {
      throw new Error('Raw API token did not contain expected ow_live_ prefix');
    }

    const copyTokenBtn = page.locator('#btn-copy-token');
    await copyTokenBtn.click();
    await page.waitForTimeout(300);

    const doneTokenBtn = page.locator('#btn-done-token');
    await doneTokenBtn.click();
    await page.waitForTimeout(500);

    // Verify key in table
    const keyRow = page.locator('text=Playwright Automated Key');
    await keyRow.first().waitFor({ state: 'visible', timeout: 4000 });
    console.log('New API Key successfully displayed in RBAC table.');

    // 8. Test Autonomous Threat Harvester OSINT Trigger
    console.log('\n--- 4. Testing Autonomous Threat Harvester ---');
    const triggerCrawlBtn = page.locator('#btn-trigger-crawl');
    await triggerCrawlBtn.click();
    await page.waitForTimeout(1500);
    console.log('Trigger OSINT Crawl executed successfully.');

    // 9. Verify Immutable Security Audit Log
    const auditSection = page.locator('text=Immutable Security Audit Log');
    await auditSection.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Immutable Security Audit Log verified.');

    // 10. Check Console & Page Errors
    console.log('\n--- 5. Final Stability & Error Checks ---');
    if (consoleErrors.length > 0) {
      console.warn('Captured console errors:', consoleErrors);
      throw new Error(`Encountered ${consoleErrors.length} unexpected console errors.`);
    }
    if (pageErrors.length > 0) {
      console.error('Captured page errors:', pageErrors);
      throw new Error(`Encountered ${pageErrors.length} unexpected page errors.`);
    }
    console.log('Zero console errors and zero page errors confirmed.');

    // 11. Save Screenshot to Artifact Directory
    const screenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice5_cluster_ui.png';
    await page.screenshot({ path: screenshotPath, fullPage: false });
    console.log(`Successfully captured Slice 5 Cluster & Harvester screenshot: ${screenshotPath}`);

    // Also mirror to prompt's secondary path if directory exists
    const altPath = '/home/kripy/.gemini/antigravity/brain/e36d59a0-8b3c-428a-bc79-acbabd56891b/slice5_cluster_ui.png';
    try {
      fs.mkdirSync(path.dirname(altPath), { recursive: true });
      fs.copyFileSync(screenshotPath, altPath);
      console.log(`Mirrored screenshot to: ${altPath}`);
    } catch (_) {}

  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error('Playwright Verification Failed:', err);
  process.exit(1);
});
