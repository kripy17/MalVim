const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  const artifactDir = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';
  if (!fs.existsSync(artifactDir)) {
    fs.mkdirSync(artifactDir, { recursive: true });
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu']
  });

  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 }
  });

  const page = await context.newPage();
  console.log('Navigating to http://127.0.0.1:5173/welcome...');
  await page.goto('http://127.0.0.1:5173/welcome', { waitUntil: 'networkidle', timeout: 30000 });

  // Wait for key elements
  await page.waitForSelector('#vault-stats-summary-strip', { timeout: 10000 });
  await page.waitForSelector('#card-launch-file', { timeout: 10000 });
  await page.waitForSelector('#card-launch-url', { timeout: 10000 });
  await page.waitForSelector('#card-launch-archive', { timeout: 10000 });
  await page.waitForSelector('#footer-hw-engine-status', { timeout: 10000 });

  console.log('Key UI elements detected successfully.');

  // Give a moment for animations & API fetches to populate
  await page.waitForTimeout(1500);

  // 1. Overview screenshot
  const overviewPath = path.join(artifactDir, 'welcome_dashboard_operational_overview.png');
  await page.screenshot({ path: overviewPath, fullPage: false });
  console.log('Captured overview screenshot:', overviewPath);

  // 2. Recent Detonations Quick-Jump
  const recentSection = await page.$('#recent-detonations-container');
  if (recentSection) {
    const recentPath = path.join(artifactDir, 'welcome_recent_detonations_quickjump.png');
    // Scroll element into view if needed
    await recentSection.scrollIntoViewIfNeeded();
    await page.waitForTimeout(500);
    await recentSection.screenshot({ path: recentPath });
    console.log('Captured recent detonations screenshot:', recentPath);
  } else {
    console.warn('Recent detonations container not found for element screenshot');
  }

  // 3. Hardware telemetry footer screenshot
  const footerSection = await page.$('#footer-hw-engine-status');
  if (footerSection) {
    const footerPath = path.join(artifactDir, 'welcome_hardware_telemetry_footer.png');
    await footerSection.scrollIntoViewIfNeeded();
    await page.waitForTimeout(500);
    await footerSection.screenshot({ path: footerPath });
    console.log('Captured hardware telemetry footer screenshot:', footerPath);
  } else {
    console.warn('Footer HW engine status not found for element screenshot');
  }

  // Check text contents
  const kvmText = await page.$eval('#footer-kvm-badge', el => el.textContent).catch(() => 'N/A');
  const ramText = await page.$eval('#footer-ram-stat', el => el.textContent).catch(() => 'N/A');
  console.log('KVM Badge text:', kvmText);
  console.log('RAM Stat text:', ramText);

  await browser.close();
  console.log('Playwright verification completed successfully.');
})();
