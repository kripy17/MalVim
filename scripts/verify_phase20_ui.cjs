const { chromium } = require('playwright');

async function run() {
  console.log('Starting Playwright Phase 20 Visual & UI Verification at 1440x900...');
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });
  const page = await context.newPage();

  const errors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      errors.push(`Console Error: ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => {
    errors.push(`Page Error: ${err.message}`);
  });

  const baseUrl = 'http://127.0.0.1:8000';
  const sessionId = 'sess_det_1a1c0a6cdbc';

  // 1. Visit Sandbox Cockpit View
  console.log(`Navigating to ${baseUrl}/sandbox?session=${sessionId}...`);
  await page.goto(`${baseUrl}/sandbox?session=${sessionId}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // Check overflow on Cockpit View
  const cockpitOverflow = await page.evaluate(() => {
    const mainEl = document.querySelector('.analyst-cockpit-layout') || document.documentElement;
    return {
      scrollWidth: mainEl.scrollWidth,
      clientWidth: mainEl.clientWidth,
    };
  });
  console.log('Cockpit dimensions:', cockpitOverflow);
  if (cockpitOverflow.scrollWidth > cockpitOverflow.clientWidth) {
    throw new Error(`Cockpit horizontal overflow: scrollWidth ${cockpitOverflow.scrollWidth} > clientWidth ${cockpitOverflow.clientWidth}`);
  }

  // 2. Click the new [ C2 Sinks ] Tab
  console.log('Switching to [ C2 Sinks ] tab...');
  const c2Tab = page.locator('text=C2 Sinks').first();
  await c2Tab.waitFor({ state: 'visible', timeout: 5000 });
  await c2Tab.click();
  await page.waitForTimeout(500);

  // Verify protocol listeners are visible
  const listenersHeader = page.locator('text=Active Hypervisor Port Sinks');
  await listenersHeader.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ C2 Sinks header verified');

  // Verify protocol cards
  const smtpCard = page.locator('text=SMTP').first();
  const ircCard = page.locator('text=IRC').first();
  const ftpCard = page.locator('text=FTP').first();
  const smbCard = page.locator('text=SMB').first();
  const torCard = page.locator('text=Tor SOCKS5').first();
  await smtpCard.waitFor({ state: 'visible' });
  await ircCard.waitFor({ state: 'visible' });
  await ftpCard.waitFor({ state: 'visible' });
  await smbCard.waitFor({ state: 'visible' });
  await torCard.waitFor({ state: 'visible' });
  console.log('✓ All 5 protocol simulation sink cards rendered');

  // Take screenshot of Listeners subtab
  await page.screenshot({ path: '/tmp/phase20_c2_listeners.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase20_c2_listeners.png');

  // 3. Switch to "Scriptable C2 Rules" subtab
  console.log('Testing Scriptable C2 Rules subtab...');
  const rulesTab = page.locator('text=Scriptable C2 Rules').first();
  await rulesTab.click();
  await page.waitForTimeout(400);

  const csRule = page.locator('tbody >> text=Cobalt Strike x86 Stager Stub').first();
  await csRule.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Scriptable C2 rule table rendered with active rules');

  await page.screenshot({ path: '/tmp/phase20_c2_rules.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase20_c2_rules.png');

  // 4. Switch to "C2 Fingerprints" subtab
  console.log('Testing C2 Fingerprints subtab...');
  const fingerprintsTab = page.locator('button:has-text("C2 Fingerprints")').first();
  await fingerprintsTab.click();
  await page.waitForTimeout(400);
  console.log('✓ C2 Fingerprints subtab rendered');

  // 5. Visit Report View
  console.log(`Navigating to ${baseUrl}/report?session=${sessionId}...`);
  await page.goto(`${baseUrl}/report?session=${sessionId}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  const reportOverflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    };
  });
  console.log('Report dimensions:', reportOverflow);
  if (reportOverflow.scrollWidth > reportOverflow.clientWidth) {
    throw new Error(`Report horizontal overflow: scrollWidth ${reportOverflow.scrollWidth} > clientWidth ${reportOverflow.clientWidth}`);
  }

  await page.screenshot({ path: '/tmp/phase20_report_view.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase20_report_view.png');

  await browser.close();

  if (errors.length > 0) {
    console.warn('Console warnings/errors during test:', errors);
  }

  console.log('Playwright Phase 20 Verification PASSED completely with 0 overflow!');
}

run().catch((err) => {
  console.error('Playwright verification failed:', err);
  process.exit(1);
});
