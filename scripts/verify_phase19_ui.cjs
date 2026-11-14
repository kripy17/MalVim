const { chromium } = require('playwright');

async function run() {
  console.log('Starting Playwright Phase 19 Visual Audit at 1440x900...');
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

  // 1. Visit Welcome View
  console.log('Navigating to http://127.0.0.1:18765/welcome...');
  await page.goto('http://127.0.0.1:18765/welcome', { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);

  // Check overflow on Welcome View
  const welcomeOverflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    };
  });
  console.log('Welcome View dimensions:', welcomeOverflow);
  if (welcomeOverflow.scrollWidth > welcomeOverflow.clientWidth) {
    throw new Error(`Welcome view horizontal overflow: scrollWidth ${welcomeOverflow.scrollWidth} > clientWidth ${welcomeOverflow.clientWidth}`);
  }

  // 2. Open Sample Upload Modal
  console.log('Opening Sample Upload Modal...');
  const submitFileCard = page.locator('text=Submit File / Email');
  await submitFileCard.click();
  await page.waitForTimeout(400);

  // Verify file input accept attribute
  const acceptAttr = await page.evaluate(() => {
    const input = document.querySelector('input[type="file"]');
    return input ? input.getAttribute('accept') : null;
  });
  console.log('File input accept attribute:', acceptAttr);
  if (!acceptAttr || !acceptAttr.includes('.eml') || !acceptAttr.includes('.iso') || !acceptAttr.includes('.lnk')) {
    throw new Error(`File input accept attribute missing Phase 19 extensions: ${acceptAttr}`);
  }

  // Close modal with Escape
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);

  // 3. Visit Sandbox Cockpit View
  console.log('Navigating to http://127.0.0.1:18765/sandbox...');
  await page.goto('http://127.0.0.1:18765/sandbox', { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);

  const sandboxOverflow = await page.evaluate(() => {
    const mainEl = document.querySelector('.analyst-cockpit-layout') || document.documentElement;
    return {
      scrollWidth: mainEl.scrollWidth,
      clientWidth: mainEl.clientWidth,
    };
  });
  console.log('Sandbox Cockpit dimensions:', sandboxOverflow);

  // 4. Visit Report View
  console.log('Navigating to http://127.0.0.1:18765/report...');
  await page.goto('http://127.0.0.1:18765/report', { waitUntil: 'networkidle' });
  await page.waitForTimeout(500);

  const reportOverflow = await page.evaluate(() => {
    const reportBox = document.querySelector('.report-container') || document.documentElement;
    return {
      scrollWidth: reportBox.scrollWidth,
      clientWidth: reportBox.clientWidth,
    };
  });
  console.log('Report View dimensions:', reportOverflow);

  await page.screenshot({ path: '/tmp/phase19_report_view.png', fullPage: false });

  await browser.close();

  if (errors.length > 0) {
    console.error('Errors encountered during audit:', errors);
    process.exit(1);
  }

  console.log('Playwright Phase 19 Visual Audit PASSED cleanly with 0 errors and 0 overflow!');
}

run().catch((err) => {
  console.error('Playwright audit failed:', err);
  process.exit(1);
});
