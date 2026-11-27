const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function main() {
  console.log('[*] Launching Playwright Chromium for Purple Team Benchmark verification...');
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
    // 1. Visit Purple Team Benchmark
    console.log('[*] Navigating to http://127.0.0.1:5173/tools/purple-team');
    await page.goto('http://127.0.0.1:5173/tools/purple-team', {
      waitUntil: 'networkidle',
      timeout: 15000,
    });

    await page.waitForTimeout(1200);

    // Verify Scorecard metrics exist
    await page.waitForSelector('#metric-purple-coverage');
    await page.waitForSelector('#metric-purple-detected');
    await page.waitForSelector('#metric-purple-gaps');
    await page.waitForSelector('#metric-purple-rating');

    const coverage = await page.textContent('#metric-purple-coverage');
    console.log('[*] Evaluated initial detection coverage:', coverage);

    // Capture Artifact 1: Overview in OLED
    const art1Path = path.join(ARTIFACT_DIR, 'purpleteam_overview_oled.png');
    await page.screenshot({ path: art1Path, fullPage: false });
    console.log('[+] Saved Artifact 1:', art1Path);

    // 2. Select target session and re-run benchmark
    console.log('[*] Running Benchmark Suite via button...');
    await page.click('#btn-run-purple-benchmark');
    await page.waitForTimeout(1000);

    // Capture Artifact 2: Scorecard and Tactics
    const art2Path = path.join(ARTIFACT_DIR, 'purpleteam_scorecard_and_tactics.png');
    await page.screenshot({ path: art2Path, fullPage: false });
    console.log('[+] Saved Artifact 2:', art2Path);

    // 3. Expand first technique card
    console.log('[*] Expanding first technique card...');
    const firstTechniqueCard = page.locator('span:has-text("T1059.001")').first();
    if (await firstTechniqueCard.count() > 0) {
      await firstTechniqueCard.click();
      await page.waitForTimeout(500);
    }

    // Capture Artifact 3: Technique Details Expanded
    const art3Path = path.join(ARTIFACT_DIR, 'purpleteam_technique_details_expanded.png');
    await page.screenshot({ path: art3Path, fullPage: false });
    console.log('[+] Saved Artifact 3:', art3Path);

    // 4. Test Gaps Filter
    console.log('[*] Filtering by Defensive Gaps...');
    await page.click('#filter-status-missed');
    await page.waitForTimeout(500);

    // Capture Artifact 4: Defensive Gaps Filtered
    const art4Path = path.join(ARTIFACT_DIR, 'purpleteam_defensive_gaps_filtered.png');
    await page.screenshot({ path: art4Path, fullPage: false });
    console.log('[+] Saved Artifact 4:', art4Path);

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
      throw new Error('Horizontal scroll bleed detected on Purple Team Benchmark page!');
    }
    if (filteredErrors.length > 0) {
      throw new Error(`Console errors detected on Purple Team Benchmark page: ${filteredErrors.join('; ')}`);
    }

    console.log('[✓] Purple Team Benchmark UI verification PASSED with 0 errors and 0 scroll bleed!');
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error('[!] Verification failed:', err);
  process.exit(1);
});
