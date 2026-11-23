/**
 * Playwright Visual & UI Verification for Slice 4:
 * Forensic Dossier, Exports, SOAR Forwarding & Dev Proxy Hardening
 *
 * Covers:
 * 1. Full Forensic Dossier (/report/sess_det_1a208bab851)
 * 2. Executive Verdict Banner, Score Gauge, MITRE ATT&CK Matrix, Process Tree, Network Dossier
 * 3. Volatility 3 Memory Findings (malfind RWX, DKOM hidden procs)
 * 4. Dropped Files & Persistence section
 * 5. Interactive Analyst Field Notes CRUD lifecycle
 * 6. Multi-Format Export Modal & SOAR Forwarder Dry-Run Preview
 * 7. Zero console errors, zero page errors, zero horizontal overflow at 1440x900
 */

const { chromium } = require('playwright');
const path = require('path');

async function run() {
  console.log('Starting Playwright Slice 4 Forensic Dossier UI Verification at 1440x900...');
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
    const sessionId = 'sess_det_1a208bab851';
    console.log(`\n--- 1. Navigating to /report/${sessionId} ---`);
    await page.goto(`http://127.0.0.1:8000/report/${sessionId}`, {
      waitUntil: 'networkidle',
    });
    await page.waitForTimeout(2000);

    // Verify viewport dimensions (zero horizontal overflow)
    const dimensions = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    console.log('Dossier Viewport dimensions:', dimensions);
    if (dimensions.scrollWidth > dimensions.clientWidth) {
      throw new Error(`Horizontal overflow on Forensic Dossier: ${dimensions.scrollWidth} > ${dimensions.clientWidth}`);
    }

    // 2. Verify Executive Verdict Banner & Score
    await page.waitForSelector('.report-exec-banner', { timeout: 5000 });
    const verdictBanner = await page.textContent('.report-exec-banner');
    console.log('Verdict Banner Text:', verdictBanner?.slice(0, 100));
    if (!verdictBanner || !verdictBanner.includes('MALICIOUS')) {
      throw new Error('Verdict banner did not display expected MALICIOUS verdict');
    }

    // 3. Verify MITRE ATT&CK Matrix Section
    const mitreSection = page.locator('text=MITRE ATT&CK');
    await mitreSection.first().waitFor({ state: 'visible', timeout: 3000 });
    console.log('MITRE ATT&CK Matrix Section verified.');

    // 4. Verify Process Tree Section
    const procSection = page.locator('text=Key Process Execution Hierarchy');
    await procSection.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Process Tree Section verified.');

    // 5. Verify Network & DNS Dossier Section
    const netSection = page.locator('text=Network & DNS Communication Dossier');
    await netSection.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Network Dossier Section verified.');

    // 6. Verify Volatility 3 Memory Findings Section
    const memorySection = page.locator('text=Volatility 3 Memory Findings');
    await memorySection.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Volatility 3 Memory Findings Section verified.');

    // 7. Verify Dropped File Artifacts Section
    const dropsSection = page.locator('text=Dropped File Artifacts');
    await dropsSection.waitFor({ state: 'visible', timeout: 3000 });
    console.log('Dropped File Artifacts Section verified.');

    // 8. Verify Analyst Field Notes Section & Test Interactive Note Submission
    console.log('\n--- 2. Testing Analyst Field Notes CRUD Flow ---');
    const notesSection = page.locator('text=Analyst Field Notes');
    await notesSection.first().waitFor({ state: 'visible', timeout: 3000 });

    // Click "Add Field Note"
    const addNoteBtn = page.locator('button:has-text("Add Field Note")');
    await addNoteBtn.click();
    await page.waitForTimeout(500);

    // Verify Add Note Modal opens
    await page.waitForSelector('#note-input-title', { timeout: 3000 });
    console.log('Add Field Note Modal visible with #note-input-title.');

    // Fill form using explicit IDs
    await page.fill('#note-input-title', 'Playwright Automated Field Note');
    await page.fill('#note-input-anchor', 'T+6.2s');
    await page.fill('#note-input-content', 'Observed dynamic process fork and outbound stratum beaconing verified via Playwright.');
    await page.selectOption('#note-select-severity', 'CRITICAL');
    await page.waitForTimeout(300);

    // Click Save Note
    const saveNoteBtn = page.locator('#btn-save-field-note');
    await saveNoteBtn.click();
    await page.waitForTimeout(1000);

    // Assert that the note is now rendered in the notes card list
    const noteCard = page.locator('text=Playwright Automated Field Note');
    await noteCard.waitFor({ state: 'visible', timeout: 4000 });
    console.log('New Field Note successfully saved and rendered in the DOM!');

    // 9. Test Multi-Format Export Modal & SOAR Forwarding Dry Run
    console.log('\n--- 3. Testing Export Modal & SOAR Forwarding ---');
    const exportBtn = page.locator('button:has-text("Export Artifacts")');
    await exportBtn.click();
    await page.waitForTimeout(600);

    // Verify Export Modal
    await page.waitForSelector('#export-modal-title', { timeout: 3000 });
    console.log('Export Modal opened.');

    // Switch to SOAR Dispatch tab
    const soarTab = page.locator('button:has-text("Outbound SIEM & SOAR Dispatch")');
    await soarTab.click();
    await page.waitForTimeout(400);

    // Click Test Dispatch (Dry Run)
    const dryRunBtn = page.locator('button:has-text("Test Connection (Dry Run)")');
    await dryRunBtn.click();
    await page.waitForTimeout(1200);

    // Verify Dry Run preview block
    const previewBlock = page.locator('#soar-preview-block');
    await previewBlock.waitFor({ state: 'visible', timeout: 4000 });
    const previewText = await previewBlock.textContent();
    console.log('SOAR Dry Run Preview snippet:', previewText?.slice(0, 100));
    if (!previewText || (!previewText.includes('session_id') && !previewText.includes('openware'))) {
      throw new Error('SOAR dry run preview did not contain expected session telemetry payload');
    }

    // Close Export Modal
    const closeBtn = page.locator('button:has-text("Close")').last();
    await closeBtn.click();
    await page.waitForTimeout(500);

    // 10. Check Console & Page Errors
    console.log('\n--- 4. Final Console and Stability Check ---');
    if (consoleErrors.length > 0) {
      console.warn('Captured console errors:', consoleErrors);
      throw new Error(`Encountered ${consoleErrors.length} unexpected console errors.`);
    }
    if (pageErrors.length > 0) {
      console.error('Captured page errors:', pageErrors);
      throw new Error(`Encountered ${pageErrors.length} unexpected page errors.`);
    }
    console.log('Zero console errors and zero page errors confirmed.');

    // 11. Save Full Viewport Screenshot
    const screenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/slice4_dossier_ui.png';
    await page.screenshot({ path: screenshotPath, fullPage: false });
    console.log(`Successfully captured Slice 4 Forensic Dossier screenshot: ${screenshotPath}`);

  } finally {
    await browser.close();
  }
}

run().catch((err) => {
  console.error('Playwright Verification Failed:', err);
  process.exit(1);
});
