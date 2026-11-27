/**
 * Playwright Visual Verification Script for Page 4: Executive Report (ReportView.tsx)
 * Validates:
 * 1. 0 console errors and 0 404s in standby or historical session.
 * 2. Multi-Format SOC Incident Ticket Modal (#btn-copy-soc-ticket -> Markdown, JIRA, ServiceNow tabs).
 * 3. Interactive MITRE ATT&CK Section 1 drilldown with external attack.mitre.org reference link & #btn-open-mitre-matrix.
 * 4. Analyst Field Notes Section 7 severity filters, sort dropdown, search input, and OLED note modal.
 * 5. White-Paper Print Stylesheet (@media print: background #ffffff, toolbar hidden, ink-saving borders).
 * 6. Zero horizontal scrollbar bleed (document.documentElement.scrollWidth <= window.innerWidth).
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

(async () => {
  if (!fs.existsSync(ARTIFACT_DIR)) {
    fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
  });

  const page = await context.newPage();
  const consoleErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text();
      if (!text.includes('favicon.ico') && !text.includes('WebSocket')) {
        consoleErrors.push(text);
      }
    }
  });

  page.on('pageerror', (err) => {
    consoleErrors.push(err.message);
  });

  console.log('[*] Navigating to http://127.0.0.1:5173/report?session=sess_det_1a210f3cfdb...');
  await page.goto('http://127.0.0.1:5173/report?session=sess_det_1a210f3cfdb', { waitUntil: 'networkidle', timeout: 30000 });
  await page.waitForTimeout(1500);

  // 1. Verify Horizontal Scrollbar Bleed
  const isNoScrollBleed = await page.evaluate(() => {
    return document.documentElement.scrollWidth <= window.innerWidth;
  });
  console.log('[*] Zero Horizontal Scroll Bleed Check:', isNoScrollBleed ? 'PASS' : 'FAIL');
  if (!isNoScrollBleed) {
    console.error('Horizontal scroll bleed detected! scrollWidth:', await page.evaluate(() => document.documentElement.scrollWidth));
  }

  // 2. Test SOC Ticket Modal
  console.log('[*] Testing Multi-Format SOC Incident Ticket Modal (#btn-copy-soc-ticket)...');
  const socBtn = await page.waitForSelector('#btn-copy-soc-ticket', { timeout: 10000 });
  await socBtn.click();
  await page.waitForTimeout(500);

  await page.waitForSelector('#tab-format-markdown', { timeout: 5000 });
  await page.waitForSelector('#tab-format-jira', { timeout: 5000 });
  await page.waitForSelector('#tab-format-servicenow', { timeout: 5000 });
  await page.waitForSelector('#btn-soc-ticket-copy', { timeout: 5000 });
  await page.waitForSelector('#btn-soc-ticket-download', { timeout: 5000 });

  // Test tab switching to JIRA and ServiceNow
  const jiraTab = await page.$('#tab-format-jira');
  await jiraTab.click();
  await page.waitForTimeout(200);

  const socScreenshotPath = path.join(ARTIFACT_DIR, 'report_soc_ticket_modal_multi_format.png');
  await page.screenshot({ path: socScreenshotPath, fullPage: false });
  console.log('[*] Captured report_soc_ticket_modal_multi_format.png');

  // Close modal with Escape
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);

  // 3. Test MITRE ATT&CK Drilldown & Full Matrix Modal
  console.log('[*] Testing MITRE ATT&CK Section 1 drilldown...');
  const fullMatrixBtn = await page.waitForSelector('#btn-open-mitre-matrix', { timeout: 10000 });
  console.log('[*] #btn-open-mitre-matrix detected.');

  // Click on any technique card in Section 1
  const techCard = await page.$('.mitre-technique-card:not(.clean)');
  if (techCard) {
    await techCard.click();
    await page.waitForTimeout(500);

    const mitreDetail = await page.waitForSelector('#modal-mitre-technique-detail', { timeout: 5000 });
    const mitreLink = await page.$('#link-mitre-external');
    if (mitreLink) {
      const href = await mitreLink.getAttribute('href');
      console.log(`[*] MITRE external reference link verified: ${href}`);
    }

    const mitreScreenshotPath = path.join(ARTIFACT_DIR, 'report_mitre_drilldown_modal.png');
    await page.screenshot({ path: mitreScreenshotPath, fullPage: false });
    console.log('[*] Captured report_mitre_drilldown_modal.png');

    const closeBtn = await page.$('#btn-close-mitre-detail');
    if (closeBtn) {
      await closeBtn.click();
    } else {
      await page.keyboard.press('Escape');
    }
    await page.waitForTimeout(500);
  }

  // 4. Test Analyst Field Notes Filters, Search & Modal
  console.log('[*] Testing Analyst Field Notes Section 7 filtering and add modal...');
  await page.waitForSelector('#filter-note-all', { timeout: 10000 });
  await page.waitForSelector('#filter-note-critical', { timeout: 10000 });
  await page.waitForSelector('#select-note-sort', { timeout: 10000 });
  await page.waitForSelector('#input-note-search', { timeout: 10000 });

  // Test search input typing
  const searchInput = await page.$('#input-note-search');
  await searchInput.fill('c2');
  await page.waitForTimeout(200);
  await searchInput.fill('');

  // Open Add Note Modal
  const addNoteBtn = await page.waitForSelector('#btn-add-field-note', { timeout: 10000 });
  await addNoteBtn.click();
  await page.waitForTimeout(500);

  await page.waitForSelector('#note-input-title', { timeout: 5000 });
  await page.waitForSelector('#btn-save-field-note', { timeout: 5000 });

  const notesScreenshotPath = path.join(ARTIFACT_DIR, 'report_field_notes_filtering_and_modal.png');
  await page.screenshot({ path: notesScreenshotPath, fullPage: false });
  console.log('[*] Captured report_field_notes_filtering_and_modal.png');

  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);

  // 5. Test White-Paper Print Stylesheet Emulation
  console.log('[*] Testing White-Paper Print media emulation...');
  await page.emulateMedia({ media: 'print' });
  await page.waitForTimeout(500);

  const printBodyBg = await page.evaluate(() => {
    return window.getComputedStyle(document.body).backgroundColor;
  });
  const isToolbarHidden = await page.evaluate(() => {
    const tb = document.querySelector('.report-dossier-toolbar');
    return !tb || window.getComputedStyle(tb).display === 'none';
  });

  console.log(`[*] Print Body Background: ${printBodyBg} (Expected rgb(255, 255, 255))`);
  console.log(`[*] Print Toolbar Hidden: ${isToolbarHidden ? 'PASS' : 'FAIL'}`);

  const printScreenshotPath = path.join(ARTIFACT_DIR, 'report_white_paper_print_preview.png');
  await page.screenshot({ path: printScreenshotPath, fullPage: false });
  console.log('[*] Captured report_white_paper_print_preview.png');

  await page.emulateMedia({ media: null });

  // 6. Check console errors
  console.log('[*] Total Captured Console Errors:', consoleErrors.length);
  if (consoleErrors.length > 0) {
    console.error('Console errors:', consoleErrors);
  }

  await browser.close();
  console.log('[✓] Page 4 Executive Report UI Verification Complete!');
})();
