const { chromium } = require('playwright');
const path = require('path');
const { spawn } = require('child_process');

const OUT_DIR = path.join(__dirname, 'anyrun_recreation');

async function run() {
  console.log('1. Starting Vite preview server on port 4173...');
  const server = spawn('npx', ['vite', 'preview', '--port', '4173', '--strictPort'], {
    cwd: path.join(__dirname, '..', 'frontend'),
    stdio: 'ignore',
  });

  await new Promise((resolve) => setTimeout(resolve, 2500));

  let browser;
  try {
    browser = await chromium.launch({
      executablePath: '/usr/bin/chromium',
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox'],
    });

    const page = await browser.newPage({
      viewport: { width: 1440, height: 900 },
    });

    // Clear localStorage to test default split
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.evaluate(() => localStorage.removeItem('malvim_deck_split_pct'));

    // ========================================================
    // CHECK 1: /sandbox - 16-Node Tree & L4530 Tab Bar
    // ========================================================
    console.log('2. Navigating to /sandbox...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);

    // 1A. Tab Bar: Processes, Browser Data (0 new), Actions (5 beta), Filter input, Only important
    const tabBarInfo = await page.evaluate(() => {
      const tabWrap = document.querySelector('.proc-tab-bar');
      if (!tabWrap) return null;
      const leftTabs = Array.from(tabWrap.querySelectorAll('.proc-tabs-left .ptab')).map((t) => t.innerText.trim().replace(/\n/g, ' '));
      const hasFilterInput = !!tabWrap.querySelector('.proc-filter-right input[type="text"]');
      const hasOnlyImportant = !!tabWrap.querySelector('.proc-filter-right input[type="checkbox"]');
      return {
        leftTabs,
        hasFilterInput,
        hasOnlyImportant,
      };
    });
    console.log('✓ Tab Bar Info:', tabBarInfo);
    if (!tabBarInfo) throw new Error('.proc-tab-bar missing!');
    if (!tabBarInfo.leftTabs.some((t) => t.includes('Processes'))) throw new Error('Processes tab missing');
    if (!tabBarInfo.leftTabs.some((t) => t.includes('Browser Data') && t.includes('0 new'))) {
      throw new Error(`Browser Data tab with "0 new" missing! Got: ${JSON.stringify(tabBarInfo.leftTabs)}`);
    }
    if (!tabBarInfo.leftTabs.some((t) => t.includes('Actions') && t.includes('5 beta'))) {
      throw new Error(`Actions tab with "5 beta" missing! Got: ${JSON.stringify(tabBarInfo.leftTabs)}`);
    }

    // 1B. 16-Node Process Tree DAG
    const treeRowsInfo = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.tree-row'));
      return {
        count: rows.length,
        firstRow: rows[0] ? rows[0].innerText.replace(/\n/g, ' ') : null,
        pids: rows.map((r) => r.querySelector('.tree-pid-badge')?.innerText.trim()),
      };
    });
    console.log('✓ Process Tree Rows Info:', { count: treeRowsInfo.count, firstRow: treeRowsInfo.firstRow, pids: treeRowsInfo.pids });
    if (treeRowsInfo.count !== 16) {
      throw new Error(`Expected exactly 16 tree rows, got ${treeRowsInfo.count}`);
    }
    if (treeRowsInfo.pids[0] !== '7540') {
      throw new Error(`First process PID expected 7540, got ${treeRowsInfo.pids[0]}`);
    }
    if (!treeRowsInfo.firstRow.includes('IronChain.exe')) {
      throw new Error(`First row expected IronChain.exe, got: ${treeRowsInfo.firstRow}`);
    }

    // ========================================================
    // CHECK 2: /report - Flush Executive Summary & Zero Standby Banner
    // ========================================================
    console.log('3. Navigating to /report...');
    await page.goto('http://127.0.0.1:4173/report', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    const reportInfo = await page.evaluate(() => {
      const brand = document.querySelector('.toolbar-brand-text')?.innerText.trim();
      const allText = document.body.innerText;
      const hasStandbyBanner = allText.includes('STANDBY MODE:') || allText.includes('Detonate a live sample to generate custom telemetry');
      const toolbar = document.querySelector('.report-dossier-toolbar');
      const banner = document.querySelector('.report-exec-banner');
      const tRect = toolbar?.getBoundingClientRect();
      const bRect = banner?.getBoundingClientRect();
      const verticalGap = tRect && bRect ? bRect.top - tRect.bottom : null;

      return {
        brand,
        hasStandbyBanner,
        verticalGap,
      };
    });
    console.log('✓ Report View Info:', reportInfo);
    if (!reportInfo.brand || !reportInfo.brand.includes('OPENWARE v0.1')) {
      throw new Error(`Report brand expected "OPENWARE v0.1", got: "${reportInfo.brand}"`);
    }
    if (reportInfo.hasStandbyBanner) {
      throw new Error('Fake Standby Mode banner found on /report! Must be completely removed.');
    }
    if (reportInfo.verticalGap > 30) {
      throw new Error(`Executive banner not flush with toolbar! Gap is ${reportInfo.verticalGap}px`);
    }

    // ========================================================
    // CHECK 3: /vault - 6 Reference Rows & Exact Pagination
    // ========================================================
    console.log('4. Navigating to /vault...');
    await page.goto('http://127.0.0.1:4173/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    const vaultInfo = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.sub-feed-row'));
      const rowData = rows.map((r) => {
        const name = r.querySelector('.sub-sample-name')?.innerText.trim();
        const os = r.querySelector('.sub-os-name')?.innerText.trim();
        const verdict = r.querySelector('.sub-verdict-pill')?.innerText.trim();
        const thumbBadge = r.querySelector('.sub-thumb-preview span:first-child')?.innerText.trim();
        return { name, os, verdict, thumbBadge };
      });
      const pagPill = document.querySelector('.sub-pag-pill');
      const pagText = pagPill ? pagPill.innerText.trim().replace(/\n/g, ' ') : null;
      const pagPrevBtn = pagPill?.querySelector('.sub-pag-btn:first-child')?.innerText.trim();
      const pagNextBtn = pagPill?.querySelector('.sub-pag-btn:last-child')?.innerText.trim();

      return {
        rowCount: rows.length,
        rowData,
        pagText,
        pagPrevBtn,
        pagNextBtn,
      };
    });
    console.log('✓ Vault Info:', { rowCount: vaultInfo.rowCount, pagText: vaultInfo.pagText, rows: vaultInfo.rowData });
    if (vaultInfo.rowCount !== 6) {
      throw new Error(`Expected exactly 6 reference rows in Vault, got ${vaultInfo.rowCount}`);
    }
    if (!vaultInfo.pagText.includes('4 OF 154918')) {
      throw new Error(`Pagination pill text expected "4 OF 154918", got: "${vaultInfo.pagText}"`);
    }
    if (vaultInfo.pagPrevBtn !== '‹' || vaultInfo.pagNextBtn !== '›') {
      throw new Error(`Pagination buttons expected "‹" and "›", got "${vaultInfo.pagPrevBtn}" and "${vaultInfo.pagNextBtn}"`);
    }

    // Verify the 6 specific sample names
    const expectedSamples = [
      'IronChain.exe',
      'acrobat.adobe.com',
      '5148886337',
      'deploy_loader.ps1',
      'update_host.bat',
      'invoice_march_2026.pdf',
    ];
    for (const exp of expectedSamples) {
      if (!vaultInfo.rowData.some((r) => r.name.includes(exp))) {
        throw new Error(`Expected sample "${exp}" missing from Vault rows!`);
      }
    }

    // Capture screenshots for records
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_parity_vault.png') });
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_parity_sandbox.png') });
    await page.goto('http://127.0.0.1:4173/report', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_parity_report.png') });

    console.log('\n=======================================');
    console.log('ALL 1:1 CLONE PARITY CHECKS PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}

run().catch((err) => {
  console.error('FATAL CLONE PARITY ERROR:', err);
  process.exit(1);
});
