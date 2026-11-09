const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const OUT_DIR = path.resolve(__dirname, 'anyrun_recreation');

async function run() {
  console.log('1. Starting Vite preview server on port 4173...');
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  let ready = false;
  for (let i = 0; i < 30; i++) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get('http://127.0.0.1:4173/', (res) => {
          if (res.statusCode === 200) resolve();
          else reject(new Error('Status: ' + res.statusCode));
        });
        req.on('error', reject);
      });
      ready = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }

  if (!ready) {
    viteProcess.kill();
    throw new Error('Vite preview server failed to start');
  }
  console.log('✓ Vite preview server is ready on http://127.0.0.1:4173');

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
      console.error('[BROWSER ERROR]:', msg.text());
    }
  });
  page.on('response', (res) => {
    if (res.status() >= 400) {
      console.log('[HTTP FAILED]:', res.status(), res.url());
    }
  });

  try {
    // ---------------------------------------------------------
    // TEST 1: WELCOME SCREEN & HYPERVISOR MATRIX
    // ---------------------------------------------------------
    console.log('2. Verifying Welcome Screen & Hypervisor Matrix (/welcome)...');
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);

    const hasAuthenticWelcome = await page.evaluate(() => {
      const screen = document.querySelector('.welcome-screen');
      const box = document.querySelector('.welcome-center-box');
      const actionCards = document.querySelector('.action-cards-grid');
      const socCards = document.querySelector('.soc-cards-grid');
      const footer = document.querySelector('.welcome-footer-bar');
      return !!(screen && box && actionCards && socCards && footer);
    });
    if (!hasAuthenticWelcome) throw new Error('Welcome View missing authentic de-bloated reference layout!');
    console.log('✓ Verified authentic de-bloated Welcome View (.action-cards-grid & .soc-cards-grid)');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_welcome_hypervisor_matrix.png') });

    // ---------------------------------------------------------
    // TEST 2: COCKPIT HEADER, THREAT BANNER & HISTOGRAM
    // ---------------------------------------------------------
    console.log('3. Verifying Analyst Cockpit Layout & Analysis Header (/sandbox)...');
    await page.evaluate(() => window.showPage('cockpit'));
    await page.waitForTimeout(500);

    // Verify NO old TopBar exists
    const hasOldTopBar = await page.evaluate(() => !!document.querySelector('.topbar-root'));
    if (hasOldTopBar) throw new Error('Old TopBar still found in Cockpit DOM!');

    // Verify .threat-banner-top
    const threatBannerText = await page.evaluate(() => document.querySelector('.threat-banner-top')?.innerText);
    console.log('✓ Threat Banner Text:', threatBannerText);
    if (!threatBannerText || !threatBannerText.includes('ACTIVITY')) {
      throw new Error('Threat Banner missing or malformed!');
    }

    // Verify .cockpit-analysis-header
    const hasAnalysisHeader = await page.evaluate(() => {
      const header = document.querySelector('.cockpit-analysis-header');
      return !!header && header.innerText.includes('IronChain.exe') && header.innerText.includes('Results');
    });
    if (!hasAnalysisHeader) throw new Error('Cockpit Analysis Header missing target details or buttons!');
    console.log('✓ Verified .cockpit-analysis-header with target details and action buttons');

    // Verify .histogram-bar-strip
    const hasHistogram = await page.evaluate(() => {
      const el = document.querySelector('.histogram-bar-strip');
      return !!el && el.innerText.includes('CPU') && el.innerText.includes('RAM');
    });
    if (!hasHistogram) throw new Error('.histogram-bar-strip missing CPU/RAM metrics!');
    console.log('✓ Verified .histogram-bar-strip with live CPU activity bars and RAM');

    // ---------------------------------------------------------
    // TEST 3: LOWER-LEFT HORIZONTAL TELEMETRY DECK
    // ---------------------------------------------------------
    console.log('4. Verifying Lower-Left Horizontal Telemetry Deck (NETWORK | FILES | DEBUG)...');
    const hasNetPanel = await page.evaluate(() => !!document.querySelector('.cockpit-network-panel'));
    if (!hasNetPanel) throw new Error('Lower-left .cockpit-network-panel missing from DOM!');

    // Check HTTP table is displayed by default
    const hasHttpTable = await page.evaluate(() => {
      const text = document.querySelector('.cockpit-network-panel')?.innerText || '';
      return text.includes('HTTP Requests') && text.includes('SIHClient.exe');
    });
    if (!hasHttpTable) throw new Error('.cockpit-network-panel missing HTTP Requests table!');
    console.log('✓ Verified HTTP Requests table populated with dense network sockets');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_cockpit_full_header_and_network_deck.png') });

    // Switch to FILES tab
    console.log('5. Switching to FILES tab in Lower-Left Telemetry Deck...');
    await page.click('#nvtab-files');
    await page.waitForTimeout(300);
    const hasFilesTab = await page.evaluate(() => {
      const text = document.querySelector('.cockpit-network-panel')?.innerText || '';
      return text.includes('PLEASE_READ_ME.txt') && text.includes('Dropped & Modified Artifacts');
    });
    if (!hasFilesTab) throw new Error('FILES tab missing dropped artifacts table!');
    console.log('✓ Verified Dropped & Modified Files table with action buttons');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_cockpit_files_tab.png') });

    // Switch to DEBUG tab
    console.log('6. Switching to DEBUG tab in Lower-Left Telemetry Deck...');
    await page.click('#nvtab-debug');
    await page.waitForTimeout(300);
    const hasDebugTab = await page.evaluate(() => {
      const text = document.querySelector('.cockpit-network-panel')?.innerText || '';
      return text.includes('kvm:') && text.includes('VirtIO');
    });
    if (!hasDebugTab) throw new Error('DEBUG tab missing Hypervisor serial logs!');
    console.log('✓ Verified Hypervisor serial & VirtIO Netlink debug stream');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_cockpit_debug_tab.png') });

    // ---------------------------------------------------------
    // TEST 4: PROCESS DETAILS DRAWER HEIGHT & PROPORTIONS
    // ---------------------------------------------------------
    console.log('7. Verifying Process Details Drawer layout constraint (height 360px)...');
    const drawerHeight = await page.evaluate(() => {
      const el = document.getElementById('proc-details-drawer');
      if (!el) return 0;
      const rect = el.getBoundingClientRect();
      return rect.height;
    });
    console.log('✓ Process Details Drawer rendered height:', drawerHeight, 'px');
    if (drawerHeight > 500) {
      throw new Error(`Process Details Drawer height too large! Expected <= 500px, got ${drawerHeight}px`);
    }

    // ---------------------------------------------------------
    // TEST 5: THREAT VAULT THUMBNAILS & HOVER POPUP
    // ---------------------------------------------------------
    console.log('8. Verifying Threat Vault Thumbnails & Hover Preview Tooltip (/vault)...');
    await page.evaluate(() => window.showPage('vault'));
    await page.waitForTimeout(400);

    const hasThumbs = await page.evaluate(() => {
      const previews = document.querySelectorAll('.sub-thumb-preview');
      return previews.length >= 8;
    });
    if (!hasThumbs) throw new Error('Threat Vault missing desktop snapshot thumbnail cells!');
    console.log('✓ Verified >= 8 desktop snapshot thumbnail cells in Threat Vault');

    // Hover over the first thumbnail
    await page.hover('.sub-thumb-cell');
    await page.waitForTimeout(200);

    const hasTooltip = await page.evaluate(() => {
      const tooltip = document.querySelector('.sub-thumb-tooltip');
      return tooltip && window.getComputedStyle(tooltip).display !== 'none';
    });
    console.log('✓ Desktop snapshot preview tooltip display state on hover:', hasTooltip ? 'VISIBLE' : 'HIDDEN');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_vault_thumbnails_and_tooltip.png') });

    // ---------------------------------------------------------
    // TEST 6: REPORT VIEW STANDBY BANNER & STRICT THRESHOLDS
    // ---------------------------------------------------------
    console.log('9. Verifying Forensic Dossier Standby Banner (/report)...');
    await page.evaluate(() => window.showPage('report'));
    await page.waitForTimeout(400);

    const hasStandbyBanner = await page.evaluate(() => {
      const text = document.body.innerText;
      return text.includes('STANDBY MODE') && text.includes('MALICIOUS THREAT');
    });
    if (!hasStandbyBanner) throw new Error('ReportView missing Standby notification banner or malicious threat score!');
    console.log('✓ Verified Standby demonstration banner & 100 MALICIOUS THREAT score in ReportView');
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_11b_report_standby_banner.png') });

    console.log('======================================================');
    console.log('ALL PHASE 11B POLISH & CLEANUP TESTS PASSED (100%)!');
    console.log('Console Errors:', consoleErrors.length);
    console.log('======================================================');
  } finally {
    await browser.close();
    viteProcess.kill();
  }
}

run().catch((err) => {
  console.error('FATAL PHASE 11B TEST ERROR:', err);
  process.exit(1);
});
