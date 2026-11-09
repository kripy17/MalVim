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

  await new Promise((resolve) => setTimeout(resolve, 2000));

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

    // Clear any leftover localStorage split ratio so clean default applies
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.evaluate(() => localStorage.removeItem('malvim_deck_split_pct'));

    // ==========================================
    // CHECK 1 & 2: /sandbox
    // ==========================================
    console.log('2. Navigating to Cockpit (/sandbox)...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    // 1A. Rail width = 56px, no badges visible
    const railMetrics = await page.evaluate(() => {
      const rail = document.querySelector('aside');
      const badges = rail ? Array.from(rail.querySelectorAll('.ml-auto, .badge, [class*="badge"]')) : [];
      const visibleBadges = badges.filter((b) => b.offsetParent !== null && b.innerText.trim().length > 0);
      return {
        width: rail ? rail.getBoundingClientRect().width : null,
        badgeCount: visibleBadges.length,
      };
    });
    console.log('✓ /sandbox Rail metrics:', railMetrics);
    if (railMetrics.width !== 56) {
      throw new Error(`Rail width on /sandbox expected 56px, got ${railMetrics.width}px`);
    }
    if (railMetrics.badgeCount > 0) {
      throw new Error(`Expected 0 badges visible on collapsed rail, got ${railMetrics.badgeCount}`);
    }

    // 1B. Panic Kill button has >15px margin from the right edge of the VM deck
    const panicKillMetrics = await page.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('.vm-guest-btn')).find((b) =>
        b.innerText.includes('Panic Kill')
      );
      const vmDeck = document.querySelector('.vm-live-screen') || document.querySelector('.vm-guest-toolbar')?.parentElement;
      const toolbar = document.querySelector('.vm-guest-toolbar');
      if (!btn || !toolbar) return null;
      const btnRect = btn.getBoundingClientRect();
      const tbRect = toolbar.getBoundingClientRect();
      const marginFromRight = tbRect.right - btnRect.right;
      return {
        btnText: btn.innerText.trim(),
        btnRight: btnRect.right,
        toolbarRight: tbRect.right,
        marginFromRight,
      };
    });
    console.log('✓ Panic Kill button metrics:', panicKillMetrics);
    if (!panicKillMetrics) throw new Error('Panic Kill button missing!');
    if (panicKillMetrics.marginFromRight <= 15) {
      throw new Error(`Panic Kill margin from right must be > 15px, got ${panicKillMetrics.marginFromRight}px`);
    }

    // 1C. Open Process Details Drawer by clicking tree row if not already open
    const isDrawerOpen = await page.evaluate(() => !!document.getElementById('proc-details-drawer'));
    if (!isDrawerOpen) {
      const row = await page.$('.tree-row');
      if (row) await row.click();
      await page.waitForTimeout(400);
    }

    // Measure drawer, Col 1, Col 2, Col 3, and Gauge metrics
    const drawerMetrics = await page.evaluate(() => {
      const drawer = document.getElementById('proc-details-drawer');
      const grid = drawer?.querySelector('#pdrview-overview > div');
      const cols = grid ? Array.from(grid.children) : [];
      const col1 = cols[0];
      const col2 = cols[1];
      const col3 = cols[2];
      const gauge = document.getElementById('pdr-gauge-border');
      const score = document.getElementById('pdr-score');
      const cmdBox = document.getElementById('pdr-cmd');

      if (!drawer || !col1 || !gauge) return null;

      const dRect = drawer.getBoundingClientRect();
      const c1Rect = col1.getBoundingClientRect();
      const c2Rect = col2?.getBoundingClientRect();
      const c3Rect = col3?.getBoundingClientRect();
      const gRect = gauge.getBoundingClientRect();
      const scoreStyle = score ? window.getComputedStyle(score) : null;

      // Check if command line box is inside the visible viewport of the drawer without scrolling
      const overviewContainer = document.getElementById('pdrview-overview');
      const cmdRect = cmdBox?.getBoundingClientRect();
      const ocRect = overviewContainer?.getBoundingClientRect();
      const isCmdVisible = cmdRect && ocRect ? cmdRect.bottom <= ocRect.bottom + 5 : false;

      return {
        drawerWidth: dRect.width,
        drawerRight: dRect.right,
        col1Width: c1Rect.width,
        col2Width: c2Rect?.width,
        col3Width: c3Rect?.width,
        gaugeWidth: Math.round(gRect.width),
        gaugeHeight: Math.round(gRect.height),
        gaugeLeft: gRect.left,
        gaugeRight: gRect.right,
        gaugeInside: gRect.right <= dRect.right && gRect.left >= dRect.left,
        scoreFontSize: scoreStyle?.fontSize,
        isCmdVisible,
      };
    });
    console.log('✓ Process Details Drawer metrics:', drawerMetrics);
    if (!drawerMetrics) throw new Error('Process Details Drawer missing!');
    if (drawerMetrics.col1Width <= 340) {
      throw new Error(`Process drawer Col 1 width expected > 340px, got ${drawerMetrics.col1Width}px`);
    }
    if (drawerMetrics.gaugeWidth !== 88 || drawerMetrics.gaugeHeight !== 88) {
      throw new Error(`Gauge dimensions expected 88x88px, got ${drawerMetrics.gaugeWidth}x${drawerMetrics.gaugeHeight}px`);
    }
    if (drawerMetrics.scoreFontSize !== '28px') {
      throw new Error(`Gauge score font size expected 28px, got ${drawerMetrics.scoreFontSize}`);
    }
    if (!drawerMetrics.gaugeInside) {
      throw new Error(`Gauge clipped outside drawer boundaries! gaugeRight: ${drawerMetrics.gaugeRight}, drawerRight: ${drawerMetrics.drawerRight}`);
    }

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_phase13_sandbox_drawer.png') });
    console.log('✓ Captured /sandbox screenshot');

    // ==========================================
    // CHECK 5: /vault
    // ==========================================
    console.log('3. Navigating to Threat Vault (/vault)...');
    await page.goto('http://127.0.0.1:4173/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const vaultMetrics = await page.evaluate(() => {
      const rail = document.querySelector('aside');
      const headerTitle = document.querySelector('.sub-header-bar h2');
      const badge = document.querySelector('.sub-header-bar span');
      return {
        railWidth: rail ? rail.getBoundingClientRect().width : null,
        title: headerTitle?.innerText.trim(),
        hasLocalThreatVault: headerTitle?.innerText.includes('LOCAL THREAT VAULT'),
      };
    });
    console.log('✓ /vault metrics:', vaultMetrics);
    if (vaultMetrics.railWidth !== 56) {
      throw new Error(`Rail width on /vault expected 56px, got ${vaultMetrics.railWidth}px`);
    }
    if (!vaultMetrics.hasLocalThreatVault) {
      throw new Error(`Header on /vault expected to display "LOCAL THREAT VAULT", got: ${vaultMetrics.title}`);
    }

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_phase13_vault.png') });
    console.log('✓ Captured /vault screenshot');

    // ==========================================
    // CHECK 6: /welcome
    // ==========================================
    console.log('4. Navigating to Welcome View (/welcome)...');
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const welcomeMetrics = await page.evaluate(() => {
      const rail = document.querySelector('aside');
      const centerBox = document.querySelector('.welcome-center-box');
      const cRect = centerBox?.getBoundingClientRect();
      return {
        railWidth: rail ? rail.getBoundingClientRect().width : null,
        hasCenterBox: !!centerBox,
        centerBoxWidth: cRect?.width,
      };
    });
    console.log('✓ /welcome metrics:', welcomeMetrics);
    if (welcomeMetrics.railWidth !== 210) {
      throw new Error(`Rail width on /welcome expected 210px, got ${welcomeMetrics.railWidth}px`);
    }
    if (!welcomeMetrics.hasCenterBox) {
      throw new Error('.welcome-center-box missing on /welcome');
    }

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_phase13_welcome.png') });
    console.log('✓ Captured /welcome screenshot');

    console.log('\n=======================================');
    console.log('ALL PHASE 13 VERIFICATION CHECKS PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}

run().catch((err) => {
  console.error('FATAL PHASE 13 ERROR:', err);
  process.exit(1);
});
