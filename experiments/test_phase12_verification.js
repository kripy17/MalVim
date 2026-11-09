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

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();

  try {
    console.log('2. Navigating to Cockpit (/sandbox)...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    // TEST 1: Process Details Drawer & Gauge
    const drawerMetrics = await page.evaluate(() => {
      const drawer = document.getElementById('proc-details-drawer');
      const gauge = document.querySelector('.pdrawer-circular-gauge');
      const scoreEl = document.getElementById('pdr-score');
      const cmdBox = document.getElementById('pdr-cmd');
      const triggers = document.querySelectorAll('.pdr-trigger-card');
      const counters = document.querySelectorAll('.pdr-counter-chip');
      
      const gRect = gauge?.getBoundingClientRect();
      const dRect = drawer?.getBoundingClientRect();

      return {
        drawerExists: !!drawer,
        gaugeExists: !!gauge,
        gaugeWidth: gRect?.width,
        gaugeHeight: gRect?.height,
        scoreFontSize: scoreEl ? window.getComputedStyle(scoreEl).fontSize : null,
        triggerCount: triggers.length,
        counterCount: counters.length,
        cmdBoxExists: !!cmdBox,
        isGaugeInside: gRect && dRect ? gRect.right <= dRect.right + 2 && gRect.left >= dRect.left : false,
      };
    });
    console.log('✓ TEST 1 - Process Details Drawer metrics:', drawerMetrics);
    if (!drawerMetrics.drawerExists) throw new Error('Drawer element missing!');
    if (!drawerMetrics.gaugeExists) throw new Error('Gauge element missing!');
    if (drawerMetrics.gaugeWidth < 80 || drawerMetrics.gaugeHeight < 80) {
      throw new Error(`Gauge size invalid! Expected 88px, got ${drawerMetrics.gaugeWidth}x${drawerMetrics.gaugeHeight}`);
    }

    // TEST 2: VNC Standby Demo Detonation
    const vncStandbyMetrics = await page.evaluate(() => {
      const wallpaper = document.querySelector('.vm-ransom-wallpaper');
      const bigText = document.querySelector('.ransom-big-text');
      const desktopIcons = document.querySelectorAll('.desktop-icon-item');
      const notepad = document.querySelector('.vm-notepad-window');
      const mousePrompt = document.querySelector('.vm-floating-mouse-prompt');
      const guestToolbar = document.querySelector('.vm-guest-toolbar');
      const guestBtns = document.querySelectorAll('.vm-guest-btn');

      return {
        hasWallpaper: !!wallpaper,
        bigTextContent: bigText?.innerText.trim(),
        desktopIconCount: desktopIcons.length,
        hasNotepad: !!notepad,
        hasMousePrompt: !!mousePrompt,
        hasGuestToolbar: !!guestToolbar,
        guestBtnCount: guestBtns.length,
      };
    });
    console.log('✓ TEST 2 - VNC Standby Demo Detonation metrics:', vncStandbyMetrics);
    if (!vncStandbyMetrics.hasWallpaper) throw new Error('VNC wallpaper missing in standby!');
    if (vncStandbyMetrics.bigTextContent !== 'YOUR SYSTEM HAS BEEN ENCRYPTED') {
      throw new Error('Ransom big text mismatch! Got: ' + vncStandbyMetrics.bigTextContent);
    }
    if (!vncStandbyMetrics.hasNotepad) throw new Error('Notepad window missing!');
    if (!vncStandbyMetrics.hasGuestToolbar) throw new Error('Guest toolbar missing!');

    // Screenshot Cockpit
    await page.screenshot({ path: path.join(__dirname, 'pw_phase12_cockpit.png') });
    console.log('✓ Captured Cockpit screenshot');

    // TEST 3: Welcome View Centering & Navigation Rail
    console.log('3. Navigating to Welcome View (/welcome)...');
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const welcomeMetrics = await page.evaluate(() => {
      const centerBox = document.querySelector('.welcome-center-box');
      const cRect = centerBox?.getBoundingClientRect();
      const rail = document.querySelector('aside');
      const railRect = rail?.getBoundingClientRect();
      const badges = Array.from(document.querySelectorAll('aside span')).filter((s) =>
        s.className.includes('ml-auto')
      );

      return {
        hasCenterBox: !!centerBox,
        centerBoxWidth: cRect?.width,
        railWidth: railRect?.width,
        badgeMlAutoCount: badges.length,
      };
    });
    console.log('✓ TEST 3 - Welcome View & Rail metrics:', welcomeMetrics);
    if (!welcomeMetrics.hasCenterBox) throw new Error('.welcome-center-box missing!');
    if (welcomeMetrics.railWidth !== 210) {
      console.warn('Warning: Rail width on /welcome expected 210px, got:', welcomeMetrics.railWidth);
    }

    // Screenshot Welcome
    await page.screenshot({ path: path.join(__dirname, 'pw_phase12_welcome.png') });
    console.log('✓ Captured Welcome screenshot');

    // TEST 4: Threat Vault View (Thumbnails & Pagination)
    console.log('4. Navigating to Threat Vault (/vault)...');
    await page.goto('http://127.0.0.1:4173/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const vaultMetrics = await page.evaluate(() => {
      const feedRows = document.querySelectorAll('.sub-feed-row');
      const thumbPreviews = document.querySelectorAll('.sub-thumb-preview');
      const pagStrip = document.querySelector('.sub-pagination-strip');
      const pagPill = document.querySelector('.sub-pag-pill');
      const pagPillText = pagPill?.innerText.trim();

      const badges = Array.from(thumbPreviews).map((tp) => tp.querySelector('span')?.innerText.trim());

      return {
        feedRowCount: feedRows.length,
        thumbPreviewCount: thumbPreviews.length,
        hasPagStrip: !!pagStrip,
        pagPillText,
        sampleBadges: badges.slice(0, 5),
      };
    });
    console.log('✓ TEST 4 - Threat Vault metrics:', vaultMetrics);
    if (!vaultMetrics.hasPagStrip) throw new Error('.sub-pagination-strip missing from Vault view!');
    if (!vaultMetrics.pagPillText?.includes('4 OF 154,918')) {
      throw new Error('Pagination pill text mismatch! Got: ' + vaultMetrics.pagPillText);
    }
    if (vaultMetrics.thumbPreviewCount === 0) throw new Error('No .sub-thumb-preview elements found!');

    // Screenshot Vault
    await page.screenshot({ path: path.join(__dirname, 'pw_phase12_vault.png') });
    console.log('✓ Captured Vault screenshot');

    console.log('\n=======================================');
    console.log('ALL PHASE 12 VERIFICATION TESTS PASSED!');
    console.log('=======================================');
  } finally {
    await browser.close();
    viteProcess.kill();
  }
}

run().catch((err) => {
  console.error('FATAL VERIFICATION ERROR:', err);
  process.exit(1);
});
