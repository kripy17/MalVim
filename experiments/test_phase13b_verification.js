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
    // CHECK 1: /sandbox - Standby Process Count & Drawer Layout
    // ========================================================
    console.log('2. Navigating to /sandbox...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);

    // 1A. Check Processes Tab Counter in Standby (Must NOT be 0)
    const procTabCount = await page.evaluate(() => {
      const tabs = Array.from(document.querySelectorAll('button, div, span'));
      const procTab = tabs.find((el) => el.innerText && el.innerText.includes('Processes') && (el.className.includes('tab') || el.closest('.border-b')));
      return procTab ? procTab.innerText.trim() : null;
    });
    console.log('✓ Processes Tab readout:', procTabCount);
    if (!procTabCount || procTabCount.includes('Processes 0')) {
      throw new Error(`Processes tab counter in standby is 0! Got: "${procTabCount}"`);
    }

    // 1B. Check Playback Scrubber: 36px .vm-player-bar
    const scrubberMetrics = await page.evaluate(() => {
      const bar = document.querySelector('.vm-player-bar');
      if (!bar) return null;
      const rect = bar.getBoundingClientRect();
      const playBtn = bar.querySelector('.vm-play-btn, #vm-play-toggle');
      const liveTimer = bar.querySelector('#vm-live-timer');
      const totalTimer = bar.querySelector('#vm-total-timer');
      const liveInd = bar.querySelector('.vm-live-indicator');
      const track = bar.querySelector('.vm-scrubber-track');
      const dots = Array.from(bar.querySelectorAll('.vm-event-dot'));
      const addTimeBtn = bar.querySelector('.vm-add-time-btn');
      return {
        height: Math.round(rect.height),
        hasPlayBtn: !!playBtn,
        liveTimerText: liveTimer?.innerText.trim(),
        totalTimerText: totalTimer?.innerText.trim(),
        hasLiveInd: !!liveInd,
        hasTrack: !!track,
        dotCount: dots.length,
        hasAddTimeBtn: !!addTimeBtn,
      };
    });
    console.log('✓ Scrubber Metrics:', scrubberMetrics);
    if (!scrubberMetrics) throw new Error('.vm-player-bar not found!');
    if (scrubberMetrics.height !== 36) {
      throw new Error(`Scrubber bar height expected 36px, got ${scrubberMetrics.height}px`);
    }
    if (scrubberMetrics.dotCount < 5) {
      throw new Error(`Expected at least 5 incident dots on scrubber track, got ${scrubberMetrics.dotCount}`);
    }

    // 1C. Check Process Details Drawer spillover & positioning
    const isDrawerOpen = await page.evaluate(() => !!document.getElementById('proc-details-drawer'));
    if (!isDrawerOpen) {
      const row = await page.$('.tree-row');
      if (row) await row.click();
      await page.waitForTimeout(400);
    }

    const drawerCheck = await page.evaluate(() => {
      const drawer = document.getElementById('proc-details-drawer');
      const networkPanel = document.querySelector('.cockpit-network-panel') || document.getElementById('nvtab-net')?.closest('.flex');
      const gauge = document.getElementById('pdr-gauge-border');
      const score = document.getElementById('pdr-score');

      if (!drawer) return null;

      const dRect = drawer.getBoundingClientRect();
      const gRect = gauge?.getBoundingClientRect();
      const sStyle = score ? window.getComputedStyle(score) : null;
      const netRect = networkPanel?.getBoundingClientRect();

      return {
        drawerLeft: Math.round(dRect.left),
        drawerWidth: Math.round(dRect.width),
        drawerRight: Math.round(dRect.right),
        networkPanelRight: netRect ? Math.round(netRect.right) : null,
        spilloverIntoLeft: netRect ? dRect.left < netRect.right - 5 : false,
        gaugeWidth: gRect ? Math.round(gRect.width) : null,
        gaugeHeight: gRect ? Math.round(gRect.height) : null,
        scoreFontSize: sStyle?.fontSize,
      };
    });
    console.log('✓ Drawer Positioning & Metrics:', drawerCheck);
    if (!drawerCheck) throw new Error('#proc-details-drawer missing!');
    if (drawerCheck.spilloverIntoLeft) {
      throw new Error(`Drawer spills over into left deck! drawerLeft: ${drawerCheck.drawerLeft}, networkPanelRight: ${drawerCheck.networkPanelRight}`);
    }
    if (drawerCheck.gaugeWidth !== 80 || drawerCheck.gaugeHeight !== 80) {
      throw new Error(`Gauge size expected 80x80px, got ${drawerCheck.gaugeWidth}x${drawerCheck.gaugeHeight}`);
    }
    if (drawerCheck.scoreFontSize !== '24px') {
      throw new Error(`Gauge score font size expected 24px, got ${drawerCheck.scoreFontSize}`);
    }

    // 1D. Verify Network Deck Tabs are clickable without drawer interception
    console.log('3. Testing click on lower-left network tabs...');
    const filesTab = await page.$('#nvtab-files');
    if (filesTab) {
      await filesTab.click();
      await page.waitForTimeout(300);
      const isFilesActive = await page.evaluate(() => {
        const tab = document.getElementById('nvtab-files');
        return tab?.classList.contains('active');
      });
      console.log('✓ Lower-left FILES tab clicked without interception, active:', isFilesActive);
      if (!isFilesActive) throw new Error('Click on #nvtab-files failed or was intercepted!');
    }

    // ========================================================
    // CHECK 2: Deduplication of SampleUploadModal
    // ========================================================
    console.log('4. Verifying SampleUploadModal is deduplicated in DOM...');
    const btnInfo = await page.evaluate(() => {
      const btn = document.querySelector('.ar-new-task-btn');
      return {
        exists: !!btn,
        rect: btn ? btn.getBoundingClientRect() : null,
      };
    });
    console.log('Button info:', btnInfo);

    await page.click('.ar-new-task-btn');
    await page.waitForTimeout(600);

    const modalInstances = await page.evaluate(() => {
      const allDivs = Array.from(document.querySelectorAll('div.fixed.inset-0'));
      const uploadModals = allDivs.filter((d) => {
        const text = (d.innerText || '').toLowerCase();
        return text.includes('detonate sample / url');
      });
      return uploadModals.length;
    });
    console.log('✓ Visible SampleUploadModal instances count:', modalInstances);
    if (modalInstances !== 1) {
      throw new Error(`Expected exactly 1 mounted SampleUploadModal instance, found ${modalInstances}`);
    }
    await page.keyboard.press('Escape');
    await page.waitForTimeout(300);

    // ========================================================
    // CHECK 3: /vault - Dynamic Pagination Count
    // ========================================================
    console.log('5. Navigating to /vault for dynamic pagination check...');
    await page.goto('http://127.0.0.1:4173/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const pagText = await page.evaluate(() => {
      const pill = document.querySelector('.sub-pag-pill');
      return pill ? pill.innerText.trim() : null;
    });
    console.log('✓ Vault Pagination Pill text:', pagText);
    if (!pagText) throw new Error('.sub-pag-pill missing on /vault');
    if (pagText.includes('4 OF 154,918') && !pagText.includes('SAMPLES')) {
      throw new Error(`Pagination pill is still hardcoded! Got: "${pagText}"`);
    }
    if (!pagText.includes('SAMPLES') || !pagText.includes('PAGE 1 OF 1')) {
      throw new Error(`Pagination pill format mismatch! Expected "PAGE 1 OF 1 (... SAMPLES · ...)", got: "${pagText}"`);
    }

    // Take screenshots of verified views
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_phase13b_vault.png') });
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_phase13b_sandbox.png') });

    console.log('\n=======================================');
    console.log('ALL 5 SURGICAL PARITY CHECKS PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}

run().catch((err) => {
  console.error('FATAL VERIFICATION ERROR:', err);
  process.exit(1);
});
