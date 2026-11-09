const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const fs = require('fs');
const { spawn } = require('child_process');

const SHOTS_DIR = path.resolve(__dirname, 'forensic_screenshots');
if (!fs.existsSync(SHOTS_DIR)) {
  fs.mkdirSync(SHOTS_DIR, { recursive: true });
}

async function startViteServer() {
  console.log('[1/5] Starting Vite preview server on port 4173...');
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  let ready = false;
  for (let i = 0; i < 40; i++) {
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
      await new Promise((r) => setTimeout(r, 250));
    }
  }

  if (!ready) {
    viteProcess.kill();
    throw new Error('Vite preview server failed to start on 4173');
  }
  return viteProcess;
}

async function run() {
  const viteProcess = await startViteServer();

  console.log('[2/5] Launching headless Chromium (1440x900)...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });

  const refUrl = 'file://' + path.resolve(__dirname, 'anyrun_recreation/anyrun_full_clone.html');
  const appUrl = 'http://127.0.0.1:4173';

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });

  const refPage = await context.newPage();
  const appPage = await context.newPage();

  const auditLog = {
    pages: {},
    functionalChecks: {},
    layoutMath: {}
  };

  try {
    console.log('[3/5] Loading Reference and Live App...');
    await refPage.goto(refUrl, { waitUntil: 'load' });
    await appPage.goto(appUrl + '/welcome', { waitUntil: 'networkidle' });

    // ----------------------------------------------------
    // PAGE 1: WELCOME SCREEN
    // ----------------------------------------------------
    console.log('-> Auditing PAGE 1: WELCOME...');
    await refPage.evaluate(() => window.showPage('welcome'));
    await appPage.goto(appUrl + '/welcome', { waitUntil: 'networkidle' });
    await refPage.waitForTimeout(300);
    await appPage.waitForTimeout(300);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '01_ref_welcome.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '01_app_welcome.png') });

    // ----------------------------------------------------
    // PAGE 2: THREAT VAULT / SUBMISSIONS FEED
    // ----------------------------------------------------
    console.log('-> Auditing PAGE 2: VAULT / SUBMISSIONS...');
    await refPage.evaluate(() => window.showPage('submissions'));
    await appPage.goto(appUrl + '/vault', { waitUntil: 'networkidle' });
    await refPage.waitForTimeout(300);
    await appPage.waitForTimeout(300);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '02_ref_vault.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '02_app_vault.png') });

    // Test filter flyout in app
    try {
      await appPage.evaluate(() => {
        const toggle = document.getElementById('sub-funnel-toggle');
        if (toggle) toggle.click();
      });
      await appPage.waitForTimeout(200);
      await appPage.screenshot({ path: path.join(SHOTS_DIR, '02b_app_vault_filter_open.png') });
      await appPage.evaluate(() => {
        const toggle = document.getElementById('sub-funnel-toggle');
        if (toggle) toggle.click();
      });
    } catch (e) {
      console.warn('Funnel toggle issue:', e.message);
    }

    // ----------------------------------------------------
    // PAGE 3: COCKPIT / SANDBOX
    // ----------------------------------------------------
    console.log('-> Auditing PAGE 3: COCKPIT...');
    await refPage.evaluate(() => window.showPage('cockpit'));
    await appPage.goto(appUrl + '/sandbox', { waitUntil: 'networkidle' });
    await refPage.waitForTimeout(400);
    await appPage.waitForTimeout(400);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '03_ref_cockpit_initial.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '03_app_cockpit_initial.png') });

    // Inspect layout bounding rects
    const layoutMath = await appPage.evaluate(() => {
      const rail = document.querySelector('aside');
      const leftDeck = document.querySelector('.cockpit-left-deck');
      const rightDeck = document.querySelector('.cockpit-right-deck');
      const vncToolbar = document.querySelector('.vm-guest-toolbar');
      const lastVncBtn = vncToolbar?.querySelector('.vm-guest-btn:last-child');
      const drawer = document.getElementById('proc-details-drawer');

      return {
        railRect: rail?.getBoundingClientRect(),
        leftDeckRect: leftDeck?.getBoundingClientRect(),
        rightDeckRect: rightDeck?.getBoundingClientRect(),
        vncToolbarRect: vncToolbar?.getBoundingClientRect(),
        lastVncBtnRect: lastVncBtn?.getBoundingClientRect(),
        drawerRect: drawer?.getBoundingClientRect()
      };
    });
    auditLog.layoutMath = layoutMath;

    // ----------------------------------------------------
    // PAGE 3B: PROCESS DETAILS DRAWER IN COCKPIT
    // ----------------------------------------------------
    console.log('-> Auditing PROCESS DETAILS DRAWER...');
    await refPage.evaluate(() => {
      const rootRow = document.querySelector('.tree-row');
      if (rootRow) rootRow.click();
    });
    await appPage.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.tree-row'));
      const ironRow = rows.find(r => r.innerText.includes('IronChain') || r.innerText.includes('7540'));
      if (ironRow) ironRow.click();
    });
    await refPage.waitForTimeout(300);
    await appPage.waitForTimeout(300);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '03b_ref_cockpit_drawer.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '03b_app_cockpit_drawer.png') });

    // Drawer tabs via JS evaluation to avoid pointer-interception issues
    await appPage.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Script'));
      if (btn) btn.click();
    });
    await appPage.waitForTimeout(200);
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '03c_app_drawer_script_tab.png') });

    await appPage.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('RWX'));
      if (btn) btn.click();
    });
    await appPage.waitForTimeout(200);
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '03d_app_drawer_rwx_tab.png') });

    await appPage.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Metadata'));
      if (btn) btn.click();
    });
    await appPage.waitForTimeout(200);
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '03e_app_drawer_meta_tab.png') });

    // Switch back to overview tab
    await appPage.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Threat Analysis'));
      if (btn) btn.click();
    });
    await appPage.waitForTimeout(200);

    // ----------------------------------------------------
    // PAGE 4: CYBERCHEF STUDIO
    // ----------------------------------------------------
    console.log('-> Auditing PAGE 4: CYBERCHEF...');
    await refPage.evaluate(() => window.showPage('cyberchef'));
    await appPage.goto(appUrl + '/tools/cyberchef', { waitUntil: 'networkidle' });
    await refPage.waitForTimeout(400);
    await appPage.waitForTimeout(400);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '04_ref_cyberchef.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '04_app_cyberchef.png') });

    // ----------------------------------------------------
    // PAGE 5: FORENSIC DOSSIER / REPORT
    // ----------------------------------------------------
    console.log('-> Auditing PAGE 5: REPORT...');
    await refPage.evaluate(() => window.showPage('report'));
    await appPage.goto(appUrl + '/report', { waitUntil: 'networkidle' });
    await refPage.waitForTimeout(400);
    await appPage.waitForTimeout(400);

    await refPage.screenshot({ path: path.join(SHOTS_DIR, '05_ref_report.png') });
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '05_app_report.png') });

    // ----------------------------------------------------
    // MODALS AUDIT IN COCKPIT
    // ----------------------------------------------------
    console.log('-> Auditing MODALS in Cockpit...');
    await appPage.goto(appUrl + '/sandbox', { waitUntil: 'networkidle' });
    await appPage.waitForTimeout(300);

    const triggerModal = async (selectorText, shotName) => {
      const clicked = await appPage.evaluate((txt) => {
        const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes(txt));
        if (btn) { btn.click(); return true; }
        return false;
      }, selectorText);
      if (clicked) {
        await appPage.waitForTimeout(250);
        await appPage.screenshot({ path: path.join(SHOTS_DIR, shotName) });
        await appPage.keyboard.press('Escape');
        await appPage.waitForTimeout(150);
      }
    };

    await triggerModal('Get report', '06a_modal_export.png');
    await triggerModal('ATT&CK', '06b_modal_mitre.png');
    await triggerModal('IOCs', '06c_modal_iocs.png');
    await triggerModal('Get sample', '06d_modal_download.png');
    await triggerModal('Restart', '06e_modal_restart.png');

    // Score Provenance modal (via gauge click or button)
    await appPage.evaluate(() => {
      const g = document.getElementById('pdr-gauge-border') || document.querySelector('.pdrawer-circular-gauge');
      if (g) g.click();
    });
    await appPage.waitForTimeout(250);
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '06f_modal_provenance.png') });
    await appPage.keyboard.press('Escape');

    // Advanced Process Modal
    await appPage.evaluate(() => {
      const btn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Advanced details'));
      if (btn) btn.click();
    });
    await appPage.waitForTimeout(250);
    await appPage.screenshot({ path: path.join(SHOTS_DIR, '06g_modal_adv_process.png') });
    await appPage.keyboard.press('Escape');

    console.log('[4/5] All screenshots successfully captured in:', SHOTS_DIR);
  } finally {
    await browser.close();
    viteProcess.kill();
    console.log('[5/5] Cleanup finished.');
  }
}

run().catch((err) => {
  console.error('FATAL AUDIT ERROR:', err);
  process.exit(1);
});
