const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const fs = require('fs');
const { spawn } = require('child_process');

const OUT_DIR = path.resolve(__dirname, 'anyrun_recreation');

async function run() {
  console.log('1. Starting Vite preview server on port 4173...');
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  viteProcess.stdout.on('data', (d) => {
    // console.log('[VITE]:', d.toString().trim());
  });
  viteProcess.stderr.on('data', (d) => {
    console.error('[VITE ERR]:', d.toString().trim());
  });

  // Wait for server to become responsive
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
    throw new Error('Vite preview server failed to start within 6 seconds');
  }
  console.log('✓ Vite preview server is ready on http://127.0.0.1:4173');

  console.log('2. Launching Chromium headless browser...');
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

  try {
    // ---------------------------------------------------------
    // TEST 1: WELCOME SCREEN (/welcome)
    // ---------------------------------------------------------
    console.log('3. Testing Welcome Screen (/welcome)...');
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);

    // Assert NO .ar-dock exists in DOM
    const hasDock = await page.evaluate(() => !!document.querySelector('.ar-dock'));
    if (hasDock) throw new Error('.ar-dock still found in DOM!');
    console.log('✓ Verified 0 .ar-dock elements in DOM');

    // Assert NO duplicate Launch Task button in rail
    const hasLaunchTask = await page.evaluate(() => {
      return Array.from(document.querySelectorAll('aside button')).some((b) =>
        b.innerText.includes('Launch Task')
      );
    });
    if (hasLaunchTask) throw new Error('Duplicate Launch Task still found in navigation rail!');
    console.log('✓ Verified 0 duplicate Launch Task nav items');

    // Assert OpenWare Local Engine modules exist
    const hasEngineModules = await page.evaluate(() => {
      const text = document.body.innerText;
      return text.includes('Threat Vault Repository') && text.includes('CyberChef Deobfuscation Studio');
    });
    if (!hasEngineModules) throw new Error('Welcome screen missing OpenWare Local Engine modules!');
    console.log('✓ Verified OpenWare local engine modules on Welcome Dashboard');

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_welcome.png') });
    console.log('✓ Captured pw_openware_welcome.png');

    // ---------------------------------------------------------
    // TEST 2: COCKPIT & RICH PROCESS DRAWER (PID 7540 IronChain.exe)
    // ---------------------------------------------------------
    console.log('4. Testing Interactive Cockpit (/sandbox) & Rich Process Details Drawer...');
    await page.evaluate(() => (window).showPage('cockpit'));
    await page.waitForTimeout(500);

    // Verify Process Details Drawer is present and populated
    const drawerSummary = await page.evaluate(() => {
      const el = document.getElementById('pdr-summary-text');
      return el ? el.innerText : '';
    });
    console.log('✓ Process Drawer summary:', drawerSummary.slice(0, 80) + '...');
    if (!drawerSummary.toLowerCase().includes('ransomware')) {
      throw new Error('Process details drawer missing rich ransomware threat summary! Got: ' + drawerSummary);
    }

    // Verify artifact chips exist
    const fileCount = await page.evaluate(() => document.getElementById('pdr-cnt-files')?.innerText);
    const regCount = await page.evaluate(() => document.getElementById('pdr-cnt-reg')?.innerText);
    const netCount = await page.evaluate(() => document.getElementById('pdr-cnt-net')?.innerText);
    console.log(`✓ Process Artifacts: Files=${fileCount}, Registry=${regCount}, Network=${netCount}`);
    if (!fileCount || !regCount || !netCount) {
      throw new Error('Process details drawer missing artifact counter chips!');
    }

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_cockpit_rich_drawer.png') });
    console.log('✓ Captured pw_openware_cockpit_rich_drawer.png');

    // ---------------------------------------------------------
    // TEST 3: CLICK PROCESS ROW: vssadmin.exe (PID 8120)
    // ---------------------------------------------------------
    console.log('5. Clicking process row: vssadmin.exe (PID 8120)...');
    await page.evaluate(() => {
      const row = Array.from(document.querySelectorAll('.tree-row')).find((r) =>
        r.innerText.includes('vssadmin.exe')
      );
      if (row) row.click();
    });
    await page.waitForTimeout(400);

    const vssSummary = await page.evaluate(() => {
      return document.getElementById('pdr-summary-text')?.innerText || '';
    });
    console.log('✓ vssadmin summary:', vssSummary.slice(0, 80) + '...');
    if (!vssSummary.toLowerCase().includes('shadow')) {
      throw new Error('vssadmin summary missing volume shadow copy explanation!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_cockpit_proc_vssadmin.png') });
    console.log('✓ Captured pw_cockpit_proc_vssadmin.png');

    // ---------------------------------------------------------
    // TEST 4: CLICK PROCESS ROW: powershell.exe (PID 7248)
    // ---------------------------------------------------------
    console.log('6. Clicking process row: powershell.exe (PID 7248)...');
    await page.evaluate(() => {
      const row = Array.from(document.querySelectorAll('.tree-row')).find(
        (r) => r.innerText.includes('powershell.exe') && r.innerText.includes('7248')
      );
      if (row) row.click();
    });
    await page.waitForTimeout(400);

    const psScore = await page.evaluate(() => document.getElementById('pdr-score')?.innerText);
    console.log('✓ powershell score:', psScore);
    if (!psScore || parseInt(psScore) < 50) {
      throw new Error('Expected suspicious/high threat score for powershell dropper!');
    }
    await page.screenshot({ path: path.join(OUT_DIR, 'pw_cockpit_proc_powershell.png') });
    console.log('✓ Captured pw_cockpit_proc_powershell.png');

    // ---------------------------------------------------------
    // TEST 5: CYBERCHEF STUDIO VIEW (/tools/cyberchef)
    // ---------------------------------------------------------
    console.log('7. Testing CyberChef Deobfuscation Studio (/tools/cyberchef)...');
    await page.evaluate(() => (window).showPage('cyberchef'));
    await page.waitForTimeout(400);

    // Verify 4-column layout components exist
    const hasCyberChefLayout = await page.evaluate(() => {
      return (
        !!document.getElementById('cc-search-ops') &&
        !!document.getElementById('cc-recipe-container') &&
        !!document.getElementById('cc-input-text') &&
        !!document.getElementById('cc-output-text')
      );
    });
    if (!hasCyberChefLayout) throw new Error('CyberChef Studio missing 4-column layout components!');
    console.log('✓ Verified CyberChef 4-column workspace layout');

    // Load IronChain sample and bake
    await page.evaluate(() => {
      if ((window).loadCyberChefSample) (window).loadCyberChefSample('ironchain');
      if ((window).bakeCyberChefRecipe) (window).bakeCyberChefRecipe();
    });
    await page.waitForTimeout(400);

    const outputVal = await page.evaluate(() => document.getElementById('cc-output-text')?.value || '');
    console.log('✓ CyberChef Output Value:', outputVal);
    if (!outputVal.includes('103.224.182.251/gate.php')) {
      throw new Error('CyberChef execution failed to extract expected URL! Got: ' + outputVal);
    }
    console.log('✓ CyberChef JS execution engine verified: 103.224.182.251/gate.php extracted cleanly');

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_cyberchef_studio.png') });
    console.log('✓ Captured pw_openware_cyberchef_studio.png');

    // ---------------------------------------------------------
    // TEST 6: FORENSIC REPORT DOSSIER (/report)
    // ---------------------------------------------------------
    console.log('8. Testing Forensic Report Dossier (/report)...');
    await page.evaluate(() => (window).showPage('report'));
    await page.waitForTimeout(400);

    const reportBrand = await page.evaluate(() => {
      const el = document.querySelector('.toolbar-brand-text');
      return el ? el.innerText : '';
    });
    console.log('✓ Report Brand text:', reportBrand);
    if (reportBrand.includes('ANY.RUN')) {
      throw new Error('ANY.RUN brand still found in Forensic Report header!');
    }
    if (!reportBrand.includes('OPENWARE')) {
      throw new Error('OPENWARE brand missing from Forensic Report header!');
    }

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_report_overhaul.png') });
    console.log('✓ Captured pw_openware_report_overhaul.png');

    // ---------------------------------------------------------
    // TEST 7: THREAT VAULT (/vault)
    // ---------------------------------------------------------
    console.log('9. Testing Threat Vault (/vault)...');
    await page.evaluate(() => (window).showPage('vault'));
    await page.waitForTimeout(400);

    const hasVaultTable = await page.evaluate(() => {
      const table = document.querySelector('table');
      return !!table && table.innerText.includes('IronChain.exe');
    });
    if (!hasVaultTable) throw new Error('Threat Vault submissions table missing sample entries!');
    console.log('✓ Verified Threat Vault submissions table with indexed detonations');

    await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_vault_overhaul.png') });
    console.log('✓ Captured pw_openware_vault_overhaul.png');

    // ---------------------------------------------------------
    // TEST 8: KEYBOARD SHORTCUTS MODAL (?)
    // ---------------------------------------------------------
    console.log('10. Testing Keyboard Shortcuts modal [?]...');
    await page.keyboard.press('?');
    await page.waitForTimeout(300);

    const hasHotkeyModal = await page.evaluate(() => {
      const el = document.getElementById('hotkey-help-modal');
      return el && window.getComputedStyle(el).display !== 'none';
    });
    if (!hasHotkeyModal) throw new Error('Hotkey modal did not open on "?" keypress!');
    console.log('✓ Verified Keyboard Shortcuts guide modal [?]');

    await page.keyboard.press('Escape');
    await page.waitForTimeout(200);

    console.log('======================================================');
    console.log('ALL PHASE 11A PRODUCTION REACT TESTS PASSED (100%)!');
    console.log('Console Errors:', consoleErrors.length);
    console.log('======================================================');
  } finally {
    await browser.close();
    viteProcess.kill();
  }
}

run().catch((err) => {
  console.error('FATAL TEST ERROR:', err);
  process.exit(1);
});
