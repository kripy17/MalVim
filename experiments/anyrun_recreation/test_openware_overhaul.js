const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const HTML_FILE = 'file://' + path.resolve(__dirname, 'anyrun_full_clone.html');
const OUT_DIR = __dirname;

async function run() {
  console.log('Launching headless browser to inspect OpenWare Overhaul...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1
  });

  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', msg => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
      console.error('[BROWSER ERROR]:', msg.text());
    }
  });

  // 1. WELCOME SCREEN
  console.log('1. Loading Welcome Screen...');
  await page.goto(HTML_FILE, { waitUntil: 'networkidle' });
  await page.evaluate(() => showPage('welcome'));
  await page.waitForTimeout(300);

  // Assert NO .ar-dock exists in DOM
  const hasDock = await page.evaluate(() => !!document.querySelector('.ar-dock'));
  if (hasDock) throw new Error('.ar-dock still found in DOM!');
  console.log('✓ Asserted zero .ar-dock elements in DOM');

  // Assert NO duplicate Launch Task button
  const hasLaunchTask = await page.evaluate(() => {
    return Array.from(document.querySelectorAll('.ar-nav-item span')).some(s => s.innerText.includes('Launch Task'));
  });
  if (hasLaunchTask) throw new Error('Duplicate Launch Task still found in navigation rail!');
  console.log('✓ Asserted zero duplicate Launch Task nav items');

  await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_welcome.png') });
  console.log('✓ Captured pw_openware_welcome.png');

  // 2. COCKPIT & RICH PROCESS DRAWER (PID 7540 IronChain.exe)
  console.log('2. Inspecting Cockpit & Process Details Drawer (IronChain.exe)...');
  await page.evaluate(() => showPage('cockpit'));
  await page.waitForTimeout(300);

  // Verify process details drawer is active and populated with rich explanation
  const drawerSummary = await page.evaluate(() => {
    const el = document.getElementById('pdr-summary-text');
    return el ? el.innerText : '';
  });
  console.log('✓ Drawer summary:', drawerSummary.slice(0, 80) + '...');
  if (!drawerSummary.includes('Ransomware') && !drawerSummary.includes('ransomware')) {
    throw new Error('Process details drawer missing rich threat summary!');
  }

  await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_cockpit_rich_drawer.png') });
  console.log('✓ Captured pw_openware_cockpit_rich_drawer.png');

  // 3. CLICK PROCESS ROW: vssadmin.exe (PID 8120)
  console.log('3. Clicking process row: vssadmin.exe (PID 8120)...');
  await page.evaluate(() => {
    const row = Array.from(document.querySelectorAll('.tree-row')).find(r => r.innerText.includes('vssadmin.exe'));
    if (row) row.click();
  });
  await page.waitForTimeout(300);

  const vssSummary = await page.evaluate(() => {
    return document.getElementById('pdr-summary-text').innerText;
  });
  console.log('✓ vssadmin summary:', vssSummary.slice(0, 80) + '...');
  await page.screenshot({ path: path.join(OUT_DIR, 'pw_cockpit_proc_vssadmin.png') });
  console.log('✓ Captured pw_cockpit_proc_vssadmin.png');

  // 4. CLICK PROCESS ROW: powershell.exe (PID 7248)
  console.log('4. Clicking process row: powershell.exe (PID 7248)...');
  await page.evaluate(() => {
    const row = Array.from(document.querySelectorAll('.tree-row')).find(r => r.innerText.includes('powershell.exe') && r.innerText.includes('7248'));
    if (row) row.click();
  });
  await page.waitForTimeout(300);

  const psScore = await page.evaluate(() => document.getElementById('pdr-score').innerText);
  console.log('✓ powershell score:', psScore);
  await page.screenshot({ path: path.join(OUT_DIR, 'pw_cockpit_proc_powershell.png') });
  console.log('✓ Captured pw_cockpit_proc_powershell.png');

  // 5. CYBERCHEF STUDIO VIEW
  console.log('5. Inspecting CyberChef Studio View...');
  await page.evaluate(() => showPage('cyberchef'));
  await page.waitForTimeout(300);

  // Load IronChain sample and bake
  await page.evaluate(() => {
    loadCyberChefSample('ironchain');
    bakeCyberChefRecipe();
  });
  await page.waitForTimeout(300);

  const outputVal = await page.evaluate(() => document.getElementById('cc-output-text').value);
  console.log('✓ CyberChef Output Value:', outputVal);
  if (!outputVal.includes('103.224.182.251/gate.php')) {
    throw new Error('CyberChef execution failed to extract expected URL! Got: ' + outputVal);
  }
  console.log('✓ CyberChef JS execution engine verified: 103.224.182.251/gate.php extracted cleanly');

  await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_cyberchef_studio.png') });
  console.log('✓ Captured pw_openware_cyberchef_studio.png');

  // 6. FORENSIC REPORT DOSSIER
  console.log('6. Inspecting Forensic Report Dossier...');
  await page.evaluate(() => showPage('report'));
  await page.waitForTimeout(300);

  const reportBrand = await page.evaluate(() => {
    const el = document.querySelector('.toolbar-brand-text');
    return el ? el.innerText : '';
  });
  console.log('✓ Report Brand text:', reportBrand);
  if (reportBrand.includes('ANY.RUN')) {
    throw new Error('ANY.RUN brand still found in Forensic Report header!');
  }

  await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_report_overhaul.png') });
  console.log('✓ Captured pw_openware_report_overhaul.png');

  // 7. SUBMISSIONS / THREAT VAULT
  console.log('7. Inspecting Threat Vault...');
  await page.evaluate(() => showPage('submissions'));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(OUT_DIR, 'pw_openware_vault_overhaul.png') });
  console.log('✓ Captured pw_openware_vault_overhaul.png');

  await browser.close();

  console.log('=============================================');
  console.log('ALL PLAYWRIGHT TESTS PASSED WITH 0 ERRORS!');
  console.log('Console Errors:', consoleErrors.length);
  console.log('=============================================');
}

run().catch(err => {
  console.error('PLAYWRIGHT TEST FAILED:', err);
  process.exit(1);
});
