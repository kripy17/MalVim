const { chromium } = require('playwright');
const path = require('path');
const { spawn } = require('child_process');

async function runLiveUiDetonation() {
  console.log('1. Launching backend FastAPI on port 8000...');
  const backend = spawn('/home/kripy/Projects/MalVim/.venv/bin/uvicorn', ['backend.app.main:app', '--port', '8000'], {
    cwd: '/home/kripy/Projects/MalVim',
    stdio: 'ignore',
  });

  console.log('2. Launching frontend Vite preview on port 4177...');
  const frontend = spawn('npx', ['vite', 'preview', '--port', '4177', '--strictPort'], {
    cwd: '/home/kripy/Projects/MalVim/frontend',
    stdio: 'ignore',
  });

  await new Promise((r) => setTimeout(r, 2500));

  let browser;
  try {
    browser = await chromium.launch({
      executablePath: '/usr/bin/chromium',
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox'],
    });

    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });

    // Step 1: Open Welcome Screen
    console.log('3. Navigating to /welcome...');
    await page.goto('http://127.0.0.1:4177/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    // Step 2: Click Submit File Card
    console.log('4. Clicking "Submit File / Email" action card...');
    const cards = await page.$$('.ar-action-card');
    if (cards.length === 0) throw new Error('No action cards on /welcome');
    await cards[0].click();
    await page.waitForTimeout(600);

    // Step 3: Select Showcase Sample: crypto_miner_sim.sh
    console.log('5. Selecting simulated cryptominer sample in modal...');
    const showcaseMinerBtn = await page.$('button:has-text("XMRig Miner")');
    if (!showcaseMinerBtn) throw new Error('XMRig Miner button not found in modal');
    await showcaseMinerBtn.click();
    await page.waitForTimeout(400);

    // Verify file is selected
    const selectedText = await page.evaluate(() => {
      const modal = document.querySelector('.bg-\\[\\#0B0F17\\]');
      return modal?.innerText || '';
    });
    if (!selectedText.includes('crypto_miner_sim.sh')) {
      throw new Error('crypto_miner_sim.sh not displayed as selected sample in modal');
    }
    console.log('✓ crypto_miner_sim.sh selected in modal');

    // Step 4: Click Launch Detonation Button
    console.log('6. Clicking "Launch Detonation" button...');
    const submitBtn = await page.$('button:has-text("Launch Detonation")');
    if (!submitBtn) throw new Error('Launch Detonation button not found');
    await submitBtn.click();

    // Step 5: Wait for navigation to /sandbox
    console.log('7. Awaiting hypervisor spawn & navigation to /sandbox...');
    await page.waitForURL(/.*\/sandbox.*/, { timeout: 15000 });
    console.log('✓ Successfully transitioned to /sandbox. URL:', page.url());

    // Step 6: Verify Cockpit live HUD elements
    await page.waitForTimeout(2000);
    const cockpitHud = await page.evaluate(() => {
      const topBar = document.querySelector('header');
      const allText = document.body.innerText;
      const title = document.title;
      return {
        sampleName: topBar?.querySelector('.text-slate-200')?.innerText?.trim(),
        hasVirtio: allText.includes('VirtIO') || allText.includes('RFB LIVE') || allText.includes('MicroVM'),
        hasCountdown: /\d{2}:\d{2}/.test(allText),
      };
    });
    console.log('✓ Cockpit HUD State:', cockpitHud);

    // Capture screenshot of live running session
    const outScreenshot = '/home/kripy/.gemini/antigravity/brain/e36d59a0-8b3c-428a-bc79-acbabd56891b/live_detonation_cockpit.png';
    await page.screenshot({ path: outScreenshot, fullPage: true });
    console.log(`✓ Screenshot captured to ${outScreenshot}`);

    // Step 7: Verify Vault updated
    console.log('8. Navigating to /vault to verify real sample listed...');
    await page.goto('http://127.0.0.1:4177/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);

    const vaultInfo = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.sub-feed-row'));
      return {
        totalRows: rows.length,
        names: rows.map(r => r.querySelector('.sub-sample-name')?.innerText?.trim()),
      };
    });
    console.log('✓ Vault Entries after detonation:', vaultInfo);
    if (!vaultInfo.names.some(n => n.includes('crypto_miner_sim.sh'))) {
      throw new Error('crypto_miner_sim.sh missing from Vault feed after detonation!');
    }

    const outVaultScreenshot = '/home/kripy/.gemini/antigravity/brain/e36d59a0-8b3c-428a-bc79-acbabd56891b/live_detonation_vault.png';
    await page.screenshot({ path: outVaultScreenshot, fullPage: true });
    console.log(`✓ Vault screenshot captured to ${outVaultScreenshot}`);

    console.log('\n=======================================');
    console.log('PATH 1: LIVE E2E DETONATION FULLY PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    frontend.kill();
    backend.kill();
  }
}

runLiveUiDetonation().catch(err => {
  console.error('LIVE DETONATION TEST FAILED:', err);
  process.exit(1);
});
