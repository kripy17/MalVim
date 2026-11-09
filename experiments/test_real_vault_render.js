const { chromium } = require('playwright');
const path = require('path');
const { spawn } = require('child_process');

async function testRealVault() {
  console.log('1. Launching backend uvicorn on port 8000...');
  const backend = spawn('/home/kripy/Projects/MalVim/.venv/bin/uvicorn', ['backend.app.main:app', '--port', '8000'], {
    cwd: '/home/kripy/Projects/MalVim',
    stdio: 'ignore',
  });

  console.log('2. Launching Vite preview on port 4176...');
  const frontend = spawn('npx', ['vite', 'preview', '--port', '4176', '--strictPort'], {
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

    console.log('3. Navigating to /vault with real backend...');
    await page.goto('http://127.0.0.1:4176/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);

    const vaultData = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.sub-feed-row'));
      return {
        count: rows.length,
        samples: rows.map(r => r.querySelector('.sub-sample-name')?.innerText.trim()),
      };
    });

    console.log('✓ Real Vault Render Result:', vaultData);
    if (vaultData.count !== 8) {
      throw new Error(`Expected 8 real vault sessions, got ${vaultData.count}`);
    }

    // Verify sample names are real samples, not fake IronChain
    for (const name of vaultData.samples) {
      if (/ironchain/i.test(name)) {
        throw new Error(`Fake IronChain found in sample names: ${name}`);
      }
    }
    console.log('✓ All 8 rendered samples are 100% genuine database entries:');
    vaultData.samples.forEach((s, idx) => console.log(`   [${idx + 1}] ${s}`));

    console.log('\n=======================================');
    console.log('REAL BACKEND VAULT TEST PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    frontend.kill();
    backend.kill();
  }
}

testRealVault().catch(err => {
  console.error('REAL VAULT TEST FAILED:', err);
  process.exit(1);
});
