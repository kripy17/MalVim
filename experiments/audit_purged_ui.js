const { chromium } = require('playwright');
const path = require('path');
const { spawn } = require('child_process');

async function audit() {
  console.log('1. Starting Vite preview on port 4175...');
  const server = spawn('npx', ['vite', 'preview', '--port', '4175', '--strictPort'], {
    cwd: path.join(__dirname, '..', 'frontend'),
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

    const errors = [];
    page.on('pageerror', (err) => errors.push(`PAGE_ERR: ${err.message}`));
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`CONSOLE_ERR: ${msg.text()}`);
    });

    // 1. Welcome View
    console.log('2. Auditing /welcome...');
    await page.goto('http://127.0.0.1:4175/welcome', { waitUntil: 'networkidle' });
    const welcomeText = await page.evaluate(() => document.body.innerText);
    if (/ironchain/i.test(welcomeText)) throw new Error('IronChain leaked on /welcome');
    console.log('✓ /welcome clean of fake IronChain strings');

    // 2. Vault View
    console.log('3. Auditing /vault...');
    await page.goto('http://127.0.0.1:4175/vault', { waitUntil: 'networkidle' });
    const vaultText = await page.evaluate(() => document.body.innerText);
    if (/ironchain/i.test(vaultText)) throw new Error('IronChain leaked on /vault');
    const vaultRowsCount = await page.evaluate(() => document.querySelectorAll('.sub-feed-row').length);
    console.log(`✓ /vault clean. Rendered ${vaultRowsCount} sample rows`);

    // 3. Cockpit Standby View
    console.log('4. Auditing /sandbox...');
    await page.goto('http://127.0.0.1:4175/sandbox', { waitUntil: 'networkidle' });
    const sandboxText = await page.evaluate(() => document.body.innerText);
    if (/ironchain/i.test(sandboxText)) throw new Error('IronChain leaked on /sandbox');
    if (/YOUR SYSTEM HAS BEEN ENCRYPTED/i.test(sandboxText)) throw new Error('Fake ransom wallpaper leaked on /sandbox');
    if (/PLEASE_READ_ME/i.test(sandboxText)) throw new Error('Fake ransom note leaked on /sandbox');
    console.log('✓ /sandbox standby clean of ransom note and fake IronChain DAG');

    // 4. Report View
    console.log('5. Auditing /report...');
    await page.goto('http://127.0.0.1:4175/report', { waitUntil: 'networkidle' });
    const reportText = await page.evaluate(() => document.body.innerText);
    if (/ironchain/i.test(reportText)) throw new Error('IronChain leaked on /report');
    console.log('✓ /report clean of fake IronChain strings');

    // 5. CyberChef View
    console.log('6. Auditing /tools/cyberchef...');
    await page.goto('http://127.0.0.1:4175/tools/cyberchef', { waitUntil: 'networkidle' });
    const chefText = await page.evaluate(() => document.body.innerText);
    if (/ironchain/i.test(chefText)) throw new Error('IronChain leaked on /tools/cyberchef');
    console.log('✓ /tools/cyberchef clean of fake IronChain strings');

    console.log('\n=======================================');
    console.log('COMPLETE PURGE AUDIT PASSED: ZERO LEAKS!');
    console.log('Total console/page errors:', errors.length);
    if (errors.length > 0) {
      console.warn('Errors encountered:', errors);
    }
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}

audit().catch((err) => {
  console.error('FATAL AUDIT ERROR:', err);
  process.exit(1);
});
