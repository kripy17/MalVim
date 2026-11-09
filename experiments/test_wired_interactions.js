const { chromium } = require('playwright');
const path = require('path');
const { spawn } = require('child_process');

async function testInteractions() {
  console.log('1. Starting Vite preview on 4174...');
  const server = spawn('npx', ['vite', 'preview', '--port', '4174', '--strictPort'], {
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

    // TEST 1: Welcome page URL button opens modal on URL tab
    console.log('2. Navigating to /welcome...');
    await page.goto('http://127.0.0.1:4174/welcome', { waitUntil: 'networkidle' });
    
    // Find "Submit URL" card (second action card)
    const cards = await page.$$('.ar-action-card');
    console.log(`Found ${cards.length} action cards on /welcome`);
    if (cards.length >= 2) {
      console.log('Clicking "Submit URL" card...');
      await cards[1].click();
      await page.waitForTimeout(500);

      // Verify modal is open and URL tab is active
      const modalInfo = await page.evaluate(() => {
        const modal = document.querySelector('.bg-\\[\\#0B0F17\\]');
        if (!modal) return null;
        const urlInput = modal.querySelector('input[placeholder*="http"]');
        const activeTab = modal.querySelector('button.bg-cyan-500\\/10, button.text-cyan-400')?.innerText?.trim();
        return {
          hasModal: true,
          hasUrlInput: !!urlInput,
          urlInputPlaceholder: urlInput?.getAttribute('placeholder'),
        };
      });
      console.log('✓ URL Modal Info:', modalInfo);
      if (!modalInfo || !modalInfo.hasUrlInput) {
        throw new Error('Submit URL did not open modal with URL input!');
      }

      // Close modal
      await page.keyboard.press('Escape');
      await page.waitForTimeout(300);
    }

    // TEST 2: Vault row click rehydration
    console.log('3. Navigating to /vault...');
    await page.goto('http://127.0.0.1:4174/vault', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);

    const firstRow = await page.$('.sub-feed-row');
    if (firstRow) {
      console.log('Clicking first vault sample row...');
      await firstRow.click();
      await page.waitForTimeout(600);
      const url = page.url();
      console.log('✓ Navigated URL after vault row click:', url);
      if (!url.includes('/sandbox')) {
        throw new Error(`Expected navigation to /sandbox, got ${url}`);
      }
    }

    // TEST 3: Cockpit VM buttons presence and responsiveness
    console.log('4. Checking Cockpit VM Quick-Action buttons...');
    const btnTexts = await page.evaluate(() => {
      const btns = Array.from(document.querySelectorAll('.vm-guest-btn')).map(b => b.innerText.trim());
      return btns;
    });
    console.log('✓ VM Guest Toolbar Buttons:', btnTexts);
    if (!btnTexts.some(b => b.includes('Skip Sleep'))) throw new Error('Skip Sleep missing');
    if (!btnTexts.some(b => b.includes('Panic Kill'))) throw new Error('Panic Kill missing');
    if (!btnTexts.some(b => b.includes('Reboot'))) throw new Error('Reboot missing');

    console.log('\n=======================================');
    console.log('ALL WIRED INTERACTION CHECKS PASSED!');
    console.log('=======================================');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
}

testInteractions().catch(err => {
  console.error('INTERACTION TEST FAILED:', err);
  process.exit(1);
});
