const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

async function startViteServer() {
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  for (let i = 0; i < 40; i++) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get('http://127.0.0.1:4173/', (res) => {
          if (res.statusCode === 200) resolve();
          else reject(new Error('Status: ' + res.statusCode));
        });
        req.on('error', reject);
      });
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  return viteProcess;
}

(async () => {
  const vite = await startViteServer();
  const browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true });

  const app = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const ref = await browser.newPage({ viewport: { width: 1440, height: 900 } });

  await app.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
  await ref.goto('file://' + path.resolve(__dirname, 'anyrun_recreation/anyrun_full_clone.html'), { waitUntil: 'load' });
  await ref.evaluate(() => window.showPage('cockpit'));
  await app.waitForTimeout(300);
  await ref.waitForTimeout(300);

  // 1. Compare Cockpit Right Deck structure
  console.log('=== COCKPIT RIGHT DECK COMPARISON ===');
  const appChildren = await app.evaluate(() => {
    const rd = document.querySelector('.cockpit-right-deck');
    if (!rd) return [];
    return Array.from(rd.children).map(c => ({
      tag: c.tagName,
      className: c.className,
      rect: c.getBoundingClientRect(),
      textSnippet: c.innerText.trim().substring(0, 80).replace(/\n/g, ' ')
    }));
  });

  const refChildren = await ref.evaluate(() => {
    const rd = document.querySelector('.cockpit-right-deck');
    if (!rd) return [];
    return Array.from(rd.children).map(c => ({
      tag: c.tagName,
      className: c.className,
      rect: c.getBoundingClientRect(),
      textSnippet: c.innerText.trim().substring(0, 80).replace(/\n/g, ' ')
    }));
  });

  console.log('REF Right Deck Children:');
  console.log(JSON.stringify(refChildren, null, 2));

  console.log('\nAPP Right Deck Children:');
  console.log(JSON.stringify(appChildren, null, 2));

  // 2. Compare Left Deck (VM + Network Panel)
  console.log('\n=== COCKPIT LEFT DECK COMPARISON ===');
  const appLeft = await app.evaluate(() => {
    const ld = document.querySelector('.cockpit-left-deck');
    if (!ld) return [];
    return Array.from(ld.children).map(c => ({
      tag: c.tagName,
      className: c.className,
      rect: c.getBoundingClientRect(),
      textSnippet: c.innerText.trim().substring(0, 80).replace(/\n/g, ' ')
    }));
  });

  const refLeft = await ref.evaluate(() => {
    const ld = document.querySelector('.cockpit-left-deck');
    if (!ld) return [];
    return Array.from(ld.children).map(c => ({
      tag: c.tagName,
      className: c.className,
      rect: c.getBoundingClientRect(),
      textSnippet: c.innerText.trim().substring(0, 80).replace(/\n/g, ' ')
    }));
  });

  console.log('REF Left Deck Children:');
  console.log(JSON.stringify(refLeft, null, 2));

  console.log('\nAPP Left Deck Children:');
  console.log(JSON.stringify(appLeft, null, 2));

  // 3. Compare Process Details Drawer
  console.log('\n=== PROCESS DETAILS DRAWER COMPARISON ===');
  await ref.evaluate(() => document.querySelector('.tree-row')?.click());
  await app.evaluate(() => {
    const rows = Array.from(document.querySelectorAll('.tree-row'));
    const iron = rows.find(r => r.innerText.includes('7540') || r.innerText.includes('IronChain'));
    if (iron) iron.click();
  });
  await ref.waitForTimeout(200);
  await app.waitForTimeout(200);

  const refDrawer = await ref.evaluate(() => {
    const d = document.getElementById('proc-details-drawer');
    if (!d) return null;
    return {
      style: d.getAttribute('style'),
      className: d.className,
      rect: d.getBoundingClientRect(),
      htmlSnippet: d.innerHTML.substring(0, 300)
    };
  });

  const appDrawer = await app.evaluate(() => {
    const d = document.getElementById('proc-details-drawer');
    if (!d) return null;
    return {
      style: d.getAttribute('style'),
      className: d.className,
      rect: d.getBoundingClientRect(),
      htmlSnippet: d.innerHTML.substring(0, 300)
    };
  });

  console.log('REF Drawer:');
  console.log(JSON.stringify(refDrawer, null, 2));

  console.log('\nAPP Drawer:');
  console.log(JSON.stringify(appDrawer, null, 2));

  await browser.close();
  vite.kill();
})();
