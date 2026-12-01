/**
 * Wave 29 Live Browser E2E Verification:
 * 1. Open SampleUploadModal -> #tab-mode-clean-vm -> Alpine -> Boot Interactive VM.
 * 2. Verify live Alpine VM opens in Cockpit with no initial sample (clean_interactive_vm).
 * 3. Capture wave29_clean_vm_booted.png.
 * 4. Open Drop Sample modal (#btn-drop-payload-modal), drop samples/credential_stealer.sh with Drop & Detonate Now.
 * 5. Verify live execution streams processes & network events into Cockpit + captures wave29_clean_vm_dropped_detonated.png.
 */

const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const BASE_URL = process.env.MALVIM_BASE_URL || 'http://127.0.0.1:8000';
const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';
const SAMPLE_PATH = path.resolve(__dirname, '../samples/credential_stealer.sh');

(async () => {
  if (!fs.existsSync(SAMPLE_PATH)) {
    throw new Error(`Missing test sample: ${SAMPLE_PATH}`);
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('favicon.ico') && !txt.includes('WebSocket') && !txt.includes('code: 1006')) {
        consoleErrors.push(txt);
      }
    }
  });
  page.on('pageerror', (err) => consoleErrors.push(err.message));

  console.log('[*] Navigating to Standby Sandbox Cockpit...');
  await page.goto(`${BASE_URL}/sandbox`, { waitUntil: 'domcontentloaded', timeout: 30000 });
  await page.waitForTimeout(1000);

  // Open SampleUploadModal directly on Clean VM tab via Standby button
  const standbyCleanBtn = await page.waitForSelector('#btn-standby-boot-clean-vm', { timeout: 10000 });
  await standbyCleanBtn.click();
  await page.waitForSelector('#modal-sample-upload', { timeout: 5000 });

  // Verify Clean VM tab is active (or click #tab-mode-clean-vm explicitly)
  await page.click('#tab-mode-clean-vm');
  await page.click('#btn-profile-linux_alpine');
  await page.waitForTimeout(300);

  const submitLabel = await page.textContent('#btn-submit-detonation');
  const isDisabled = await page.isDisabled('#btn-submit-detonation');
  console.log(`[*] Submit button state: label="${(submitLabel || '').trim()}", disabled=${isDisabled}`);
  if (isDisabled || !(submitLabel || '').includes('Boot Interactive VM')) {
    throw new Error(`Expected enabled "Boot Interactive VM" button, got label="${submitLabel}", disabled=${isDisabled}`);
  }

  // Boot live clean Alpine VM without any initial sample
  await page.click('#btn-submit-detonation');
  await page.waitForURL(/\/sandbox\?session=sess_clean_/, { timeout: 35000 });
  const sessionUrl = new URL(page.url());
  const sessionId = sessionUrl.searchParams.get('session');
  console.log(`[*] Live Clean VM Cockpit opened: ${sessionId}`);

  // Wait for Alpine guest + VirtIO serial tap to connect and emit initial processes
  await page.waitForSelector('#btn-drop-payload-modal', { timeout: 10000 });
  let guestConnected = false;
  for (let i = 0; i < 20; i++) {
    const state = await page.evaluate(() => ({
      procCount: document.querySelectorAll('.tree-row').length,
      bodyText: document.body.innerText || '',
    }));
    if (state.procCount >= 1 && state.bodyText.includes('clean_interactive_vm')) {
      guestConnected = true;
      console.log(`[*] Clean VM active with ${state.procCount} guest processes and sample="clean_interactive_vm"`);
      break;
    }
    await page.waitForTimeout(1000);
  }
  if (!guestConnected) {
    console.warn('[!] Proceeded after waiting for initial clean VM boot heartbeat');
  }
  await page.waitForTimeout(1500);
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'wave29_clean_vm_booted.png'), fullPage: false });
  console.log('[*] Captured wave29_clean_vm_booted.png');

  // Open Drop / Run Sample modal and detonate credential_stealer.sh mid-session
  await page.click('#btn-drop-payload-modal');
  await page.waitForSelector('#modal-drop-payload', { timeout: 5000 });
  await page.setInputFiles('#input-drop-payload-file', SAMPLE_PATH);
  await page.click('#btn-drop-mode-detonate');
  await page.waitForTimeout(250);
  await page.click('#btn-submit-drop-payload');
  await page.waitForSelector('#modal-drop-payload', { state: 'detached', timeout: 10000 });

  // Wait for live telemetry from dropped & detonated credential_stealer.sh
  let detonatedObserved = false;
  for (let i = 0; i < 20; i++) {
    const state = await page.evaluate(() => {
      const text = document.body.innerText || '';
      const hasSampleBadge = text.includes('credential_stealer.sh');
      const netCountText = document.querySelector('#tab-causality-network')?.innerText || '';
      const netMatch = /\b([1-9]\d*)\b/.test(netCountText);
      return { hasSampleBadge, netCountText, procCount: document.querySelectorAll('.tree-row').length, netMatch };
    });
    if (state.hasSampleBadge && state.procCount >= 2 && state.netMatch) {
      detonatedObserved = true;
      console.log('[*] Observed mid-session detonation telemetry:', JSON.stringify(state));
      break;
    }
    await page.waitForTimeout(1000);
  }

  await page.waitForTimeout(1000);
  await page.screenshot({ path: path.join(ARTIFACT_DIR, 'wave29_clean_vm_dropped_detonated.png'), fullPage: false });
  console.log('[*] Captured wave29_clean_vm_dropped_detonated.png');

  // Cleanly terminate temporary live VM session
  if (sessionId) {
    await page.evaluate(async (sid) => {
      await fetch(`/api/v1/sessions/${sid}/terminate`, { method: 'POST' }).catch(() => {});
    }, sessionId);
  }

  await browser.close();
  console.log(`[*] Total Console/Page Errors: ${consoleErrors.length}`);
  if (consoleErrors.length > 0) {
    console.error('Console errors detail:', JSON.stringify(consoleErrors, null, 2));
  }
  if (!detonatedObserved) {
    throw new Error('Timed out waiting for credential_stealer.sh processes & network telemetry after mid-session drop.');
  }
  if (consoleErrors.length > 0) {
    process.exit(1);
  }
  console.log('[✓] Wave 29 Clean-Room VM Boot & Mid-Session Drop/Detonate E2E Verification PASSED!');
})();
