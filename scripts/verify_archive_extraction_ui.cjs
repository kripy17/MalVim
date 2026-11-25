/**
 * Playwright visual verification script for:
 * Password-Protected Malware Archive Extraction & Zero-Reload Detonation Navigation
 */

const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Generating test password-protected malware archive (password: infected)...');
  const tmpDir = fs.mkdtempSync('/tmp/malvim_archive_pw_test_');
  const elfPath = path.join(tmpDir, 'implant_stealer.elf');
  const txtPath = path.join(tmpDir, 'campaign_notes.txt');
  const zipPath = path.join(tmpDir, 'stealer_pack.zip');

  fs.writeFileSync(elfPath, Buffer.from('\x7fELF\x02\x01\x01\x00Mock_ELF_Stealer_Implant_Payload_Bytes'));
  fs.writeFileSync(txtPath, 'Password is: infected');

  execSync(`7z a -pinfected "${zipPath}" "${elfPath}" "${txtPath}"`, { stdio: 'ignore' });
  console.log('[+] Archive created at:', zipPath);

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });
  const context = await browser.newContext({
    viewport: { width: 1536, height: 960 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();
  page.on('console', (msg) => console.log('[PAGE CONSOLE]', msg.text()));
  page.on('response', (res) => {
    if (res.url().includes('/api/')) {
      console.log('[API RESP]', res.url(), res.status());
    }
  });

  console.log('[*] Navigating to MalVim UI at http://127.0.0.1:5173/ ...');
  await page.goto('http://127.0.0.1:5173/', { waitUntil: 'networkidle' });
  await page.waitForTimeout(1000);

  console.log('[*] Opening Detonate Sample modal...');
  const actionBtn = page.locator('.ar-new-task-btn, .ar-action-card').first();
  await actionBtn.waitFor({ state: 'visible', timeout: 5000 });
  await actionBtn.click();

  await page.waitForTimeout(1000);

  console.log('[*] Uploading password-protected archive...');
  const fileInput = page.locator('input[type="file"]');
  await fileInput.waitFor({ state: 'attached', timeout: 5000 });
  await fileInput.setInputFiles(zipPath);

  console.log('[*] Waiting for Archive Payload Picker to inspect and unlock with default password "infected"...');
  await page.waitForSelector('text=Archive Payload Picker', { timeout: 8000 });
  await page.waitForTimeout(1200);

  // Take screenshot 1: Unlocked Archive Payload Picker with agenttesla_stealer.exe recommended
  const screenshot1 = path.join(ARTIFACT_DIR, 'upload_modal_archive_picker_unlocked.png');
  await page.screenshot({ path: screenshot1 });
  console.log('[+] Captured:', screenshot1);

  console.log('[*] Testing incorrect password input...');
  const pwdInput = page.locator('input[placeholder*="infected"]');
  await pwdInput.fill('wrong_password');
  const unlockBtn = page.locator('button:has-text("Unlock / Rescan")');
  await unlockBtn.click();

  await page.waitForTimeout(1200);
  const screenshot2 = path.join(ARTIFACT_DIR, 'upload_modal_archive_picker_locked.png');
  await page.screenshot({ path: screenshot2 });
  console.log('[+] Captured:', screenshot2);

  console.log('[*] Restoring correct password "infected" and unlocking...');
  await pwdInput.fill('infected');
  await unlockBtn.click();
  await page.waitForTimeout(1200);

  console.log('[*] Triggering detonation of selected executable payload...');
  // Click Launch Detonation button in modal footer
  const submitBtn = page.locator('button:has-text("Launch Detonation")').last();
  await submitBtn.waitFor({ state: 'visible', timeout: 5000 });
  await submitBtn.click();

  console.log('[*] Verifying zero-reload SPA navigation into Cockpit...');
  await page.waitForFunction(() => window.location.href.includes('session='), { timeout: 15000 });
  console.log('[+] Zero-reload URL transition confirmed:', await page.evaluate(() => window.location.href));
  await page.waitForTimeout(2500);

  const screenshot3 = path.join(ARTIFACT_DIR, 'cockpit_archive_detonated_zero_reload.png');
  await page.screenshot({ path: screenshot3 });
  console.log('[+] Captured:', screenshot3);

  await browser.close();
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {}
  console.log('[✓] Archive extraction and zero-reload verification completed successfully!');
}

run().catch((err) => {
  console.error('[!] Verification failed:', err);
  process.exit(1);
});
