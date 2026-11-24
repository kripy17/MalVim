const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  console.log('[*] Navigating to http://127.0.0.1:8000...');
  await page.goto('http://127.0.0.1:8000', { waitUntil: 'networkidle' });

  // Open Detonate Sample Modal
  console.log('[*] Opening Detonate modal...');
  const plusBtn = page.locator('button[title*="Detonate"], button:has-text("Detonate"), button:has(.lucide-plus), button:has(svg)').first();
  await plusBtn.click();
  await page.waitForTimeout(500);

  // Create a dummy .exe file for testing format detection
  const dummyExe = '/tmp/ransomware_payload.exe';
  fs.writeFileSync(dummyExe, 'MZ900000dummytest');

  console.log('[*] Staging .exe file in upload input...');
  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles(dummyExe);
  await page.waitForTimeout(500);

  // Verify Windows 10 was auto-selected
  console.log('[*] Checking if Windows 10 is selected...');
  const win10Btn = page.locator('button:has-text("Windows 10 Pro")');
  console.log('[*] Windows 10 button found:', await win10Btn.count() > 0);

  // Now manually select Linux Alpine to trigger format incompatibility warning
  console.log('[*] Manually selecting Alpine Linux...');
  const alpineBtn = page.locator('button:has-text("Alpine Linux 3.19")');
  await alpineBtn.click();
  await page.waitForTimeout(500);

  // Verify warning banner appears
  const warningBanner = page.locator('div:has-text("Incompatible OS: .exe binaries require Windows 10 Pro")');
  const warningCount = await warningBanner.count();
  console.log('[+] Incompatibility warning banner count:', warningCount);

  // Take screenshot
  const screenshotPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/win10_format_aware_warning_verified.png';
  await page.screenshot({ path: screenshotPath, fullPage: true });
  console.log(`[+] Captured verification screenshot: ${screenshotPath}`);

  await browser.close();
  if (warningCount > 0) {
    console.log('[✓] Format-aware UI verification PASSED');
    process.exit(0);
  } else {
    console.error('[-] Incompatibility warning banner not found');
    process.exit(1);
  }
})();
