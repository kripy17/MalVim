/**
 * Playwright Visual Verification Script for Wave 5 Improvements:
 * 1. Automated YARA Rule Generator Modal (OLED black, cyan accents, compiler verification, toggles, copy/download/cyberchef)
 * 2. In-Cockpit CyberChef Quick-Bake Drawer (Base64, XOR, Defang, URL, Hex offline execution)
 */

const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Launching Chromium browser...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const context = await browser.newContext({
    viewport: { width: 1600, height: 960 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();
  page.on('console', (msg) => {
    const text = msg.text();
    if (text.includes('error') || text.includes('Error')) {
      console.log('[CONSOLE ERROR]', text);
    }
  });

  // Mock YARA synthesis endpoint
  await page.route('**/api/v1/sessions/*/synthesize_yara', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'test_wave5_session',
        rule_name: 'malware_trojan_stealer_a1b2c3d4',
        yara_rule: `rule malware_trojan_stealer_a1b2c3d4 {
    meta:
        description = "Production YARA rule synthesized by OpenWare MalVim"
        author = "OpenWare MalVim SOC Detection Engine"
        date = "2026-11-25"
        session_id = "sess_wave5_demo"
        sample_name = "trojan_stealer.exe"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        imphash = "b3456789abcdef0123456789abcdef01"
        rule_version = "1.0"
    strings:
        $hash_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ascii
        $str_1 = "powershell.exe -w hidden -enc JABz" ascii wide
        $str_2 = "VirtualAlloc" ascii wide
        $str_3 = "WriteProcessMemory" ascii wide
        $c2_1 = "198.51.100.99" ascii wide
        $c2_2 = "http://c2.attacker-infrastructure.com/checkin" ascii wide
        $mutex_1 = "Global\\\\DarkComet_v5" ascii wide
    condition:
        any of ($hash_*) or 2 of ($str_*, $c2_*, $mutex_*)
}`,
        indicators_count: 7,
        is_valid: true,
      }),
    });
  });

  console.log('[*] Navigating to Cockpit with test session...');
  await page.goto('http://127.0.0.1:5173/sandbox?session=test-wave5-session', {
    waitUntil: 'domcontentloaded',
    timeout: 15000,
  });

  await page.waitForTimeout(2000);

  // 1. Verify and capture YARA Generator Modal
  console.log('[*] Testing YARA Rule Generator Modal...');
  const openYaraBtn = page.locator('#btn-open-yara-generator');
  await openYaraBtn.waitFor({ state: 'visible', timeout: 5000 });
  await openYaraBtn.click();

  const yaraModal = page.locator('#modal-yara-generator');
  await yaraModal.waitFor({ state: 'visible', timeout: 5000 });

  const codePreview = page.locator('#yara-rule-code-preview');
  await codePreview.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForTimeout(1000);

  const yaraModalScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_yara_generator_modal.png');
  await page.screenshot({ path: yaraModalScreenshotPath });
  console.log(`[+] Captured YARA Generator Modal -> ${yaraModalScreenshotPath}`);

  // Close YARA modal
  const closeYaraBtn = page.locator('#btn-close-yara-modal');
  await closeYaraBtn.click();
  await yaraModal.waitFor({ state: 'hidden', timeout: 3000 });
  await page.waitForTimeout(500);

  // 2. Verify and capture In-Cockpit CyberChef Quick-Bake Drawer
  console.log('[*] Testing In-Cockpit CyberChef Quick-Bake Drawer...');
  const openQuickBakeBtn = page.locator('#btn-toggle-quickbake');
  await openQuickBakeBtn.waitFor({ state: 'visible', timeout: 5000 });
  await openQuickBakeBtn.click();

  const quickBakeDrawer = page.locator('#drawer-cyberchef-quickbake');
  await quickBakeDrawer.waitFor({ state: 'visible', timeout: 5000 });

  // Input suspicious base64 string
  const quickBakeInput = page.locator('#quickbake-input');
  await quickBakeInput.fill('aHR0cDovLzE5OC41MS4xMDAuOTk6NDQ0NC9iZWFjb24=');
  await page.waitForTimeout(500);

  // Ensure Base64 preset is active
  const base64PresetBtn = page.locator('#preset-base64');
  await base64PresetBtn.click();

  // Verify decoded output
  const quickBakeOutput = page.locator('#quickbake-output');
  await quickBakeOutput.waitFor({ state: 'visible', timeout: 3000 });
  await page.waitForTimeout(1000);

  const quickBakeScreenshotPath = path.join(ARTIFACT_DIR, 'cockpit_cyberchef_quickbake_drawer.png');
  await page.screenshot({ path: quickBakeScreenshotPath });
  console.log(`[+] Captured CyberChef Quick-Bake Drawer -> ${quickBakeScreenshotPath}`);

  await browser.close();
  console.log('[*] All Wave 5 visual verifications completed successfully!');
}

run().catch((err) => {
  console.error('[!] Verification failed:', err);
  process.exit(1);
});
