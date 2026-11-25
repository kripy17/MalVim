/**
 * Playwright Visual Audit Verification Script for Wave 6:
 * Comprehensive UI/UX Visual Polish, Modernized Modals, Viewport Layouts & Micro-Interactions
 *
 * Captures:
 * 1. cockpit_polished_overview.png
 * 2. upload_modal_polished.png
 * 3. yara_modal_polished.png
 * 4. quickbake_drawer_polished.png
 */

const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Launching Chromium browser for Wave 6 visual audit...');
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

  // Mock Host Resources API
  await page.route('**/api/v1/system/host_resources', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        ram_total_mb: 32768,
        ram_available_mb: 22540,
        ram_percent_available: 68.8,
        active_sessions_count: 1,
        max_concurrent_sessions: 6,
        slots_available: 5,
        queued_count: 0,
        can_detonate_now: true,
      }),
    });
  });

  // Mock YARA synthesis endpoint
  await page.route('**/api/v1/sessions/*/synthesize_yara', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'test_wave6_session',
        rule_name: 'malware_apt_trojan_polished',
        yara_rule: `rule malware_apt_trojan_polished {
    meta:
        description = "Production YARA rule synthesized by OpenWare MalVim Wave 6"
        author = "OpenWare MalVim SOC Detection Engine"
        date = "2026-11-25"
        session_id = "sess_wave6_polished"
        sample_name = "trojan_stealer_x64.exe"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        imphash = "b3456789abcdef0123456789abcdef01"
    strings:
        $hash_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ascii
        $str_1 = "powershell.exe -w hidden -enc JABz" ascii wide
        $str_2 = "VirtualAlloc" ascii wide
        $c2_1 = "198.51.100.99" ascii wide
        $mutex_1 = "Global\\\\DarkComet_v5" ascii wide
    condition:
        any of ($hash_*) or 2 of ($str_*, $c2_*, $mutex_*)
}`,
        indicators_count: 5,
        is_valid: true,
      }),
    });
  });

  console.log('[*] Navigating to Cockpit with test session...');
  await page.goto('http://127.0.0.1:5173/sandbox?session=test-wave5-session', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });

  await page.waitForTimeout(2000);

  // 1. Capture Cockpit Polished Overview
  console.log('[*] Capturing Cockpit Polished Overview...');
  const overviewPath = path.join(ARTIFACT_DIR, 'cockpit_polished_overview.png');
  await page.screenshot({ path: overviewPath });
  console.log(`[+] Captured Cockpit Overview -> ${overviewPath}`);

  // 2. Open and Capture Sample Upload Modal
  console.log('[*] Testing Sample Upload Modal...');
  const detonateBtn = page.locator('#btn-nav-new-analysis, .ar-new-task-btn').first();
  await detonateBtn.waitFor({ state: 'visible', timeout: 5000 });
  await detonateBtn.click();

  const uploadModal = page.locator('#modal-sample-upload');
  await uploadModal.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForTimeout(800);

  const uploadModalPath = path.join(ARTIFACT_DIR, 'upload_modal_polished.png');
  await page.screenshot({ path: uploadModalPath });
  console.log(`[+] Captured Sample Upload Modal -> ${uploadModalPath}`);

  // Close upload modal
  const closeUploadBtn = page.locator('#btn-close-upload-modal');
  await closeUploadBtn.click();
  await uploadModal.waitFor({ state: 'hidden', timeout: 5000 });
  await page.waitForTimeout(600);

  // 3. Open and Capture YARA Generator Modal
  console.log('[*] Testing YARA Generator Modal...');
  const openYaraBtn = page.locator('#btn-open-yara-generator');
  await openYaraBtn.waitFor({ state: 'visible', timeout: 5000 });
  await openYaraBtn.click();

  const yaraModal = page.locator('#modal-yara-generator');
  await yaraModal.waitFor({ state: 'visible', timeout: 5000 });

  const codePreview = page.locator('#yara-rule-code-preview');
  await codePreview.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForTimeout(1000);

  const yaraModalPath = path.join(ARTIFACT_DIR, 'yara_modal_polished.png');
  await page.screenshot({ path: yaraModalPath });
  console.log(`[+] Captured YARA Generator Modal -> ${yaraModalPath}`);

  // Close YARA modal
  const closeYaraBtn = page.locator('#btn-close-yara-modal');
  await closeYaraBtn.click();
  await yaraModal.waitFor({ state: 'hidden', timeout: 5000 });
  await page.waitForTimeout(600);

  // 4. Open and Capture CyberChef Quick-Bake Drawer
  console.log('[*] Testing CyberChef Quick-Bake Drawer...');
  const openQuickBakeBtn = page.locator('#btn-toggle-quickbake');
  await openQuickBakeBtn.waitFor({ state: 'visible', timeout: 5000 });
  await openQuickBakeBtn.click();

  const quickBakeDrawer = page.locator('#drawer-cyberchef-quickbake');
  await quickBakeDrawer.waitFor({ state: 'visible', timeout: 5000 });

  const quickBakeInput = page.locator('#quickbake-input');
  await quickBakeInput.fill('aHR0cHM6Ly9tYWx2aW0ubG9jYWwvaW5mZWN0ZWQ=');
  await page.waitForTimeout(500);

  const base64PresetBtn = page.locator('#preset-base64');
  await base64PresetBtn.click();

  const quickBakeOutput = page.locator('#quickbake-output');
  await quickBakeOutput.waitFor({ state: 'visible', timeout: 3000 });
  await page.waitForTimeout(800);

  const quickBakePath = path.join(ARTIFACT_DIR, 'quickbake_drawer_polished.png');
  await page.screenshot({ path: quickBakePath });
  console.log(`[+] Captured Quick-Bake Drawer -> ${quickBakePath}`);

  await browser.close();
  console.log('[*] All Wave 6 visual verifications completed successfully!');
}

run().catch((err) => {
  console.error('[!] Wave 6 verification failed:', err);
  process.exit(1);
});
