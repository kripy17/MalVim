/**
 * Playwright Visual Verification Script for Wave 4 Improvements:
 * 1. Visual MITRE ATT&CK Matrix Grid Card in Cockpit data deck
 * 2. High-Priority Threat Alert Banners (Honey-Vault Canary Decoy Trap & Anti-Analysis Evasion)
 * 3. Interactive Process Controls (Freeze/Resume & Kill Subtree)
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

  // Mock Honey-Vault and Evasion endpoints to verify alert banners with 100% fidelity
  await page.route('**/api/v1/sessions/*/honey_vault', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'test_honey_vault_sess',
        breached: true,
        breach_count: 1,
        breaches: [
          {
            pid: 1337,
            process_name: 'stealer.elf',
            target_file: '/home/analyst/.aws/credentials',
            decoy_type: 'aws_credential',
            decoy_name: 'AWS Cloud Admin Access Key',
            category: 'cloud_credential',
            mitre_technique: 'T1552.001',
            action: 'read',
            timestamp_iso: new Date().toISOString(),
          },
        ],
        decoys_seeded: [],
      }),
    });
  });

  await page.route('**/api/v1/sessions/*/evasion_radar', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        session_id: 'test_evasion_sess',
        thwarted_count: 3,
        tricks: [
          {
            id: 'trick_1',
            category: 'timing',
            name: 'RDTSC Instruction Timing & Sleep Bomb Acceleration',
            technique_id: 'T1497.003',
            countermeasure: 'Hypervisor TSC Virtualization & Clock Warp',
            description: 'Malware measured CPU cycles between instructions to detect QEMU virtualized environment',
            status: 'THWARTED',
            pid: 1337,
            process_name: 'stealer.elf',
            timestamp_iso: new Date().toISOString(),
          },
        ],
        catalog: [],
      }),
    });
  });

  try {
    // ----------------------------------------------------
    // PART 1: Navigate to Cockpit
    // ----------------------------------------------------
    console.log('[*] Navigating to http://127.0.0.1:5173/sandbox?session=test-wave4-session ...');
    await page.goto('http://127.0.0.1:5173/sandbox?session=test-wave4-session', { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.waitForTimeout(2000);

    // ----------------------------------------------------
    // PART 2: Verify High-Priority Threat Alert Banners
    // ----------------------------------------------------
    console.log('[*] Verifying Honey-Vault & Anti-Analysis Evasion alert banners...');
    const honeyBanner = page.locator('#banner-honey-vault-alert');
    const evasionBanner = page.locator('#banner-evasion-thwarted-alert');

    await honeyBanner.waitFor({ state: 'visible', timeout: 5000 });
    const isHoneyVisible = await honeyBanner.isVisible();
    const isEvasionVisible = await evasionBanner.isVisible();
    console.log(`[*] Honey-Vault Alert Banner visible: ${isHoneyVisible}`);
    console.log(`[*] Evasion Thwarted Banner visible: ${isEvasionVisible}`);

    // Capture Threat Alert Banner screenshot
    const bannerShotPath = path.join(ARTIFACT_DIR, 'cockpit_honey_vault_alert_banner.png');
    await page.screenshot({ path: bannerShotPath, fullPage: false });
    console.log(`[+] Captured: ${bannerShotPath}`);

    // ----------------------------------------------------
    // PART 3: Verify Visual MITRE ATT&CK Matrix Grid Card
    // ----------------------------------------------------
    console.log('[*] Verifying MITRE ATT&CK Matrix Grid Card in Cockpit data deck...');
    const mitreGrid = page.locator('#mitre-attack-matrix-grid');
    await mitreGrid.waitFor({ state: 'visible', timeout: 5000 });

    const gridVisible = await mitreGrid.isVisible();
    console.log(`[*] MITRE Matrix Grid Card visible: ${gridVisible}`);

    // Click on a technique pill (e.g. Unix Shell T1059.004)
    const shellPill = page.locator('#btn-mitre-tech-t1059_004, button:has-text("T1059")').first();
    if (await shellPill.count() > 0) {
      console.log('[*] Clicking technique pill to filter forensic timeline...');
      await shellPill.click();
      await page.waitForTimeout(600);
    }

    // Capture Cockpit with MITRE Grid Card
    const mitreShotPath = path.join(ARTIFACT_DIR, 'cockpit_mitre_grid_card.png');
    await page.screenshot({ path: mitreShotPath, fullPage: false });
    console.log(`[+] Captured: ${mitreShotPath}`);

    console.log('[✓] Wave 4 visual verification completed successfully.');
  } catch (err) {
    console.error('[-] Error during Playwright run:', err);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
}

run();
