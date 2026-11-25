/**
 * Playwright Visual Audit Verification Script for Wave 7:
 * Deep Gap Closure & Full-Stack Hardening
 *
 * Captures:
 * 1. report_standby_selector_banner.png
 * 2. process_drawer_persisted_suspended.png
 * 3. vault_deep_search_results.png
 */

const { chromium } = require('playwright');
const path = require('path');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Launching Chromium browser for Wave 7 visual audit...');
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

  // Mock Vault list API with sample sessions for selector
  await page.route('**/api/v1/vault?limit=25', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        entries: [
          {
            session_id: 'sess_apt29_stealer_x64',
            sample_name: 'stealer_implant_v2.exe',
            sample_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            verdict_score: 95,
            verdict_severity: 'MALICIOUS',
            os_profile: 'windows_10',
            created_at_iso: '2026-11-25T14:30:00Z',
          },
          {
            session_id: 'sess_mirai_botnet_arm',
            sample_name: 'mirai_dropper.elf',
            sample_sha256: 'a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123',
            verdict_score: 88,
            verdict_severity: 'MALICIOUS',
            os_profile: 'linux_alpine',
            created_at_iso: '2026-11-25T12:15:00Z',
          },
          {
            session_id: 'sess_benign_sys_diag',
            sample_name: 'diagnostics_agent.sh',
            sample_sha256: 'f4e3d2c1b0a9876543210fedcba9876543210fedcba9876543210fedcba98765',
            verdict_score: 10,
            verdict_severity: 'CLEAN',
            os_profile: 'linux_ubuntu',
            created_at_iso: '2026-11-25T10:00:00Z',
          },
        ],
        total: 3,
        limit: 25,
        offset: 0,
      }),
    });
  });

  // 1. Verify Report View Standby Mode Banner & Session Selector Modal
  console.log('[*] Testing Report View in Standby Mode...');
  await page.goto('http://127.0.0.1:5173/report', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });
  await page.waitForTimeout(1500);

  const standbyBanner = page.locator('#banner-report-standby-mode');
  await standbyBanner.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Standby banner verified in ReportView');

  // Open Vault Session Selector Modal
  const selectVaultBtn = page.locator('#btn-report-select-vault');
  await selectVaultBtn.click();

  const vaultModal = page.locator('#modal-vault-session-selector');
  await vaultModal.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForTimeout(800);

  const reportBannerScreenshot = path.join(ARTIFACT_DIR, 'report_standby_selector_banner.png');
  await page.screenshot({ path: reportBannerScreenshot });
  console.log(`[+] Captured Report Standby Selector Modal -> ${reportBannerScreenshot}`);

  // Close Vault selector modal
  const closeVaultPickerBtn = page.locator('#btn-close-vault-picker');
  await closeVaultPickerBtn.click();
  await vaultModal.waitFor({ state: 'hidden', timeout: 3000 });

  // 2. Verify Process Drawer Persisted Suspended Lifecycle State
  console.log('[*] Testing Process Details Drawer with Persisted Suspended State...');
  await page.route('**/api/v1/sessions/*/processes/*/control*', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ success: true, message: 'Process frozen via SIGSTOP' }),
    });
  });

  await page.goto('http://127.0.0.1:5173/sandbox?session=sess_det_1a210f3cfdb', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });
  await page.waitForTimeout(2500);

  // Click first tree-row in Process Tree DAG
  const treeRow = page.locator('.tree-row').first();
  await treeRow.waitFor({ state: 'visible', timeout: 10000 });
  await treeRow.click();
  await page.waitForTimeout(600);

  // Freeze the process
  const freezeBtn = page.locator('#btn-process-freeze');
  if (await freezeBtn.isVisible()) {
    console.log('[*] Freezing process via #btn-process-freeze...');
    await freezeBtn.click();
    await page.waitForTimeout(500);
  }

  // Verify Resume button is now displayed
  const resumeBtn = page.locator('#btn-process-resume');
  await resumeBtn.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Process frozen; Resume button is active');

  // Close drawer
  const closeDrawerBtn = page.locator('#pdr-btn-close');
  await closeDrawerBtn.click();
  await page.waitForTimeout(500);

  // Reopen drawer by clicking the tree row again
  console.log('[*] Reopening drawer to verify state persistence across unmount...');
  await treeRow.click();
  await page.waitForTimeout(800);

  // Verify Resume button and suspended state are still active
  await resumeBtn.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Process state preserved as suspended upon reopening drawer!');

  const procDrawerScreenshot = path.join(ARTIFACT_DIR, 'process_drawer_persisted_suspended.png');
  await page.screenshot({ path: procDrawerScreenshot });
  console.log(`[+] Captured Process Drawer Suspended State -> ${procDrawerScreenshot}`);

  // 3. Verify Vault Deep Indicator Search
  console.log('[*] Testing Vault Deep Indicator Search Integration...');
  // Mock search endpoint
  await page.route('**/api/v1/vault/search*', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        query: 'DarkComet',
        type: 'all',
        count: 2,
        matches: [
          {
            session_id: 'sess_darkcomet_sample_01',
            sample_name: 'rat_darkcomet_v5.exe',
            sample_sha256: '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b',
            ioc_type: 'mutex',
            ioc_value: 'Global\\\\DarkComet_v5.3.1_Mutex',
            verdict_severity: 'MALICIOUS',
            verdict_score: 98,
            created_at: 1732540000,
            context: 'Active RAT synchronization mutex',
          },
          {
            session_id: 'sess_darkcomet_sample_02',
            sample_name: 'client_payload.bin',
            sample_sha256: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
            ioc_type: 'c2_domain',
            ioc_value: 'c2.darkcomet-campaign.net',
            verdict_severity: 'MALICIOUS',
            verdict_score: 95,
            created_at: 1732540200,
            context: 'Primary C2 Callback Domain',
          },
        ],
      }),
    });
  });

  await page.goto('http://127.0.0.1:5173/vault', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });
  await page.waitForTimeout(1500);

  // Fill in search input
  const filterInput = page.locator('#sub-filter-input');
  await filterInput.waitFor({ state: 'visible', timeout: 5000 });
  await filterInput.fill('DarkComet');
  await page.waitForTimeout(500);

  // Click Deep Search button
  const deepSearchBtn = page.locator('#btn-toggle-deep-search');
  await deepSearchBtn.waitFor({ state: 'visible', timeout: 5000 });
  await deepSearchBtn.click();

  // Wait for deep search results card
  const deepResults = page.locator('#deep-search-results-container');
  await deepResults.waitFor({ state: 'visible', timeout: 5000 });
  await page.waitForTimeout(1000);

  const vaultSearchScreenshot = path.join(ARTIFACT_DIR, 'vault_deep_search_results.png');
  await page.screenshot({ path: vaultSearchScreenshot });
  console.log(`[+] Captured Vault Deep Search Results -> ${vaultSearchScreenshot}`);

  await browser.close();
  console.log('[*] All Wave 7 visual verifications completed successfully!');
}

run().catch((err) => {
  console.error('[!] Wave 7 verification failed:', err);
  process.exit(1);
});
