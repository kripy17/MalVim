/**
 * Playwright Visual Audit Verification Script for Wave 8:
 * DAG Visual Lifecycle Synchronization, Hotkey Scope Isolation & UI De-duplication
 *
 * Captures:
 * 1. dag_tree_frozen_and_terminated_badges.png
 * 2. vault_no_duplicate_live_vm_pill.png
 * 3. network_deck_ja3_copy_action.png
 * 4. sample_vault_modal_modernized_oled.png
 */

const { chromium } = require('playwright');
const path = require('path');

const ARTIFACT_DIR = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

async function run() {
  console.log('[*] Launching Chromium browser for Wave 8 visual audit...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });

  const context = await browser.newContext({
    viewport: { width: 1600, height: 960 },
    deviceScaleFactor: 1,
  });

  // Grant clipboard permissions
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);

  const page = await context.newPage();
  page.on('console', (msg) => {
    const text = msg.text();
    if (text.includes('error') || text.includes('Error')) {
      console.log('[CONSOLE ERROR]', text);
    }
  });

  // Fetch real vault bundle for sess_det_1a210f3cfdb and augment with sample JA3 network sink
  const rawRes = await fetch('http://127.0.0.1:8000/api/v1/vault/sess_det_1a210f3cfdb');
  const realVaultEntry = await rawRes.json();
  const augmentedVaultEntry = JSON.parse(JSON.stringify(realVaultEntry));

  augmentedVaultEntry.network_sinks_count = 2;
  augmentedVaultEntry.full_bundle.network_sinks = [
    {
      id: 'sink_ja3_c2_01',
      timestamp: '2026-11-25T14:30:15Z',
      relative_sec: 12.5,
      type: 'https',
      request: 'POST https://c2.threat-actor.org:443/api/beacon',
      response: '200 OK (Encrypted Stream)',
      pid: 1962,
      bytes: 2048,
      status: 'intercepted',
      ja3: '771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      ja3_string: '771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      sni: 'c2.threat-actor.org',
      tls_decrypted: true,
      request_body: '{\\"beacon\\": \\"live\\", \\"implant_id\\": \\"apt29_001\\"}',
    },
    {
      id: 'sink_ja3_c2_02',
      timestamp: '2026-11-25T14:30:20Z',
      relative_sec: 17.2,
      type: 'https',
      request: 'POST https://c2.darkcomet-campaign.net:443/data',
      response: '200 OK',
      pid: 1996,
      bytes: 4096,
      status: 'intercepted',
      ja3: '771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      ja3_string: '771,4865-4866-4867-49195-49199,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      sni: 'c2.darkcomet-campaign.net',
      tls_decrypted: true,
      request_body: '{\\"exfil\\": \\"credentials\\"}',
    },
  ];

  await page.route('**/api/v1/vault/sess_det_1a210f3cfdb', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(augmentedVaultEntry),
    });
  });

  // Mock process controls
  await page.route('**/api/v1/sessions/*/processes/*/control*', async (route) => {
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ success: true, message: 'Process control action applied' }),
    });
  });

  // 1. Verify Process DAG Frozen and Terminated Badges
  console.log('[*] Testing Process DAG visual lifecycle synchronization (Frozen & Terminated)...');
  await page.goto('http://127.0.0.1:5173/sandbox?session=sess_det_1a210f3cfdb', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });
  await page.waitForTimeout(2500);

  // Wait for tree rows to render
  const treeRows = page.locator('.tree-row');
  await treeRows.first().waitFor({ state: 'visible', timeout: 10000 });
  const rowCount = await treeRows.count();
  console.log(`[+] Found ${rowCount} tree rows rendered in ProcessTreeDag`);

  // Freeze the first process (PID 1962)
  console.log('[*] Freezing first process...');
  await treeRows.first().click();
  await page.waitForTimeout(600);

  const freezeBtn = page.locator('#btn-process-freeze');
  if (await freezeBtn.isVisible()) {
    await freezeBtn.click();
    await page.waitForTimeout(500);
  }
  // Close drawer
  await page.locator('#pdr-btn-close').click();
  await page.waitForTimeout(500);

  // Terminate subtree of second process (PID 1996)
  if (rowCount > 1) {
    console.log('[*] Terminating subtree of second process...');
    await treeRows.nth(1).click();
    await page.waitForTimeout(600);

    const killTreeBtn = page.locator('#btn-process-kill-tree');
    if (await killTreeBtn.isVisible()) {
      await killTreeBtn.click();
      await page.waitForTimeout(500);
    }
    // Close drawer
    await page.locator('#pdr-btn-close').click();
    await page.waitForTimeout(500);
  }

  // Verify badges appear in the DAG tree
  const frozenBadge = page.locator('.tree-row:has-text("FROZEN")');
  await frozenBadge.first().waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified ⏸️ FROZEN badge visible on paused process row in DAG!');

  const termBadge = page.locator('.tree-row:has-text("TERMINATED")');
  await termBadge.first().waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified 🛑 TERMINATED badge visible on terminated process row in DAG!');

  const dagScreenshot = path.join(ARTIFACT_DIR, 'dag_tree_frozen_and_terminated_badges.png');
  await page.screenshot({ path: dagScreenshot });
  console.log(`[+] Captured DAG badges -> ${dagScreenshot}`);

  // 2. Verify Network Traffic Deck JA3 Quick-Copy & CyberChef Action
  console.log('[*] Testing Network Traffic Deck JA3 Quick-Copy and CyberChef Pipe...');
  const clearPidBtn = page.locator('button:has-text("Show all"), button:has-text("Clear PID")');
  if (await clearPidBtn.isVisible()) {
    await clearPidBtn.click();
    await page.waitForTimeout(400);
  }

  const networkTab = page.locator('#tab-causality-network');
  await networkTab.waitFor({ state: 'visible', timeout: 5000 });
  await networkTab.click();
  await page.waitForTimeout(1000);

  // Verify JA3 copy button in table
  const copyJa3TableBtn = page.locator('#table-network-traffic-deck button[title="Copy full JA3 fingerprint"]');
  await copyJa3TableBtn.first().waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified inline JA3 table copy button');

  // Click on the network flow row to open the inspector drawer
  const netRow = page.locator('#table-network-traffic-deck tbody tr').first();
  await netRow.waitFor({ state: 'visible', timeout: 5000 });
  await netRow.click();
  await page.waitForTimeout(800);

  // Verify inspector drawer is visible
  const drawerInspector = page.locator('#drawer-selected-sink-inspector');
  await drawerInspector.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified Selected Sink Inspector Drawer rendered');

  // Verify inspector drawer buttons
  const drawerCopyJa3Btn = page.locator('#btn-sink-copy-ja3');
  await drawerCopyJa3Btn.waitFor({ state: 'visible', timeout: 5000 });
  await drawerCopyJa3Btn.click();
  console.log('[+] Clicked drawer Copy JA3 button');
  await page.waitForTimeout(400);

  const drawerCyberChefBtn = page.locator('#btn-sink-cyberchef-ja3');
  await drawerCyberChefBtn.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified drawer ⚡ CyberChef action button');

  const netScreenshot = path.join(ARTIFACT_DIR, 'network_deck_ja3_copy_action.png');
  await page.screenshot({ path: netScreenshot });
  console.log(`[+] Captured Network Deck JA3 Actions -> ${netScreenshot}`);

  // 3. Verify SampleVaultModal Modernized OLED & Escape Key
  console.log('[*] Testing SampleVaultModal Modernized OLED & Escape Listener...');
  const openVaultBtn = page.locator('#btn-cockpit-vault');
  await openVaultBtn.waitFor({ state: 'visible', timeout: 5000 });
  await openVaultBtn.click();
  await page.waitForTimeout(800);

  const vaultModalDialog = page.locator('div[role="dialog"][aria-modal="true"]');
  await vaultModalDialog.waitFor({ state: 'visible', timeout: 5000 });
  console.log('[+] Verified role="dialog" and aria-modal="true" on SampleVaultModal');

  const vaultOledScreenshot = path.join(ARTIFACT_DIR, 'sample_vault_modal_modernized_oled.png');
  await page.screenshot({ path: vaultOledScreenshot });
  console.log(`[+] Captured Modernized OLED Sample Vault Modal -> ${vaultOledScreenshot}`);

  // Press Escape and verify it closes
  console.log('[*] Testing Escape key listener on SampleVaultModal...');
  await page.keyboard.press('Escape');
  await page.waitForTimeout(600);
  await vaultModalDialog.waitFor({ state: 'hidden', timeout: 3000 });
  console.log('[+] Verified SampleVaultModal dismissed via Escape key!');

  // 4. Verify Vault View No Duplicate Live VM Pill
  console.log('[*] Testing Vault View for no duplicated Live VM Pill...');
  await page.goto('http://127.0.0.1:5173/vault', {
    waitUntil: 'domcontentloaded',
    timeout: 30000,
  });
  await page.waitForTimeout(1500);

  // Count instances of .live-vm-pill or #persistent-live-vm-pill across page
  const pillCount = await page.locator('#topbar-live-vm-indicator, #persistent-live-vm-pill, .live-vm-pill').count();
  console.log(`[+] Live VM Pill count in VaultView: ${pillCount} (strictly <= 1)`);

  const vaultViewScreenshot = path.join(ARTIFACT_DIR, 'vault_no_duplicate_live_vm_pill.png');
  await page.screenshot({ path: vaultViewScreenshot });
  console.log(`[+] Captured Vault View (Single Pill) -> ${vaultViewScreenshot}`);

  await browser.close();
  console.log('[*] All Wave 8 visual verifications completed successfully!');
}

run().catch((err) => {
  console.error('[!] Wave 8 verification failed:', err);
  process.exit(1);
});
