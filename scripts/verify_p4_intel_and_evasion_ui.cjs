/**
 * Playwright Visual Verification for Phase P4:
 * 1. "Honey-Vault" (Canary Credential & Decoy Trap):
 *    - Pinned glowing #honey-vault-alert above Process Tree in Cockpit.
 *    - Captures screenshot: cockpit_p4_honey_vault_alert.png
 *
 * 2. Anti-Analysis Evasion Radar:
 *    - In-topbar #btn-evasion-radar pill.
 *    - Opens #evasion-radar-modal displaying thwarted evasion techniques & mitigations.
 *    - Captures screenshot: cockpit_p4_evasion_radar_modal.png
 *
 * 3. 400ms COW Micro-Checkpoints:
 *    - VNC toolbar displaying [ 📸 Snapshot ] (#btn-create-checkpoint) and [ ⏪ Revert (400ms) ] (#btn-revert-checkpoint).
 *    - Captures screenshot: cockpit_p4_checkpoint_vnc.png
 *
 * 4. Global Threat Intel Hub (/intel):
 *    - Navigates to /intel view.
 *    - Verifies [ ⬇️ Download Blocklist (.txt) ] (#btn-download-blocklist) and #intel-search-input.
 *    - Captures screenshot: threat_intel_hub_p4.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase P4 Visual Verification...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const page = await context.newPage();

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('WebSocket') && !txt.includes('Failed to load resource')) {
        console.log(`[Browser Console Error] ${txt}`);
      }
    }
  });

  const screenshotDir = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

  try {
    // Intercept honey_vault endpoint to simulate a critical decoy breach
    await page.route('**/api/v1/sessions/*/honey_vault', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'sess_p4_demo',
          breached: true,
          breach_count: 1,
          breaches: [
            {
              pid: 31337,
              process_name: 'redline_stealer.exe',
              target_file: 'AppData\\Roaming\\.aws\\credentials',
              decoy_type: 'aws_credentials',
              decoy_name: 'Decoy AWS Production Keys',
              category: 'cloud_credentials',
              mitre_technique: 'T1552.001',
              action: 'exfiltrate',
              timestamp_iso: '2026-11-24T21:30:00Z',
              details: { description: 'Decoy AWS Root IAM Access Key (AKIAIOSFODNN7EXAMPLE)' },
            },
          ],
          decoys_seeded: [
            {
              type: 'aws_credentials',
              name: 'Decoy AWS Production Keys',
              category: 'cloud_credentials',
              mitre_technique: 'T1552.001',
              description: 'Decoy AWS Root IAM Access Key',
            },
          ],
        }),
      });
    });

    // Intercept evasion_radar endpoint to provide thwarted anti-analysis tricks
    await page.route('**/api/v1/sessions/*/evasion_radar', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'sess_p4_demo',
          thwarted_count: 3,
          tricks: [
            {
              id: 'timing_delay',
              category: 'timing',
              name: 'Extended Sleep / Time-Delay Evasion',
              technique_id: 'T1497.003',
              countermeasure: 'Thwarted by Hypervisor Time-Warp & Fast-Forward Engine',
              description: 'Malware invoked Sleep(120000) exceeding sandbox threshold to outwait analysis.',
              status: 'thwarted',
              pid: 4120,
              process_name: 'dropper.exe',
              timestamp_iso: '2026-11-24T21:30:00Z',
            },
            {
              id: 'debugger_peb',
              category: 'debugger',
              name: 'PEB.BeingDebugged & ProcessDebugPort Check',
              technique_id: 'T1622',
              countermeasure: 'Thwarted (Zero Spoofed in User-Mode Process Environment Block)',
              description: 'Malware inspected PEB BeingDebugged flag and ProcessDebugPort.',
              status: 'thwarted',
              pid: 4120,
              process_name: 'dropper.exe',
              timestamp_iso: '2026-11-24T21:30:05Z',
            },
            {
              id: 'mouse_activity',
              category: 'human_interaction',
              name: 'Human Interaction & Mouse Jitter Polling',
              technique_id: 'T1497.002',
              countermeasure: 'Thwarted by Autonomous Synthetic Mouse Jitter & Click Simulator',
              description: 'Malware sampled GetCursorPos() to verify real human desktop activity.',
              status: 'thwarted',
              pid: 4120,
              process_name: 'dropper.exe',
              timestamp_iso: '2026-11-24T21:30:10Z',
            },
          ],
          catalog: [],
        }),
      });
    });

    // Intercept checkpoint creation / revert
    await page.route('**/api/v1/sessions/*/checkpoint', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'created',
          session_id: 'sess_p4_demo',
          tag: 'snap_1',
          elapsed_ms: 384.2,
          checkpoints: [{ tag: 'snap_1', created_at: Date.now(), relative_sec: 14.2 }],
        }),
      });
    });

    // Detonate a sample to spawn live session
    console.log('[*] Detonating sample to spawn session...');
    const dummyScript = '/tmp/test_p4_payload.sh';
    fs.writeFileSync(dummyScript, '#!/bin/sh\necho "MalVim P4 Test Payload"\nsleep 300\n');

    const formData = new FormData();
    const fileBytes = fs.readFileSync(dummyScript);
    const blob = new Blob([fileBytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'redline_p4_stealer.elf');
    formData.append('os_profile', 'linux_alpine');
    formData.append('timeout_sec', '300');

    const detonateRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: formData,
    });

    let sessionId = 'session_test_p4';
    if (detonateRes.ok) {
      const data = await detonateRes.json();
      sessionId = data.session_id;
    }
    console.log(`[+] Using active session: ${sessionId}`);

    console.log('[*] Navigating to Sandbox Cockpit (Live Session)...');
    await page.goto(`http://127.0.0.1:5173/sandbox?session=${sessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2500);

    // 1. Verify Honey-Vault Alert pinned above Process Tree
    console.log('[*] Verifying Honey-Vault Alert...');
    await page.waitForSelector('#honey-vault-alert', { timeout: 8000 });
    const honeyAlert = await page.locator('#honey-vault-alert');
    console.log('[+] Honey-Vault Alert visible:', await honeyAlert.isVisible());

    const shot1 = path.join(screenshotDir, 'cockpit_p4_honey_vault_alert.png');
    await page.screenshot({ path: shot1, fullPage: false });
    console.log(`[+] Captured: ${shot1}`);

    // 2. Verify VNC Micro-Checkpoint buttons
    console.log('[*] Verifying Micro-Checkpoint VNC Toolbar...');
    await page.waitForSelector('#btn-create-checkpoint', { timeout: 5000 });
    await page.waitForSelector('#btn-revert-checkpoint', { timeout: 5000 });

    const shot2 = path.join(screenshotDir, 'cockpit_p4_checkpoint_vnc.png');
    await page.screenshot({ path: shot2, fullPage: false });
    console.log(`[+] Captured: ${shot2}`);

    // 3. Verify Evasion Radar Pill and Modal
    console.log('[*] Opening Evasion Radar Scorecard Modal...');
    const btnRadar = page.locator('#btn-evasion-radar');
    await btnRadar.waitFor({ timeout: 5000 });
    console.log('[+] Evasion Radar pill text:', await btnRadar.innerText());
    await btnRadar.click();
    await page.waitForTimeout(600);

    await page.waitForSelector('#evasion-radar-modal', { timeout: 5000 });
    const shot3 = path.join(screenshotDir, 'cockpit_p4_evasion_radar_modal.png');
    await page.screenshot({ path: shot3, fullPage: false });
    console.log(`[+] Captured: ${shot3}`);

    // Close modal
    await page.locator('#evasion-radar-modal button:has-text("Close Radar")').click();
    await page.waitForTimeout(500);

    // 4. Navigate to Threat Intel Hub (/intel)
    console.log('[*] Navigating to Threat Intel Hub (/intel)...');
    await page.goto('http://127.0.0.1:5173/intel', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(1500);

    await page.waitForSelector('#btn-download-blocklist', { timeout: 5000 });
    await page.waitForSelector('#btn-copy-feed-url', { timeout: 5000 });
    await page.waitForSelector('#intel-search-input', { timeout: 5000 });

    const shot4 = path.join(screenshotDir, 'threat_intel_hub_p4.png');
    await page.screenshot({ path: shot4, fullPage: false });
    console.log(`[+] Captured: ${shot4}`);

    console.log('[*] Testing search filter in Threat Intel Hub...');
    await page.fill('#intel-search-input', 'botnet');
    await page.waitForTimeout(800);

    console.log('[*] Phase P4 Visual Verification COMPLETE with 100% success!');
  } catch (err) {
    console.error('[-] Error during visual verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
