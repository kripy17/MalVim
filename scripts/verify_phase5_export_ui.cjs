/**
 * Playwright E2E Visual Verification for Phase 5:
 * 1. OpenWare Export Modal (#export-modal-title)
 * 2. Dedicated Export Cards (#btn-export-bundle, #btn-export-sslkeys, #btn-export-rules-zip, #btn-export-artifacts-zip, #btn-export-stix, etc.)
 * 3. Dedicated Endpoints (/export/artifacts.zip, /export/rules.zip, /sslkeys)
 * 4. Outbound SIEM & SOAR Dispatch (#tab-export-soar, #soar-preset-sentinel, #soar-preset-cortex, etc.)
 * 5. Dry-run execution, live receipt display (#soar-status-receipt, #soar-preview-block, #btn-copy-soar-preview)
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase 5 Case Export & SOAR Dispatch visual verification...');
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
  });

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const txt = msg.text();
      if (!txt.includes('WebSocket') && !txt.includes('Failed to load resource')) {
        console.log(`[Browser Console Error] ${txt}`);
      }
    }
  });

  try {
    // 1. Detonate sample to spawn live session
    console.log('[*] Detonating test sample to spawn live hypervisor session...');
    const dummyScript = '/tmp/test_phase5_export.sh';
    fs.writeFileSync(
      dummyScript,
      '#!/bin/sh\n' +
      'echo "=== Phase 5 Case Export Target Initialized ==="\n' +
      'sleep 60 &\n'
    );

    const formData = new FormData();
    const fileBytes = fs.readFileSync(dummyScript);
    const blob = new Blob([fileBytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'test_phase5_export.sh');
    formData.append('os_profile', 'linux_alpine');
    formData.append('timeout_sec', '120');

    const detonateRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: formData,
    });

    if (!detonateRes.ok) {
      throw new Error(`Detonate API returned status ${detonateRes.status}`);
    }

    const detonateData = await detonateRes.json();
    const sessionId = detonateData.session_id;
    console.log(`[+] Live session spawned: ${sessionId}`);

    // 2. Test dedicated endpoints
    console.log('[*] Testing GET /api/v1/sessions/' + sessionId + '/export/artifacts.zip...');
    const artRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/export/artifacts.zip`);
    if (!artRes.ok) throw new Error(`Artifacts zip returned ${artRes.status}`);
    const artBytes = await artRes.arrayBuffer();
    console.log(`[+] Artifacts zip received: ${artBytes.byteLength} bytes`);

    console.log('[*] Testing GET /api/v1/sessions/' + sessionId + '/export/rules.zip...');
    const ruleRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/export/rules.zip`);
    if (!ruleRes.ok) throw new Error(`Rules zip returned ${ruleRes.status}`);
    const ruleBytes = await ruleRes.arrayBuffer();
    console.log(`[+] Rules zip received: ${ruleBytes.byteLength} bytes`);

    console.log('[*] Testing POST /api/v1/sessions/' + sessionId + '/forward (Sentinel)...');
    const sentinelRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/forward`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'sentinel',
        config: {
          endpoint: 'https://workspace-test.ods.opinsights.azure.com/api/logs?api-version=2016-04-01',
          api_key: 'dummy-token',
          index_name: 'OpenWareDetonation',
        },
        dry_run: true,
      }),
    });
    const sentinelData = await sentinelRes.json();
    if (!sentinelRes.ok || !sentinelData.success) {
      throw new Error(`Sentinel forward failed: ${JSON.stringify(sentinelData)}`);
    }
    console.log(`[+] Sentinel forward dry-run OK: ${sentinelData.events_count} events normalized`);

    // 3. Navigate to Cockpit UI
    console.log(`[*] Opening Cockpit at http://127.0.0.1:8000/sandbox?session=${sessionId}...`);
    await page.goto(`http://127.0.0.1:8000/sandbox?session=${sessionId}`, {
      waitUntil: 'domcontentloaded',
    });
    await page.waitForTimeout(2000);

    // 4. Click [ Export ] button in header
    console.log('[*] Clicking #btn-cockpit-export...');
    const exportBtn = page.locator('#btn-cockpit-export');
    await exportBtn.waitFor({ state: 'visible', timeout: 5000 });
    await exportBtn.click();
    await page.waitForTimeout(800);

    // 5. Verify Export Modal opened
    console.log('[*] Verifying Export Modal is open...');
    const modalTitle = page.locator('#export-modal-title');
    await modalTitle.waitFor({ state: 'visible', timeout: 3000 });
    console.log('[+] Export Modal open confirmed');

    // 6. Verify dedicated export cards exist in Tab 1
    console.log('[*] Verifying all dedicated export cards in Tab 1...');
    const bundleBtn = page.locator('#btn-export-bundle');
    const sslkeysBtn = page.locator('#btn-export-sslkeys');
    const rulesZipBtn = page.locator('#btn-export-rules-zip');
    const artifactsZipBtn = page.locator('#btn-export-artifacts-zip');
    const stixBtn = page.locator('#btn-export-stix');
    const mispBtn = page.locator('#btn-export-misp');
    const openiocBtn = page.locator('#btn-export-openioc');
    const pdfBtn = page.locator('#btn-export-pdf');
    const pcapBtn = page.locator('#btn-export-pcap');
    const htmlBtn = page.locator('#btn-export-html');

    await bundleBtn.waitFor({ state: 'visible', timeout: 2000 });
    await sslkeysBtn.waitFor({ state: 'visible', timeout: 2000 });
    await rulesZipBtn.waitFor({ state: 'visible', timeout: 2000 });
    await artifactsZipBtn.waitFor({ state: 'visible', timeout: 2000 });
    await stixBtn.waitFor({ state: 'visible', timeout: 2000 });
    await mispBtn.waitFor({ state: 'visible', timeout: 2000 });
    await openiocBtn.waitFor({ state: 'visible', timeout: 2000 });
    await pdfBtn.waitFor({ state: 'visible', timeout: 2000 });
    await pcapBtn.waitFor({ state: 'visible', timeout: 2000 });
    await htmlBtn.waitFor({ state: 'visible', timeout: 2000 });
    console.log('[+] All 10+ export action cards verified');

    // 7. Capture Screenshot 1: Export Modal Tab 1
    const screenshot1Path = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/cockpit_phase5_export_modal_verified.png';
    await page.screenshot({ path: screenshot1Path, fullPage: true });
    console.log(`[+] Captured Screenshot 1: ${screenshot1Path}`);

    // 8. Switch to Outbound SIEM & SOAR tab
    console.log('[*] Switching to Tab 2: Outbound SIEM & SOAR Dispatch...');
    const soarTab = page.locator('#tab-export-soar');
    await soarTab.click();
    await page.waitForTimeout(500);

    // Verify Presets exist
    const sentinelPreset = page.locator('#soar-preset-sentinel');
    const cortexPreset = page.locator('#soar-preset-cortex');
    await sentinelPreset.waitFor({ state: 'visible', timeout: 2000 });
    await cortexPreset.waitFor({ state: 'visible', timeout: 2000 });

    // Click Cortex XSOAR preset
    console.log('[*] Clicking #soar-preset-cortex preset...');
    await cortexPreset.click();
    await page.waitForTimeout(400);

    const endpointInput = page.locator('#soar-endpoint-input');
    const endpointVal = await endpointInput.inputValue();
    console.log(`[+] Cortex endpoint auto-filled: ${endpointVal}`);
    if (!endpointVal.includes('/incident')) {
      throw new Error(`Expected Cortex endpoint with /incident, got: ${endpointVal}`);
    }

    // Enter test API Key
    const apikeyInput = page.locator('#soar-apikey-input');
    await apikeyInput.fill('cortex-xsoar-mock-key-99881');

    // 9. Execute Test Connection (Dry Run)
    console.log('[*] Clicking [ 🧪 Test Connection (Dry Run) ] button...');
    const dryRunBtn = page.locator('#btn-soar-dry-run');
    await dryRunBtn.click();
    await page.waitForTimeout(1000);

    // 10. Verify Live Delivery Status receipt card
    console.log('[*] Verifying #soar-status-receipt card...');
    const receiptCard = page.locator('#soar-status-receipt');
    await receiptCard.waitFor({ state: 'visible', timeout: 4000 });

    const previewBlock = page.locator('#soar-preview-block');
    await previewBlock.waitFor({ state: 'visible', timeout: 2000 });
    const previewTxt = await previewBlock.textContent();
    console.log('[+] SOAR payload preview rendered:');
    console.log(previewTxt.slice(0, 150) + '...');

    const copyBtn = page.locator('#btn-copy-soar-preview');
    await copyBtn.waitFor({ state: 'visible', timeout: 2000 });
    await copyBtn.click();
    console.log('[+] Clicked #btn-copy-soar-preview button');

    // 11. Capture Screenshot 2: SOAR Tab with Delivery Receipt
    const screenshot2Path = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/cockpit_phase5_soar_forward_verified.png';
    await page.screenshot({ path: screenshot2Path, fullPage: true });
    console.log(`[+] Captured Screenshot 2: ${screenshot2Path}`);

    console.log('[✓] Phase 5 Visual Verification PASSED completely!');
  } catch (err) {
    console.error('[-] Error during Phase 5 verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
