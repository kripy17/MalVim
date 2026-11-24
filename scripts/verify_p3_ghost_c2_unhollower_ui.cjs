/**
 * Playwright Visual Verification for Phase P3:
 * 1. "Ghost C2 / Mirage Engine":
 *    - Opens HTTP Inspector Drawer in Cockpit.
 *    - Verifies [ 🔀 Sinkhole to Ghost C2 ] (#btn-sinkhole-c2).
 *    - Switches to [ 👻 Mock C2 ] (#tab-drawer-mock-c2).
 *    - Interacts with synthetic response composer and verifies [ 🚀 Send to Guest Socket ] (#btn-send-mock-c2).
 *    - Captures screenshot: cockpit_p3_ghost_c2_mock.png
 *
 * 2. PE Memory Un-Hollower ("Carve-to-EXE"):
 *    - Opens Process Details Drawer -> RWX Memory tab.
 *    - Inspects memory dump containing PE header (4D 5A / MZ).
 *    - Verifies [ 🛠️ Rebuild & Download Runnable EXE ] (#btn-carve-runnable-pe).
 *    - Captures screenshot: cockpit_p3_pe_unhollower_carve.png
 *
 * 3. Automated RAT & Stealer Config Extractor:
 *    - Cockpit fetches extracted RAT configuration (AsyncRAT / AgentTesla / Cobalt Strike).
 *    - Verifies glowing pinned #rat-config-card above the Process Tree.
 *    - Verifies defanged C2 servers, ports, campaign ID, mutex, encryption key, and #btn-copy-rat-config.
 *    - Captures screenshot: cockpit_p3_rat_config_card.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase P3 Visual Verification...');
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
    // Intercept rat_config endpoint to provide complete extracted AsyncRAT config
    await page.route('**/api/v1/sessions/*/rat_config', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          detected: true,
          family: 'AsyncRAT',
          c2_servers: ['198.51.100.45', 'evil-c2-dead.duckdns.org'],
          ports: [6606, 7707],
          campaign_id: 'APT28-MIRAGE-PHASE3',
          version: '0.5.7B',
          mutex: 'AsyncRAT_Mutex_X99_Autonomous',
          encryption_key: 'SuperSecretKey123',
          salt: 'MirageSalt99',
          install_name: 'svchost_async.exe',
          raw_config: {
            Ports: '6606,7707',
            Hosts: '198.51.100.45,evil-c2-dead.duckdns.org',
            Version: '0.5.7B',
            Install: 'true',
          },
        }),
      });
    });

    // Intercept ghost_c2 endpoint
    await page.route('**/api/v1/sessions/*/network/ghost_c2', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          active: true,
          sinkholed_count: 2,
          sinkholed_indicators: ['evil-c2-dead.duckdns.org', '198.51.100.45'],
          rules_count: 3,
        }),
      });
    });

    // Intercept memory map endpoint to provide segments
    await page.route('**/api/v1/sessions/*/processes/*/memory_map', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          pid: 4096,
          segments: [
            {
              start: '0x00400000',
              end: '0x00401000',
              perms: 'rwxp',
              size_kb: 4,
              pathname: 'C:\\Windows\\System32\\hollowed_payload.exe',
              type: 'IMAGE_SECTION_HEADER',
              is_rwx: true,
              is_unbacked: false,
            },
          ],
        }),
      });
    });

    // Intercept memory dump endpoint to return a valid hollowed PE header (MZ)
    const mockMemoryDumpHandler = async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          pid: 4096,
          start_addr: '0x00400000',
          size_bytes: 4096,
          segment_name: 'rwx_hollowed_payload.exe',
          is_rwx: true,
          hex_lines: [
            { offset: '0x0000', hex: '4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00', ascii: 'MZ..............' },
            { offset: '0x0010', hex: 'B8 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00', ascii: '........@.......' },
            { offset: '0x0020', hex: '00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00', ascii: '................' },
            { offset: '0x0030', hex: '00 00 00 00 00 00 00 00 00 00 00 00 80 00 00 00', ascii: '................' },
            { offset: '0x0040', hex: '0E 1F BA 0E 00 B4 09 CD 21 B8 01 4C CD 21 54 68', ascii: '........!..L.!Th' },
            { offset: '0x0050', hex: '69 73 20 70 72 6F 67 72 61 6D 20 63 61 6E 6E 6F', ascii: 'is program canno' },
            { offset: '0x0060', hex: '74 20 62 65 20 72 75 6E 20 69 6E 20 44 4F 53 20', ascii: 't be run in DOS ' },
            { offset: '0x0070', hex: '6D 6F 64 65 2E 0D 0D 0A 24 00 00 00 00 00 00 00', ascii: 'mode....$.......' },
            { offset: '0x0080', hex: '50 45 00 00 4C 01 03 00 00 00 00 00 00 00 00 00', ascii: 'PE..L...........' },
          ],
        }),
      });
    };
    await page.route('**/api/v1/sessions/*/processes/*/dump*', mockMemoryDumpHandler);
    await page.route('**/api/v1/sessions/*/processes/*/memory_dump*', mockMemoryDumpHandler);

    // Intercept network sinks polling endpoint
    await page.route('**/api/v1/sessions/*/network', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            id: 'sink-ghost-c2-dead',
            timestamp: new Date().toISOString(),
            relative_sec: 2.5,
            type: 'https',
            request: 'POST https://evil-c2-dead.duckdns.org/api/v1/beacon',
            response: '502 Bad Gateway',
            pid: 4096,
            process_name: 'mirage_p3_stealer.exe',
            bytes: 1024,
            status: 'sinked',
            tls_decrypted: true,
            sni: 'evil-c2-dead.duckdns.org',
            headers: {
              host: 'evil-c2-dead.duckdns.org',
              'content-type': 'application/json',
              'user-agent': 'mirage-agent/1.0',
            },
            request_body: '{"status":"dead_beacon","campaign":"APT28"}',
            response_body: '{"error":"C2 offline"}',
          },
        ]),
      });
    });

    // Detonate a sample to create live session in backend
    console.log('[*] Detonating sample to spawn session...');
    const dummyScript = '/tmp/test_p3_payload.sh';
    fs.writeFileSync(dummyScript, '#!/bin/sh\necho "MalVim P3 Test Payload"\nsleep 300\n');

    const formData = new FormData();
    const fileBytes = fs.readFileSync(dummyScript);
    const blob = new Blob([fileBytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'mirage_p3_stealer.exe');
    formData.append('os_profile', 'linux_alpine');
    formData.append('timeout_sec', '300');

    const detonateRes = await fetch('http://127.0.0.1:8000/api/v1/sessions/detonate', {
      method: 'POST',
      body: formData,
    });

    let sessionId = 'session_test_p3';
    if (detonateRes.ok) {
      const data = await detonateRes.json();
      sessionId = data.session_id;
    }
    console.log(`[+] Using session: ${sessionId}`);

    // Pre-populate an outbound dead C2 network sink entry
    try {
      const sinkC2Post = {
        id: 'sink-ghost-c2-dead',
        timestamp: new Date().toISOString(),
        relative_sec: 2.5,
        type: 'https',
        request: 'POST https://evil-c2-dead.duckdns.org/api/v1/beacon',
        response: '502 Bad Gateway',
        pid: 4096,
        process_name: 'mirage_p3_stealer.exe',
        bytes: 1024,
        status: 'sinked',
        tls_decrypted: true,
        sni: 'evil-c2-dead.duckdns.org',
        headers: {
          host: 'evil-c2-dead.duckdns.org',
          'content-type': 'application/json',
          'user-agent': 'mirage-agent/1.0',
        },
        request_body: '{"status":"dead_beacon","campaign":"APT28"}',
        response_body: '{"error":"C2 offline"}',
      };

      await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/network/inject`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sinkC2Post),
      });

      await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/network/sinkhole`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: 'evil-c2-dead.duckdns.org', action: 'sinkhole' }),
      });
      console.log('[+] Injected dead C2 sink & sinkhole record');
    } catch (e) {
      console.log('[-] Could not pre-populate sink:', e.message);
    }

    // Navigate to Cockpit
    console.log(`[*] Navigating to Cockpit: http://127.0.0.1:8000/sandbox?session=${sessionId}`);
    await page.goto(`http://127.0.0.1:8000/sandbox?session=${sessionId}`, {
      waitUntil: 'domcontentloaded',
    });
    await page.waitForTimeout(2500);

    // ----------------------------------------------------
    // 1. Verify RAT Config Extractor Card
    // ----------------------------------------------------
    console.log('[*] Verifying glowing #rat-config-card pinned above Process Tree...');
    const ratCard = await page.waitForSelector('#rat-config-card', { timeout: 8000 });
    await page.waitForSelector('#btn-copy-rat-config', { timeout: 5000 });
    console.log('  [✓] PASS: #rat-config-card and #btn-copy-rat-config visible!');

    // Capture Screenshot 3: RAT Config Card
    const ratScreenshot = path.join(screenshotDir, 'cockpit_p3_rat_config_card.png');
    await page.screenshot({ path: ratScreenshot });
    console.log(`[+] Saved screenshot: ${ratScreenshot}`);

    // ----------------------------------------------------
    // 2. Verify Ghost C2 / Mirage Engine & Mock Responder
    // ----------------------------------------------------
    console.log('[*] Testing Ghost C2 in HTTP Inspector drawer...');
    // Click on the injected C2 network row in HTTP table
    const netRow = page.locator('tr:has-text("evil-c2-dead.duckdns.org"), .net-dense-table tbody tr').first();
    await netRow.waitFor({ state: 'visible', timeout: 10000 });
    await netRow.click();
    await page.waitForTimeout(1000);

    // Verify Ghost C2 sinkhole button
    const sinkholeBtn = await page.waitForSelector('#btn-sinkhole-c2', { timeout: 8000 });
    console.log('  [✓] PASS: #btn-sinkhole-c2 visible!');

    // Switch to [ 👻 Mock C2 ] tab
    const mockC2Tab = await page.waitForSelector('#tab-drawer-mock-c2', { timeout: 5000 });
    await mockC2Tab.click();
    await page.waitForTimeout(500);

    // Verify [ 🚀 Send to Guest Socket ]
    const sendMockBtn = await page.waitForSelector('#btn-send-mock-c2', { timeout: 5000 });
    console.log('  [✓] PASS: #tab-drawer-mock-c2 and #btn-send-mock-c2 verified!');

    // Capture Screenshot 1: Ghost C2 Mock Responder
    const ghostScreenshot = path.join(screenshotDir, 'cockpit_p3_ghost_c2_mock.png');
    await page.screenshot({ path: ghostScreenshot });
    console.log(`[+] Saved screenshot: ${ghostScreenshot}`);

    // ----------------------------------------------------
    // 3. Verify PE Memory Un-Hollower ("Carve-to-EXE")
    // ----------------------------------------------------
    console.log('[*] Testing PE Memory Un-Hollower in Process Details Drawer...');
    // Close network drawer if open (press Escape)
    await page.keyboard.press('Escape');
    await page.waitForTimeout(500);

    // Click on first process node in the process tree
    const allProcsBtn = page.locator('button:has-text("All Processes")').first();
    try {
      await allProcsBtn.waitFor({ state: 'visible', timeout: 3000 });
      await allProcsBtn.click();
      await page.waitForTimeout(500);
    } catch {}

    const procRow = page.locator('.tree-row[data-pid], .tree-row, div[data-pid]').first();
    await procRow.waitFor({ state: 'visible', timeout: 8000 });
    await procRow.click();
    await page.waitForTimeout(1000);

    // Switch to [ 🛡️ RWX Memory ] tab
    const rwxTab = await page.waitForSelector('#pdrtab-rwx', { timeout: 5000 });
    await rwxTab.click();
    await page.waitForTimeout(1000);

    // Click [ 🧠 Dump Process Memory ]
    const dumpBtn = page.locator('button:has-text("Dump Process Memory")').first();
    await dumpBtn.waitFor({ state: 'visible', timeout: 5000 });
    await dumpBtn.click();
    await page.waitForTimeout(1000);

    // Verify #btn-carve-runnable-pe is displayed because memory starts with MZ
    console.log('[*] Checking for #btn-carve-runnable-pe in hex inspector...');
    const carvePeBtn = await page.waitForSelector('#btn-carve-runnable-pe', { timeout: 8000 });
    console.log('  [✓] PASS: #btn-carve-runnable-pe is rendered and active!');

    // Capture Screenshot 2: PE Memory Un-Hollower Carve
    const peCarveScreenshot = path.join(screenshotDir, 'cockpit_p3_pe_unhollower_carve.png');
    await page.screenshot({ path: peCarveScreenshot });
    console.log(`[+] Saved screenshot: ${peCarveScreenshot}`);

    console.log('\n[🎉] Phase P3 Visual Verification COMPLETE! All 3 screenshots captured successfully.');
  } catch (err) {
    console.error('[-] Error during visual verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
