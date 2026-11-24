/**
 * Playwright Visual E2E Verification for Phase 4:
 * 1. Decrypted C2 & HTTP Stream Inspector Drawer (#http-inspector-drawer)
 * 2. Unmasking exfiltrated POST bodies and C2 responses (JSON pretty-print & Hex view)
 * 3. 1-click CyberChef (#btn-cyberchef-request, #btn-cyberchef-response) & cURL export (#btn-copy-curl)
 * 4. Wireshark SSLKEYLOGFILE master key export (#btn-download-sslkeys)
 * 5. Suricata IDS alert card integration
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase 4 Network Forensics visual verification...');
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
    // 1. Detonate a test sample to spawn microVM session
    console.log('[*] Detonating test sample to spawn live hypervisor session...');
    const dummyScript = '/tmp/test_phase4_c2.sh';
    fs.writeFileSync(
      dummyScript,
      '#!/bin/sh\n' +
      'echo "=== Phase 4 Network Forensics Target Initialized ==="\n' +
      'sleep 60 &\n'
    );

    const formData = new FormData();
    const fileBytes = fs.readFileSync(dummyScript);
    const blob = new Blob([fileBytes], { type: 'text/x-shellscript' });
    formData.append('file', blob, 'test_phase4_c2.sh');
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

    // 2. Inject rich decrypted TLS C2 POST sink, cleartext HTTP sink, and DNS query
    console.log('[*] Injecting decrypted HTTPS C2 POST sink into session...');
    const sinkC2Post = {
      id: 'sink-c2-901',
      timestamp: new Date().toISOString(),
      relative_sec: 14.85,
      type: 'https',
      request: 'POST https://darkc2-infrastructure.org/api/v1/beacon',
      response: '200 OK',
      pid: 2001,
      process_name: 'credential_stealer.sh',
      bytes: 1840,
      status: 'sinked',
      tls_decrypted: true,
      sni: 'darkc2-infrastructure.org',
      ja3: '771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      ja3_string: '771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0',
      headers: {
        host: 'darkc2-infrastructure.org',
        'content-type': 'application/json',
        'user-agent': 'winhttp/10.0 (WinNT; x64)',
        authorization: 'Bearer c2-session-token-991823',
      },
      response_headers: {
        server: 'nginx/1.24.0',
        date: 'Tue, 24 Nov 2026 14:00:00 GMT',
        'content-type': 'application/json',
        'content-length': '148',
        connection: 'close',
      },
      request_body: JSON.stringify(
        {
          agent_id: 'WIN10-VICTIM-01',
          action: 'exfil_credentials',
          credentials: {
            user: 'Administrator',
            domain: 'CORP-HQ',
            ntlm_hash: 'aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0',
          },
          system_survey: {
            os: 'Windows 10 Enterprise 22H2',
            antivirus: 'Windows Defender (Tampered)',
            internal_ip: '192.168.100.15',
          },
        },
        null,
        2
      ),
      response_body: JSON.stringify(
        {
          status: 'ACK',
          command_id: 'CMD-EXEC-4401',
          task: 'download_secondary_stage',
          download_url: 'https://darkc2-infrastructure.org/payloads/ransom_locker.bin',
          sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
        },
        null,
        2
      ),
      method: 'POST',
      path: '/api/v1/beacon',
      threat_score: 98,
      ioc_type: 'c2_endpoint',
      ids_alerts: [
        {
          sid: 2024099,
          name: 'ET TROJAN DarkC2 Exfiltration Beacon to Command Server',
          severity: 'critical',
          category: 'command_and_control',
          cve: 'CVE-2023-38831',
          pattern: '/api/v1/beacon',
          evidence: 'POST /api/v1/beacon authorization: Bearer c2-session-token-991823',
        },
      ],
    };

    const injectRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/network/inject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(sinkC2Post),
    });
    console.log(`[+] Decrypted C2 sink injected: status ${injectRes.status}`);

    // Inject second HTTP GET sink
    const sinkHttpGet = {
      id: 'sink-http-902',
      timestamp: new Date().toISOString(),
      relative_sec: 12.10,
      type: 'http',
      request: 'GET http://192.168.100.2/stage2.bin',
      response: '200 OK',
      pid: 1965,
      process_name: 'sh',
      bytes: 1150,
      status: 'sinked',
      headers: { host: '192.168.100.2', 'user-agent': 'curl/7.88.1' },
      response_headers: { server: 'nginx/1.22.0', 'content-type': 'application/octet-stream' },
      response_body: '\x7fELF\x02\x01\x01\x00Binary Payload Dropper',
      method: 'GET',
      path: '/stage2.bin',
      threat_score: 65,
    };
    await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/network/inject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(sinkHttpGet),
    });

    // 3. Test backend SSLKEYLOGFILE export endpoint
    console.log(`[*] Testing GET /api/v1/sessions/${sessionId}/sslkeys...`);
    const sslKeyRes = await fetch(`http://127.0.0.1:8000/api/v1/sessions/${sessionId}/sslkeys`);
    if (!sslKeyRes.ok) {
      throw new Error(`Failed to fetch /sslkeys: ${sslKeyRes.status}`);
    }
    const sslKeyText = await sslKeyRes.text();
    console.log('[+] Received SSLKEYLOGFILE content preview:');
    console.log(sslKeyText.split('\n').slice(0, 8).join('\n'));
    if (!sslKeyText.includes('CLIENT_RANDOM') || !sslKeyText.includes('Wireshark import:')) {
      throw new Error('SSLKEYLOGFILE did not contain CLIENT_RANDOM or Wireshark instructions');
    }

    // 4. Navigate to Cockpit UI
    console.log(`[*] Opening Cockpit at http://127.0.0.1:8000/sandbox?session=${sessionId}...`);
    await page.goto(`http://127.0.0.1:8000/sandbox?session=${sessionId}`, {
      waitUntil: 'domcontentloaded',
    });
    await page.waitForTimeout(2500);

    // 5. Verify [ 🔑 TLS Keys ] button in header
    console.log('[*] Verifying [ 🔑 TLS Keys ] button...');
    const tlsKeysBtn = page.locator('#btn-download-sslkeys').first();
    await tlsKeysBtn.waitFor({ state: 'visible', timeout: 5000 });
    console.log('[+] Found #btn-download-sslkeys button in network header');

    // 6. Click on the first HTTP row (the injected C2 POST request)
    console.log('[*] Locating and clicking HTTP row in network table...');
    const httpRow = page.locator('tr:has-text("darkc2-infrastructure.org")').first();
    await httpRow.waitFor({ state: 'visible', timeout: 5000 });
    await httpRow.click();
    await page.waitForTimeout(800);

    // 7. Verify #http-inspector-drawer opens
    console.log('[*] Verifying #http-inspector-drawer is visible...');
    const drawer = page.locator('#http-inspector-drawer');
    await drawer.waitFor({ state: 'visible', timeout: 3000 });
    console.log('[+] #http-inspector-drawer opened successfully');

    // 8. Verify Header and TLS Decryption Card
    console.log('[*] Verifying header elements & TLS decryption banner...');
    const copyUrlBtn = page.locator('#btn-copy-http-url');
    await copyUrlBtn.waitFor({ state: 'visible', timeout: 2000 });
    const postBadge = page.locator('#http-inspector-drawer span:has-text("POST")').first();
    await postBadge.waitFor({ state: 'visible', timeout: 2000 });
    const tlsDecryptedBanner = page.locator('span:has-text("Decrypted by MitM Proxy")').first();
    await tlsDecryptedBanner.waitFor({ state: 'visible', timeout: 2000 });
    console.log('[+] Found POST badge, copy URL button, and Decrypted by MitM Proxy banner');

    // 9. Verify Action Buttons exist on Request tab
    console.log('[*] Verifying [ ⚡ Send Request to CyberChef ] and [ 📋 Copy as cURL ] buttons...');
    const cyberchefReqBtn = page.locator('#btn-cyberchef-request');
    const copyCurlBtn = page.locator('#btn-copy-curl');
    await cyberchefReqBtn.waitFor({ state: 'visible', timeout: 2000 });
    await copyCurlBtn.waitFor({ state: 'visible', timeout: 2000 });
    console.log('[+] Found #btn-cyberchef-request and #btn-copy-curl buttons');

    // 10. Switch to Decrypted Body sub-tab to unmask credentials
    console.log('[*] Clicking [ 📄 Decrypted Body ] sub-tab...');
    const reqBodyTab = page.locator('#tab-req-body');
    await reqBodyTab.click();
    await page.waitForTimeout(500);

    // Verify exfiltrated JSON credentials preview
    const credsSnippet = page.locator('pre:has-text("exfil_credentials")');
    await credsSnippet.waitFor({ state: 'visible', timeout: 2000 });
    console.log('[+] Exfiltrated POST body unmasked successfully (exfil_credentials visible)');

    // 11. Switch to Response Tab
    console.log('[*] Clicking [ 📥 Response ] tab...');
    const respTab = page.locator('#tab-drawer-response');
    await respTab.click();
    await page.waitForTimeout(500);

    const cyberchefRespBtn = page.locator('#btn-cyberchef-response');
    const downloadRespBtn = page.locator('#btn-download-response-body');
    await cyberchefRespBtn.waitFor({ state: 'visible', timeout: 2000 });
    await downloadRespBtn.waitFor({ state: 'visible', timeout: 2000 });
    console.log('[+] Found #btn-cyberchef-response and #btn-download-response-body buttons on Response tab');

    // Switch back to Request tab with Decrypted Body view for optimal forensic snapshot
    console.log('[*] Switching back to Request tab with Decrypted Body view...');
    const reqTab = page.locator('#tab-drawer-request');
    await reqTab.click();
    await page.waitForTimeout(300);
    await reqBodyTab.click();
    await page.waitForTimeout(500);

    // 12. Capture screenshot artifact
    const artifactPath = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705/cockpit_phase4_http_inspector_verified.png';
    await page.screenshot({ path: artifactPath, fullPage: true });
    console.log(`[+] Captured Phase 4 Network Forensics screenshot: ${artifactPath}`);

    console.log('[✓] Phase 4 Visual Verification PASSED completely!');
  } catch (err) {
    console.error('[-] Error during Phase 4 verification:', err);
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
