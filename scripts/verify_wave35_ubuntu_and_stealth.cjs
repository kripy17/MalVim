/**
 * Wave 35 Live Verification:
 *  1. Alpine stealth & Network HOST/SNI audit:
 *     - Detonates http://198.51.100.77/login.php on Alpine.
 *     - Asserts /proc/mounts contains ZERO guest_share / 9p entries and ps runs /usr/local/bin/agent.py.
 *     - Asserts NetworkTrafficDeck HOST / SNI displays real IP/host (198.51.100.77), never "GET".
 *     - Captures wave35_network_host_clean.png.
 *  2. Live Ubuntu 24.04 (linux_ubuntu) verification:
 *     - Boots real base_ubuntu.qcow2 + cidata_ubuntu.iso (1024 MB VM).
 *     - Confirms agent:ready, /connect/status SSH reachable, zero 9p guest_share mounts, and OS identity.
 *     - Captures wave35_ubuntu_live_cockpit.png with 0 console errors.
 */
const { chromium } = require('playwright');

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8000';
const ARTIFACT_DIR =
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(err.message));

  let activeSessionId = null;

  try {
    // ------------------------------------------------------------------
    // PART 1: Alpine Anti-Sandbox 9p Cloaking + Network HOST/SNI Table
    // ------------------------------------------------------------------
    const detRes = await page.request.post(`${BASE_URL}/api/v1/sessions/detonate_url`, {
      multipart: {
        url: 'http://198.51.100.77/login.php',
        os_profile: 'linux_alpine',
        timeout_sec: '180',
      },
    });
    if (!detRes.ok()) {
      throw new Error(`Alpine detonate_url failed: ${detRes.status()} ${await detRes.text()}`);
    }
    const detData = await detRes.json();
    const alpineId = detData.session_id || detData.session?.session_id;
    activeSessionId = alpineId;
    console.log(`[Wave35] Launched Alpine session ${alpineId}`);

    let stealthOut = '';
    for (let i = 0; i < 30; i++) {
      try {
        const res = await page.request.post(`${BASE_URL}/api/v1/sessions/${alpineId}/control`, {
          data: {
            action: 'exec',
            command:
              'echo "===MOUNTS==="; cat /proc/mounts; echo "===AGENT_PS==="; ps -ef 2>/dev/null || ps; echo "===LANDING==="; head -c 160 /tmp/landing.html 2>/dev/null || true',
            timeout_sec: 8,
          },
        });
        if (res.ok()) {
          const j = await res.json();
          stealthOut = String(j.stdout || '');
          if (stealthOut.includes('===MOUNTS===') && stealthOut.includes('/usr/local/bin/agent.py') && stealthOut.includes('OpenWare Synthetic HTTP Sink')) {
            break;
          }
        }
      } catch {
        // retry while booting
      }
      await page.waitForTimeout(1000);
    }

    const mountsSection = stealthOut.split('===MOUNTS===')[1]?.split('===AGENT_PS===')[0] || '';
    const agentPsSection = stealthOut.split('===AGENT_PS===')[1]?.split('===LANDING===')[0] || '';
    console.log('[Wave35] Alpine 9p mount present:', /guest_share|\b9p\b/.test(mountsSection));
    console.log('[Wave35] Alpine local agent.py running:', agentPsSection.includes('/usr/local/bin/agent.py'));

    if (/guest_share|\b9p\b/.test(mountsSection)) {
      throw new Error(`9p guest_share mount leaked in /proc/mounts:\n${mountsSection}`);
    }
    if (!agentPsSection.includes('/usr/local/bin/agent.py') || agentPsSection.includes('/mnt/guest/agent.py')) {
      throw new Error(`Agent not running from local /usr/local/bin/agent.py:\n${agentPsSection}`);
    }

    await page.goto(`${BASE_URL}/sandbox?session=${alpineId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#tab-causality-network', { timeout: 15000 });
    await page.waitForTimeout(2500);
    await page.locator('#tab-causality-network').first().click();
    await page.waitForSelector('#table-network-traffic-deck', { timeout: 10000 });
    await page.waitForTimeout(800);

    const hostCells = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#table-network-traffic-deck tbody tr'));
      return rows.map((r) => {
        const tds = r.querySelectorAll('td');
        return {
          proto: tds[0]?.innerText?.trim() || '',
          host: tds[1]?.innerText?.replace(/\s+/g, ' ').trim() || '',
          req: tds[2]?.innerText?.trim() || '',
          resp: tds[3]?.innerText?.trim() || '',
        };
      });
    });
    console.log('[Wave35] NetworkTrafficDeck rows:', JSON.stringify(hostCells));

    const hasRealHost = hostCells.some((r) => r.host.includes('198.51.100.77'));
    const hasMethodLeak = hostCells.some((r) => /^GET(\s|$)|^POST(\s|$)/i.test(r.host));
    if (!hasRealHost || hasMethodLeak) {
      throw new Error(`Unexpected HOST / SNI values: ${JSON.stringify(hostCells)}`);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave35_network_host_clean.png` });

    // Cleanly close Alpine session before starting 1024 MB Ubuntu session
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    await page.request.post(`${BASE_URL}/api/v1/sessions/${alpineId}/terminate`);
    activeSessionId = null;

    // ------------------------------------------------------------------
    // PART 2: Live Ubuntu 24.04 (linux_ubuntu) Boot + SSH + Cloaking
    // ------------------------------------------------------------------
    const resCheck = await page.request.get(`${BASE_URL}/api/v1/system/resources`);
    const sysResources = resCheck.ok() ? await resCheck.json() : null;
    console.log('[Wave35] Host resources before Ubuntu launch:', JSON.stringify(sysResources));

    const ubRes = await page.request.post(`${BASE_URL}/api/v1/sessions`, {
      data: { os_profile: 'linux_ubuntu', ram_mb: 1024 },
    });
    if (!ubRes.ok()) {
      throw new Error(`Ubuntu create session failed: ${ubRes.status()} ${await ubRes.text()}`);
    }
    const ubData = await ubRes.json();
    const ubId = ubData.session_id || ubData.session?.session_id;
    activeSessionId = ubId;
    console.log(`[Wave35] Launched Ubuntu 24.04 session ${ubId}`);

    let ubReady = false;
    let ubSsh = null;
    let ubExec = '';

    for (let i = 0; i < 75; i++) {
      const evRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${ubId}/events/history`);
      if (evRes.ok()) {
        const body = await evRes.json();
        const evs = Array.isArray(body) ? body : body.events || [];
        ubReady = evs.some(
          (e) =>
            e.action === 'ready' ||
            e.action === 'status' ||
            (Array.isArray(e.tags) && e.tags.includes('agent:ready'))
        );
      }

      if (ubReady) {
        try {
          const sshRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${ubId}/connect/status`);
          if (sshRes.ok()) {
            ubSsh = await sshRes.json();
          }
          const execRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${ubId}/control`, {
            data: {
              action: 'exec',
              command:
                'echo "===OS==="; grep -E "^(NAME|VERSION)=" /etc/os-release; echo "===MOUNTS==="; cat /proc/mounts; echo "===PS==="; ps -ef | grep agent.py | grep -v grep',
              timeout_sec: 8,
            },
          });
          if (execRes.ok()) {
            ubExec = String((await execRes.json()).stdout || '');
          }
          if (ubSsh?.reachable && ubExec.includes('/usr/local/bin/agent.py')) {
            break;
          }
        } catch {
          // retry until sshd finishes starting
        }
      }
      await page.waitForTimeout(1500);
    }

    console.log('[Wave35] Ubuntu verification:', JSON.stringify({
      ubReady,
      ubSsh,
      ubExecPreview: ubExec.slice(0, 500),
    }));

    if (!ubReady) {
      throw new Error(`Ubuntu agent:ready not received within timeout for ${ubId}`);
    }
    if (!ubExec.includes('Ubuntu')) {
      throw new Error(`Expected Ubuntu /etc/os-release inside guest, got: ${ubExec}`);
    }
    const ubMounts = ubExec.split('===MOUNTS===')[1]?.split('===PS===')[0] || '';
    if (/guest_share|\b9p\b/.test(ubMounts)) {
      throw new Error(`Ubuntu leaked 9p guest_share mount:\n${ubMounts}`);
    }
    if (!ubSsh?.reachable) {
      throw new Error(`Ubuntu SSH bridge not reachable: ${JSON.stringify(ubSsh)}`);
    }

    // Open Cockpit for live Ubuntu session & capture screenshot
    await page.goto(`${BASE_URL}/sandbox?session=${ubId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('button:has-text("Terminal (Guest Shell)")', { timeout: 15000 });
    await page.click('button:has-text("Terminal (Guest Shell)")');
    await page.waitForTimeout(800);
    await page.fill('input[placeholder*="guest shell command"]', 'cat /etc/os-release | head -n 2 && cat /proc/mounts | grep -E "guest_share|9p" || echo "CLEAN: zero 9p guest_share mounts"');
    await page.click('button:has-text("Run")');
    await page.waitForTimeout(2000);

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave35_ubuntu_live_cockpit.png` });

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected: console=${consoleErrors.join('|')} page=${pageErrors.join('|')}`);
    }

    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    await page.request.post(`${BASE_URL}/api/v1/sessions/${ubId}/terminate`);
    activeSessionId = null;
    console.log('[Wave35] ALL ALPINE 9P CLOAKING, NETWORK HOST PARSING & LIVE UBUNTU 24.04 CHECKS PASSED! consoleErrors=0');
  } finally {
    if (activeSessionId) {
      try {
        await page.request.post(`${BASE_URL}/api/v1/sessions/${activeSessionId}/terminate`);
      } catch {}
    }
    await browser.close();
  }
})();
