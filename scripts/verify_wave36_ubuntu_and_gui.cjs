/**
 * Wave 36 End-to-End Live QEMU + Playwright Verification:
 *  1. Live Alpine URL Detonation (http://198.51.100.77/login.php):
 *     - Asserts non-white Chromium page rendered in Screen (noVNC) (dark #0b1322 + UI chrome, not white Loading... stall).
 *     - Asserts clean HOST / SNI in NetworkTrafficDeck, ZERO Honey-Vault / Remcos false positives.
 *     - Asserts benign user artifacts, clean .bash_history, non-sandbox hostname, valid /etc/machine-id, zero 9p mounts.
 *     - Captures wave36_alpine_gui_rendered.png.
 *  2. Live Ubuntu 24.04 (linux_ubuntu) Cockpit Hydration & Cloaking:
 *     - Asserts /status & /connect/status return canonical 'linux_ubuntu' + SSH reachable.
 *     - Directly navigates to /sandbox?session=<ubId> and asserts TopBar ('Ubuntu'), footer ('Ubuntu 24.04'),
 *       and Terminal header ('linux_ubuntu') all hydrate properly (never 'Alpine Linux' or 'linux_alpine').
 *     - Asserts zero 9p mounts, clean .bash_history, benign user clutter, non-sandbox hostname, zero false positives.
 *     - Captures wave36_ubuntu_cockpit_hydrated.png with 0 console/page errors.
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
    // PART 1: Alpine GUI URL Detonation + Cloaking + Zero False Positives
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
    console.log(`[Wave36] Launched Alpine URL session ${alpineId}`);

    let guestOut = '';
    for (let i = 0; i < 40; i++) {
      try {
        const res = await page.request.post(`${BASE_URL}/api/v1/sessions/${alpineId}/control`, {
          data: {
            action: 'exec',
            command: [
              'echo "===PS==="; ps -o pid,rss,args | grep -E "Xorg|openbox|--type=renderer|agent\\.py" | grep -v grep || true',
              'echo "===HOST==="; hostname; cat /etc/machine-id 2>/dev/null || true',
              'echo "===MOUNTS==="; cat /proc/mounts',
              'echo "===CLUTTER==="; ls -1 /root/Documents /root/Downloads /root/Desktop /tmp/chromium_profile/Default 2>/dev/null | tr "\\n" " "',
              'echo "===HIST==="; cat /root/.bash_history 2>/dev/null || true',
              'echo "===LANDING==="; head -c 160 /tmp/landing.html 2>/dev/null || true',
            ].join('; '),
            timeout_sec: 8,
          },
        });
        if (res.ok()) {
          const j = await res.json();
          guestOut = String(j.stdout || '');
          if (
            guestOut.includes('Xorg') &&
            guestOut.includes('openbox') &&
            guestOut.includes('--type=renderer') &&
            guestOut.includes('/usr/local/bin/agent.py') &&
            guestOut.includes('OpenWare Synthetic HTTP Sink')
          ) {
            break;
          }
        }
      } catch {
        // retry while booting
      }
      await page.waitForTimeout(1000);
    }

    if (!guestOut.includes('OpenWare Synthetic HTTP Sink') || !guestOut.includes('--type=renderer')) {
      throw new Error(`Alpine GUI/agent did not become ready cleanly:\n${guestOut}`);
    }

    const mountsA = guestOut.split('===MOUNTS===')[1]?.split('===CLUTTER===')[0] || '';
    if (/guest_share|\b9p\b/.test(mountsA)) {
      throw new Error(`Alpine leaked 9p mount:\n${mountsA}`);
    }
    const hostA = guestOut.split('===HOST===')[1]?.split('===MOUNTS===')[0] || '';
    if (/malvim|sandbox/i.test(hostA) || hostA.trim().length < 20) {
      throw new Error(`Alpine hostname/machine-id check failed: ${hostA}`);
    }
    const histA = guestOut.split('===HIST===')[1]?.split('===LANDING===')[0] || '';
    if (/malvim|agent\.py|guest_share|\b9p\b/i.test(histA) || !histA.includes('git status')) {
      throw new Error(`Alpine .bash_history check failed: ${histA}`);
    }
    if (!guestOut.includes('sprint_notes_q4.md') || !guestOut.includes('docker-compose.yml') || !guestOut.includes('Bookmarks')) {
      throw new Error(`Alpine user artifacts check failed:\n${guestOut}`);
    }

    // Open Cockpit directly on live Alpine URL session
    await page.goto(`${BASE_URL}/sandbox?session=${alpineId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('RFB LIVE') &&
        document.body.innerText.includes('Alpine Linux'),
      { timeout: 20000 }
    );

    // Wait up to 12s for noVNC canvas to paint non-white dark Chromium page (#0b1322)
    let canvasCheck = { found: false, darkThemePixels: 0, distinctColors: 0 };
    for (let i = 0; i < 16; i++) {
      canvasCheck = await page.evaluate(() => {
        const canvases = Array.from(document.querySelectorAll('canvas'));
        const target = canvases.find((c) => c.width >= 320 && c.height >= 240) || canvases[0];
        if (!target) return { found: false, darkThemePixels: 0, distinctColors: 0 };
        const ctx = target.getContext('2d');
        if (!ctx) return { found: true, darkThemePixels: 0, distinctColors: 0 };
        const w = Math.min(target.width, 900);
        const h = Math.min(target.height, 700);
        const sample = ctx.getImageData(0, 0, w, h).data;
        const colors = new Set();
        let darkThemePixels = 0;
        let whitePixels = 0;
        for (let idx = 0; idx < sample.length; idx += 64) {
          const r = sample[idx];
          const g = sample[idx + 1];
          const b = sample[idx + 2];
          colors.add(`${r >> 4},${g >> 4},${b >> 4}`);
          if (r >= 5 && r <= 28 && g >= 10 && g <= 40 && b >= 20 && b <= 60) {
            darkThemePixels++;
          } else if (r > 240 && g > 240 && b > 240) {
            whitePixels++;
          }
        }
        return {
          found: true,
          width: target.width,
          height: target.height,
          darkThemePixels,
          whitePixels,
          distinctColors: colors.size,
        };
      });
      if (canvasCheck.found && canvasCheck.darkThemePixels > 2000 && canvasCheck.distinctColors >= 4) {
        break;
      }
      await page.waitForTimeout(800);
    }

    console.log('[Wave36] Alpine noVNC canvas metrics:', JSON.stringify(canvasCheck));
    if (!canvasCheck.found || canvasCheck.darkThemePixels <= 2000) {
      throw new Error(`Chromium noVNC canvas appears white/unpainted: ${JSON.stringify(canvasCheck)}`);
    }

    // Assert ZERO Honey-Vault / Remcos false positives
    const hvRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${alpineId}/honey_vault`);
    const hvJson = hvRes.ok() ? await hvRes.json() : {};
    const ratRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${alpineId}/rat_config`);
    const ratJson = ratRes.ok() ? await ratRes.json() : {};
    if (hvJson.breached || ratJson.detected) {
      throw new Error(`False positive triggered on Alpine URL: hv=${JSON.stringify(hvJson)} rat=${JSON.stringify(ratJson)}`);
    }

    // Switch right deck to Network tab to show clean HOST / SNI alongside painted Chromium
    await page.locator('#tab-causality-network').first().click();
    await page.waitForSelector('#table-network-traffic-deck', { timeout: 10000 });
    await page.waitForTimeout(800);

    const hostCells = await page.evaluate(() =>
      Array.from(document.querySelectorAll('#table-network-traffic-deck tbody tr')).map((r) => {
        const tds = r.querySelectorAll('td');
        return {
          proto: tds[0]?.innerText?.trim() || '',
          host: tds[1]?.innerText?.replace(/\s+/g, ' ').trim() || '',
        };
      })
    );
    console.log('[Wave36] Alpine Network rows:', JSON.stringify(hostCells));
    if (!hostCells.some((r) => r.host.includes('198.51.100.77')) || hostCells.some((r) => /^GET(\s|$)/i.test(r.host))) {
      throw new Error(`Unexpected HOST/SNI values: ${JSON.stringify(hostCells)}`);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave36_alpine_gui_rendered.png` });

    // Cleanly terminate Alpine session before Ubuntu test
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    await page.request.post(`${BASE_URL}/api/v1/sessions/${alpineId}/terminate`);
    activeSessionId = null;

    // ------------------------------------------------------------------
    // PART 2: Live Ubuntu 24.04 Hydration + SSH + Cloaking
    // ------------------------------------------------------------------
    const ubRes = await page.request.post(`${BASE_URL}/api/v1/sessions`, {
      data: { os_profile: 'linux_ubuntu', ram_mb: 1024 },
    });
    if (!ubRes.ok()) {
      throw new Error(`Ubuntu session create failed: ${ubRes.status()} ${await ubRes.text()}`);
    }
    const ubData = await ubRes.json();
    const ubId = ubData.session_id || ubData.session?.session_id;
    activeSessionId = ubId;
    console.log(`[Wave36] Launched Ubuntu session ${ubId}`);

    let ubReady = false;
    let ubSsh = null;
    let ubStatus = null;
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
          const stRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${ubId}/status`);
          if (stRes.ok()) ubStatus = await stRes.json();
          const sshRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${ubId}/connect/status`);
          if (sshRes.ok()) ubSsh = await sshRes.json();
          const exRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${ubId}/control`, {
            data: {
              action: 'exec',
              command: [
                'echo "===OS==="; grep -E "^(NAME|VERSION)=" /etc/os-release',
                'echo "===HOST==="; hostname; cat /etc/machine-id 2>/dev/null || true',
                'echo "===MOUNTS==="; cat /proc/mounts',
                'echo "===CLUTTER==="; ls -1 /root/Documents /root/Downloads /root/Desktop 2>/dev/null | tr "\\n" " "',
                'echo "===HIST==="; cat /root/.bash_history 2>/dev/null || true',
                'echo "===PS==="; ps -ef | grep agent.py | grep -v grep || true',
              ].join('; '),
              timeout_sec: 8,
            },
          });
          if (exRes.ok()) ubExec = String((await exRes.json()).stdout || '');
          if (ubSsh?.reachable && ubExec.includes('/usr/local/bin/agent.py')) {
            break;
          }
        } catch {
          // retry until ready
        }
      }
      await page.waitForTimeout(1500);
    }

    console.log('[Wave36] Ubuntu API check:', JSON.stringify({
      ubReady,
      statusOs: ubStatus?.os_profile,
      sshOs: ubSsh?.os_profile,
      sshReachable: ubSsh?.reachable,
    }));

    if (!ubReady || !ubSsh?.reachable) {
      throw new Error(`Ubuntu agent/SSH not ready: ubReady=${ubReady} ssh=${JSON.stringify(ubSsh)}`);
    }
    if (ubStatus?.os_profile !== 'linux_ubuntu' || ubSsh?.os_profile !== 'linux_ubuntu') {
      throw new Error(`Expected canonical 'linux_ubuntu', got status=${ubStatus?.os_profile} ssh=${ubSsh?.os_profile}`);
    }
    if (!ubExec.includes('Ubuntu') || /guest_share|\b9p\b/.test(ubExec.split('===MOUNTS===')[1]?.split('===CLUTTER===')[0] || '')) {
      throw new Error(`Ubuntu OS/mounts check failed:\n${ubExec}`);
    }
    const ubHost = ubExec.split('===HOST===')[1]?.split('===MOUNTS===')[0] || '';
    if (/malvim|sandbox/i.test(ubHost) || ubHost.trim().length < 20) {
      throw new Error(`Ubuntu hostname/machine-id check failed: ${ubHost}`);
    }
    const ubHist = ubExec.split('===HIST===')[1]?.split('===PS===')[0] || '';
    if (/malvim|agent\.py|guest_share|\b9p\b/i.test(ubHist) || !ubHist.includes('git status')) {
      throw new Error(`Ubuntu .bash_history check failed: ${ubHist}`);
    }
    if (!ubExec.includes('sprint_notes_q4.md') || !ubExec.includes('docker-compose.yml')) {
      throw new Error(`Ubuntu user artifacts missing:\n${ubExec}`);
    }

    const ubHvRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${ubId}/honey_vault`);
    const ubHvJson = ubHvRes.ok() ? await ubHvRes.json() : {};
    if (ubHvJson.breached) {
      throw new Error(`False-positive Honey-Vault breach on Ubuntu: ${JSON.stringify(ubHvJson)}`);
    }

    // Navigate directly to /sandbox?session=${ubId} and assert UI hydration
    await page.goto(`${BASE_URL}/sandbox?session=${ubId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('Ubuntu') &&
        document.body.innerText.includes('Ubuntu 24.04'),
      { timeout: 15000 }
    );

    await page.click('button:has-text("Terminal (Guest Shell)")');
    await page.waitForTimeout(800);

    const cockpitText = await page.evaluate(() => document.body.innerText);
    console.log('[Wave36] Ubuntu Terminal banner present:', cockpitText.includes('VirtIO Guest Shell Connected (linux_ubuntu)'));
    if (
      cockpitText.includes('Alpine Linux') ||
      cockpitText.includes('VirtIO Guest Shell Connected (linux_alpine)') ||
      !cockpitText.includes('VirtIO Guest Shell Connected (linux_ubuntu)')
    ) {
      throw new Error('Ubuntu cockpit still showed Alpine labels after hydration!');
    }

    await page.fill(
      'input[placeholder*="guest shell command"]',
      'hostname && grep -E "^NAME=|^VERSION=" /etc/os-release && ls -1 ~/Documents ~/Downloads'
    );
    await page.click('button:has-text("Run")');
    await page.waitForTimeout(2000);

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave36_ubuntu_cockpit_hydrated.png` });

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected: console=${consoleErrors.join('|')} page=${pageErrors.join('|')}`);
    }

    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    await page.request.post(`${BASE_URL}/api/v1/sessions/${ubId}/terminate`);
    activeSessionId = null;
    console.log('[Wave36] ALL ALPINE GUI RENDER, UBUNTU OSPROFILE HYDRATION & CLOAKING CHECKS PASSED! consoleErrors=0');
  } finally {
    if (activeSessionId) {
      try {
        await page.request.post(`${BASE_URL}/api/v1/sessions/${activeSessionId}/terminate`);
      } catch {}
    }
    await browser.close();
  }
})();
