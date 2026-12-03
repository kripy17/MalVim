/**
 * Wave 34 Live Clean GUI URL Detonation & Table Layout Audit:
 *  1. Launches real URL phishing session via POST /api/v1/sessions/detonate_url (512 MB Alpine).
 *  2. Verifies Chromium renderer renders synthetic HTML page ("OpenWare Synthetic HTTP Sink") cleanly.
 *  3. Asserts ZERO false-positive HONEY-VAULT breach and ZERO false-positive REMCOS RAT config banner.
 *  4. Asserts #table-network-traffic-deck RESPONSE / STATUS column fits unclipped inside right pane at 1440x900.
 *  5. Captures wave34_clean_chromium_rendered.png and wave34_network_table_unclipped.png (0 console errors).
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

  let sessionId = null;

  try {
    const detRes = await page.request.post(`${BASE_URL}/api/v1/sessions/detonate_url`, {
      multipart: {
        url: 'http://198.51.100.77/login.php',
        os_profile: 'linux_alpine',
        timeout_sec: '180',
      },
    });
    if (!detRes.ok()) {
      throw new Error(`POST /detonate_url failed: ${detRes.status()} ${await detRes.text()}`);
    }
    const detData = await detRes.json();
    sessionId = detData.session_id || detData.session?.session_id;
    console.log(`[Wave34] Launched URL session ${sessionId}`);

    let guestOk = false;
    let guestInfo = '';
    for (let i = 0; i < 35; i++) {
      try {
        const ctrlRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/control`, {
          data: {
            action: 'exec',
            command:
              'ps -o pid,rss,args | grep -E "Xorg|openbox|--type=renderer" | grep -v grep || true; echo "===LANDING==="; head -c 300 /tmp/landing.html 2>/dev/null || true',
            timeout_sec: 8,
          },
        });
        if (ctrlRes.ok()) {
          const j = await ctrlRes.json();
          const out = String(j.stdout || '');
          guestInfo = out;
          if (
            out.includes('Xorg') &&
            out.includes('openbox') &&
            out.includes('--type=renderer') &&
            out.includes('OpenWare Synthetic HTTP Sink')
          ) {
            guestOk = true;
            break;
          }
        }
      } catch {
        // retry while booting
      }
      await page.waitForTimeout(1200);
    }

    if (!guestOk) {
      throw new Error(`Expected Xorg + Openbox + Chromium renderer + HTML sink landing. Got:\n${guestInfo}`);
    }
    console.log('[Wave34] Guest X11 + Chromium renderer + HTML sink verified!');

    // Open Cockpit directly on live URL session
    await page.goto(`${BASE_URL}/sandbox?session=${sessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(
      () => {
        const btn = Array.from(document.querySelectorAll('button[role="tab"]')).find((b) =>
          b.textContent?.includes('Screen (noVNC)')
        );
        return (
          btn?.getAttribute('aria-selected') === 'true' &&
          document.body.innerText.includes('RFB LIVE')
        );
      },
      { timeout: 20000 }
    );

    // Wait for Chromium page paint & telemetry sync
    await page.waitForTimeout(3500);

    // Assert ZERO Honey-Vault false positive and ZERO Remcos RAT config false positive
    const hvRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/honey_vault`);
    const hvJson = hvRes.ok() ? await hvRes.json() : {};
    const ratRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/rat_config`);
    const ratJson = ratRes.ok() ? await ratRes.json() : {};
    console.log('[Wave34] API Checks:', JSON.stringify({
      honeyVaultBreached: hvJson.breached,
      honeyVaultCount: hvJson.breach_count,
      ratDetected: ratJson.detected,
      ratFamily: ratJson.family || null,
    }));

    if (hvJson.breached) {
      throw new Error(`False-positive Honey-Vault breach detected: ${JSON.stringify(hvJson)}`);
    }
    if (ratJson.detected) {
      throw new Error(`False-positive RAT config extracted: ${JSON.stringify(ratJson)}`);
    }

    const domText = await page.evaluate(() => document.body.innerText);
    if (domText.includes('HONEY-VAULT TRAP TRIGGERED') || domText.includes('HONEY-VAULT CANARY BREACH')) {
      throw new Error('DOM still shows false-positive HONEY-VAULT alert banner!');
    }
    if (domText.includes('AUTOMATED RAT CONFIG EXTRACTED')) {
      throw new Error('DOM still shows false-positive AUTOMATED RAT CONFIG banner!');
    }

    // Verify rendered Chromium VNC canvas
    const canvasCheck = await page.evaluate(() => {
      const canvases = Array.from(document.querySelectorAll('canvas'));
      const target = canvases.find((c) => c.width >= 320 && c.height >= 240) || canvases[0];
      if (!target) return { found: false };
      const ctx = target.getContext('2d');
      const sample = ctx ? ctx.getImageData(0, 0, Math.min(target.width, 900), Math.min(target.height, 700)).data : [];
      const colors = new Set();
      let darkThemePixels = 0;
      for (let i = 0; i < sample.length; i += 64) {
        const r = sample[i];
        const g = sample[i + 1];
        const b = sample[i + 2];
        // Synthetic HTML page uses #0b1322 dark navy background + light text
        if (r >= 8 && r <= 25 && g >= 14 && g <= 35 && b >= 24 && b <= 55) darkThemePixels++;
        if (colors.size < 64) colors.add(`${r >> 4},${g >> 4},${b >> 4}`);
      }
      return {
        found: true,
        width: target.width,
        height: target.height,
        distinctColorBuckets: colors.size,
        darkThemePixels,
      };
    });
    console.log('[Wave34] Canvas check:', JSON.stringify(canvasCheck));
    if (!canvasCheck.found || canvasCheck.distinctColorBuckets < 5 || canvasCheck.darkThemePixels < 200) {
      throw new Error(`Expected rendered dark-themed OpenWare Synthetic HTML inside Chromium canvas: ${JSON.stringify(canvasCheck)}`);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave34_clean_chromium_rendered.png` });

    // Switch right deck to Network tab and assert #table-network-traffic-deck RESPONSE / STATUS is unclipped
    const netTab = page.locator('#tab-causality-network').first();
    await netTab.scrollIntoViewIfNeeded();
    await netTab.click();
    await page.waitForSelector('#table-network-traffic-deck', { timeout: 10000 });
    await page.waitForTimeout(700);

    const tableFit = await page.evaluate(() => {
      const tbl = document.getElementById('table-network-traffic-deck');
      const wrapper = tbl?.parentElement;
      if (!tbl || !wrapper) return { found: false };
      const wrapRect = wrapper.getBoundingClientRect();
      const ths = Array.from(tbl.querySelectorAll('thead th'));
      const respTh = ths.find((th) => th.textContent?.includes('RESPONSE'));
      const actTh = ths.find((th) => th.textContent?.includes('ACTIONS'));
      const respRect = respTh?.getBoundingClientRect();
      const actRect = actTh?.getBoundingClientRect();
      return {
        found: true,
        wrapperRight: Math.round(wrapRect.right),
        wrapperClientW: wrapper.clientWidth,
        tableScrollW: tbl.scrollWidth,
        respRight: respRect ? Math.round(respRect.right) : 0,
        actRight: actRect ? Math.round(actRect.right) : 0,
        respVisible: Boolean(respRect && respRect.right <= wrapRect.right + 2),
        actVisible: Boolean(actRect && actRect.right <= wrapRect.right + 2),
      };
    });
    console.log('[Wave34] Network table fit:', JSON.stringify(tableFit));
    if (!tableFit.found || !tableFit.respVisible || !tableFit.actVisible) {
      throw new Error(`NetworkTrafficDeck columns clipped at 1440x900: ${JSON.stringify(tableFit)}`);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave34_network_table_unclipped.png` });

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected: console=${consoleErrors.join('|')} page=${pageErrors.join('|')}`);
    }

    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });
    const termRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/terminate`);
    if (!termRes.ok()) {
      throw new Error(`POST /terminate failed: ${termRes.status()}`);
    }
    const verdictRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/verdict`);
    if (!verdictRes.ok()) {
      throw new Error(`GET /verdict failed: ${verdictRes.status()}`);
    }
    sessionId = null;
    console.log('[Wave34] ALL CLEAN GUI URL, ZERO FALSE POSITIVE & UNCLIPPED NETWORK TABLE CHECKS PASSED! consoleErrors=0');
  } finally {
    if (sessionId) {
      try {
        await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/terminate`);
      } catch {}
    }
    await browser.close();
  }
})();
