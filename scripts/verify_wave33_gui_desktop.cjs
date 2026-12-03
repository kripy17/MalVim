/**
 * Wave 33 Live Alpine QEMU X11 GUI Desktop, Browser & Verdict Verification:
 *  1. Launches real URL phishing session via POST /api/v1/sessions/detonate_url (512 MB Alpine).
 *  2. Confirms Xorg + Openbox + Chromium run live inside guest on DISPLAY=:0 without OOM.
 *  3. Opens /sandbox?session=... and asserts auto-default to Screen (noVNC) + RFB LIVE.
 *  4. Verifies non-blank GUI pixels rendered on VNC <canvas>, clicks canvas + toggles Sim.
 *  5. Terminates session cleanly and asserts /verdict & /report return 200 (zero AttributeError).
 *  6. Captures wave33_novnc_gui_desktop.png and wave33_url_phishing_telemetry.png (0 console errors).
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
    console.log(`[Wave33] Launched URL session ${sessionId}`);

    let guestState = { xorg: false, openbox: false, browser: false, landed: false, stdout: '' };
    for (let i = 0; i < 35; i++) {
      try {
        const ctrlRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/control`, {
          data: {
            action: 'exec',
            command:
              'ps -o pid,rss,comm | grep -iE "Xorg|openbox|chrom|xterm" || true; echo "===FREE==="; free -m; echo "===LANDING==="; head -c 160 /tmp/landing.html 2>/dev/null || true',
            timeout_sec: 8,
          },
        });
        if (ctrlRes.ok()) {
          const j = await ctrlRes.json();
          const out = String(j.stdout || '');
          guestState = {
            xorg: out.includes('Xorg'),
            openbox: out.includes('openbox'),
            browser: /chrom/i.test(out),
            landed: out.includes('malvim') || out.includes('status'),
            stdout: out,
          };
          if (guestState.xorg && guestState.openbox && guestState.browser && guestState.landed) {
            break;
          }
        }
      } catch {
        // retry while guest finishes booting
      }
      await page.waitForTimeout(1200);
    }

    console.log('[Wave33] Guest GUI check:', JSON.stringify({
      xorg: guestState.xorg,
      openbox: guestState.openbox,
      browser: guestState.browser,
      landed: guestState.landed,
    }));
    console.log(guestState.stdout);

    if (!guestState.xorg || !guestState.openbox || !guestState.browser) {
      throw new Error(`Expected Xorg + Openbox + Chromium running on DISPLAY=:0. Got: ${guestState.stdout}`);
    }

    // Navigate directly to Cockpit for the URL session
    await page.goto(`${BASE_URL}/sandbox?session=${sessionId}`, { waitUntil: 'domcontentloaded' });

    // Confirm URL session auto-defaults to Screen (noVNC) and connects RFB LIVE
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

    // Wait for Xorg + Openbox + Chromium window paint & HTTP landing capture
    await page.waitForTimeout(5500);
    const canvasMetrics = await page.evaluate(() => {
      const canvases = Array.from(document.querySelectorAll('canvas'));
      const target = canvases.find((c) => c.width >= 320 && c.height >= 240) || canvases[0];
      if (!target) return { found: false };
      const ctx = target.getContext('2d');
      if (!ctx) return { found: true, width: target.width, height: target.height, hasCtx: false };
      const w = target.width;
      const h = target.height;
      const sample = ctx.getImageData(0, 0, Math.min(w, 800), Math.min(h, 600)).data;
      const colors = new Set();
      let nonBlack = 0;
      for (let i = 0; i < sample.length; i += 64) {
        const r = sample[i];
        const g = sample[i + 1];
        const b = sample[i + 2];
        if (r + g + b > 20) nonBlack++;
        if (colors.size < 64) colors.add(`${r >> 4},${g >> 4},${b >> 4}`);
      }
      const rect = target.getBoundingClientRect();
      return {
        found: true,
        hasCtx: true,
        width: w,
        height: h,
        rectW: Math.round(rect.width),
        rectH: Math.round(rect.height),
        rectX: Math.round(rect.left + rect.width / 2),
        rectY: Math.round(rect.top + rect.height / 2),
        distinctColorBuckets: colors.size,
        nonBlackSamples: nonBlack,
      };
    });
    console.log('[Wave33] VNC Canvas metrics:', JSON.stringify(canvasMetrics));

    if (!canvasMetrics.found || !canvasMetrics.hasCtx || canvasMetrics.distinctColorBuckets < 3 || canvasMetrics.nonBlackSamples < 20) {
      throw new Error(`Expected non-blank GUI framebuffer on VNC canvas, got: ${JSON.stringify(canvasMetrics)}`);
    }

    // Interact with VNC canvas (click pointer focus) and toggle Sim button
    await page.mouse.click(canvasMetrics.rectX, canvasMetrics.rectY);
    const simBtn = page.locator('button:has-text("Sim:")').first();
    if (await simBtn.isVisible()) {
      await simBtn.click();
      await page.waitForTimeout(3200);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave33_novnc_gui_desktop.png` });

    // Assert Chromium renderer process stays alive (no V8 OOM / Aw, Snap!)
    const rendererCheck = await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/control`, {
      data: {
        action: 'exec',
        command: 'ps -o pid,rss,args | grep -- "--type=renderer" | grep -v grep || echo NO_RENDERER',
        timeout_sec: 6,
      },
    });
    const rendererOut = rendererCheck.ok() ? String((await rendererCheck.json()).stdout || '') : '';
    console.log('[Wave33] Chromium renderer check:', rendererOut.trim().slice(0, 220));
    if (!rendererOut.includes('--type=renderer')) {
      throw new Error(`Chromium renderer process crashed (Aw Snap / V8 OOM): ${rendererOut}`);
    }

    // Switch right deck to Network tab and capture URL + Network telemetry view
    const netTab = page.locator('#tab-causality-network').first();
    await netTab.scrollIntoViewIfNeeded();
    await netTab.click();
    await page.waitForTimeout(800);
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave33_url_phishing_telemetry.png` });

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected during live desktop session: console=${consoleErrors.join('|')} page=${pageErrors.join('|')}`);
    }

    // Navigate away cleanly before VM teardown so no open RFB socket retries during QEMU exit
    await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded' });

    // Terminate cleanly and check Verdict & Report endpoints return 200 OK (zero verdict.py AttributeError)
    const termRes = await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/terminate`);
    if (!termRes.ok()) {
      throw new Error(`POST /terminate failed: ${termRes.status()} ${await termRes.text()}`);
    }

    const verdictRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/verdict`);
    if (!verdictRes.ok()) {
      throw new Error(`GET /verdict failed after terminate: ${verdictRes.status()} ${await verdictRes.text()}`);
    }
    const reportRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/report`);
    if (!reportRes.ok()) {
      throw new Error(`GET /report failed after terminate: ${reportRes.status()} ${await reportRes.text()}`);
    }
    const verdictJson = await verdictRes.json();
    console.log('[Wave33] Post-terminate verdict:', JSON.stringify({
      verdict: verdictJson.verdict,
      score: verdictJson.score,
    }));

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected: console=${consoleErrors.join('|')} page=${pageErrors.join('|')}`);
    }

    sessionId = null; // already terminated
    console.log('[Wave33] ALL GUI DESKTOP, NOVNC CANVAS, AND VERDICT CHECKS PASSED! consoleErrors=0');
  } finally {
    if (sessionId) {
      try {
        await page.request.post(`${BASE_URL}/api/v1/sessions/${sessionId}/terminate`);
      } catch {}
    }
    await browser.close();
  }
})();
