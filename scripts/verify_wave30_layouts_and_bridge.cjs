/**
 * Wave 30 Playwright Live Verification at 1440x900:
 *  1. Launch live Alpine Clean-Room VM (real QEMU) and verify SSH bridge reaches 🟢 Listening (real sshd banner!)
 *  2. Split 1: Vertical splitter resize + double-click reset + HTTP table fits STATUS/URL/CONTENT/Chef without clipping
 *  3. Max VM 2: Dedicated slim Pure Black dock bar with zero overlap + optional Network Strip toggle
 *  4. Data 3: True 2-column layout (Telemetry companion left + CausalityDeck right simultaneously visible)
 *  5. Direct Access ▾: OS-aware Linux SSH card with 127.0.0.1:port, root/malvim creds, and 🟢 Listening probe
 */
const { chromium } = require('playwright');
const net = require('net');

const BASE_URL = process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8000';
const ARTIFACT_DIR =
  '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

function readSshBanner(port, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: '127.0.0.1', port });
    let resolved = false;
    const finish = (banner) => {
      if (resolved) return;
      resolved = true;
      sock.destroy();
      resolve(banner);
    };
    sock.setTimeout(timeoutMs, () => finish(''));
    sock.on('data', (chunk) => {
      finish(chunk.toString('utf8').trim());
    });
    sock.on('error', () => finish(''));
    sock.on('end', () => finish(''));
  });
}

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

  let liveSessionId = null;

  try {
    // 1. Create a real Clean-Room Alpine VM via API (just like Welcome -> Launch Clean VM)
    const createRes = await page.request.post(`${BASE_URL}/api/v1/sessions`, {
      data: { os_profile: 'linux_alpine', timeout_seconds: 180 },
    });
    if (!createRes.ok()) {
      throw new Error(`Failed to create Alpine session: ${createRes.status()} ${await createRes.text()}`);
    }
    const created = await createRes.json();
    liveSessionId = created.session_id;
    const sshPort = created.session?.ssh_port || 2200;
    console.log(`[Wave30] Booted live Alpine VM ${liveSessionId} (ssh_port=${sshPort})`);

    // Poll /connect/status up to 25s until Alpine OpenRC / agent_launcher starts sshd
    let bridgeStatus = null;
    for (let i = 0; i < 25; i++) {
      const stRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${liveSessionId}/connect/status`);
      if (stRes.ok()) {
        bridgeStatus = await stRes.json();
        if (bridgeStatus.reachable) break;
      }
      await page.waitForTimeout(1000);
    }
    if (!bridgeStatus || !bridgeStatus.reachable) {
      throw new Error(`SSH bridge did not become reachable within 25s: ${JSON.stringify(bridgeStatus)}`);
    }
    const banner = await readSshBanner(bridgeStatus.port);
    console.log(`[Wave30] Live SSH banner over SLIRP 127.0.0.1:${bridgeStatus.port}: "${banner}"`);
    if (!banner.startsWith('SSH-')) {
      throw new Error(`Expected SSH-2.0 banner on port ${bridgeStatus.port}, got "${banner}"`);
    }

    // Navigate directly into Cockpit on this live session
    await page.goto(`${BASE_URL}/sandbox?session=${liveSessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('#left-vertical-splitter', { timeout: 15000 });
    await page.waitForTimeout(1500);

    // 2. Test Split 1: Vertical splitter resize + double-click reset + HTTP table fit
    const splitter = page.locator('#left-vertical-splitter');
    const initialVal = Number(await splitter.getAttribute('aria-valuenow'));
    const sBox = await splitter.boundingBox();
    if (!sBox) throw new Error('Missing #left-vertical-splitter bounding box');
    await page.mouse.move(sBox.x + sBox.width / 2, sBox.y + sBox.height / 2);
    await page.mouse.down();
    await page.mouse.move(sBox.x + sBox.width / 2, sBox.y - 80, { steps: 8 });
    await page.mouse.up();
    await page.waitForTimeout(250);
    const draggedVal = Number(await splitter.getAttribute('aria-valuenow'));
    console.log(`[Wave30] Vertical splitter aria-valuenow: initial=${initialVal}% -> dragged=${draggedVal}%`);
    if (draggedVal >= initialVal) {
      throw new Error(`Vertical splitter did not move upward: ${initialVal}% -> ${draggedVal}%`);
    }

    // Double-click reset back to 58
    await splitter.dblclick();
    await page.waitForTimeout(200);
    const resetVal = Number(await splitter.getAttribute('aria-valuenow'));
    console.log(`[Wave30] Vertical splitter double-click reset: ${resetVal}%`);
    if (resetVal !== 58) {
      throw new Error(`Vertical splitter double-click did not reset to 58: ${resetVal}`);
    }

    // Drag cleanly to ~50% so Telemetry Deck is spacious, then inspect HTTP table headers & columns
    const sBox2 = await splitter.boundingBox();
    await page.mouse.move(sBox2.x + sBox2.width / 2, sBox2.y + sBox2.height / 2);
    await page.mouse.down();
    await page.mouse.move(sBox2.x + sBox2.width / 2, sBox2.y - 60, { steps: 6 });
    await page.mouse.up();
    await page.waitForTimeout(250);

    const httpFit = await page.evaluate(() => {
      const wrap = document.querySelector('.net-table-container');
      const table = document.querySelector('.net-dense-table');
      if (!wrap || !table) return { found: false };
      const wrapRect = wrap.getBoundingClientRect();
      const ths = Array.from(table.querySelectorAll('thead th')).map((th) => {
        const r = th.getBoundingClientRect();
        return { text: th.textContent.trim(), right: r.right, wrapRight: wrapRect.right };
      });
      return {
        found: true,
        wrapWidth: wrapRect.width,
        scrollWidth: wrap.scrollWidth,
        headers: ths,
      };
    });
    console.log('[Wave30] HTTP table layout metrics:', JSON.stringify(httpFit));
    if (!httpFit.found) throw new Error('HTTP table not visible in Split mode');
    if (httpFit.scrollWidth > httpFit.wrapWidth + 6) {
      throw new Error(`HTTP table overflowed container: scrollWidth=${httpFit.scrollWidth} > wrapWidth=${httpFit.wrapWidth}`);
    }

    await page.screenshot({ path: `${ARTIFACT_DIR}/wave30_split_vertical_http.png` });

    // 3. Test Max VM 2: Slim Dock Bar (no overlap on VncDeck) + Optional Network Strip
    await page.click('#btn-layout-max-vm');
    await page.waitForSelector('#max-vm-dock-bar', { timeout: 5000 });
    await page.waitForTimeout(250);

    const maxVmCheck = await page.evaluate(() => {
      const dock = document.querySelector('#max-vm-dock-bar');
      const vncBtns = Array.from(document.querySelectorAll('.vm-toolbar-btn, .vm-guest-btn'));
      if (!dock) return { dockVisible: false };
      const dRect = dock.getBoundingClientRect();
      const overlapping = vncBtns
        .filter((el) => el.offsetParent !== null)
        .filter((el) => {
          const r = el.getBoundingClientRect();
          return r.top < dRect.bottom - 1 && r.bottom > dRect.top + 1 && r.left < dRect.right && r.right > dRect.left;
        })
        .map((el) => el.textContent.trim());
      return { dockVisible: true, dockHeight: dRect.height, overlapping };
    });
    console.log('[Wave30] Max VM dock check:', JSON.stringify(maxVmCheck));
    if (!maxVmCheck.dockVisible || maxVmCheck.overlapping.length > 0) {
      throw new Error(`Max VM dock overlap detected: ${JSON.stringify(maxVmCheck)}`);
    }

    // Toggle Network Strip ON then capture cleanly, or toggle ON and inspect!
    await page.click('#btn-max-vm-net-strip');
    await page.waitForTimeout(250);
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave30_max_vm_dock.png` });

    // 4. Test Data 3: True 2-Column Layout (Telemetry Left + Causality Right)
    await page.click('#btn-max-vm-to-data');
    await page.waitForSelector('#btn-data-restore-split', { timeout: 5000 });
    await page.waitForTimeout(300);

    const data2Col = await page.evaluate(() => {
      const leftCompanion = document.querySelector('#btn-data-restore-split')?.closest('.h-full');
      const rightDeck = document.querySelector('.cockpit-right-deck');
      const lRect = leftCompanion?.getBoundingClientRect();
      const rRect = rightDeck?.getBoundingClientRect();
      return {
        leftWidth: lRect?.width || 0,
        rightWidth: rRect?.width || 0,
        sideBySide: Boolean(lRect && rRect && lRect.right <= rRect.left + 8),
      };
    });
    console.log('[Wave30] Data 2-col metrics:', JSON.stringify(data2Col));
    if (!data2Col.sideBySide || data2Col.leftWidth < 300 || data2Col.rightWidth < 500) {
      throw new Error(`Data 3 mode is not side-by-side 2-col: ${JSON.stringify(data2Col)}`);
    }
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave30_data_2col.png` });

    // 5. Return to Split & Test Direct Access ▾ live reachability probe UI
    await page.click('#btn-data-restore-split');
    await page.waitForSelector('#left-vertical-splitter', { timeout: 5000 });
    await page.waitForTimeout(250);

    const daBtn = page.locator('button[title*="Direct Guest Access Bridge"]');
    await daBtn.click();
    await page.waitForSelector('#popover-direct-access', { timeout: 5000 });
    await page.waitForFunction(
      () => {
        const pill = document.querySelector('[data-testid="bridge-reachability-pill"]');
        return pill && pill.textContent && pill.textContent.includes('Listening');
      },
      { timeout: 10000 }
    );
    const popoverText = await page.locator('#popover-direct-access').innerText();
    console.log('[Wave30] Direct Access Popover:\n' + popoverText);
    if (!popoverText.includes('root') || !popoverText.includes('malvim') || !popoverText.includes(`127.0.0.1:${bridgeStatus.port}`)) {
      throw new Error(`Direct Access popover missing expected live details: ${popoverText}`);
    }
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave30_direct_access_probe.png` });

    if (pageErrors.length > 0) {
      throw new Error(`Uncaught page errors: ${pageErrors.join(' | ')}`);
    }
    console.log(`[Wave30] ALL ASSERTIONS PASSED! consoleErrors=${consoleErrors.length}`);
  } finally {
    if (liveSessionId) {
      try {
        await page.request.delete(`${BASE_URL}/api/v1/sessions/${liveSessionId}`);
        console.log(`[Wave30] Terminated live session ${liveSessionId}`);
      } catch {}
    }
    await browser.close();
  }
})();
