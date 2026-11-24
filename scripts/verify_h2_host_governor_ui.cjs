/**
 * Playwright Visual Verification for Phase H2:
 * 1. Cockpit Persistent Host Resource Health Pill:
 *    - Captures screenshot: cockpit_h2_host_resource_pill.png
 * 2. Upload Modal Host RAM & Concurrency Telemetry Header:
 *    - Captures screenshot: upload_modal_h2_host_telemetry.png
 * 3. Upload Modal Waitlist Queue State:
 *    - Captures screenshot: upload_modal_h2_queued_waitlist.png
 */

const { chromium } = require('/home/kripy/.claude/skills/playwright-skill/node_modules/playwright');
const path = require('path');
const fs = require('fs');

(async () => {
  console.log('[*] Launching Chromium for Phase H2 Visual Verification...');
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

  const screenshotDir = '/home/kripy/.gemini/antigravity/brain/a6d8314a-1089-4aa7-b0e4-f75802fcf705';

  try {
    // 1. Visit Cockpit Sandbox View
    console.log('[*] Navigating to Cockpit on http://127.0.0.1:5173/sandbox...');
    await page.goto('http://127.0.0.1:5173/sandbox', { waitUntil: 'domcontentloaded', timeout: 15000 });
    await page.waitForTimeout(2000);

    // Verify bottom bar has host resource indicator
    const footer = await page.waitForSelector('footer.cockpit-bottom-bar', { timeout: 10000 });
    console.log('[+] Found cockpit bottom bar');

    // Wait for Host RAM indicator to appear in bottom bar
    await page.waitForFunction(() => {
      const text = document.querySelector('footer.cockpit-bottom-bar')?.textContent || '';
      return text.includes('Host RAM') && text.includes('Active VMs');
    }, { timeout: 10000 });

    const pillScreenshot = path.join(screenshotDir, 'cockpit_h2_host_resource_pill.png');
    await page.screenshot({ path: pillScreenshot });
    console.log(`[+] Captured Cockpit Host Resource Pill screenshot: ${pillScreenshot}`);

    // 2. Open Detonation Upload Modal
    console.log('[*] Opening Detonate Sample modal...');
    const uploadBtn = await page.waitForSelector('.ar-new-task-btn, button:has-text("Upload"), button:has-text("Detonate")', { timeout: 8000 });
    await uploadBtn.click();
    await page.waitForTimeout(1000);

    // Verify Modal Host RAM & Concurrency Header
    await page.waitForFunction(() => {
      const modal = document.querySelector('div[role="dialog"]') || document.body;
      const text = modal?.textContent || '';
      return text.includes('Host RAM:') && text.includes('Active VMs:');
    }, { timeout: 8000 });

    const modalTelemetryScreenshot = path.join(screenshotDir, 'upload_modal_h2_host_telemetry.png');
    await page.screenshot({ path: modalTelemetryScreenshot });
    console.log(`[+] Captured Upload Modal Host Telemetry screenshot: ${modalTelemetryScreenshot}`);

    // 3. Simulate Queued Detonation Submission
    console.log('[*] Simulating a waitlisted submission to verify queue card...');
    await page.route('**/api/v1/sessions/detonate*', async (route) => {
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'queued',
          session_id: 'sess_h2_queue_demo',
          queue_position: 1,
          reason: 'insufficient_host_memory',
          available_mb: 850.5,
          required_mb: 2048.0,
        }),
      });
    });

    await page.route('**/api/v1/sessions/detonate_url*', async (route) => {
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          status: 'queued',
          session_id: 'sess_h2_queue_demo',
          queue_position: 1,
          reason: 'insufficient_host_memory',
          available_mb: 850.5,
          required_mb: 2048.0,
        }),
      });
    });

    // Switch to URL & Phishing tab
    const urlTabBtn = await page.waitForSelector('button:has-text("URL & Phishing")', { timeout: 5000 });
    if (urlTabBtn) {
      await urlTabBtn.click();
      await page.waitForTimeout(500);

      const urlInput = await page.$('input[type="url"], input[placeholder*="http"]');
      if (urlInput) {
        await urlInput.fill('http://malware-sample-test.org/payload.exe');
      }

      const launchBtn = await page.waitForSelector('button:has-text("Launch URL Detonation")', { timeout: 5000 });
      if (launchBtn) {
        await launchBtn.click();
        await page.waitForTimeout(1500);

        // Verify Waitlist Card is rendered
        await page.waitForFunction(() => {
          const text = document.querySelector('div[role="dialog"]')?.textContent || '';
          return text.includes('Detonation Queued') && text.includes('WAITLIST ACTIVE');
        }, { timeout: 8000 });

        const queueCardScreenshot = path.join(screenshotDir, 'upload_modal_h2_queued_waitlist.png');
        await page.screenshot({ path: queueCardScreenshot });
        console.log(`[+] Captured Upload Modal Queued Waitlist screenshot: ${queueCardScreenshot}`);
      }
    }

    console.log('[✅] Phase H2 Playwright visual verification completed successfully!');
  } catch (err) {
    console.error('[!] Error during Playwright visual verification:', err);
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
})();
