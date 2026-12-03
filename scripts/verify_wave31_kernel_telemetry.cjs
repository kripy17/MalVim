/**
 * Wave 31 Live QEMU Alpine Verification:
 *  1. Detonates a test sample inside real Alpine QEMU (`base_linux.qcow2`).
 *  2. Verifies guest runs Python `agent.py` (not `agent_shell.sh`), `sample_root` runs ONCE.
 *  3. Verifies kernel `strace` captures:
 *     - Fast <50ms `uname` / `id` `execve`
 *     - File creation `/var/lock/.hidden_flag` outside WATCH_DIRS
 *     - Outbound `connect()` to blocked public IP `198.51.100.77:4444` (events + network_sinks)
 *  4. Executes `ps aux` in Cockpit Guest Shell `Terminal` UI -> asserts `python3` & `agent.py` stdout.
 *  5. Tests Freeze (`SIGSTOP`) -> Resume (`SIGCONT`) -> Kill (`SIGKILL`) on spawned child process.
 *  6. Captures `wave31_guest_terminal_exec.png` and `wave31_cockpit_kernel_telemetry.png` (0 console errors).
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
    const sampleScript = [
      '#!/bin/sh',
      'uname -a',
      'id',
      'mkdir -p /var/lock 2>/dev/null || true',
      'echo "malvim_canary" > /var/lock/.hidden_flag',
      'chmod +x /tmp/w31_sample.sh 2>/dev/null || true',
      'curl -s --connect-timeout 2 http://198.51.100.77:4444/c2 >/dev/null 2>&1 || true',
      '/bin/sh -c "while true; do sleep 2; done" >/dev/null 2>&1 &',
      '',
    ].join('\n');

    const detRes = await page.request.post(`${BASE_URL}/api/v1/sessions/detonate`, {
      multipart: {
        file: {
          name: 'w31_sample.sh',
          mimeType: 'text/x-shellscript',
          buffer: Buffer.from(sampleScript, 'utf8'),
        },
        os_profile: 'linux_alpine',
        timeout_seconds: '180',
      },
    });
    if (!detRes.ok()) {
      throw new Error(`POST /detonate failed: ${detRes.status()} ${await detRes.text()}`);
    }
    const detData = await detRes.json();
    sessionId = detData.session_id || detData.session?.session_id;
    console.log(`[Wave31] Detonated real Alpine session ${sessionId}`);

    // Poll /events/history up to 35s until python3 agent ready, sample_root, fast execve, hidden_flag, and 198.51.100.77 arrive
    let events = [];
    let gotAll = false;
    for (let i = 0; i < 35; i++) {
      const evRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/events/history`);
      if (evRes.ok()) {
        const body = await evRes.json();
        events = Array.isArray(body) ? body : body.events || [];
        const readyPy = events.some(
          (e) =>
            e.action === 'ready' &&
            (String(e.actor?.exe || '').includes('python') ||
              String(e.target?.details?.runtime || '') === 'python3')
        );
        const roots = events.filter((e) => (e.tags || []).includes('sample_root'));
        const fastExec = events.some(
          (e) =>
            e.action === 'execve' &&
            (String(e.actor?.exe || '').includes('uname') || String(e.actor?.cmdline || '').includes('uname'))
        );
        const hiddenFile = events.some((e) => String(e.target?.path || '').includes('/var/lock/.hidden_flag'));
        const c2Conn = events.some(
          (e) =>
            e.category === 'network' &&
            (String(e.target?.path || '').includes('198.51.100.77') ||
              String(e.target?.addr || '') === '198.51.100.77')
        );
        if (readyPy && roots.length >= 1 && fastExec && hiddenFile && c2Conn) {
          gotAll = true;
          break;
        }
      }
      await page.waitForTimeout(1000);
    }

    // Wait 2.5s extra to confirm NO delayed duplicate sample_root bursts arrive
    await page.waitForTimeout(2500);
    const evFinalRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/events/history`);
    const evFinalBody = await evFinalRes.json();
    events = Array.isArray(evFinalBody) ? evFinalBody : evFinalBody.events || [];

    const readyEvents = events.filter((e) => e.action === 'ready');
    const sampleRoots = events.filter((e) => (e.tags || []).includes('sample_root'));
    const execs = events.filter((e) => e.action === 'execve');
    const hiddenEvents = events.filter((e) => String(e.target?.path || '').includes('.hidden_flag'));
    const netConnects = events.filter(
      (e) =>
        e.category === 'network' &&
        (String(e.target?.path || '').includes('198.51.100.77') ||
          String(e.target?.addr || '') === '198.51.100.77')
    );

    const sinksRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/network_sinks`);
    const sinksBody = await sinksRes.json();
    const sinks = Array.isArray(sinksBody) ? sinksBody : sinksBody.network_sinks || [];
    const matchingSinks = sinks.filter((s) => String(s.path || s.request || '').includes('198.51.100.77:4444'));

    console.log(
      JSON.stringify(
        {
          totalEvents: events.length,
          readyRuntimes: readyEvents.map((e) => ({ exe: e.actor?.exe, runtime: e.target?.details?.runtime })),
          sampleRootCount: sampleRoots.length,
          execveSample: execs.slice(0, 12).map((e) => ({ pid: e.actor?.pid, exe: e.actor?.exe, cmdline: e.actor?.cmdline })),
          hiddenFileEvents: hiddenEvents.map((e) => ({ action: e.action, path: e.target?.path, tags: e.tags })),
          netConnects: netConnects.map((e) => ({ pid: e.actor?.pid, path: e.target?.path, tags: e.tags })),
          matchingNetworkSinks: matchingSinks.map((s) => ({ id: s.id, path: s.path, status: s.status, process: s.process_name })),
        },
        null,
        2
      )
    );

    if (!gotAll) {
      throw new Error('Timed out waiting for all Wave 31 kernel telemetry events');
    }
    if (sampleRoots.length !== 1) {
      throw new Error(`Expected strictly 1 sample_root execution, observed ${sampleRoots.length}`);
    }
    if (!readyEvents.some((e) => String(e.actor?.exe || '').includes('python'))) {
      throw new Error('Guest did not run Python agent.py');
    }
    if (matchingSinks.length === 0) {
      throw new Error('Expected 198.51.100.77:4444 connect() syscall promoted into network_sinks');
    }

    // Open Cockpit UI
    await page.goto(`${BASE_URL}/sandbox?session=${sessionId}`, { waitUntil: 'domcontentloaded' });
    await page.waitForSelector('button:has-text("Terminal (Guest Shell)")', { timeout: 15000 });
    await page.waitForTimeout(1000);

    // Run `ps aux` in UI Guest Shell Terminal
    await page.click('button:has-text("Terminal (Guest Shell)")');
    const cmdInput = page.locator('input[placeholder*="Enter guest shell command"]');
    await cmdInput.waitFor({ state: 'visible', timeout: 5000 });
    await cmdInput.fill('ps aux | grep -E "agent|sleep|strace"');
    await page.click('button:has-text("Run")');
    await page.waitForFunction(
      () => document.body.innerText.includes('agent.py'),
      { timeout: 15000 }
    );
    await page.waitForTimeout(400);
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave31_guest_terminal_exec.png` });

    // Pick live child PID from telemetry (`while true; do sleep 2; done` or sleep child) and test Freeze -> Resume -> Kill
    const childEvent = events.find(
      (e) =>
        e.action === 'execve' &&
        e.actor?.pid > 50 &&
        (String(e.actor?.cmdline || '').includes('while true') || String(e.actor?.exe || '').includes('sleep'))
    );
    const targetPid = childEvent?.actor?.pid || sampleRoots[0].actor.pid;
    console.log(`[Wave31] Testing Freeze (SIGSTOP) -> Resume (SIGCONT) -> Kill (SIGKILL) on PID ${targetPid}`);

    for (const action of ['suspend', 'resume', 'kill']) {
      const ctrlRes = await page.request.post(
        `${BASE_URL}/api/v1/sessions/${sessionId}/processes/${targetPid}/control`,
        { data: { action } }
      );
      if (!ctrlRes.ok()) {
        throw new Error(`Process ${action} failed: ${ctrlRes.status()} ${await ctrlRes.text()}`);
      }
      await page.waitForTimeout(400);
    }

    const ctrlEvRes = await page.request.get(`${BASE_URL}/api/v1/sessions/${sessionId}/events/history`);
    const ctrlEvBody = await ctrlEvRes.json();
    const ctrlEvents = Array.isArray(ctrlEvBody) ? ctrlEvBody : ctrlEvBody.events || [];
    const ctrlActions = ctrlEvents.map((e) => e.action);
    console.log('[Wave31] Process control telemetry present:', {
      suspend: ctrlActions.includes('suspend'),
      resume: ctrlActions.includes('resume'),
      exit: ctrlActions.includes('exit'),
    });
    if (!ctrlActions.includes('suspend') || !ctrlActions.includes('resume') || !ctrlActions.includes('exit')) {
      throw new Error('Missing suspend/resume/exit events after process control calls');
    }

    // Switch right deck to Events tab so analyst sees rich strace kernel events + left network connections
    const eventsTabBtn = page.locator('button:has-text("Events")').first();
    if (await eventsTabBtn.isVisible()) {
      await eventsTabBtn.click();
    }
    await page.waitForTimeout(600);
    await page.screenshot({ path: `${ARTIFACT_DIR}/wave31_cockpit_kernel_telemetry.png` });

    if (pageErrors.length > 0 || consoleErrors.length > 0) {
      throw new Error(`Browser errors detected: page=${pageErrors.join('|')} console=${consoleErrors.join('|')}`);
    }
    console.log('[Wave31] ALL LIVE KERNEL TELEMETRY + INTERACTION ASSERTIONS PASSED! consoleErrors=0');
  } finally {
    if (sessionId) {
      try {
        await page.request.delete(`${BASE_URL}/api/v1/sessions/${sessionId}`);
        console.log(`[Wave31] Terminated live session ${sessionId}`);
      } catch {}
    }
    await browser.close();
  }
})();
