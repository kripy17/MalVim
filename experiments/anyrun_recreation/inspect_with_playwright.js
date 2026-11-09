const { chromium } = require('playwright');
const path = require('path');

(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });
  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();

  let errorCount = 0;
  page.on('console', msg => {
    if (msg.type() === 'error') {
      console.error('[BROWSER ERROR]', msg.text());
      errorCount++;
    } else {
      console.log('[BROWSER LOG]', msg.text());
    }
  });

  page.on('pageerror', err => {
    console.error('[PAGE EXCEPTION]', err.message);
    errorCount++;
  });

  const fileUrl = 'file:///home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html';
  console.log(`[Playwright] Navigating to ${fileUrl}...`);
  await page.goto(fileUrl, { waitUntil: 'networkidle' });

  // 1. Welcome Page & Action Card Wiring Tests
  console.log('[Playwright] Inspecting Welcome Page & Action Card Mode Pre-Selection...');
  await page.evaluate(() => showPage('welcome'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_welcome.png' });

  // Test Card 1: File Upload
  await page.evaluate(() => openDetonationModal('file'));
  const filePlaceholder = await page.evaluate(() => document.getElementById('m-url-input')?.placeholder);
  console.log(`[Playwright Check] File Modal Placeholder: "${filePlaceholder}"`);
  if (!filePlaceholder || !filePlaceholder.includes('.exe')) {
    console.error('[Playwright FAIL] File mode placeholder mismatch!');
    errorCount++;
  }
  await page.evaluate(() => closeDetonationModal());

  // Test Card 2: URL
  await page.evaluate(() => openDetonationModal('url'));
  const urlPlaceholder = await page.evaluate(() => document.getElementById('m-url-input')?.placeholder);
  console.log(`[Playwright Check] URL Modal Placeholder: "${urlPlaceholder}"`);
  if (!urlPlaceholder || !urlPlaceholder.includes('URL here')) {
    console.error('[Playwright FAIL] URL mode placeholder mismatch!');
    errorCount++;
  }
  await page.evaluate(() => closeDetonationModal());

  // Test Card 3: SafeBrowsing
  await page.evaluate(() => openDetonationModal('safebrowsing'));
  const sbActive = await page.evaluate(() => document.getElementById('mtab-safebrowsing')?.classList.contains('active'));
  console.log(`[Playwright Check] SafeBrowsing Tab Active: ${sbActive}`);
  if (!sbActive) {
    console.error('[Playwright FAIL] SafeBrowsing tab not activated!');
    errorCount++;
  }
  await page.evaluate(() => closeDetonationModal());

  // 2. Submissions Page (Clean Table with Single Header Strip)
  console.log('[Playwright] Inspecting Submissions Page Header Strips...');
  await page.evaluate(() => showPage('submissions'));
  await page.waitForTimeout(200);
  const headerStripCount = await page.evaluate(() => document.querySelectorAll('.sub-table-header-strip').length);
  console.log(`[Playwright Check] Submissions header strips count: ${headerStripCount}`);
  if (headerStripCount !== 1) {
    console.error(`[Playwright FAIL] Expected exactly 1 header strip, found ${headerStripCount}!`);
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_submissions.png' });

  // 2b. Submissions Page + Filter Popover Open
  console.log('[Playwright] Inspecting Submissions Filter Popover...');
  await page.evaluate(() => toggleFilterFlyout());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_submissions_filter_open.png' });
  await page.evaluate(() => toggleFilterFlyout());

  // 3. Cockpit Main Screen (Clean Canvas, In-Guest Quick-Action Bar & Scrubber)
  console.log('[Playwright] Inspecting Cockpit Page (Guest Toolbar & Scrubber)...');
  await page.evaluate(() => {
    showPage('cockpit');
    applyTimelineSlicing(120); // Full detonation
  });
  await page.waitForTimeout(200);
  const guestToolbarExists = await page.evaluate(() => !!document.querySelector('.vm-guest-toolbar'));
  console.log(`[Playwright Check] VM Guest Quick-Action Toolbar present: ${guestToolbarExists}`);
  if (!guestToolbarExists) {
    console.error('[Playwright FAIL] VM Guest toolbar is missing!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit.png' });

  // 3b. Test In-Guest Action Toast Dispatches
  await page.evaluate(() => {
    sendGuestAction('ctrl-alt-del');
    sendGuestAction('skip-sleep');
  });

  // 4. Cockpit with Dropped Files Tab
  console.log('[Playwright] Inspecting Lower Cockpit Dropped Files Tab...');
  await page.evaluate(() => switchDeckTab('files'));
  await page.waitForTimeout(200);
  const filesPanelVisible = await page.evaluate(() => {
    const p = document.getElementById('deck-files-panel');
    return p && p.style.display !== 'none';
  });
  console.log(`[Playwright Check] Dropped Files Panel visible: ${filesPanelVisible}`);
  if (!filesPanelVisible) {
    console.error('[Playwright FAIL] Dropped files panel is not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_files_tab.png' });

  // 4b. Verify dropped files table actually has rows (not blank)
  const filesRowCount = await page.evaluate(() => {
    const panel = document.getElementById('deck-files-panel');
    return panel ? panel.querySelectorAll('tbody tr').length : 0;
  });
  console.log(`[Playwright Check] Dropped Files artifact rows: ${filesRowCount}`);
  if (filesRowCount < 4) {
    console.error(`[Playwright FAIL] Expected 4 dropped file rows, found ${filesRowCount}!`);
    errorCount++;
  }

  // 4c. Verify deck-files-panel is NOT nested inside deck-net-panel (DOM sibling check)
  const filesIsSibling = await page.evaluate(() => {
    const files = document.getElementById('deck-files-panel');
    const net = document.getElementById('deck-net-panel');
    return files && net && files.parentElement === net.parentElement;
  });
  console.log(`[Playwright Check] Files panel is sibling of net panel: ${filesIsSibling}`);
  if (!filesIsSibling) {
    console.error('[Playwright FAIL] deck-files-panel is still nested inside deck-net-panel!');
    errorCount++;
  }

  // 5. Cockpit with DEBUG Hypervisor Log Tab
  console.log('[Playwright] Inspecting Hypervisor Debug Log Tab...');
  await page.evaluate(() => switchDeckTab('debug'));
  await page.waitForTimeout(200);
  const debugPanelVisible = await page.evaluate(() => {
    const p = document.getElementById('deck-debug-panel');
    return p && p.style.display !== 'none';
  });
  console.log(`[Playwright Check] Debug log panel visible: ${debugPanelVisible}`);
  if (!debugPanelVisible) {
    console.error('[Playwright FAIL] Debug panel is not visible!');
    errorCount++;
  }
  const debugLogEntries = await page.evaluate(() => {
    const body = document.getElementById('debug-log-body');
    return body ? body.querySelectorAll('div').length : 0;
  });
  console.log(`[Playwright Check] Debug log entries: ${debugLogEntries}`);
  if (debugLogEntries < 10) {
    console.error(`[Playwright FAIL] Expected 10+ debug log entries, found ${debugLogEntries}!`);
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_debug_tab.png' });
  await page.evaluate(() => switchDeckTab('net')); // Return to network

  // 5b. Test VM Paste Clipboard Popover
  console.log('[Playwright] Testing VM Clipboard Paste Popover...');
  await page.evaluate(() => toggleVmPastePopover());
  await page.waitForTimeout(200);
  const pastePopoverVisible = await page.evaluate(() => {
    const p = document.getElementById('vm-paste-popover');
    return p && p.style.display !== 'none';
  });
  console.log(`[Playwright Check] Paste popover visible: ${pastePopoverVisible}`);
  if (!pastePopoverVisible) {
    console.error('[Playwright FAIL] Paste popover is not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_paste_popover.png' });
  await page.evaluate(() => toggleVmPastePopover()); // Close it

  // 5c. Test Reboot button wires to Restart Task Modal
  console.log('[Playwright] Testing Reboot button wires to Restart Task Modal...');
  const rebootBtnOnclick = await page.evaluate(() => {
    const btns = Array.from(document.querySelectorAll('.vm-guest-btn'));
    const rebootBtn = btns.find(b => b.textContent.includes('Reboot'));
    return rebootBtn ? rebootBtn.getAttribute('onclick') : '';
  });
  console.log(`[Playwright Check] Reboot button onclick: ${rebootBtnOnclick}`);
  if (!rebootBtnOnclick || !rebootBtnOnclick.includes('openRestartTaskModal')) {
    console.error('[Playwright FAIL] Reboot button not wired to openRestartTaskModal!');
    errorCount++;
  }

  // 5d. Test Clickable Submission Tags
  console.log('[Playwright] Testing clickable submission tag pills...');
  await page.evaluate(() => showPage('submissions'));
  await page.waitForTimeout(200);
  const tagHasOnclick = await page.evaluate(() => {
    const tags = document.querySelectorAll('.sub-tag');
    let withOnclick = 0;
    tags.forEach(t => { if (t.getAttribute('onclick')) withOnclick++; });
    return { total: tags.length, withOnclick };
  });
  console.log(`[Playwright Check] Tags: ${tagHasOnclick.total} total, ${tagHasOnclick.withOnclick} with onclick`);
  if (tagHasOnclick.withOnclick < tagHasOnclick.total) {
    console.error(`[Playwright FAIL] Not all tags have onclick! ${tagHasOnclick.withOnclick}/${tagHasOnclick.total}`);
    errorCount++;
  }
  await page.evaluate(() => showPage('cockpit')); // Return to cockpit

  // 6. Cockpit with Process Details Drawer
  console.log('[Playwright] Inspecting Process Details Drawer...');
  await page.evaluate(() => {
    const firstRow = document.querySelector('.tree-row');
    if (firstRow) firstRow.click();
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_proc_drawer.png' });
  await page.evaluate(() => closeProcessDrawer());

  // 6. Cockpit with Network Stream Drawer (Headers, Hex Dump, TLS Sub-tabs)
  console.log('[Playwright] Inspecting Network Stream Drawer Sub-Tabs (Hex Dump)...');
  await page.evaluate(() => {
    openNetworkStreamDrawer('http://103.224.182.251/gate.php', 'POST', 'No Response', '0 b');
    switchNetStreamTab('hex');
  });
  await page.waitForTimeout(200);
  const hexVisible = await page.evaluate(() => {
    const v = document.getElementById('nst-view-hex');
    return v && v.style.display !== 'none';
  });
  console.log(`[Playwright Check] Hex view visible: ${hexVisible}`);
  if (!hexVisible) {
    console.error('[Playwright FAIL] Network hex view is not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_net_hex_drawer.png' });

  // Test TLS sub-tab
  await page.evaluate(() => switchNetStreamTab('tls'));
  await page.waitForTimeout(200);
  const tlsVisible = await page.evaluate(() => {
    const v = document.getElementById('nst-view-tls');
    return v && v.style.display !== 'none';
  });
  console.log(`[Playwright Check] TLS view visible: ${tlsVisible}`);
  if (!tlsVisible) {
    console.error('[Playwright FAIL] Network TLS view is not visible!');
    errorCount++;
  }
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_net_tls_drawer.png' });

  // Return to headers & capture default net drawer
  await page.evaluate(() => switchNetStreamTab('headers'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_net_drawer.png' });
  await page.evaluate(() => closeNetworkStreamDrawer());

  // 7. Advanced Process Details Modal (with Connected Timeline Stem & Filterable Rail)
  console.log('[Playwright] Opening Advanced Process Details Modal with Connected Stem...');
  await page.evaluate(() => openAdvProcModal('7540', 'IronChain.exe', '100', 'Malicious'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_adv_proc_modal.png' });
  await page.evaluate(() => closeAdvProcModal());

  // 8. Download Sample Modal
  console.log('[Playwright] Opening Download Sample Modal...');
  await page.evaluate(() => openDownloadSampleModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_download_sample_modal.png' });
  await page.evaluate(() => closeDownloadSampleModal());

  // 9. Restart Task Modal
  console.log('[Playwright] Opening Restart Task Modal...');
  await page.evaluate(() => openRestartTaskModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_restart_modal.png' });
  await page.evaluate(() => closeRestartTaskModal());

  // 10. License & Telemetry Info Modal
  console.log('[Playwright] Opening License Info Modal...');
  await page.evaluate(() => openLicenseInfoModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_license_info_modal.png' });
  await page.evaluate(() => closeLicenseInfoModal());

  // 11. Export / Get Report Modal
  console.log('[Playwright] Opening Export / Get Report Modal...');
  await page.evaluate(() => openExportReportModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_export_modal.png' });
  await page.evaluate(() => closeExportReportModal());

  // 12. MITRE ATT&CK Matrix Modal
  console.log('[Playwright] Opening MITRE ATT&CK Matrix Modal...');
  await page.evaluate(() => openMitreMatrixModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_mitre_modal.png' });
  await page.evaluate(() => closeMitreMatrixModal());

  // 13. Threat Indicators (IOCs) Modal
  console.log('[Playwright] Opening IOCs Modal...');
  await page.evaluate(() => openIocModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_ioc_modal.png' });
  await page.evaluate(() => closeIocModal());

  // 14. Add Time Popover & Toast Notification
  console.log('[Playwright] Opening Add Time Popover & Toast...');
  await page.evaluate(() => {
    toggleAddTimePopover();
    showToast('Session extended by +120s! Live clock updated.');
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_cockpit_add_time_popover.png' });
  await page.evaluate(() => toggleAddTimePopover());

  // 15. Detonation Modal
  console.log('[Playwright] Opening New Task Detonation Modal...');
  await page.evaluate(() => {
    showPage('welcome');
    openDetonationModal();
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_modal_detonation.png' });
  await page.evaluate(() => closeDetonationModal());

  // 16. Full-Width Executive Dossier Report Screen
  console.log('[Playwright] Inspecting Full-Width Executive Dossier Report Screen...');
  await page.evaluate(() => showPage('report'));
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_report.png' });

  // 17. Keyboard Shortcuts Help Modal
  console.log('[Playwright] Opening Keyboard Shortcuts Help Modal...');
  await page.evaluate(() => openHotkeyHelpModal());
  await page.waitForTimeout(200);
  await page.screenshot({ path: '/home/kripy/Projects/MalVim/experiments/anyrun_recreation/pw_hotkey_help_modal.png' });
  await page.evaluate(() => closeHotkeyHelpModal());

  await browser.close();

  if (errorCount > 0) {
    console.error(`[Playwright FAIL] Encountered ${errorCount} browser errors/assertion failures!`);
    process.exit(1);
  } else {
    console.log('[Playwright SUCCESS] All views, drawers, tabs, and popups captured with ZERO browser errors!');
  }
})();
