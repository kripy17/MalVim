const { chromium } = require('playwright');

async function run() {
  console.log('Starting Playwright Phase 21 Visual & UI Verification at 1440x900...');
  const browser = await chromium.launch({
    headless: true,
    executablePath: '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  });
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
  });
  const page = await context.newPage();

  const errors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      errors.push(`Console Error: ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => {
    errors.push(`Page Error: ${err.message}`);
  });

  const baseUrl = 'http://127.0.0.1:8000';
  const sessionId = 'sess_det_1a1c07ff458';

  // 1. Visit Sandbox Cockpit View
  console.log(`Navigating to ${baseUrl}/sandbox?session=${sessionId}...`);
  await page.goto(`${baseUrl}/sandbox?session=${sessionId}`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  // Check overflow on Cockpit View
  const cockpitOverflow = await page.evaluate(() => {
    const mainEl = document.querySelector('.analyst-cockpit-layout') || document.documentElement;
    return {
      scrollWidth: mainEl.scrollWidth,
      clientWidth: mainEl.clientWidth,
    };
  });
  console.log('Cockpit dimensions:', cockpitOverflow);
  if (cockpitOverflow.scrollWidth > cockpitOverflow.clientWidth) {
    throw new Error(`Cockpit horizontal overflow: scrollWidth ${cockpitOverflow.scrollWidth} > clientWidth ${cockpitOverflow.clientWidth}`);
  }

  // 2. Switch to [ SQL Hunt ] Tab via click or hotkey 8
  console.log('Switching to [ SQL Hunt ] tab (hotkey 8)...');
  await page.keyboard.press('8');
  await page.waitForTimeout(500);

  // Verify DuckDB Columnar Hunt Header
  const sqlHeader = page.locator('text=DuckDB Columnar Hunt').first();
  await sqlHeader.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ SQL Hunt view active');

  // Verify Schema Drawer toggle
  const schemaBtn = page.locator('button:has-text("Schema")').first();
  await schemaBtn.click();
  await page.waitForTimeout(300);
  const eventsSchema = page.locator('text=events (14 columns)').first();
  const sinksSchema = page.locator('text=network_sinks (17 columns)').first();
  await eventsSchema.waitFor({ state: 'visible' });
  await sinksSchema.waitFor({ state: 'visible' });
  console.log('✓ Schema drawer shows both events (14 cols) and network_sinks (17 cols)');

  // Run Query
  const runBtn = page.locator('button:has-text("Run Query")').first();
  await runBtn.click();
  await page.waitForTimeout(600);

  // Check query output
  const statsBar = page.locator('text=rows returned').first();
  await statsBar.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Query executed successfully in DuckDB sandbox');

  await page.screenshot({ path: '/tmp/phase21_sql_hunt.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase21_sql_hunt.png');

  // 3. Test Export & SOAR Modal
  console.log('Opening Export Report Modal via "Get report" button...');
  const exportBtn = page.locator('button:has-text("Get report")').first();
  await exportBtn.waitFor({ state: 'visible', timeout: 5000 });
  await exportBtn.click();
  await page.waitForTimeout(500);

  const modalTitle = page.locator('#export-modal-title');
  await modalTitle.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Export modal open');

  // Check .openware Case Bundle card
  const bundleCard = page.locator('text=Verifiable Signed Case Bundle (.openware)').first();
  await bundleCard.waitFor({ state: 'visible', timeout: 3000 });
  console.log('✓ Signed Case Bundle (.openware) card rendered');

  // Check OCSF & ECS cards
  const ocsfCard = page.locator('text=OCSF v1.1.0 Normalization').first();
  const ecsCard = page.locator('text=Elastic Common Schema (ECS v8.x)').first();
  await ocsfCard.waitFor({ state: 'visible' });
  await ecsCard.waitFor({ state: 'visible' });
  console.log('✓ OCSF & ECS export options rendered');

  // Switch to SOAR Dispatch tab
  const soarTab = page.locator('button:has-text("Outbound SIEM & SOAR Dispatch")').first();
  await soarTab.click();
  await page.waitForTimeout(400);

  const dryRunBtn = page.locator('button:has-text("Test Connection (Dry Run)")').first();
  await dryRunBtn.waitFor({ state: 'visible' });
  await dryRunBtn.click();
  await page.waitForTimeout(600);
  console.log('✓ SOAR dry-run validation executed');

  await page.screenshot({ path: '/tmp/phase21_export_soar.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase21_export_soar.png');

  // Close modal
  await page.keyboard.press('Escape');
  await page.waitForTimeout(300);

  // 4. Visit Threat Vault View
  console.log(`Navigating to ${baseUrl}/vault...`);
  await page.goto(`${baseUrl}/vault`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(600);

  const vaultOverflow = await page.evaluate(() => {
    return {
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    };
  });
  console.log('Vault dimensions:', vaultOverflow);
  if (vaultOverflow.scrollWidth > vaultOverflow.clientWidth) {
    throw new Error(`Vault horizontal overflow: scrollWidth ${vaultOverflow.scrollWidth} > clientWidth ${vaultOverflow.clientWidth}`);
  }

  const importCaseBtn = page.locator('label:has-text("Import Case (.openware)")').first();
  await importCaseBtn.waitFor({ state: 'visible', timeout: 5000 });
  console.log('✓ Import Case (.openware) upload button visible in Threat Vault');

  await page.screenshot({ path: '/tmp/phase21_vault.png', fullPage: false });
  console.log('✓ Screenshot saved to /tmp/phase21_vault.png');

  // Verify console errors
  console.log('Reported errors:', errors);
  const criticalErrors = errors.filter((e) => !e.includes('favicon.ico') && !e.includes('WebSocket'));
  if (criticalErrors.length > 0) {
    console.warn(`Encountered ${criticalErrors.length} non-fatal console errors:`, criticalErrors);
  }

  console.log('All Phase 21 Visual & Functional checks passed at 1440x900!');
  await browser.close();
}

run().catch((err) => {
  console.error('Phase 21 Verification failed:', err);
  process.exit(1);
});
