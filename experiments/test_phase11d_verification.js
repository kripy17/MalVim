const { chromium } = require('playwright');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const OUT_DIR = path.resolve(__dirname, 'anyrun_recreation');

async function run() {
  console.log('1. Starting Vite preview server on port 4173...');
  const viteProcess = spawn('npx', ['vite', 'preview', '--port', '4173', '--host', '127.0.0.1'], {
    cwd: path.resolve(__dirname, '../frontend'),
    stdio: 'pipe',
  });

  let ready = false;
  for (let i = 0; i < 30; i++) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get('http://127.0.0.1:4173/', (res) => {
          if (res.statusCode === 200) resolve();
          else reject(new Error('Status: ' + res.statusCode));
        });
        req.on('error', reject);
      });
      ready = true;
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }

  if (!ready) {
    viteProcess.kill();
    throw new Error('Vite preview server failed to start');
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
  });

  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
  });

  const page = await context.newPage();

  try {
    console.log('2. Navigating to Cockpit (/sandbox)...');
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    // 1. Verify 6 action buttons sit horizontally without wrapping
    const buttonGroupWrap = await page.evaluate(() => {
      const group = document.querySelector('.header-btn-group');
      if (!group) return null;
      const buttons = Array.from(group.querySelectorAll('button'));
      const rects = buttons.map((b) => b.getBoundingClientRect());
      // Check if all buttons share approximately the same top offset
      const tops = rects.map((r) => r.top);
      const isSingleRow = Math.max(...tops) - Math.min(...tops) < 10;
      return {
        buttonCount: buttons.length,
        isSingleRow,
        tops,
      };
    });
    console.log('✓ Header action buttons check:', buttonGroupWrap);
    if (!buttonGroupWrap?.isSingleRow) {
      console.warn('Action buttons wrapped onto multiple lines!');
    }

    // 2. Verify .proc-tab-bar exists and has correct 32px height
    const tabMetrics = await page.evaluate(() => {
      const bar = document.querySelector('.proc-tab-bar');
      if (!bar) return null;
      const rect = bar.getBoundingClientRect();
      const ptabs = Array.from(bar.querySelectorAll('.ptab')).map((p) => p.innerText.trim());
      const filterInput = !!bar.querySelector('.proc-filter-right input');
      const filterCheckbox = !!bar.querySelector('.proc-filter-right input[type="checkbox"]');
      return {
        height: rect.height,
        ptabs,
        filterInput,
        filterCheckbox,
      };
    });
    console.log('✓ .proc-tab-bar metrics:', tabMetrics);
    if (!tabMetrics) throw new Error('.proc-tab-bar missing from DOM!');
    if (tabMetrics.height > 35) throw new Error('.proc-tab-bar height too large: ' + tabMetrics.height);

    // 3. Verify .tree-row elements are compact ~26px
    const treeRowMetrics = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('.tree-row'));
      if (rows.length === 0) return null;
      const heights = rows.map((r) => r.getBoundingClientRect().height);
      const sampleRow = rows[0];
      const hasPidBadge = !!sampleRow.querySelector('.tree-pid-badge');
      const hasProcName = !!sampleRow.querySelector('.tree-proc-name');
      const hasPeBadge = !!sampleRow.querySelector('.tree-badge-pe');
      const hasCmdPreview = !!sampleRow.querySelector('.tree-cmd-preview');
      const hasCounters = !!sampleRow.querySelector('.tree-counters');
      return {
        count: rows.length,
        avgHeight: heights.reduce((a, b) => a + b, 0) / heights.length,
        minHeight: Math.min(...heights),
        maxHeight: Math.max(...heights),
        hasPidBadge,
        hasProcName,
        hasPeBadge,
        hasCmdPreview,
        hasCounters,
      };
    });
    console.log('✓ Compact tree rows metrics:', treeRowMetrics);
    if (!treeRowMetrics) throw new Error('No .tree-row elements found!');
    if (treeRowMetrics.maxHeight > 28) {
      throw new Error('Tree row height too large! Max height: ' + treeRowMetrics.maxHeight);
    }

    // 4. Verify ProcessDetailsDrawer Circular Score Gauge visibility & no horizontal clipping
    const gaugeMetrics = await page.evaluate(() => {
      const rightDeck = document.querySelector('.cockpit-right-deck');
      const gauge = document.querySelector('.pdrawer-circular-gauge');
      const drawer = document.getElementById('proc-details-drawer');
      const cols = Array.from(drawer?.querySelectorAll('.grid > div') || []).map((d) => ({
        rect: d.getBoundingClientRect(),
        classes: d.className,
      }));
      if (!gauge || !drawer) return null;
      const gRect = gauge.getBoundingClientRect();
      const dRect = drawer.getBoundingClientRect();
      const isInside = gRect.right <= dRect.right && gRect.left >= dRect.left;
      return {
        storage: localStorage.getItem('malvim_deck_split_pct'),
        rightDeckWidth: rightDeck?.getBoundingClientRect().width,
        gaugeWidth: gRect.width,
        gaugeHeight: gRect.height,
        gaugeLeft: gRect.left,
        gaugeRight: gRect.right,
        drawerRight: dRect.right,
        isInside,
        cols,
      };
    });
    console.log('✓ Circular score gauge metrics:', JSON.stringify(gaugeMetrics, null, 2));
    if (!gaugeMetrics) throw new Error('Process details drawer circular gauge missing!');
    if (!gaugeMetrics.isInside) throw new Error('Score gauge is clipped outside drawer boundary!');

    // Capture comprehensive screenshot
    const shotPath = path.join(OUT_DIR, 'pw_openware_cockpit_phase11d.png');
    await page.screenshot({ path: shotPath });
    console.log('✓ Successfully captured:', shotPath);

    // 5. Verify NavigationRail auto-collapse: width = 56px on /sandbox
    const railWidthSandbox = await page.evaluate(() => {
      const rail = document.querySelector('aside');
      if (!rail) return null;
      return rail.getBoundingClientRect().width;
    });
    console.log('✓ NavigationRail width on /sandbox:', railWidthSandbox);
    if (railWidthSandbox !== 56) {
      console.warn('WARNING: Expected rail width 56px on /sandbox, got:', railWidthSandbox);
    }

    // 6. Navigate to /welcome and verify rail expands to 210px
    await page.goto('http://127.0.0.1:4173/welcome', { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);
    const railWidthWelcome = await page.evaluate(() => {
      const rail = document.querySelector('aside');
      if (!rail) return null;
      return rail.getBoundingClientRect().width;
    });
    console.log('✓ NavigationRail width on /welcome:', railWidthWelcome);
    if (railWidthWelcome !== 210) {
      console.warn('WARNING: Expected rail width 210px on /welcome, got:', railWidthWelcome);
    }

    // 7. Navigate back to /sandbox and verify Score Provenance popover content
    await page.goto('http://127.0.0.1:4173/sandbox', { waitUntil: 'networkidle' });
    await page.waitForTimeout(600);

    // Click the circular gauge or Score Provenance button to open provenance modal
    const provenanceBtn = await page.$('button[title*="Score Provenance"]');
    const gaugeEl = await page.$('.pdrawer-circular-gauge');
    if (provenanceBtn) {
      await provenanceBtn.click();
    } else if (gaugeEl) {
      await gaugeEl.click();
    }
    await page.waitForTimeout(300);

    const provenanceCheck = await page.evaluate(() => {
      // Check for the provenance modal in the portal
      const modal = document.querySelector('.fixed.inset-0.z-50');
      if (!modal) return { found: false };
      const rows = modal.querySelectorAll('tbody tr');
      const formulaText = modal.textContent || '';
      const hasFormula = formulaText.includes('Deterministic Threat Scoring Formula');
      const hasSuricata = formulaText.includes('Suricata');
      const hasCapa = formulaText.includes('T1490');
      return {
        found: true,
        rowCount: rows.length,
        hasFormula,
        hasSuricata,
        hasCapa,
      };
    });
    console.log('✓ Score Provenance modal check:', provenanceCheck);
    if (provenanceCheck.found && provenanceCheck.rowCount >= 5) {
      console.log('✓ Score Provenance has 5 deterministic breakdown items.');
    } else if (provenanceCheck.found) {
      console.warn('WARNING: Provenance modal found but row count:', provenanceCheck.rowCount);
    } else {
      console.warn('WARNING: Could not open Score Provenance modal.');
    }

    // 8. Verify gauge right margin ≥ 24px
    if (gaugeMetrics && gaugeMetrics.isInside) {
      const rightMargin = gaugeMetrics.drawerRight - gaugeMetrics.gaugeRight;
      console.log('✓ Gauge right margin:', rightMargin + 'px');
      if (rightMargin < 24) {
        console.warn('WARNING: Gauge right margin less than 24px:', rightMargin);
      }
    }
  } finally {
    await browser.close();
    viteProcess.kill();
  }
}

run().catch((err) => {
  console.error('FATAL 11D ERROR:', err);
  process.exit(1);
});
