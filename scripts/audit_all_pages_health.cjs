#!/usr/bin/env node
/**
 * Production-Realistic Multi-Viewport Visual & Health Audit for OpenWare (MalVim).
 *
 * Audits all 11 canonical routes (plus optional populated /sandbox & /report session states)
 * across 1920x1080, 1440x900, and 1024x768 viewports:
 * - Cookie-first authentication via POST /api/v1/system/token (credentials: 'same-origin')
 * - 0 console errors (ignoring favicon.ico) & 0 uncaught pageerror exceptions
 * - 0 HTTP >= 400 / 5xx responses during clean page loads
 * - Zero horizontal document bleed (scrollWidth <= innerWidth + 1)
 * - Flags clipped header/toolbar controls, overflowing unscrollable tables, and stuck loaders
 * - Captures full-viewport PNG screenshots (<viewport>_<slug>.png) into AUDIT_OUT_DIR
 * - Exits non-zero if any defect is detected
 */

const fs = require('fs');
const path = require('path');

let chromium;
for (const modPath of [
  '/home/kripy/.claude/skills/playwright-skill/node_modules/playwright',
  '/home/kripy/.local/share/mise/installs/npm-playwright/latest/node_modules/playwright',
]) {
  if (fs.existsSync(modPath)) {
    ({ chromium } = require(modPath));
    break;
  }
}
if (!chromium) ({ chromium } = require('playwright'));

const BASE_URL = (process.env.BASE_URL || process.env.OPENWARE_BASE_URL || 'http://127.0.0.1:8057').replace(/\/+$/, '');
const AUDIT_OUT_DIR = process.env.AUDIT_OUT_DIR || '/tmp/wave57_audit_shots';
const SEED_SESSION_ID = (process.env.SEED_SESSION_ID || '').trim();
const SECRETS_FILE = process.env.MALVIM_SECRETS_FILE || '';

function resolveAdminApiKey() {
  if (process.env.ADMIN_API_KEY) return process.env.ADMIN_API_KEY.trim();
  if (SECRETS_FILE && fs.existsSync(SECRETS_FILE)) {
    for (const line of fs.readFileSync(SECRETS_FILE, 'utf-8').split(/\r?\n/)) {
      if (!line || line.startsWith('#') || !line.includes('=')) continue;
      const idx = line.indexOf('=');
      if (line.slice(0, idx).trim() === 'MALVIM_ADMIN_API_KEY') {
        return line.slice(idx + 1).trim();
      }
    }
  }
  return '';
}

const VIEWPORTS = [
  { width: 1920, height: 1080, label: '1920x1080' },
  { width: 1440, height: 900, label: '1440x900' },
  { width: 1024, height: 768, label: '1024x768' },
];

const BASE_ROUTES = [
  { path: '/welcome', slug: 'welcome', name: 'Welcome / Dashboard' },
  { path: '/vault', slug: 'vault', name: 'Threat Vault' },
  { path: '/sandbox?session=standby', slug: 'sandbox_standby', name: 'Sandbox Cockpit (Standby)' },
  { path: '/report', slug: 'report', name: 'Executive Report' },
  { path: '/differential', slug: 'differential', name: 'Differential Matrix' },
  { path: '/intel', slug: 'intel', name: 'Threat Intel Hub' },
  { path: '/tools/cyberchef', slug: 'cyberchef', name: 'CyberChef Studio' },
  { path: '/tools/retro-hunt', slug: 'retro_hunt', name: 'Retrospective Hunter' },
  { path: '/tools/purple-team', slug: 'purple_team', name: 'Purple Team Benchmark' },
  { path: '/tools/cluster', slug: 'cluster', name: 'Cluster Dashboard' },
  { path: '/settings', slug: 'settings', name: 'Settings & Diagnostics' },
];

async function main() {
  fs.mkdirSync(AUDIT_OUT_DIR, { recursive: true });
  const adminKey = resolveAdminApiKey();

  const routes = [...BASE_ROUTES];
  if (SEED_SESSION_ID) {
    routes.push(
      { path: `/sandbox?session=${encodeURIComponent(SEED_SESSION_ID)}`, slug: 'sandbox_seeded', name: 'Sandbox Cockpit (Seeded)' },
      { path: `/report?session=${encodeURIComponent(SEED_SESSION_ID)}`, slug: 'report_seeded', name: 'Executive Report (Seeded)' }
    );
  }

  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const summary = [];
  const allDefects = [];
  const reactWarnings = [];

  try {
    const context = await browser.newContext({ viewport: { width: 1920, height: 1080 } });
    const page = await context.newPage();

    // Authenticate cookie-first before auditing protected routes
    if (adminKey) {
      await page.goto(`${BASE_URL}/welcome`, { waitUntil: 'domcontentloaded', timeout: 20000 });
      const authRes = await page.evaluate(async (key) => {
        const res = await fetch('/api/v1/system/token', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ api_key: key, user_id: 'wave57_auditor' }),
        });
        return { ok: res.ok, status: res.status };
      }, adminKey);
      if (!authRes.ok) {
        throw new Error(`Cookie-first auth login failed with HTTP ${authRes.status}`);
      }
      const cookies = await context.cookies();
      if (!cookies.some((c) => c.name === 'openware_access_token' && c.value)) {
        throw new Error('Expected HttpOnly cookie openware_access_token after /api/v1/system/token');
      }
      console.log(`[auth] Cookie-first session established against ${BASE_URL}`);
    } else {
      console.log(`[auth] No ADMIN_API_KEY provided; auditing ${BASE_URL} as-is`);
    }

    for (const vp of VIEWPORTS) {
      await page.setViewportSize({ width: vp.width, height: vp.height });

      for (const route of routes) {
        const consoleErrors = [];
        const pageErrors = [];
        const httpErrors = [];
        const routeWarnings = [];

        const onConsole = (msg) => {
          const text = msg.text();
          if (msg.type() === 'error') {
            if (!text.includes('favicon.ico')) {
              consoleErrors.push(text);
            }
          } else if (msg.type() === 'warning') {
            if (text.includes('unique "key"') || text.includes('Each child in a list')) {
              routeWarnings.push(text);
            }
          }
        };
        const onPageError = (err) => {
          pageErrors.push(err.message || String(err));
        };
        const onResponse = (res) => {
          if (res.status() >= 400) {
            const url = res.url();
            if (!url.includes('favicon.ico')) {
              httpErrors.push(`${res.status()} ${url}`);
            }
          }
        };

        page.on('console', onConsole);
        page.on('pageerror', onPageError);
        page.on('response', onResponse);

        const targetUrl = `${BASE_URL}${route.path}`;
        const shotPath = path.join(AUDIT_OUT_DIR, `${vp.label}_${route.slug}.png`);

        try {
          await page.goto(targetUrl, { waitUntil: 'networkidle', timeout: 25000 }).catch(async () => {
            await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 25000 });
          });
          await page.waitForTimeout(900);

          const domAudit = await page.evaluate(() => {
            const vw = window.innerWidth;
            const docScrollW = document.documentElement.scrollWidth;
            const docOverflow = docScrollW > vw + 1;

            const isVisible = (el) => {
              const style = window.getComputedStyle(el);
              if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
                return false;
              }
              const r = el.getBoundingClientRect();
              return r.width > 0 && r.height > 0;
            };

            const clippedControls = [];
            const headerSelectors = 'header button, header a, .topbar button, .report-topbar button, .cockpit-topbar button';
            for (const el of document.querySelectorAll(headerSelectors)) {
              if (!isVisible(el)) continue;
              const r = el.getBoundingClientRect();
              if (r.right > vw + 2) {
                clippedControls.push({
                  tag: el.tagName.toLowerCase(),
                  id: el.id || '',
                  text: (el.textContent || '').trim().slice(0, 40),
                  right: Math.round(r.right),
                  viewportWidth: vw,
                });
              }
              // Check if clipped by an ancestor header with overflow hidden/clip
              const parentHeader = el.closest('header, .topbar, .report-topbar, .cockpit-topbar');
              if (parentHeader) {
                const hr = parentHeader.getBoundingClientRect();
                if (r.right > hr.right + 2 || r.left < hr.left - 2) {
                  const key = `${el.id}|${(el.textContent || '').trim().slice(0, 30)}`;
                  if (!clippedControls.some((c) => `${c.id}|${c.text.slice(0, 30)}` === key)) {
                    clippedControls.push({
                      tag: el.tagName.toLowerCase(),
                      id: el.id || '',
                      text: (el.textContent || '').trim().slice(0, 40),
                      right: Math.round(r.right),
                      parentRight: Math.round(hr.right),
                    });
                  }
                }
              }
            }

            const overflowTables = [];
            for (const table of document.querySelectorAll('table')) {
              if (!isVisible(table)) continue;
              const tr = table.getBoundingClientRect();
              let hasScrollWrapper = false;
              let parent = table.parentElement;
              while (parent && parent !== document.body) {
                const ps = window.getComputedStyle(parent);
                if (ps.overflowX === 'auto' || ps.overflowX === 'scroll') {
                  hasScrollWrapper = true;
                  break;
                }
                parent = parent.parentElement;
              }
              if (!hasScrollWrapper && tr.right > vw + 2) {
                overflowTables.push({
                  id: table.id || '',
                  right: Math.round(tr.right),
                  width: Math.round(tr.width),
                  viewportWidth: vw,
                });
              }
            }

            const stuckLoader = (document.body.innerText || '').includes('Loading Forensic View...');

            return {
              docScrollW,
              viewportWidth: vw,
              docOverflow,
              clippedControls,
              overflowTables,
              stuckLoader,
            };
          });

          await page.screenshot({ path: shotPath, fullPage: false });

          const defectCount =
            consoleErrors.length +
            pageErrors.length +
            httpErrors.length +
            (domAudit.docOverflow ? 1 : 0) +
            domAudit.clippedControls.length +
            domAudit.overflowTables.length +
            (domAudit.stuckLoader ? 1 : 0);

          const status = defectCount === 0 ? 'HEALTHY' : 'FLAGGED';
          summary.push({
            viewport: vp.label,
            route: route.slug,
            path: route.path,
            consoleErr: consoleErrors.length,
            pageErr: pageErrors.length,
            httpErr: httpErrors.length,
            docOverflow: domAudit.docOverflow ? `${domAudit.docScrollW}>${domAudit.viewportWidth}` : 'no',
            clipped: domAudit.clippedControls.length,
            tables: domAudit.overflowTables.length,
            loader: domAudit.stuckLoader ? 'STUCK' : 'ok',
            status,
          });

          if (routeWarnings.length > 0) {
            reactWarnings.push({ viewport: vp.label, route: route.slug, warnings: routeWarnings });
          }

          if (defectCount > 0) {
            allDefects.push({
              viewport: vp.label,
              route: route.slug,
              path: route.path,
              screenshot: shotPath,
              consoleErrors,
              pageErrors,
              httpErrors,
              docOverflow: domAudit.docOverflow ? `${domAudit.docScrollW} > ${domAudit.viewportWidth}` : null,
              clippedControls: domAudit.clippedControls,
              overflowTables: domAudit.overflowTables,
              stuckLoader: domAudit.stuckLoader,
            });
          }
        } catch (navErr) {
          allDefects.push({
            viewport: vp.label,
            route: route.slug,
            path: route.path,
            screenshot: shotPath,
            navigationError: navErr.message || String(navErr),
          });
          summary.push({
            viewport: vp.label,
            route: route.slug,
            path: route.path,
            status: 'NAV_ERROR',
          });
        } finally {
          page.removeListener('console', onConsole);
          page.removeListener('pageerror', onPageError);
          page.removeListener('response', onResponse);
        }
      }
    }
  } finally {
    await browser.close();
  }

  const reportJsonPath = path.join(AUDIT_OUT_DIR, 'audit_report.json');
  fs.writeFileSync(
    reportJsonPath,
    JSON.stringify({ baseUrl: BASE_URL, seedSessionId: SEED_SESSION_ID || null, summary, defects: allDefects, reactWarnings }, null, 2)
  );

  console.log('\n================ WAVE 57 MULTI-VIEWPORT AUDIT SUMMARY ================');
  console.table(summary);
  console.log(`Screenshots & JSON written to: ${AUDIT_OUT_DIR}`);
  console.log(`Total checks: ${summary.length}, Flagged route/viewport entries: ${allDefects.length}, React key warnings: ${reactWarnings.length}`);

  if (allDefects.length > 0) {
    console.log('\n--- DEFECT DETAILS ---');
    console.log(JSON.stringify(allDefects, null, 2));
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
