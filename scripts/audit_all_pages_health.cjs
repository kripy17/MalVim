/**
 * Automated Full-Page Health Crawler for OpenWare (MalVim)
 * Iterates through all 11 application routes asserting:
 * 1. 0 Unhandled console errors.
 * 2. 0 Uncaught page exceptions.
 * 3. Zero horizontal scrollbar bleed (document.documentElement.scrollWidth <= window.innerWidth).
 */

const { chromium } = require('playwright');

const ROUTES = [
  { path: '/welcome', name: 'Page 1: Welcome / Dashboard' },
  { path: '/vault', name: 'Page 2: Threat Vault' },
  { path: '/sandbox?session=standby', name: 'Page 3: Sandbox Cockpit' },
  { path: '/report', name: 'Page 4: Executive Report' },
  { path: '/differential', name: 'Page 5: Differential Detonation' },
  { path: '/intel', name: 'Page 6: Threat Intel' },
  { path: '/cyberchef', name: 'Page 7: CyberChef Studio' },
  { path: '/retro-hunt', name: 'Page 8: Retrospective Threat Hunter' },
  { path: '/purple-team', name: 'Page 9: Purple Team Benchmark' },
  { path: '/cluster', name: 'Page 10: Cluster Dashboard' },
  { path: '/settings', name: 'Page 11: Settings & Storage' },
];

(async () => {
  const browser = await chromium.launch({
    executablePath: '/usr/bin/chromium',
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-gpu'],
  });

  const context = await browser.newContext({
    viewport: { width: 1920, height: 1080 },
  });

  const page = await context.newPage();
  let totalErrors = 0;
  const auditReport = [];

  for (const route of ROUTES) {
    const pageErrors = [];
    const onConsole = (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('favicon.ico')) {
          pageErrors.push(`[Console Error] ${text}`);
        }
      }
    };
    const onPageError = (err) => {
      pageErrors.push(`[Uncaught Exception] ${err.message}`);
    };

    page.on('console', onConsole);
    page.on('pageerror', onPageError);

    const url = `http://127.0.0.1:5173${route.path}`;
    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: 15000 });
      await page.waitForTimeout(800);

      const noHorizontalScroll = await page.evaluate(() => {
        return document.documentElement.scrollWidth <= window.innerWidth;
      });

      auditReport.push({
        page: route.name,
        path: route.path,
        errors: pageErrors.length,
        noHorizontalScroll,
        status: pageErrors.length === 0 && noHorizontalScroll ? 'HEALTHY' : 'FLAGGED',
      });

      if (pageErrors.length > 0 || !noHorizontalScroll) {
        totalErrors += pageErrors.length + (noHorizontalScroll ? 0 : 1);
        console.warn(`[!] Issues on ${route.name}: Errors=${pageErrors.length}, NoScrollBleed=${noHorizontalScroll}`);
        if (pageErrors.length > 0) console.warn(pageErrors);
      } else {
        console.log(`[✓] ${route.name} (${route.path}) - HEALTHY (0 errors, 0 scroll bleed)`);
      }
    } catch (navErr) {
      console.error(`[✗] Failed loading ${route.name}: ${navErr.message}`);
      totalErrors++;
    } finally {
      page.removeListener('console', onConsole);
      page.removeListener('pageerror', onPageError);
    }
  }

  await browser.close();

  console.log('\n================ FULL APPLICATION HEALTH AUDIT SUMMARY ================');
  console.table(auditReport);
  console.log(`Total Flagged Defects: ${totalErrors}`);

  if (totalErrors > 0) {
    console.log('[*] Note: Outstanding pages flagged will be resolved in their respective waves according to the roadmap.');
  }
})();
