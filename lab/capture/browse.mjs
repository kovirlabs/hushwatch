// Drives the LAB Wazuh dashboard (never the live one) through its main
// pages in headless Chromium so that the dashboard's own calls to the
// indexer pass the logging proxy. The lab password comes from the
// environment (LAB_INDEXER_PASSWORD, from the git-ignored lab.env).
import { chromium } from 'playwright';

const base = process.env.DASH_URL || 'https://hushwatch-lab-capture-dashboard-1:5601';
const pages = (process.env.PAGES || [
  'app/wz-home', 'app/threat-hunting', 'app/discover', 'app/dashboards',
  'app/endpoints-summary', 'app/vulnerability-detection', 'app/file-integrity-monitoring',
  'app/configuration-assessment', 'app/mitre-attack', 'app/rules', 'app/decoders',
  'app/server-apis', 'app/wazuh-health-check', 'app/settings', 'app/management',
  'app/it-hygiene', 'app/office365', 'app/docker', 'app/github', 'app/aws',
].join(',')).split(',');

const browser = await chromium.launch();
const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
const page = await ctx.newPage();
await page.goto(`${base}/app/login`, { waitUntil: 'networkidle', timeout: 120000 });
const r = await ctx.request.post(`${base}/auth/login`, { headers: { 'osd-xsrf': 'true' }, data: { username: 'admin', password: process.env.LAB_INDEXER_PASSWORD } });
console.log('login status', r.status());
await page.waitForLoadState('networkidle', { timeout: 120000 });
console.log('logged in, at', page.url());
for (const p of pages) {
  try {
    await page.goto(`${base}/${p}`, { waitUntil: 'networkidle', timeout: 90000 });
    await page.waitForTimeout(5000);
    console.log('visited', p, '->', new URL(page.url()).pathname);
  } catch (e) {
    console.log('failed', p, String(e).split('\n')[0]);
  }
}
await page.screenshot({ path: '/lab-out/last-page.png' });
await browser.close();
