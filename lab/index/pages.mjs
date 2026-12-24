// Opens every page of a stock Wazuh dashboard in headless Chromium and writes
// down what each showed and which calls failed.
//
// docker run --rm --shm-size 1g --network host --env-file FILE_WITH_DASH_PASSWORD \
//   -e DASH_URL=https://127.0.0.1:5681 -v "$PWD/lab/index:/lab:ro" -v hushwatch-ui-check-npm:/work \
//   mcr.microsoft.com/playwright:v1.66.0-noble node /lab/pages.mjs
// (ui.sh fills the volume with Playwright.) PAGES=a|b opens only those; OUT
// is a folder for screenshots.
import { createRequire } from 'module';

const { chromium } = createRequire('/work/')('playwright');
const base = process.env.DASH_URL;
const pages = (process.env.PAGES || [
  'app/wz-home', 'app/threat-hunting', 'app/threat-hunting#/overview/?tab=general&tabView=events', 'app/discover', 'app/dashboards',
  'app/visualize', 'app/endpoints-summary', 'app/vulnerability-detection', 'app/file-integrity-monitoring', 'app/configuration-assessment',
  'app/mitre-attack', 'app/malware-detection', 'app/pci-dss', 'app/gdpr', 'app/hipaa', 'app/nist-800-53', 'app/tsc', 'app/rules', 'app/decoders',
  'app/server-apis', 'app/settings', 'app/management', 'app/it-hygiene', 'app/office365', 'app/docker', 'app/github', 'app/amazon-web-services',
  'app/google-cloud', 'app/statistics', 'app/logs', 'app/management/opensearch-dashboards/indexPatterns',
  'app/management/opensearch-dashboards/objects', 'app/management/opensearch-dashboards/settings', 'app/security-dashboards-plugin',
  'app/dev_tools', 'app/opensearch_index_management_dashboards',
].join('|')).split('|');

const browser = await chromium.launch();
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1500, height: 1000 } });
const page = await ctx.newPage();
let failed = [];
page.on('response', (r) => { if (r.status() >= 400) failed.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });
await page.goto(`${base}/app/login`, { waitUntil: 'networkidle', timeout: 180000 });
const r = await ctx.request.post(`${base}/auth/login`, { headers: { 'osd-xsrf': 'true' }, data: { username: 'admin', password: process.env.DASH_PASSWORD } });
console.log('login', r.status());
for (const [i, p] of pages.entries()) {
  failed = [];
  await page.goto('about:blank');
  await page.goto(`${base}/${p}`, { waitUntil: 'networkidle', timeout: 60000 }).catch(() => {});
  // Done when the text has stopped changing.
  let text = '';
  for (let k = 0, same = 0; k < 25 && same < 4; k += 1) {
    await page.waitForTimeout(1500);
    const t = await page.evaluate(() => document.body.innerText).catch(() => '');
    same = t.length === text.length && t.length > 60 ? same + 1 : 0;
    text = t;
  }
  if (process.env.OUT) await page.screenshot({ path: `${process.env.OUT}/${String(i).padStart(2, '0')}.png` });
  const state = text.includes('Application Not Found') ? 'not found' : text.length > 60 ? 'shown' : 'EMPTY';
  console.log(`${state}  ${p}  ${[...new Set(failed)].join(', ')}`);
}
await browser.close();
