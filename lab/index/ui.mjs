// Uses the search page as a person would, against a throwaway index filled
// with generated alerts, some of them hostile. Run by ui.sh.
import { createRequire } from 'module';
import fs from 'fs';

const { chromium } = createRequire('/work/')('playwright');
const base = process.env.UI_URL;
const pass = process.env.UI_PASSWORD;
const auth = (who) => ({ authorization: `Basic ${Buffer.from(`${who}:${pass}`).toString('base64')}`, 'content-type': 'application/json' });
let failed = 0;
const check = (ok, what, more = '') => { console.log(`${ok ? 'pass' : 'FAIL'}  ${what}${ok ? '' : `  ${more}`}`); if (!ok) failed += 1; };

const EVIL = [
  '<script>window.hit=1</script>', '<img src=x onerror="window.hit=1">', '"><svg onload=window.hit=1>',
  "javascript:window.hit=1", '</td></tr></table><iframe src="https://evil.example/"></iframe>', '\u202Eevil\u0000<b>x</b>', '{{constructor.constructor("window.hit=1")()}}',
];
// Not the same as the agent's name, which a template would replace.
const inLog = (e) => e.replace('hit=1', 'hit=true').replace('evil', 'bad');
const now = Date.now();
const day = new Date(now).toISOString().slice(0, 10).replaceAll('-', '.');
const docs = [];
for (let i = 0; i < 120; i += 1) {
  const e = i < EVIL.length ? EVIL[i] : null;
  docs.push({
    '@timestamp': new Date(now - i * 20000).toISOString(), agent: { name: e || `host-${i % 3}` }, data: { srcip: `192.0.2.${i % 9}` },
    rule: { level: 1 + (i % 12), description: e || `rule ${i % 5}`, groups: ['generated', e || 'plain'] }, location: 'generated', full_log: e ? inLog(e) : `line ${i}`,
    ...(e ? { [`odd ${e.replaceAll('.', '')}`.slice(0, 40)]: e } : {}),
  });
}
const word = { type: 'keyword' };
const t = await fetch(`${base}/_template/wazuh`, {
  method: 'PUT', headers: auth('admin'),
  body: JSON.stringify({ index_patterns: ['wazuh-alerts-4.x-*'], mappings: {
    dynamic_templates: [{ words: { match_mapping_type: 'string', mapping: word } }],
    properties: { '@timestamp': { type: 'date' }, rule: { properties: { level: { type: 'long' } } }, full_log: { type: 'text' } },
  } }),
});
check(t.ok, 'template stored', await t.text());
const bulk = docs.map((d) => `${JSON.stringify({ index: { _index: `wazuh-alerts-4.x-${day}` } })}\n${JSON.stringify(d)}\n`).join('');
const w = await fetch(`${base}/_bulk?refresh=true`, { method: 'POST', headers: auth('admin'), body: bulk });
const wrote = await w.json();
check(w.ok && !wrote.errors, 'generated alerts stored', JSON.stringify(wrote).slice(0, 300));

const browser = await chromium.launch();
const ctx = await browser.newContext({ httpCredentials: { username: 'reader', password: pass }, viewport: { width: 1400, height: 900 } });
const page = await ctx.newPage();
const hosts = new Set(); const said = [];
page.on('request', (r) => hosts.add(new URL(r.url()).origin));
page.on('console', (m) => said.push(m.text()));
page.on('pageerror', (e) => said.push(`error: ${e}`));
page.on('dialog', (d) => { said.push('dialog'); d.dismiss(); });
const done = () => page.waitForFunction(() => /event/.test(document.getElementById('status').textContent) || !document.getElementById('error').hidden);
const status = async () => { await page.waitForTimeout(400); await done(); const e = await page.textContent('#error'); return (await page.textContent('#status')) || `error: ${e}`; };

const first = await page.goto(`${base}/_ui/`);
const csp = first.headers()['content-security-policy'] || '';
check(/default-src 'none'/.test(csp) && !/unsafe/.test(csp), 'strict content security policy', csp);
const begin = await status();
check(begin.startsWith('120 events'), 'the last day is shown at first', begin);
check(await page.locator('#events tbody tr.event').count() === 50, 'fifty events on a page');
await page.click('#more'); await page.waitForTimeout(500);
check(await page.locator('#events tbody tr.event').count() === 100, '"Load more" adds the next fifty');
check(await page.locator('#chart rect.hit').count() > 1, 'the histogram has bars');
check(await page.locator('#facets section').count() === 7, 'values are counted by field');
await page.locator('#events tbody tr.event').first().click();
check((await page.textContent('tr.detail')).includes('<script>window.hit=1</script>'), 'an opened event shows hostile text as text');
for (let i = 1; i < EVIL.length; i += 1) await page.locator('#events tbody tr.event').nth(i).click();
if (process.env.OUT) await page.screenshot({ path: `${process.env.OUT}/ui.png`, fullPage: true });
check(await page.evaluate(() => window.hit) === undefined, 'no hostile text ran');
check(await page.locator('main script, main iframe, main img, main b, main svg svg').count() === 0, 'no hostile text became an element');
await page.locator('tr.detail').first().locator('button[aria-label="Only rule.level"]').click();
check((await status()).startsWith('10 events'), 'a value can be filtered on', await page.textContent('#status'));
await page.locator('#filters button').click();
check((await status()).startsWith('120 events'), 'and the filter removed', await page.textContent('#status'));
await page.fill('#query', 'rule.level:>=11 AND NOT data.srcip:192.0.2.1'); await page.press('#query', 'Enter');
const want = docs.filter((d) => d.rule.level >= 11 && d.data.srcip !== '192.0.2.1').length;
check((await status()).startsWith(`${want} events`), 'a typed query finds what it should', `${want}: ${await page.textContent('#status')}`);
await page.goBack();
check((await status()).startsWith('120 events'), 'the back button goes back', await page.textContent('#status'));
// Grouping. The plain lines are one template, and each hostile one its own.
const rows = page.locator('#events tbody tr.group');
await page.selectOption('#view', 'templates');
const groups = await status();
check(groups.startsWith('120 events') && await rows.count() === EVIL.length + 1, 'alerts are grouped by message', `${await rows.count()}: ${groups}`);
const top = await rows.first().locator('td').allTextContents();
const at = (d) => { const p = (n) => String(n).padStart(2, '0'); const t = new Date(d['@timestamp']); return `${p(t.getHours())}:${p(t.getMinutes())}:${p(t.getSeconds())}`; };
check(top[0] === '113' && top[3] === 'generated' && top[4] === 'line <n>', 'the biggest group is first', JSON.stringify(top));
check(top[1].endsWith(at(docs[119])) && top[2].endsWith(at(docs[EVIL.length])), 'with the times it was first and last seen', JSON.stringify(top));
check((await page.textContent('#events tbody')).includes('<<script>window.hit='), 'a hostile message is shown as text');
check(await page.evaluate(() => window.hit) === undefined && await page.locator('main script, main iframe, main img, main b, main svg svg').count() === 0, 'and none became an element or ran');
if (process.env.OUT) await page.screenshot({ path: `${process.env.OUT}/groups.png`, fullPage: true });
await rows.first().click();
check((await status()).startsWith('113 events') && await page.inputValue('#view') === 'events', 'a group leads to its alerts', await page.textContent('#status'));
check((await page.textContent('#filters')).includes('@hushwatch:template: '), 'by a filter that can be removed');
await page.goBack();
check((await status()).startsWith('120 events') && await rows.count() === EVIL.length + 1, 'and back');
await page.goBack();
check((await status()).startsWith('120 events') && await rows.count() === 0, 'and back to single events');
await page.selectOption('#index', 'hushwatch-detections-*'); await status();
check(await page.isHidden('#view'), 'only Wazuh alerts can be grouped');
await page.selectOption('#index', 'wazuh-alerts-*'); await status();
await page.fill('#query', 'rule.level:['); await page.press('#query', 'Enter'); await page.waitForTimeout(600);
check(await page.isVisible('#error'), 'a query with a mistake shows an error', await page.textContent('#status'));
await page.fill('#query', ''); await page.press('#query', 'Enter'); await status();
await page.selectOption('#range', '15m');
const recent = docs.filter((d) => now - +new Date(d['@timestamp']) < 14 * 60e3).length;
check(parseInt(await status(), 10) >= recent - 12 && parseInt(await status(), 10) < 120, 'the time range narrows', await page.textContent('#status'));
await page.goto(`${base}/_ui/#${encodeURIComponent(JSON.stringify({ index: '<img src=x onerror=window.hit=1>', q: '<script>window.hit=1</script>', filters: [{ field: '<b>', value: '<img src=x onerror=window.hit=1>' }], facets: ['<i>x</i>'] }))}`);
await page.waitForTimeout(1000);
check(await page.evaluate(() => window.hit) === undefined && await page.locator('main i, main img, #filters img').count() === 0, 'nor did a hostile address');
check([...hosts].every((h) => h === new URL(base).origin), 'nothing was loaded from elsewhere', [...hosts].join(' '));
const own = said.filter((t) => !/status of 4\d\d/.test(t));
check(own.length === 0, 'no errors or policy violations in the console', own.join(' | '));
await browser.close();
if (process.env.OUT) fs.writeFileSync(`${process.env.OUT}/done`, String(failed));
process.exit(failed ? 1 : 0);
