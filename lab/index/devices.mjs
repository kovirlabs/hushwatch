// Uses the page about devices as a person would, and as an attacker would like
// him to. Run by devices.sh, which also starts the index and the engine.
import { createRequire } from 'module';
import fs from 'fs';
import http from 'http';

const mac = (n, made = false) => `${made ? '02' : '00'}:00:5e:00:53:${n.toString(16).padStart(2, '0')}`;
const EVIL = [
  '<script>window.hit=1</script>', '<img src=x onerror="window.hit=1">', '"><svg onload=window.hit=1>', "'-window.hit=1-'",
  'javascript:window.hit=1', '</bdi></a></li></ul><iframe src="https://evil.example/">', '\u202Eretnirp\u0000\u200B', '{{constructor.constructor("window.hit=1")()}}',
  'confirmed as Evan\'s laptop', '\u3164', `Z${'\u0301'.repeat(25)}`, 'x'.repeat(5000), '__proto__',
];
const LAMP = mac(1);
const ROUTER = mac(2);

if (process.argv[2] === 'generate') {
  const dir = process.argv[3];
  const now = Date.now() / 1000;
  let n = 0;
  const ts = () => { n += 1; return now - 600 + n / 10; };
  const lines = { dhcp: [], conn: [], ssl: [] };
  const dhcp = (m, ip, name) => lines.dhcp.push({ ts: ts(), uids: ['C'], mac: m, host_name: name, assigned_addr: ip, requested_addr: ip, server_addr: '10.20.0.1', lease_time: 86400, msg_types: ['REQUEST', 'ACK'] });
  const conn = (a, ip, b, to, port) => lines.conn.push({ ts: ts(), uid: 'C', 'id.orig_h': ip, 'id.orig_p': 50000, 'id.resp_h': to, 'id.resp_p': port, proto: 'tcp', duration: 0, conn_state: 'SF', history: 'ShADadFf', orig_pkts: 5, resp_pkts: 5, vlan: 20, orig_l2_addr: a, resp_l2_addr: b });
  const tls = (ip, name) => lines.ssl.push({ ts: ts(), uid: 'C', 'id.orig_h': ip, 'id.orig_p': 50000, 'id.resp_h': '203.0.113.80', 'id.resp_p': 443, server_name: name });
  dhcp(LAMP, '10.20.0.5', 'lamp');
  dhcp(ROUTER, '10.20.0.1', 'gateway');
  EVIL.forEach((e, i) => dhcp(mac(16 + i), `10.20.0.${16 + i}`, e));
  for (let i = 0; i < 60; i += 1) dhcp(mac(100 + i), `10.20.0.${100 + i}`, `sensor-${i}`);
  dhcp(mac(1, true), '10.20.0.61', 'Tablet');
  dhcp(mac(2, true), '10.20.0.62', 'tablet');
  dhcp(mac(3), '10.20.0.70', 'first');
  dhcp(mac(4), '10.20.0.70', 'second');
  for (let i = 0; i < 3; i += 1) dhcp(mac(200 + i, true), `10.50.0.${i + 5}`, 'guest-private');
  for (let i = 0; i < 9; i += 1) conn(ROUTER, `10.30.0.${i + 1}`, LAMP, '10.20.0.5', 80);
  conn(LAMP, '10.20.0.5', ROUTER, '203.0.113.80', 443);
  fs.writeFileSync(`${dir}/dhcp.log`, lines.dhcp.map((l) => `${JSON.stringify(l)}\n`).join(''));
  fs.writeFileSync(`${dir}/conn.log`, lines.conn.map((l) => `${JSON.stringify(l)}\n`).join(''));
  ['updates.example', '<img src=x onerror=window.hit=1>.example', '\u202Emoc.live', ...Array.from({ length: 70 }, (_, i) => `n${i}.example`)].forEach((x) => tls('10.20.0.5', x));
  // Read later: the addresses have to be known first.
  fs.writeFileSync(`${dir}/ssl.later`, lines.ssl.map((l) => `${JSON.stringify(l)}\n`).join(''));
  process.exit(0);
}

const { chromium, firefox, webkit } = createRequire(`${process.env.PLAYWRIGHT}/`)('playwright');
const engineOf = { chromium, firefox, webkit }[process.env.UI_BROWSER || 'chromium'];
const base = process.env.UI_URL;
const pass = (who) => `${process.env.UI_PASSWORD}-${who}`;
const work = process.env.STATE.replace(/\/state$/, '');
let failed = 0;
const check = (ok, what, more = '') => { console.log(`${ok ? 'pass' : 'FAIL'}  ${what}${ok ? '' : `  ${more}`}`); if (!ok) failed += 1; };
const wait = (ms) => new Promise((f) => { setTimeout(f, ms); });
const api = async (who, path, more = {}) => {
  const r = await fetch(`${base}/_hushwatch/devices${path}`, { ...more, headers: { authorization: `Basic ${Buffer.from(`${who}:${pass(who)}`).toString('base64')}`, ...more.headers } });
  return [r.status, await r.json().catch(() => null)];
};
const until = async (what, f, secs = 90) => {
  for (let i = 0; i < secs * 4; i += 1) { const x = await f(); if (x) return x; await wait(250); }
  check(false, `waiting for ${what}`);
  return null;
};
const change = (m, what, body = {}) => api('owner', `/${m}/${what}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-hushwatch': 'change' }, body: JSON.stringify(body) });
const settled = async (id) => until('the engine', async () => { const [, o] = await api('owner', `/order/${id}`); return o.state !== 'waiting' && o; });

await until('the engine', async () => { const [, v] = await api('reader', ''); return !v.about.engine_away && v.list; });
await wait(2000);
fs.copyFileSync(`${work}/ssl.later`, `${work}/ssl.log`);
await wait(2500);
// Any change makes it hand over all it knows at once.
await settled((await change(mac(100), 'confirm'))[1].order);
await until('devices', async () => (await api('reader', ''))[1].list.devices.length > 70);

const browser = await engineOf.launch();
const hosts = new Set(); const words = [];
const open = async (who, more = {}) => {
  const ctx = await browser.newContext({ httpCredentials: { username: who, password: pass(who) }, viewport: { width: 1200, height: 900 }, ...more });
  const p = await ctx.newPage();
  p.on('request', (r) => hosts.add(new URL(r.url()).origin));
  p.on('console', (m) => { if (!shooting) words.push(m.text()); });
  p.on('pageerror', (e) => words.push(`error: ${e}`));
  p.on('dialog', (d) => { words.push('dialog'); d.dismiss(); });
  return p;
};
// Playwright adds a style of its own for it, which the policy refuses in WebKit.
let shooting = false;
const shot = async (p, name) => {
  if (!process.env.OUT) return;
  shooting = true;
  await p.screenshot({ path: `${process.env.OUT}/${name}.png`, fullPage: true });
  await wait(200);
  shooting = false;
};
const ready = (p, text) => p.waitForFunction((t) => document.getElementById('view').textContent.includes(t), text, { timeout: 15000 });
// The page of one device, not the one before it.
const device = (p, m) => p.waitForFunction((x) => document.querySelector('#view dd')?.textContent.startsWith(x), m, { timeout: 15000 });
const clean = async (p) => await p.evaluate(() => window.hit) === undefined
  && await p.locator('main script, main iframe, main img, main svg, main [onerror], main [onload], main [style]').count() === 0;

const page = await open('reader');
const first = await page.goto(`${base}/_ui/devices`);
const csp = first.headers()['content-security-policy'] || '';
check(/default-src 'none'/.test(csp) && !/unsafe/.test(csp), 'the strict content policy of the search page', csp);
await ready(page, 'Not confirmed yet');
const text = () => page.textContent('main');
const heads = await page.locator('#view h2').allTextContents();
check(/^Not confirmed yet/.test(heads[0]) && /they made up \(2\)/.test(heads[1]) && /^Confirmed \(1\)/.test(heads[2]), 'what is not confirmed comes first, made-up addresses are a group', heads.join('|'));
check((await text()).includes('3 guests today') && !/guest-private|10\.50\./.test(await text()), 'guests are a number only');
check(/sensor-zeek: heard \d/.test(await text()) && (await text()).includes('trap: never heard'), 'it says when each source was heard');
check((await text()).includes('directly within one network are not seen'), 'and what the sensor cannot see');
check((await text()).includes('Tablet') && /both call themselves .*nothing is put together/s.test(await text()) === false && (await text()).includes('both call themselves tablet'), 'two of one name are only a suggestion');
const rows = page.locator('#view ul.rows').first().locator('li');
check(await rows.count() === 50, 'fifty at first', await rows.count());
await page.locator('#view button', { hasText: 'Show more' }).first().click();
check(await rows.count() > 70, 'and the rest on request', await rows.count());
check(await page.evaluate(() => document.activeElement.tagName) === 'A', 'where the keyboard goes on');
check((await text()).includes('<script>window.hit=1</script>') && await clean(page), 'hostile names are shown as text');
check(!/[\u202E\u200B\u0000\u3164]/.test(await text()), 'nothing invisible or turning is on the page');
check((await text()).includes('[U+3164]') && (await text()).includes('[U+0301]'), 'it is spelled out');
const claim = page.locator('#view li a', { hasText: "confirmed as Evan's laptop" });
check((await claim.textContent()).startsWith('calls itself ') && await claim.locator('strong').count() === 0, 'a name a device gives itself is marked as that');
const wide = await page.evaluate(() => Math.max(...[...document.querySelectorAll('#view li')].map((e) => e.offsetHeight)));
check(wide < 160, 'no name takes up the screen', wide);
await shot(page, 'devices');
await page.fill('#text', '53:01');
check((await page.locator('#view ul.rows li').count()) === 2, 'the list can be searched');
await page.fill('#text', '');

// By keyboard.
await page.locator(`#view a[href="#${LAMP}"]`).first().focus();
await page.keyboard.press('Enter');
await ready(page, 'Talks to');
check(await page.evaluate(() => document.activeElement.id) === 'title', 'a device opens by keyboard, and reading goes on at its name');
const lamp = await text();
check(lamp.includes('updates.example') && !lamp.includes('onerror') && await clean(page), 'a destination that is no host name is not kept');
check(lamp.includes('tcp 80') && lamp.includes('Hardware address'), 'services and facts are there');
check(await page.locator('#view tbody').last().locator('tr').count() === 50, 'long lists are cut, with a button');
// Changing something as reader.
await page.click('#to-form');
check(await page.evaluate(() => document.activeElement.id) === 'name', 'a button leads to the form below');
await page.fill('#name', 'Hall <b>lamp</b>');
await page.press('#name', 'Enter');
await page.waitForSelector('#error:not([hidden])');
check(await page.evaluate(() => document.activeElement.id) === 'password', 'a reader is asked for the password of the owner');
await page.fill('#password', 'wrong-password'); await page.press('#password', 'Enter');
await page.waitForFunction(() => /not right/.test(document.getElementById('error').textContent));
check((await api('reader', `/${LAMP}`))[1].label === null, 'a wrong one changes nothing');
await page.fill('#password', pass('owner')); await page.press('#password', 'Enter');
await page.waitForFunction(() => document.getElementById('said').textContent === 'Saved.', null, { timeout: 15000 });
await ready(page, 'named and confirmed');
check((await page.textContent('#title')) === 'Hall <b>lamp</b>' && (await text()).includes(': owner named and confirmed'), 'with the right one it is named, and who did it is shown');
const me = await page.evaluate(() => fetch('/_hushwatch/devices').then((r) => r.json()).then((v) => [v.about.user, v.about.may_change]));
check(me[0] === 'reader' && me[1] === false, 'the browser is still signed in as reader', me.join());
check(await page.evaluate(() => localStorage.length + sessionStorage.length + document.cookie.length) === 0, 'and keeps nothing');
await page.fill('#name', 'half typed');
await page.click('#single');
await ready(page, 'marked as having a single purpose');
check((await api('reader', `/${LAMP}`))[1].single === true && (await text()).includes(': owner marked as having a single purpose:'), 'a single purpose is noted, with who said so');
check(await page.inputValue('#name') === 'half typed' && /more than one/.test(await page.textContent('#single')), 'a name half typed stays, and the button turns round');
await page.click('#single');
await ready(page, 'marked as having no single purpose');
check((await api('reader', `/${LAMP}`))[1].single === false, 'and it can be taken back');
check((await page.locator('#kind option').count()) === 13 && await page.inputValue('#kind') === '', 'there are twelve kinds and none to choose from');
await page.selectOption('#kind', 'plug');
await page.click('#kinds button');
await ready(page, 'said what kind of device it is');
check((await api('reader', `/${LAMP}`))[1].kind === 'plug' && (await text()).includes(': owner said what kind of device it is:') && (await text()).includes('Plug or bulb'), 'a kind is noted, with who said so');
check(await page.inputValue('#name') === 'half typed' && (await page.textContent('#kinds')).includes('Only a note'), 'the name half typed stays, and it says that nothing uses the kind');
await page.selectOption('#kind', '');
await page.click('#kinds button');
await page.waitForFunction(() => /of no kind/.test(document.getElementById('view').textContent), null, { timeout: 15000 });
check((await api('reader', `/${LAMP}`))[1].kind === null, 'and it can be taken back');
await page.fill('#name', 'Hall <b>lamp</b>');
await shot(page, 'device');
await page.click('#ask');
check(await page.evaluate(() => document.activeElement.id) === 'keep', 'deleting asks first, and "Keep it" is what Enter does');
await page.click('#delete');
await page.waitForFunction(() => /was deleted/.test(document.getElementById('said').textContent), null, { timeout: 15000 });
await ready(page, 'deleted a device');
check(!(await text()).includes(LAMP) && (await api('reader', `/${LAMP}`))[0] === 404, 'a deleted device is gone from the page');
const files = fs.readdirSync(`${process.env.STATE}/devices`).filter((f) => f.endsWith('.json'));
const all = files.map((f) => f + fs.readFileSync(`${process.env.STATE}/devices/${f}`, 'utf8')).join('');
check(files.length > 70 && !all.includes(LAMP) && !all.includes(LAMP.replaceAll(':', '')) && !all.includes('Hall'), 'and from the files of the engine');
await page.goto(`${base}/_ui/devices#${ROUTER}`); await device(page, ROUTER);
check((await text()).includes('passes on traffic of others') && (await text()).includes('behind it was 10.30.0.'), 'a router is shown as one');
await page.goto(`${base}/_ui/devices#${mac(3)}`); await device(page, mac(3));
check((await text()).includes('disputed another device uses it too') || (await text()).includes('disputed  another device uses it too'), 'a disputed address is shown as that');
for (const h of ['<img src=x onerror=window.hit=1>', '..%2Freport', LAMP]) {
  await page.goto(`${base}/_ui/devices#${h}`); await page.waitForTimeout(500);
  check(await clean(page), `an address someone made up does nothing: ${h}`);
}

// The page alone, as if neither the engine nor the server had cleaned a thing.
const raw = await open('reader');
const row = (e, i) => ({ mac: mac(i), made_up: i % 2 === 1, label: i % 3 ? null : e, confirmed: null, first: 1, last: 2, calls_itself: e, gateway_calls_it: e, address: e, disputed: true, passes_on: false });
const bad = [...EVIL, '\u2066a\u2069\u061C', '\u{E0041}\u{E0042}', 'a\nb\u2028c', '\uD800', '\u05E9\u05DC\u05D5\u05DD', '\u2800\u00A0\u2003', 'a\uFE0F'];
await raw.route('**/_hushwatch/devices*', async (r) => {
  const list = { made: Date.now(), devices: bad.map(row), sources: Object.fromEntries(bad.map((e) => [e, { state: 'silent', silent_secs: 5 }])), status: { guests_today: 2 }, guests_known: true, destination_days: 30, made_up_days: 7,
    may_be: bad.map((e) => ({ devices: [mac(0), e], name: e, one_after_the_other: true })), changes: bad.map((e) => ({ at: 1, by: e, what: e, mac: null })) };
  await r.fulfill({ json: { about: { user: bad[0], may_change: true, engine_called_ms_ago: 1, engine_away: false, list_ms_ago: 1 }, alerts_kept_days: 14, list } });
});
await raw.route('**/_hushwatch/devices/00*', async (r) => r.fulfill({ json: { ...row(bad[0], 0), names: bad.map((e) => ({ text: e, by: e, first: 1, last: 2 })), addresses: bad.map((e) => ({ address: e, how: e, from: 1, to: 2, disputed: true })), passing: null,
  dhcp: { exchanges: 1, last: 1, server: bad[1], requested: bad[2] }, vlans: [{ id: bad[1] }], services: bad.map((e) => ({ proto: e, port: e, first: e, last: e })), talks: bad.flatMap((e) => [{ name: e, first: e, last: e }, { device: e, first: e, last: e }]), not_kept: 1, may_be: [], changes: [] } }));
await raw.goto(`${base}/_ui/devices`); await ready(raw, 'May be the same device');
check(await clean(raw), 'raw hostile text in every field of the list becomes no element');
const names = async () => (await raw.locator('.said').allTextContents()).join('');
check(!/[\p{Cc}\p{Cf}\u2028\u2029\u3164\u2800\u00A0\uFE0F]/u.test(await names()), 'raw names have nothing invisible left', JSON.stringify((await names()).match(/[\p{Cc}\p{Cf}\u2028\u2029\u3164\u2800\u00A0\uFE0F]/u)));
check((await raw.locator('.said').allTextContents()).every((t) => t.length < 2000), 'and are short');
check((await names()).includes('\u05E9\u05DC\u05D5\u05DD'), 'ordinary writing from right to left stays readable');
await raw.goto(`${base}/_ui/devices#${mac(0)}`); await device(raw, mac(0));
check(await clean(raw), 'and none in the details');

// Another site, open in the browser of an owner.
const site = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>x</title>'); }).listen(0, '127.0.0.1');
await wait(200);
const victim = await open('owner');
await victim.goto(`${base}/_ui/devices#${mac(16)}`); await device(victim, mac(16));
check(await victim.isHidden('fieldset'), 'an owner needs no second password');
const away = await victim.context().newPage();
await away.goto(`http://localhost:${site.address().port}/`);
const tried = await away.evaluate(async ([to, m]) => {
  const out = [];
  for (const o of [{ mode: 'no-cors' }, { mode: 'no-cors', headers: { 'content-type': 'text/plain' }, body: '{}' }, { headers: { 'x-hushwatch': 'change', 'content-type': 'application/json' }, body: '{}' }]) {
    try { const r = await fetch(`${to}/_hushwatch/devices/${m}/delete`, { method: 'POST', credentials: 'include', ...o }); out.push(r.type); } catch { out.push('refused'); }
  }
  const f = document.createElement('form');
  f.method = 'post'; f.enctype = 'text/plain'; f.action = `${to}/_hushwatch/devices/${m}/delete`;
  document.body.append(f); f.submit();
  return out;
}, [base, mac(16)]);
await wait(4000);
check((await api('reader', `/${mac(16)}`))[0] === 200, 'another site cannot delete a device', tried.join());
await away.close(); site.close();
await victim.close();

// The form belongs to the device that is shown, whatever comes late. Orders are
// caught here, so that a wrong one can be seen and does no harm.
{
  const [A, B] = [mac(17), mac(101)];
  const p = await open('owner', { viewport: { width: 700, height: 300 } });
  const go = (m) => p.evaluate((x) => { location.hash = x; }, m);
  const orders = [];
  let state = 'waiting';
  await p.route('**/_hushwatch/devices/*/{confirm,single,kind,delete}', (r) => { orders.push(r.request().url().split('/').slice(-2).join(' ')); return r.fulfill({ status: 202, json: { order: 'x' } }); });
  await p.route('**/_hushwatch/devices/order/x', (r) => r.fulfill({ json: { state, text: '' } }));
  // Only the first answer about a device is held back, as a slow network would.
  const hold = async (m) => {
    let release; let first = true;
    const gate = new Promise((f) => { release = f; });
    const url = `**/_hushwatch/devices/${m}`;
    await p.route(url, async (r) => { if (first) { first = false; await gate; } await r.continue().catch(() => {}); });
    return async () => { release(); await wait(700); await p.unroute(url); };
  };
  const inForm = () => p.textContent('#change');
  const soon = async (f, ms = 5000) => { for (let i = 0; i < ms / 100; i += 1) { if (await f().catch(() => false)) return true; await wait(100); } return false; };
  const click = (id) => p.click(id, { timeout: 3000 }).then(() => true, () => false);

  await p.goto(`${base}/_ui/devices#${A}`); await device(p, A);
  await click('#ask');
  const asks = await inForm();
  check(asks.includes(A) && asks.includes('calls itself <img src=x onerror="window.hit=1">') && await clean(p), 'the question before deleting names the device and its address, as text');
  await p.evaluate(() => scrollTo(0, 9999));
  let release = await hold(B);
  await go(B); await wait(300);
  check(await inForm() === '', 'the form goes at once when another device is asked for', await inForm());
  let calls = 0; const counted = () => { calls += 1; };
  p.on('request', counted); await wait(11000); p.off('request', counted);
  check(calls === 0, 'the timer waits while something is asked for', calls);
  await release();
  await device(p, B);
  check(await p.evaluate(() => document.activeElement.id === 'title' && scrollY === 0), 'the timer does not take the place of what was asked for: reading begins at the top');
  await click('#ask');
  check((await inForm()).includes(B) && !(await inForm()).includes(A), 'after a slow answer the form is that of the device shown', await inForm());
  state = 'failed';
  await click('#delete'); await wait(1200);
  check(orders.join() === `${B} delete`, 'and so is the order', orders.join());

  // The address has changed, and the page has not heard of it yet.
  orders.length = 0;
  await go(A); await device(p, A); await soon(async () => (await p.locator('#ask').count()) === 1);
  await click('#ask');
  await p.evaluate((x) => { const b = document.getElementById('delete'); location.hash = x; b.click(); }, B);
  await wait(500);
  check(orders.length === 0, 'an order for a device that is no longer shown is refused', orders.join());

  // There and back before the answer came.
  await go(A); await device(p, A); await soon(async () => (await p.locator('#name').count()) === 1);
  release = await hold(B);
  await go(B); await wait(200); await go(A); await wait(500); await release();
  check(await soon(async () => (await p.locator('#name').count()) === 1 && (await inForm()).includes(A)), 'going back before the answer came brings the form back');

  // Going on while an order runs.
  for (const [what, id] of [['confirm', '#naming button[type=submit]'], ['single', '#single'], ['kind', '#kinds button'], ['delete', '#delete']]) {
    orders.length = 0; state = 'waiting';
    await go(''); await wait(700); await go(A); await device(p, A); await soon(async () => (await p.locator('#name').count()) === 1);
    if (what === 'delete') await click('#ask');
    await click(id); await wait(700);
    await go(B); await device(p, B); await soon(async () => (await p.locator('#name').count()) === 1);
    await p.fill('#name', 'typed for B'); state = 'done'; await wait(2500);
    const said = await p.textContent('#said');
    check(await p.evaluate(() => location.hash) === `#${B}` && orders.join() === `${A} ${what}`, `${what}: the end of an order leaves the person where he went`, `${await p.evaluate(() => location.hash)} ${orders.join()}`);
    check(said.includes(A), `${what}: and says which device it was about`, said);
    check(await p.inputValue('#name', { timeout: 1000 }).catch(() => '') === 'typed for B', `${what}: and leaves alone what was typed there`);
  }

  // New data comes while he types or is being asked.
  await go(''); await wait(700); await go(B); await device(p, B); await soon(async () => (await p.locator('#name').count()) === 1);
  await p.fill('#name', 'half a na'); await click('#ask');
  await p.evaluate(() => document.activeElement.blur());
  const before = await p.textContent('#view');
  await settled((await change(B, 'confirm', { name: 'by another' }))[1].order);
  check(await soon(async () => (await p.textContent('#view')) !== before, 20000), 'news about the device is shown');
  check(await p.inputValue('#name') === 'half a na' && await p.isVisible('#delete') && (await inForm()).includes(B), 'and a name half typed and an open question stay');
  await click('#keep'); await p.fill('#name', ''); await p.evaluate(() => document.activeElement.blur());
  await go(''); await wait(700); await go(B); await device(p, B);
  await soon(async () => (await p.locator('#name').count()) === 1);
  await settled((await change(B, 'confirm', { name: 'another again' }))[1].order);
  check(await soon(async () => (await p.inputValue('#name')) === 'another again', 20000), 'a form nobody touched shows the new name');
  await p.close();
}

// A slow server, and one that does not answer at all.
{
  const p = await open('reader');
  let delay = 0; let hang = false; let live = 0; let most = 0;
  await p.route('**/_hushwatch/devices*', async (r) => {
    live += 1; most = Math.max(most, live);
    // Of a load that was given up nobody waits for the answer.
    const gone = p.waitForEvent('requestfailed', { predicate: (q) => q === r.request(), timeout: 0 }).catch(() => {});
    if (hang) { await gone; live -= 1; return; }
    // The answer is as it was when it was asked for, and is long on its way.
    const got = await r.fetch(); const json = await got.json();
    json.about.list_ms_ago = 1000;
    await Promise.race([wait(delay), gone]);
    live -= 1;
    await r.fulfill({ response: got, json }).catch(() => {});
  });
  // How old the record is, as the page says it. By the server it is always 1 second.
  const state = () => p.textContent('#state');
  const aged = async () => Number((await state()).match(/, (\d+) s ago/)?.[1] ?? NaN);
  const error = () => p.textContent('#error');
  await p.goto(`${base}/_ui/devices`); await ready(p, 'Not confirmed yet');
  delay = 12000; most = 0;
  await wait(12500);
  const ages = [];
  for (let i = 0; i < 40; i += 1) { ages.push(await aged()); await wait(1000); }
  // No answer that is there by now was asked for less than 12 seconds ago.
  check(ages.every((a) => a >= 11 && a < 45), 'with 12 seconds for each answer the page does not say that its data is newer than it is', ages.join(' '));
  check(most === 1, 'and asks one question at a time', most);
  // Something changes, and the slow answer about it is shown.
  await settled((await change(mac(18), 'confirm', { name: 'seen in spite of it' }))[1].order);
  await p.waitForFunction(() => document.getElementById('view').textContent.includes('seen in spite of it'), null, { timeout: 45000 }).then(() => check(true, 'and slow answers are shown'), () => check(false, 'and slow answers are shown'));
  check(!(await p.isVisible('#error')), 'without an error', await error());
  // What the person asks for does not wait for the timer's question.
  await wait(3000); delay = 0;
  await p.evaluate((x) => { location.hash = x; }, mac(17));
  check(await p.waitForFunction((x) => document.querySelector('#view dd')?.textContent.startsWith(x), mac(17), { timeout: 5000 }).then(() => true, () => false), 'what the person asks for comes at once');
  check(!(await p.isVisible('#error')), 'and the question that was given up for it is no error', await error());
  await p.evaluate(() => { location.hash = ''; }); await ready(p, 'Not confirmed yet');
  hang = true;
  const since = Date.now();
  await p.waitForSelector('#error:not([hidden])', { timeout: 60000 }).catch(() => {});
  const took = Date.now() - since;
  check(took < 30000 && /The devices could not be loaded: the server has not answered for 15 seconds/.test(await error()), 'a server that does not answer is an error soon', `${took} ms: ${await error()}`);
  const first = await aged(); await wait(12000);
  check(first >= 15 && await aged() >= first + 9, 'and the data goes on getting older', `${first} ${await aged()}`);
  check((await p.textContent('#view')).includes('Not confirmed yet'), 'but stays');
  hang = false;
  check(await p.waitForSelector('#error', { state: 'hidden', timeout: 30000 }).then(() => true, () => false), 'and all is well when it answers again', await error());
  // An order has no answer either.
  await p.goto(`${base}/_ui/devices#${mac(17)}`); await device(p, mac(17));
  await p.route('**/_hushwatch/devices/*/single', () => {});
  // The first click asks for the password.
  await p.click('#single'); await p.fill('#password', pass('owner')); await p.click('#single');
  const told = await p.waitForFunction(() => /has not answered for 15 seconds. Look again later whether it was changed/.test(document.getElementById('error').textContent), null, { timeout: 25000 }).then(() => true, () => false);
  check(told && await p.isEnabled('#single'), 'an order without an answer ends, and does not say that nothing was changed', await error());
  await p.close();
}

// On a phone, and in the dark.
const phone = await open('reader', { viewport: { width: 360, height: 740 }, colorScheme: 'dark', hasTouch: true });
await phone.goto(`${base}/_ui/devices`); await ready(phone, 'Not confirmed yet');
const over = () => phone.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
check(await over() <= 0, 'the list fits on a phone', await over());
await shot(phone, 'devices-phone-dark');
await phone.goto(`${base}/_ui/devices#${ROUTER}`); await device(phone, ROUTER);
check(await over() <= 0, 'so does a device', await over());
await shot(phone, 'device-phone-dark');
await phone.goto(`${base}/_ui/`);
check(await phone.locator('nav a[href="/_ui/devices"]').count() === 1, 'the search page leads here');

// The engine stops.
await page.goto(`${base}/_ui/devices`); await ready(page, 'Not confirmed yet');
fs.writeFileSync(`${work}/kill`, '');
await page.waitForFunction(() => /The engine is not running/.test(document.getElementById('state').textContent), null, { timeout: 60000 });
check(/last heard \d+ s ago/.test(await page.textContent('#state')) && (await text()).includes('sensor-1'), 'without the engine the page says how old it is, and still shows it');
await page.goto(`${base}/_ui/devices#${mac(17)}`); await device(page, mac(17));
await page.fill('#password', pass('owner')); await page.fill('#name', 'x'); await page.press('#name', 'Enter');
await page.waitForFunction(() => /nothing was changed/.test(document.getElementById('error').textContent), null, { timeout: 15000 });
check(true, 'and takes no change');
await shot(page, 'device-engine-stopped');

check([...hosts].every((h) => h === new URL(base).origin), 'nothing was loaded from elsewhere', [...hosts].join(' '));
const own = words.filter((t) => !/status of (4\d\d|503)/.test(t));
check(own.length === 0, 'no errors or policy violations in the console', own.join(' | '));
await browser.close();
process.exit(failed ? 1 : 0);
