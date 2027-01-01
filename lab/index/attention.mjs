// Uses the page "What needs attention" as a person would, in every state it can be in,
// and with texts of an attacker. Run by attention.sh, which starts the programs.
import { createRequire } from 'module';
import fs from 'fs';
import http from 'http';

const { chromium, firefox, webkit } = createRequire(`${process.env.PLAYWRIGHT}/`)('playwright');
const engineOf = { chromium, firefox, webkit }[process.env.UI_BROWSER || 'chromium'];
const base = process.env.UI_URL;
const work = process.env.WORK;
const pass = (who) => `${process.env.UI_PASSWORD}-${who}`;
const mac = (n) => `00:00:5e:00:53:${n.toString(16).padStart(2, '0')}`;
const LAMP = mac(1);
const PLANTED = 'planted-name';
const EVIL = [
  '<script>window.hit=1</script>', '<img src=x onerror="window.hit=1">', '"><svg onload=window.hit=1>', "'-window.hit=1-'",
  '</bdi></li></article><iframe src="https://evil.example/">', '\u202Eretnirp\u0000\u200B', 'javascript:window.hit=1',
  '\u3164', `Z${'\u0301'.repeat(25)}`, 'x'.repeat(5000), '__proto__', 'constructor', '\uD800', 'a\nb\u2028c', '\u2066a\u2069',
];
let failed = 0; let passed = 0;
const check = (ok, what, more = '') => { console.log(`${ok ? 'pass' : 'FAIL'}  ${what}${ok ? '' : `  ${more}`}`); if (ok) passed += 1; else failed += 1; };
const wait = (ms) => new Promise((f) => { setTimeout(f, ms); });
const until = async (what, f, secs = 90) => {
  for (let i = 0; i < secs * 4; i += 1) { const x = await f(); if (x) return x; await wait(250); }
  check(false, `waiting for ${what}`);
  return null;
};
const api = async (path, who = 'reader') => {
  const r = await fetch(`${base}/_hushwatch/${path}`, { headers: { authorization: `Basic ${Buffer.from(`${who}:${pass(who)}`).toString('base64')}` } }).catch(() => null);
  return r ? [r.status, await r.json().catch(() => null)] : [0, null];
};
const order = async (what) => {
  fs.writeFileSync(`${work}/order.new`, `${what}\n`);
  fs.renameSync(`${work}/order.new`, `${work}/order`);
  await until(what, async () => !fs.existsSync(`${work}/order`));
  if (what.startsWith('index')) await until('the server', async () => (await api('devices'))[0] === 200);
};

const say = (file, v) => fs.appendFileSync(`${work}/${file}`, `${JSON.stringify(v)}\n`);
const dhcp = (n, ip, name, more = {}) => say('zeek-dhcp', { ts: Date.now() / 1000, uids: ['C'], mac: mac(n), host_name: name, assigned_addr: ip, msg_types: ['REQUEST', 'ACK'], ...more });
// One line of each source that is never silent for long. Suricata says how many packets it has
// seen since it was started.
let seen = 0;
const beat = (more) => { seen += more; say('suricata-eve', { timestamp: new Date().toISOString().replace('Z', '000+0000'), event_type: 'stats', stats: { capture: { kernel_packets: seen, kernel_drops: 0 } } }); };
const alive = () => {
  say('zeek-conn', { ts: Date.now() / 1000, uid: 'C', 'id.orig_h': '10.20.0.6', 'id.orig_p': 50000, 'id.resp_h': '198.51.100.7', 'id.resp_p': 443, proto: 'tcp', duration: 1, conn_state: 'SF', history: 'ShADadFf', orig_pkts: 5, resp_pkts: 5 });
  beat(9); setTimeout(() => beat(9), 50);
  say('wazuh-alerts', { timestamp: new Date().toISOString().replace('Z', '+0000'), rule: { id: '502', level: 3, description: 'x' }, agent: { id: '000', name: 'x' }, manager: { name: 'x' }, id: '1.1' });
};
const decoy = (kind, src, tree = 'nas') => say('decoys', { v: 1, id: '0123456789abcdef', tree, src, kind, dport: 22, user: PLANTED, code: 4002, ts: Date.now() / 1000, allowlisted: false, charge: 6, confirmed: 6 });
const signature = (src, name) => say('suricata-eve', { timestamp: new Date().toISOString().replace('Z', '000+0000'), event_type: 'alert', proto: 'TCP', app_proto: 'http', src_ip: src, src_port: 50000, dest_ip: '198.51.100.7', dest_port: 80, direction: 'to_server',
  flow: { pkts_toserver: 4, pkts_toclient: 5, src_ip: src, dest_ip: '198.51.100.7' }, alert: { gid: 1, signature_id: 9000001, signature: name, severity: 1, category: 'A Network Trojan was detected' } });

const browser = await engineOf.launch();
const origins = new Set(); const words = [];
let shooting = false;
const open = async (who, more = {}) => {
  const ctx = await browser.newContext({ httpCredentials: { username: who, password: pass(who) }, viewport: { width: 1100, height: 900 }, ...more });
  const p = await ctx.newPage();
  p.on('request', (r) => origins.add(new URL(r.url()).origin));
  p.on('console', (m) => { if (!shooting) words.push(m.text()); });
  p.on('pageerror', (e) => words.push(`error: ${e}`));
  p.on('dialog', (d) => { words.push('dialog'); d.dismiss(); });
  return p;
};
const shot = async (p, name) => {
  if (!process.env.OUT) return;
  shooting = true;
  await p.screenshot({ path: `${process.env.OUT}/${name}.png`, fullPage: true });
  await wait(200);
  shooting = false;
};
const see = (p, text, ms = 20000) => p.waitForFunction((t) => document.querySelector('main').textContent.includes(t), text, { timeout: ms }).then(() => true, () => false);
const text = (p) => p.textContent('main');
const has = async (p, t, what, ms) => { const ok = await see(p, t, ms); check(ok, what, ok ? '' : (await text(p)).slice(0, 900)); };
const clean = async (p) => await p.evaluate(() => window.hit) === undefined
  && await p.locator('main script, main iframe, main img, main svg, main [onerror], main [onload], main [style]').count() === 0;
const CALM = 'Nothing needs attention';
const fine = async (p) => !(await text(p)).includes(CALM);
const mark = (p) => p.textContent('.mark');

// ---- the server was just started ----
await order('index new');
const page = await open('reader');
const first = await page.goto(`${base}/_ui/attention`);
const csp = first.headers()['content-security-policy'] || '';
check(/default-src 'none'/.test(csp) && !/unsafe/.test(csp), 'the strict content policy of the other pages', csp);
await has(page, 'has just started, and the engine has not called yet', 'a server that was just started says so');
check(await fine(page) && /not known/.test(await text(page)), 'and does not say that all is well');
await shot(page, 'attention-just-started');
const other = await open('reader');
await other.goto(`${base}/_ui/`);
await wait(1000);
check((await mark(other)) === ' (not known)', 'the mark on the search page says so, too', await mark(other));

// ---- a home where nothing stands ----
await order('engine on');
dhcp(1, '10.20.0.5', 'lamp'); dhcp(2, '10.20.0.6', EVIL[1]);
await has(page, 'Never heard: ', 'sensors that were never heard take the calm away', 40000);
check(await fine(page) && /from-suricata-eve/.test(await text(page)) && (await text(page)).includes('Nothing is known that needs attention'), 'and are named', (await text(page)).slice(0, 500));
check(!/Never heard: [^.]*from-decoys/.test(await text(page)), 'but no decoy that nobody touched');
await shot(page, 'attention-never-heard');
await other.reload(); await until('the mark', async () => (await mark(other)) === ' (not sure)', 20);
check((await mark(other)) === ' (not sure)', 'the mark is not calm either', await mark(other));
alive();
await has(page, CALM, 'a home where nothing stands', 40000);
check((await text(page)).includes('see below for what is not'), 'only as far as it is looked at');
check((await text(page)).includes('single purpose asks for a new name: that is switched off') && (await text(page)).includes('Guests are left out on purpose'), 'and what is not looked at stands there');
check(/from-decoys: never heard/.test(await text(page)) && /from-zeek-dhcp: last heard \d{4}-/.test(await text(page)), 'with every source and when it was heard');
check((await text(page)).includes('1 source was never heard. That is normal for a decoy'), 'and what it means that some never were');
check((await page.textContent('#said')) === 'Nothing needs attention.', 'it is told to a screen reader', await page.textContent('#said'));
await shot(page, 'attention-nothing');
// The cable is pulled: the sensor goes on writing that nothing came.
await wait(100); beat(0);
await has(page, 'No packets arrive at: from-suricata-eve', 'a sensor that is heard and hears nothing takes the calm away', 20000);
check(await fine(page) && (await page.textContent('#said')) === 'Nothing is known that needs attention.', 'also for a screen reader', await page.textContent('#said'));
await shot(page, 'attention-deaf');
await other.reload(); await until('the mark', async () => (await mark(other)) !== ' (not known)', 20);
check((await mark(other)) === ' (not sure)', 'and from the mark', await mark(other));
beat(9);
await has(page, CALM, 'packets come again, and all is well', 20000);
await other.reload(); await until('the mark', async () => (await mark(other)) === '', 20);
check((await mark(other)) === '', 'the mark is silent then', await mark(other));

// ---- events ----
await until('the record of devices', async () => (await api('devices'))[1]?.list?.devices.length === 2, 100);
decoy('touch', '10.20.0.5');
await has(page, 'Packets were sent to a decoy', 'an event reaches the open page by itself');
decoy('lead_used', '203.0.113.9');
decoy('lead_used', '10.50.0.7');
signature('10.20.0.6', EVIL[0]);
await wait(300);
decoy('touch', '10.20.0.77', EVIL[1]);
await until('four hosts', async () => (await api('attention'))[1].report.hosts.length === 4);
await page.reload(); await see(page, '203.0.113.9');
const heads = (await page.locator('#view h3').allTextContents()).map((t) => t.split(' ')[0]);
check(heads[0] === 'Act' && heads.slice(1).join() === 'Watch,Watch,Watch', 'Act comes before Watch, and the level is a word', heads.join());
let t = await text(page);
check(t.includes('calls itself lamp') && t.includes('10.20.0.5') && /Is at Watch since \d{4}-/.test(t), 'a host has its name, address, level and since when');
check(/First seen \d{4}-.*last seen \d{4}-.*counts until \d{4}-/.test(t) && t.includes('Told by: decoys'), 'a sign has its times and who told of it');
check(t.includes('Look at first: A program that searches the whole network may do that'), 'and what to look at first');
check(t.split('Nothing was blocked').length === 3, 'at each level it says that nothing was blocked');
check(t.includes('could be made up') && t.includes('answered'), 'what can be made up is marked');
check(t.includes('not in the networks that the settings call the home') && !t.includes('none of your devices') && t.includes('Not in the networks of the home'), 'an address outside is told apart');
check(!t.includes(PLANTED) && !t.includes('10.50.'), 'no planted name and no guest');
check(await clean(page) && t.includes('<img src=x onerror="window.hit=1">'), 'hostile names and texts are only text');
check(!/%|score|points/i.test(t), 'no score and no percentage');
check((await page.locator('main button, main input, main form, main select').count()) === 0, 'nothing here can be pressed to change something');
await shot(page, 'attention-hosts');
await other.bringToFront(); await other.reload();
await until('the mark', async () => (await mark(other)) !== ' (not known)', 20);
check((await mark(other)) === ' (4 now)', 'the mark counts them', await mark(other));

// By keyboard to the device and back.
const link = page.locator(`main a[href="/_ui/devices#${LAMP}"]`);
await page.bringToFront();
await link.focus();
check((await link.getAttribute('aria-label')).includes('10.20.0.5'), 'links have names of their own');
decoy('touch', '10.20.0.78');
await see(page, '10.20.0.78');
check(await page.evaluate((m) => document.activeElement.getAttribute('href')?.endsWith(m), LAMP), 'news leaves the keyboard where it was');
await page.keyboard.press('Enter');
await page.waitForFunction((m) => document.getElementById('view')?.textContent.includes(m) && document.querySelector('#view a[href^="/_ui/attention#"]'), LAMP);
check(new URL(page.url()).pathname === '/_ui/devices', 'a link leads to the device');
await page.locator('#view a[href^="/_ui/attention#"]').press('Enter');
await see(page, '10.20.0.78');
check(await page.evaluate((m) => document.activeElement.dataset.mac === m, LAMP), 'and one back to its place on this page');
await page.goto(`${base}/_ui/attention#${mac(99)}`);
await page.reload();
await has(page, `Nothing stands for the device ${mac(99)} now`, 'a device without a sign is said to have none');
await page.goto(`${base}/_ui/attention#<img src=x onerror=window.hit=1>`); await page.reload(); await see(page, 'Watch');
check(await clean(page), 'an address someone made up does nothing');

// The address goes to another device, which did nothing.
dhcp(3, '10.20.0.30', 'laptop', { lease_time: 8 });
await wait(500); signature('10.20.0.30', 'generated');
await until('the laptop', async () => (await api('attention'))[1].report.hosts.some((h) => h.address === '10.20.0.30'));
await wait(9000); dhcp(4, '10.20.0.30', 'phone', { lease_time: 86400 });
await until('the names', async () => (await api('devices'))[1]?.list?.devices.length === 4, 100);
await page.goto(`${base}/_ui/attention`); await page.reload(); await see(page, '10.20.0.30');
{
  const card = page.locator('article').filter({ hasText: '10.20.0.30' });
  await until('the new owner', async () => /phone/.test(await card.textContent()), 20);
  const c = await card.textContent();
  check(!/laptop|phone/.test(await card.locator('h3').textContent()) && await card.locator('a[href*="devices#"]').count() === 0, 'an address that went to another device: no name in the title and no link to one', c.slice(0, 300));
  check(/Then it was that of one that calls itself laptop/.test(c) && /Now it is that of one that calls itself phone .*does not mean that this one did it/.test(c), 'it says who had it then, and who has it now', c.slice(0, 900));
  await shot(page, 'attention-other-owner');
  await page.goto(`${base}/_ui/attention#${mac(4)}`); await page.reload();
  await has(page, `The device ${mac(4)} has or had an address for which something stands`, 'and whoever looks for that device is told so');
  await page.goto(`${base}/_ui/attention`); await page.reload(); await see(page, 'Watch');
}

// The link to the reports.
const reports = await page.locator('main a[href^="/_ui/#"]').first().getAttribute('href');
await other.goto(`${base}${reports}`); await wait(1500);
check((await other.textContent('body')).includes('addr:203.0.113.9'), 'the other link asks for the reports about the address');

// ---- who may see it ----
const admin = await open('admin');
await admin.goto(`${base}/_ui/attention`); await admin.waitForFunction(() => document.getElementById('error').textContent !== '');
check(await fine(admin) && !(await text(admin)).includes('203.0.113.9') && /reader or owner/.test(await admin.textContent('#error')), 'an admin of the index sees nothing, and why');
await admin.goto(`${base}/_ui/`); await wait(1500);
check((await mark(admin)) === '', 'and no mark');
await admin.close();
const owner = await open('owner');
await owner.goto(`${base}/_ui/attention`);
await has(owner, '203.0.113.9', 'an owner sees it');
const site = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>x</title>'); }).listen(0, '127.0.0.1');
await wait(200);
const evil = await owner.context().newPage();
await evil.goto(`http://localhost:${site.address().port}/`);
const got = await evil.evaluate(async (to) => {
  const out = [];
  for (const p of ['', '/count']) {
    try { out.push(await (await fetch(`${to}/_hushwatch/attention${p}`, { credentials: 'include' })).text()); } catch { out.push('refused'); }
    const r = await fetch(`${to}/_hushwatch/attention${p}`, { credentials: 'include', mode: 'no-cors' }).catch(() => null);
    out.push(r ? r.type + await r.text() : 'refused');
  }
  return out;
}, base);
check(got.every((x) => x === 'refused' || x === 'opaque'), 'another site reads nothing in the browser of an owner', got.join());
await evil.close(); site.close(); await owner.close();

// ---- a sign ends while the page is open ----
await page.goto(`${base}/_ui/devices`); await page.goto(`${base}/_ui/attention`); await see(page, '10.20.0.5');
{
  const ending = ['10.20.0.5', '10.20.0.77', '10.20.0.78'];
  const saved = () => JSON.parse(fs.readFileSync(`${work}/state/reflex.json`, 'utf8'));
  // It is killed, and may not have saved them all by now.
  await until('all to be saved', async () => ending.every((who) => saved().hosts[who]?.standing.length), 90);
  await order('engine none');
  const kept = saved();
  const end = (Date.now() + 25000) * 1000;
  for (const who of ending) {
    const s = kept.hosts[who].standing[0];
    s.last = end - 3600e6; s.since = s.last; s.until = end;
  }
  fs.writeFileSync(`${work}/state/reflex.json`, JSON.stringify(kept));
}
await order('engine on');
await until('it to go', async () => !(await text(page)).includes('10.20.0.5'), 60);
t = await text(page);
check(!t.includes('10.20.0.5') && t.includes('203.0.113.9') && t.includes('10.20.0.6'), 'what ended is gone without a reload, and the rest stays');

// ---- the engine stops ----
await order('engine none');
await has(page, 'What stands now is not known', 'without the engine it says that it does not know', 60000);
t = await text(page);
check(/last heard \d+ s ago, at \d{4}-/.test(t) && t.includes('This is the past: what stood at') && t.includes('Was at Act since') && !t.includes('Is at'), 'and since when, and what it shows is the past');
check((await page.textContent('#said')) === 'Not known now.' && await fine(page), 'also for a screen reader');
await shot(page, 'attention-engine-stopped');
await other.goto(`${base}/_ui/devices`);
await wait(1000);
check((await mark(other)) === ' (not known)', 'the mark on the page of devices shows no old number', await mark(other));

// ---- switched off ----
await order('engine off');
await has(page, 'is switched off', 'reflex switched off is a state of its own', 60000);
check(await fine(page) && (await text(page)).includes('does not mean that all is well') && !(await text(page)).includes('203.0.113.9'), 'not that all is well, and nothing old');
await shot(page, 'attention-off');
await other.reload(); await until('the mark', async () => (await mark(other)) !== ' (not known)', 20);
check((await mark(other)) === ' (off)', 'the mark says that it is switched off', await mark(other));

// ---- programs of two versions ----
if (process.env.WITH_OLD) {
  await order('engine none'); await order('index new'); await order('engine old');
  await has(page, 'has not told this page anything yet', 'an older engine: it runs, and this page has nothing', 60000);
  check(await fine(page), 'and does not say that all is well');
  await other.goto(`${base}/_ui/devices`);
  check(await other.waitForFunction(() => /calls itself lamp/.test(document.getElementById('view').textContent), null, { timeout: 90000 }).then(() => true, () => false), 'the page of devices works with it');
  await has(page, 'It may be an older version', 'after a while it says why', 90000);
  await shot(page, 'attention-older-engine');

  await order('engine none'); await order('index old'); await order('engine on');
  await other.goto(`${base}/_ui/devices`);
  check(await other.waitForFunction(() => /calls itself lamp/.test(document.getElementById('view').textContent), null, { timeout: 90000 }).then(() => true, () => false), 'an older index: its page of devices works with the new engine');
  check((await api('attention'))[0] >= 400, 'and it knows nothing of this page');
  await order('index new');
} else console.log('left out  programs of two versions: OLD is not set');
await order('engine none');

// ---- the page alone, as if nothing before it had cleaned a thing ----
const now = Date.now();
const signOf = (more) => ({ name: 'decoy_touched', vote: false, since: now - 1000, last: now, until: now + 3600e3, what: 'x', sources: ['decoys'], more_sources: 0, ...more });
const hostOf = (n, more) => ({ address: `192.0.2.${n}`, inside: true, level: 'watch', since: now - 1000, signs: [signOf()], ...more });
const good = (more) => ({ reflex: 'on', made: Date.now(), hosts: [], left_out: { act: 0, watch: 0 }, full: { inside: false, outside: false }, doubts: [], votes_lost: false, placeless: 0, reading: false, guests_left_out: false, networks_ignored: 0, looks: [],
  signs: { decoy_touched: { title: 'Packets were sent to a decoy', first: 'Check it.' } }, sources: { a: { state: 'heard', silent_secs: 1 } }, ...more });
const raw = await open('reader');
let answer = null;
await raw.route('**/_hushwatch/attention', (r) => (answer ? r.fulfill({ json: answer }) : r.abort()));
const show = async (report, about = {}) => {
  answer = { about: { server_up_ms: 1e6, reported_ms_ago: 0, away: false, engine_runs: true, ...about }, report };
  await raw.goto(`${base}/_ui/devices`); await raw.goto(`${base}/_ui/attention`);
  await raw.waitForFunction(() => !document.getElementById('state').textContent.includes('waits for the first answer'));
};
await show(good({
  hosts: EVIL.map((e, i) => ({ address: e, inside: i % 2 > 0, level: i % 3 ? e : 'act', since: i % 4 ? 1 : e, now: { by: [{ mac: e, label: e, behind: true }, null], more: i }, device: i % 5 === 0 ? undefined : { mac: i % 2 ? mac(i) : e, behind: i % 3 === 0, label: i % 3 ? null : e, calls_itself: e, gateway_calls_it: e },
    signs: EVIL.map((x) => ({ name: x, vote: i % 2 > 0, since: 1, last: 2, until: now + 1e6, what: x, report: x, sources: [x, x], more_sources: 3, had: { by: [{ mac: x, calls_itself: x }, { mac: x, gateway_calls_it: x }], more: 2, all: true } })) })),
  doubts: EVIL.map((e, i) => ({ why: i % 2 ? e : 'silent', sources: EVIL, more: 3 })),
  signs: Object.fromEntries(EVIL.slice(0, 4).map((e) => [e, { title: e, first: e }])),
  sources: Object.fromEntries(EVIL.map((e) => [e, { state: 'silent', silent_secs: 5 }])), looks: EVIL.map((e) => ({ name: e, state: e })),
}));
await see(raw, 'What is not being looked at');
check(await clean(raw) && (await raw.locator('article').count()) === EVIL.length, 'raw hostile text in every field becomes no element', await raw.locator('article').count());
check(!/[\p{Cf}\u0000\u2028\u3164]/u.test(await text(raw)), 'and has nothing invisible left');
check((await raw.locator('main a').evaluateAll((a) => a.map((x) => x.getAttribute('href')))).every((h) => /^\/_ui\/(#%7B|devices#[0-9a-f:]{17}$)/.test(h)), 'links lead to our own pages only');
check((await raw.locator('.said').allTextContents()).every((x) => x.length < 2000), 'and texts are short');

await show(good({ hosts: [hostOf(1, { level: 'act' }), hostOf(2, { device: null }), hostOf(3), hostOf(4, { device: { mac: mac(4), behind: true, label: 'Router' } }), hostOf(5, { now: { by: [{ mac: mac(5), label: 'A' }, { mac: mac(6) }], more: 0 } }), hostOf(6, { now: { by: [{ mac: mac(7), label: 'B' }, { mac: mac(8), unsure: true }], more: 0 } })], left_out: { act: 2, watch: 1300 }, full: { inside: true, outside: false }, placeless: 1, votes_lost: true, doubts: ['votes_lost', 'placeless', 'full'].map((why) => ({ why })) }));
t = await text(raw);
check(t.includes('2 more hosts at Act and 1,300 at Watch') || /2 more hosts at Act and 1.?300 at Watch/.test(t), 'what a limit left out is counted', t.slice(0, 400));
check(/All places for hosts in the home are taken/.test(t) && /At least 1 more host tried to log in/.test(t) && /in the last 24 hours/.test(t) && !/today/i.test(t) && /no room for all that was found/.test(t), 'and all other limits are told');
check(/Act \(3\)/.test(t) && /Watch \(1.?305\)/.test(t), 'the numbers are those of all hosts');
check(t.includes('does not have this device yet, or it was just deleted') && t.includes('does not say who has this address, or who had it') && t.includes('passes on the traffic of others') && /Now it may be that of A \([0-9a-f:]{17}\) or \([0-9a-f:]{17}\)\. Nobody can say which/.test(t), 'whose an address is, is said as far as it is known');
check(/B \([0-9a-f:]{17}\) or \([0-9a-f:]{17}\), which had more addresses than are kept, so maybe this one/.test(t), 'and that a device may have had it of which not all addresses are kept', t.match(/may be that of B.{0,160}/)?.[0]);
await shot(raw, 'attention-limits');
await show(good({ left_out: { act: 0, watch: 4 } }));
check(await fine(raw) && (await text(raw)).includes('at Watch'), 'an empty list with a limit is not calm');

for (const [what, more, say_] of [
  ['a silent source', { doubts: [{ why: 'silent', sources: ['a'], more: 0 }], sources: { a: { state: 'silent', silent_secs: 7200, limit_secs: 900 }, b: { state: 'heard', silent_secs: 1 } } }, 'Silent for too long: a. A silent sensor looks like a quiet network'],
  ['a source that was never heard', { doubts: [{ why: 'never_heard', sources: ['a', 'b'], more: 3 }], sources: { a: { state: 'never_heard', limit_secs: 900 } } }, 'Never heard: a, b and 3 more'],
  ['one that fell silent before the engine was started', { doubts: [{ why: 'overdue', sources: ['a'], more: 0 }] }, 'Not heard for longer than usual: a. The engine may have been started only just now'],
  ['a sensor that is deaf', { doubts: [{ why: 'deaf', sources: ['a'], more: 0 }] }, 'No packets arrive at: a. The sensor runs, but says itself that it sees no traffic'],
  ['one that does not say whether it hears anything', { doubts: [{ why: 'no_word', sources: ['a'], more: 0 }] }, 'Not known whether packets arrive at: a'],
  ['one that never told of a connection', { doubts: [{ why: 'nothing_from', sources: ['a: /x/conn.log'], more: 0 }] }, 'Never a record of a connection from: a: /x/conn.log'],
  ['no connections', { doubts: [{ why: 'no_connections' }] }, 'nobody would notice a scan'],
  ['no signatures', { doubts: [{ why: 'no_signatures' }] }, 'No signatures of known attacks are read'],
  ['no sources yet', { doubts: [{ why: 'no_sources' }], sources: {} }, 'not known yet which sources'],
  ['old records being read', { doubts: [{ why: 'reading' }], reading: true }, 'still reading older records'],
  ['no room', { doubts: [{ why: 'votes_lost' }], votes_lost: true }, 'In the last 24 hours there was no room'],
  ['a doubt that this page does not know', { doubts: [{ why: 'moon' }] }, 'Something may be missing here: moon'],
  ['an engine that says nothing of doubts', { doubts: undefined }, 'Whether something is missing here is not known'],
]) {
  await show(good(more));
  t = await text(raw);
  check(t.includes('Nothing is known that needs attention') && t.includes(say_) && !t.includes(CALM), `nothing stands, but ${what}: it does not say that all is well`, t.slice(0, 400));
  if (what === 'a silent source') await shot(raw, 'attention-source-silent');
}
await show(good({ looks: [['devices', 'learning'], ['absence', 'waits'], ['uploads', 'off'], ['rhythms', 'learning'], ['habits', 'learning'], ['lists', 'trouble']].map(([name, state]) => ({ name, state, learning: 2 })) }));
t = await text(raw);
check(['2 devices are still being learned', 'cannot be said yet', 'slowly send out more are not looked for', 'regular times are still being learned', 'habits of 2', 'list_trouble'].every((x) => t.includes(x)), 'detectors that are off, learn or wait are named');

// An address that is not in the networks of the home.
await show(good({ hosts: [hostOf(1, { inside: false, address: '203.0.113.7' }), hostOf(2, { inside: false, address: '2001:db8:1::5' }), hostOf(3, { inside: false, address: '2001:db8:1::6', now: { by: [{ mac: mac(6), label: 'Tablet' }], more: 0 }, signs: [signOf({ had: { by: [{ mac: mac(6), label: 'Tablet' }], more: 0, all: true } })] })] }));
{
  const card = (n) => raw.locator('article').nth(n).textContent();
  check(!(await text(raw)).includes('none of your devices') && !/still be one of your own/.test(await card(0)), 'an IPv4 address outside is only said not to be in the networks of the home', await card(0));
  check(/may still be one of your own devices: with IPv6/.test(await card(1)) && /internal under \[rules\]/.test(await card(1)), 'an IPv6 address may still be the owner\'s, and what to set stands there', await card(1));
  check(!/Tablet/.test(await raw.locator('article h3').nth(2).textContent()) && /saw this address with Tablet .*or only the router through which a stranger was reached/.test(await card(2)), 'one that the list of devices saw is not named as the cause: it may only be the router', await card(2));
}

// Failed logins are told by the machine that was tried, and not by this one.
await show(good({ hosts: [hostOf(1, { signs: [signOf({ name: 'log', vote: true })] })], signs: {} }));
t = await text(raw);
check(t.includes('told by the machine that was tried') && t.includes('It is not this host that said so') && !t.includes('told by the machine itself'), 'who told of failed logins cannot be mistaken');

// The clocks differ.
await show(good({ made: Date.now() - 3 * 86400e3 }));
check(/clocks of the engine and of this computer are 3 days apart/.test(await text(raw)), 'clocks that differ are told, and whose time it is', (await text(raw)).slice(0, 300));
await show(good({ made: Date.now() - 60e3 }));
check(!/clocks of/.test(await text(raw)), 'a minute is nothing');

// Slow and hanging servers. The clock of the page can be moved on, as in a computer that sleeps.
{
  const calm = () => ({ about: { server_up_ms: 1e6, reported_ms_ago: 0, away: false, engine_runs: true }, report: good() });
  let delay = 0; let hang = false; let sleep = false;
  const lazy = await open('reader');
  await lazy.addInitScript(() => { const real = Date.now.bind(Date); window.moved = 0; Date.now = () => real() + window.moved; });
  await lazy.route('**/_hushwatch/attention', async (r) => {
    if (hang) return;
    const json = calm();
    if (sleep) await lazy.evaluate(() => { window.moved = 7200e3; });
    await wait(delay);
    await r.fulfill({ json }).catch(() => {});
  });
  await lazy.route('**/_hushwatch/attention/count', () => {});
  delay = 6500;
  await lazy.goto(`${base}/_ui/attention`);
  check(/Not known yet.*waits for the first answer/s.test(await text(lazy)), 'before the first answer it says that nothing is known', await text(lazy));
  await has(lazy, CALM, 'a server that takes over 5 seconds is waited for', 9000);
  let stays = true;
  for (let i = 0; i < 28; i += 1) { await wait(500); stays &&= (await text(lazy)).includes(CALM); }
  check(stays, 'and the page does not go back and forth');
  // As slow as it may be. What is read aloud must not change all the time.
  delay = 9000; await wait(8000);
  await lazy.evaluate(() => { window.spoken = []; new MutationObserver(() => window.spoken.push(document.getElementById('said').textContent)).observe(document.getElementById('said'), { childList: true, characterData: true, subtree: true }); });
  await wait(45000);
  const spoken = await lazy.evaluate(() => window.spoken);
  check(spoken.length === 0 && (await text(lazy)).includes(CALM), 'nor with 9 seconds for each answer', spoken.join(' | '));
  delay = 0; await wait(12000); hang = true;
  const t0 = Date.now();
  await lazy.waitForFunction((c) => !document.querySelector('main').textContent.includes(c), CALM, { timeout: 40000 }).catch(() => {});
  check(Date.now() - t0 < 17000 && /gets no answer from its server/.test(await text(lazy)), 'a server that hangs takes the calm away soon', `${Date.now() - t0} ms ${(await text(lazy)).slice(0, 300)}`);
  await has(lazy, 'What stands now is not known, and neither is whether the engine runs', 'and later it does not blame the engine', 40000);
  check(await fine(lazy) && !/engine was last heard/.test(await text(lazy)), 'nor say when it was heard');
  hang = false; await has(lazy, CALM, 'it goes on when the server does', 20000);
  sleep = true; delay = 1500;
  await has(lazy, 'or this computer slept', 'an answer from before the computer slept is not of now', 20000);
  hang = true;
  await lazy.goto(`${base}/_ui/devices`); await wait(300);
  check((await mark(lazy)) === ' (not known)', 'the mark says so from the beginning', await mark(lazy));
  await lazy.close();
}

// The mark: somebody comes back to the page while an old answer is still on its way.
for (const [was, is, mark_] of [[5, 0, ''], [0, 5, ' (5 now)']]) {
  const back = await open('reader');
  let act = was; let asked = 0; let live = 0; let most = 0;
  await back.route('**/_hushwatch/attention/count', async (r) => {
    const json = { state: 'on', act, watch: 0, doubt: false };
    asked += 1; live += 1; most = Math.max(most, live);
    await wait(asked === 1 ? 3000 : 100);
    live -= 1;
    await r.fulfill({ json }).catch(() => {});
  });
  await back.goto(`${base}/_ui/devices`); await until('the first question', () => asked === 1, 10);
  act = is;
  const texts = await back.evaluate(async () => {
    const all = []; const m = document.querySelector('.mark');
    for (let i = 0; i < 3; i += 1) document.dispatchEvent(new Event('visibilitychange'));
    for (let i = 0; i < 50; i += 1) { if (all.at(-1) !== m.textContent) all.push(m.textContent); await new Promise((f) => { setTimeout(f, 100); }); }
    return all;
  });
  check(most === 1 && texts.join() === [' (not known)', mark_].join(), `an old answer of ${was} never replaces or precedes the new one of ${is} at the mark`, `${most} at once: ${texts.join(' | ')}`);
  await back.close();
}

// A sign ends, and nobody tells: the clock of the page is enough. The clocks differ.
{
  const made = Date.now() - 7 * 3600e3;
  await show(good({ made, hosts: [hostOf(1, { since: made - 5000, signs: [signOf({ until: made + 8000 }), signOf({ name: 'host_sweep', until: made + 3600e3 })] })], signs: {} }));
  answer = null;
  check(!(await text(raw)).includes('ended'), 'a sign that stands is not marked as ended');
  const ok = await raw.waitForFunction(() => document.querySelectorAll('li.ended').length === 1 && /has ended, so the level may be lower/.test(document.querySelector('main').textContent), null, { timeout: 15000 }).then(() => true, () => false);
  check(ok, 'a sign that ends is marked without the server and by the clock of the engine');
  await shot(raw, 'attention-sign-ended');
  await has(raw, 'This page got no answer from its server', 'without the server it says that it does not know', 45000);
  check(await fine(raw) && (await text(raw)).includes('This is the past'), 'and shows the past as that');
}
await raw.goto(`${base}/_ui/devices`); await raw.goto(`${base}/_ui/attention`);
await has(raw, 'the server of this page gives no answer', 'a page that never got an answer says so');

// ---- on a phone, in the dark, and without colours ----
const phone = await open('reader', { viewport: { width: 360, height: 740 }, colorScheme: 'dark', hasTouch: true });
answer = { about: { server_up_ms: 1e6, reported_ms_ago: 0, away: false, engine_runs: true }, report: good({ guests_left_out: true,
  signs: { decoy_login: { title: 'It tried to log in at a decoy with a planted name', first: 'If you tried it out yourself, that is the cause. If not, find out who used this device.' }, decoy_touched: { title: 'Packets were sent to a decoy', first: 'Check what was searching on this device.' } },
  hosts: [hostOf(1, { level: 'act', device: { mac: LAMP, label: 'W'.repeat(120) }, signs: [signOf({ name: 'decoy_login', vote: true })] }), { ...hostOf(2), address: '2001:db8:1111:2222:3333:4444:5555:6666' }] }) };
await phone.route('**/_hushwatch/attention', (r) => r.fulfill({ json: answer }));
await phone.goto(`${base}/_ui/attention`); await see(phone, 'Watch');
const over = () => phone.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
check(await over() <= 0, 'it fits on a phone', await over());
await shot(phone, 'attention-phone-dark');
for (const p of ['devices', '']) { await phone.goto(`${base}/_ui/${p}`); await wait(600); check(await phone.locator('nav a[href="/_ui/attention"]').isVisible(), `the page /_ui/${p} leads here`); }
// The contrast of what is written, in both schemes: 4.5 to 1.
for (const scheme of ['light', 'dark']) {
  await phone.emulateMedia({ colorScheme: scheme });
  await phone.goto(`${base}/_ui/attention`); await see(phone, 'Watch');
  const low = await phone.evaluate(() => {
    const c = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    const rgb = (list) => { c.clearRect(0, 0, 1, 1); for (const x of list) { c.fillStyle = x; c.fillRect(0, 0, 1, 1); } return [...c.getImageData(0, 0, 1, 1).data].slice(0, 3); };
    const lum = (v) => { const [r, g, b] = v.map((x) => x / 255).map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
    const out = [];
    for (const e of document.querySelectorAll('main *')) {
      if (![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) continue;
      const under = [];
      for (let x = e; x; x = x.parentElement) under.unshift(getComputedStyle(x).backgroundColor);
      const a = lum(rgb(under)); const b = lum(rgb([...under, getComputedStyle(e).color]));
      const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      if (ratio < 4.5) out.push(`${e.className || e.tagName} ${ratio.toFixed(2)}`);
    }
    return [...new Set(out)];
  });
  check(low.length === 0, `text can be read in ${scheme} colours`, low.join(', '));
}
const order_ = await phone.evaluate(() => [...document.querySelectorAll('h1, h2, h3')].map((h) => Number(h.tagName[1])));
check(order_[0] === 1 && order_.every((h, i) => i === 0 || h - order_[i - 1] <= 1), 'headings are in order', order_.join());

check([...origins].every((h) => h === new URL(base).origin), 'nothing was loaded from elsewhere', [...origins].join(' '));
const own = words.filter((x) => !/status of (4\d\d|50\d)|ERR_FAILED|ERR_CONNECTION_REFUSED|Failed to load resource|NetworkError|access control|CORS|Cross-Origin|due to access control|Web Inspector blocked|Load request cancelled/i.test(x));
check(own.length === 0, 'no errors or policy violations in the console', own.join(' | '));
await browser.close();
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
