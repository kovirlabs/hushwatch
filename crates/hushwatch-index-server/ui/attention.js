'use strict';
// Who is above Quiet, why, and what to look at first. This page only reads. What it says of
// a kind of sign are fixed texts that come with the report; all else in it may have been
// chosen by a stranger and goes through `said` (common.js).

// The engine calls every few seconds. After this long without it, what is here is the past.
const AWAY = 30e3;
// A server that was started so recently may just not have been called yet.
const YOUNG = 60e3;
const OURS = 600; // longest text of our own

let last = null; // the latest answer, and when it came: { about, report, at, wall }
let reached = true; // whether the latest question was answered
let drawn = ''; // what depends on the time only, as it is on the screen
let go = MAC.test(location.hash.slice(1)); // the keyboard is to go to the device in the address
let turn = 0;

const own = (text) => plain(text, OURS);
const p = (...t) => el('p', {}, ...t);
const soft = (...t) => el('p', { class: 'soft' }, ...t);
const warn = (...t) => el('p', { class: 'warn' }, ...t);

// Time since the answer came. One of the two clocks may stand still while a computer sleeps.
const passed = () => Math.max(0, performance.now() - last.at, Date.now() - last.wall);
const age = () => last.about.reported_ms_ago + passed();
// The time by the engine's clock, which all times in the report are from.
const now = () => last.report.made + age();
const past = () => last.about.away || age() > AWAY;
const over = (s) => s.until <= now();

function title(h) {
  const d = h.device;
  if (d?.label) return [el('strong', {}, said(d.label)), ` (${plain(h.address)})`];
  if (d?.calls_itself) return ['calls itself ', said(d.calls_itself), ` (${plain(h.address)})`];
  if (d?.gateway_calls_it) return ['the gateway calls it ', said(d.gateway_calls_it), ` (${plain(h.address)})`];
  return [said(h.address)];
}

function sign(s) {
  const text = Object.hasOwn(last.report.signs || {}, s.name) ? last.report.signs[s.name] : null;
  const ended = over(s);
  const sources = (s.sources || []).map((x, i) => [i ? ', ' : '', x === 'hushwatch' ? 'a report of hushwatch itself' : said(x)]);
  const proof = s.name === 'log' ? badge('told by the machine itself') : badge('answered');
  const until = !ended ? `counts until ${time(s.until)}` : past() ? `counted until ${time(s.until)}, unless it was seen again` : `ended ${time(s.until)}`;
  return el('li', { class: ended ? 'ended' : '' },
    el('div', {}, el('strong', { class: 'what' }, text ? own(text.title) : ['A sign that this page does not know: ', said(s.name)]), ' ',
      s.vote ? proof : badge('could be made up'), ended ? badge('ended') : null),
    s.what ? p('Latest: ', said(s.what)) : null,
    s.report ? p('Reported as ', said(s.report)) : null,
    text ? p(el('strong', {}, 'Look at first: '), own(text.first)) : null,
    soft(`First seen ${time(s.since)} \u00b7 last seen ${time(s.last)} \u00b7 ${until}`),
    soft('Told by: ', sources.length ? sources : 'not known', s.more_sources ? ` and ${s.more_sources} more` : ''));
}

const LEVEL = { act: 'Act', watch: 'Watch' };

function host(h) {
  const level = Object.hasOwn(LEVEL, h.level) ? LEVEL[h.level] : plain(h.level);
  const signs = h.signs || [];
  const was = past() ? 'Was' : 'Is';
  const since = typeof h.since === 'number' ? `${was} at ${level} since ${time(h.since)}.` : `${was} at ${level}. Since when is not known.`;
  const where = h.inside ? 'In the home' : 'Outside, on the internet';
  const mac = MAC.test(h.device?.mac) ? h.device.mac : null;
  const notes = [];
  if (h.disputed) notes.push(p('More than one device may be using this address, so nobody can say whose it is.'));
  else if (mac && h.device.behind) notes.push(p('This device passes on the traffic of others. It may be one of those.'));
  else if (h.device === null) notes.push(p('The list of devices does not have this device yet, or it was just deleted there.'));
  else if (h.inside && !mac) notes.push(p('The list of devices has none with this address now.'));
  if (!h.inside) notes.push(p('This is none of your devices. Strangers try every address on the internet, and one of your devices may also have called this one. Check which of yours it had to do with.'));
  const ended = signs.filter(over).length;
  if (ended && !past()) notes.push(p(ended === signs.length ? 'All of this has ended.' : 'Something of this has ended, so the level may be lower now.'));
  const search = encodeURIComponent(JSON.stringify({ index: 'hushwatch-detections-*', q: '', range: '24h', from: '', to: '', filters: [{ field: 'entity', value: `addr:${h.address}`, not: false }] }));
  const about = plain(h.address);
  return el('article', { class: `${h.level === 'act' ? 'act' : 'watch'} ${past() ? 'past' : ''}` },
    el('h3', { tabindex: -1, 'data-mac': mac }, badge(level, h.level === 'act' ? 'bad' : 'good'), ' ', title(h)),
    p(since, ' ', where, '.'), notes,
    el('ul', {}, signs.map(sign)),
    p(mac ? [el('a', { href: `/_ui/devices#${mac}`, 'aria-label': `Show ${about} in the list of devices` }, 'Show it in the list of devices'), ' \u00b7 '] : null,
      el('a', { href: `/_ui/#${search}`, 'aria-label': `Reports about ${about} in the last 24 hours` }, 'Reports about this address')));
}

function part(name, n, about, hosts) {
  return n ? [el('h2', {}, `${name} (${n.toLocaleString()})`), about, hosts.map(host)] : [];
}

const NOTHING = 'Nothing was blocked: hushwatch only notes this.';

function drawHosts() {
  const r = last.report;
  const all = r.hosts || [];
  const left = { act: r.left_out?.act || 0, watch: r.left_out?.watch || 0 };
  const of = (l) => all.filter((h) => (l === 'act') === (h.level === 'act'));
  const out = [];
  const full = r.full || {};
  const lacks = [];
  if (left.act + left.watch) lacks.push(warn(`Not shown, because there is a limit: ${count(left.act, 'more host', 'more hosts')} at Act and ${left.watch.toLocaleString()} at Watch. (page_hosts under [reflex] in the settings.)`));
  if (r.placeless) lacks.push(warn(`${count(r.placeless, 'more host', 'more hosts')} tried to log in at a decoy with a planted name today, and there was no room to follow them. They are only in the reports, as reflex_act.`));
  if (r.votes_lost) lacks.push(warn('Today there was no room for all that was found, so a host that should be at Act may be missing here.'));
  if (full.inside || full.outside) lacks.push(warn(`All places for hosts ${full.inside && full.outside ? 'in the home and outside' : full.inside ? 'in the home' : 'outside'} are taken, so some may be missing here.`));
  if (all.length) {
    out.push(soft('Act comes before Watch, and then the newest change is first: a new level, or a new sign.'),
      soft('"Could be made up": the sensor only listens. Another device may have sent this in the name of this one, or it is only unusual. It never leads to Act. "Answered": there was an exchange with answers, which is much harder to make up.'));
  }
  out.push(lacks,
    part('Act', of('act').length + left.act, p('Two kinds of evidence that do not depend on each other, or a login at a decoy with a planted name. Look at these first. ', NOTHING), of('act')),
    part('Watch', of('watch').length + left.watch, p('Worth a look, and no proof that anything is wrong. ', NOTHING), of('watch')));
  return [out.flat(Infinity), !all.length && !lacks.length];
}

const LOOKS = {
  connections: { none: 'No records of connections are read, so scans are not seen.' },
  signatures: { none: 'No signatures of known attacks are read.' },
  decoys: { none: 'No decoys are connected.' },
  logs: { none: 'No logs of machines are read, so failed logins are not seen.' },
  devices: { off: 'New and returning devices, new contacts and disputed addresses are not reported: that is switched off.',
    learning: (n) => `${count(n, 'device is', 'devices are')} still being learned. What they do in that time counts as normal.` },
  absence: { off: 'Nobody is told when something that was always there is missing: that is switched off.', waits: 'What is missing cannot be said yet: the engine waits for records.',
    learning: () => 'What is always there is still being learned for some, so it is not noticed if they are missing.' },
  uploads: { off: 'Devices that slowly send out more are not looked for: that is switched off.', waits: 'Who sends out more than before cannot be said yet: the engine waits for records.',
    learning: (n) => `${count(n, 'device is', 'devices are')} still being learned for what they send out.` },
  rhythms: { off: 'Contacts at regular times are not looked for: that is switched off.', learning: () => 'Contacts at regular times are still being learned. Nothing is reported of them yet.' },
  habits: { off: 'Changed habits are not looked for: that is switched off.', waits: 'Changed habits cannot be said yet: the engine waits for records.',
    learning: (n) => `The habits of ${count(n, 'device or account', 'devices or accounts')} are still being learned.` },
  lists: { off: 'Nothing is compared with lists of known bad addresses and names: that is switched off.', trouble: 'At least one list of known bad marks is missing, old or damaged. The report list_trouble says which.' },
};

function look(l) {
  if (l.state === 'on') return null;
  const text = Object.hasOwn(LOOKS, l.name) && Object.hasOwn(LOOKS[l.name], l.state) ? LOOKS[l.name][l.state] : null;
  if (!text) return el('li', {}, said(l.name), ': ', said(l.state));
  return el('li', {}, typeof text === 'function' ? text(l.learning) : text);
}

// Whether something is wrong that takes away from "nothing needs attention".
function trouble() {
  const { sources, reading } = last.report;
  const all = Object.entries(sources || {});
  if (reading) return 'The engine is still reading older records, so the newest are not in here yet.';
  if (!all.length) return 'It is not known yet which sources are heard.';
  if (all.some(([, s]) => s.state === 'silent')) return 'A source is silent. A silent sensor looks like a quiet network, so something may be missing here.';
  if (all.every(([, s]) => s.state === 'never_heard')) return 'No source was ever heard, so nothing can be found.';
  return null;
}

function drawGaps() {
  const r = last.report;
  const sources = Object.entries(r.sources || {}).sort(([a], [b]) => (a < b ? -1 : 1));
  const heard = sources.slice(0, 100).map(([name, s]) => {
    const silent = s.state === 'silent';
    const when = s.state === 'never_heard' ? 'never heard' : `last heard ${time(r.made - (s.silent_secs || 0) * 1000)}`;
    return el('li', { class: silent ? 'bad' : '' }, said(name), `: ${when}${silent ? ', silent for too long' : ''}`);
  });
  if (sources.length > 100) heard.push(el('li', {}, `and ${sources.length - 100} more`));
  const never = sources.filter(([, s]) => s.state === 'never_heard').length;
  const looks = Array.isArray(r.looks) ? r.looks.map(look) : [el('li', {}, 'Which detectors are on is not known.')];
  if (never) looks.push(el('li', {}, `${count(never, 'source was', 'sources were')} never heard. That is normal for a decoy that nobody touched, and not for a sensor.`));
  if (r.guests_left_out) looks.push(el('li', {}, 'Guests are left out on purpose.'));
  if (r.networks_ignored) looks.push(el('li', {}, `${count(r.networks_ignored, 'network is', 'networks are')} left out because the settings say so.`));
  looks.push(el('li', {}, 'The sensor only sees what passes the gateway. Two devices that talk directly within one network are not seen.'));
  return [el('h2', {}, 'What is not being looked at'), el('ul', {}, looks.filter((x) => x)),
    el('h2', {}, 'Sources'), heard.length ? el('ul', { class: 'inline' }, heard) : p('Not known yet.')];
}

// Why there is no report, or why it says nothing about now. Never an empty page.
function unknown() {
  const { about, report } = last;
  const up = about.server_up_ms + passed();
  const so = ' So whether anything needs attention is not known.';
  if (!report) {
    if (about.engine_runs) {
      return up < YOUNG ? `The engine is running and has not told this page anything yet.${so}`
        : `The engine is running, but it tells this page nothing. It may be an older version that does not know this page; its log may say more.${so}`;
    }
    return up < YOUNG ? `The server of this page has just started, and the engine has not called yet.${so}`
      : `The engine has not called since the server of this page was started ${span(up)} ago.${so}`;
  }
  if (!reached) return `This page does not reach its server. The engine was last heard ${span(age())} ago, at ${time(now() - age())}. What stands now is not known.`;
  // An answer from before it fell silent says that it runs.
  if (about.away && about.engine_runs) return `The engine is running, but it last told this page anything ${span(age())} ago, at ${time(now() - age())}. What stands now is not known.`;
  return `The engine was last heard ${span(age())} ago, at ${time(now() - age())}. What stands now is not known.`;
}

const OFF = ['Reflex, the part of hushwatch that finds out what needs attention, is switched off. ',
  'So this page knows nothing, and that does not mean that all is well. What the other parts find is on the page "Search". ',
  'To switch it on, see "Reflex: Watch and Act" in deploy/README.md.'];

// Puts it on the screen if it is anything new, and leaves the keyboard where it was.
function put(id, nodes) {
  const box = $(id);
  const fresh = el('div', {}, nodes);
  if (box.innerHTML === fresh.innerHTML) return;
  const at = box.contains(document.activeElement) ? document.activeElement : null;
  const same = (a) => (a.tagName === at.tagName && (a.getAttribute('aria-label') || a.textContent) === (at.getAttribute('aria-label') || at.textContent));
  box.replaceChildren(...fresh.childNodes);
  if (at) [...box.querySelectorAll('a, h3')].find(same)?.focus({ preventScroll: true });
}

const signature = () => JSON.stringify([past(), reached, (last.report?.hosts || []).map((h) => (h.signs || []).map(over))]);

function draw() {
  const { report } = last;
  let state;
  let view = [];
  let gaps = [];
  let brief;
  if (!report) {
    state = [el('h2', {}, 'Not known'), warn(unknown())];
    brief = 'Not known.';
  } else if (past()) {
    state = [el('h2', {}, 'Not known'), warn(unknown())];
    brief = 'Not known now.';
    if (report.reflex !== 'on') {
      view = [p('When it was last heard, reflex was switched off.')];
    } else {
      const [hosts, none] = drawHosts();
      view = none ? [p('At that time nothing needed attention. That says nothing about now.')]
        : [el('h2', {}, `This is the past: what stood at ${time(report.made)}`), hosts];
    }
  } else if (report.reflex !== 'on') {
    state = [el('h2', {}, 'Switched off'), warn(OFF)];
    brief = 'Reflex is switched off.';
  } else {
    const [hosts, none] = drawHosts();
    const why = trouble();
    const n = (l) => (report.hosts || []).filter((h) => (l === 'act') === (h.level === 'act')).length + (report.left_out?.[l] || 0);
    state = [soft(`As of ${time(report.made)}. This page looks again every few seconds.`)];
    if (why) state.push(warn(why));
    if (none) {
      view = [el('h2', {}, why ? 'Nothing is known that needs attention' : 'Nothing needs attention'),
        p(why ? 'No host is at Watch or Act, but part of the network may not be seen now.' : 'No host is at Watch or Act now. This only holds for what is looked at; see below for what is not.')];
      brief = why ? 'Nothing is known that needs attention.' : 'Nothing needs attention.';
    } else {
      view = hosts;
      brief = `At Act: ${n('act').toLocaleString()}. At Watch: ${n('watch').toLocaleString()}.`;
    }
    gaps = drawGaps();
  }
  const mac = location.hash.slice(1);
  if (MAC.test(mac)) {
    const there = (report?.hosts || []).some((h) => h.device?.mac === mac);
    const sure = report?.reflex === 'on' && !past();
    if (!there) view.unshift(p(sure ? `Nothing stands for the device ${mac} now.` : `Whether anything stands for the device ${mac} is not known.`));
  }
  put('state', state);
  put('view', view);
  put('gaps', gaps);
  // It is read out, so only if it is something else.
  if ($('said').textContent !== brief) $('said').textContent = brief;
  drawn = signature();
  if (go) {
    go = false;
    const h = [...document.querySelectorAll('h3')].find((x) => x.dataset.mac === mac);
    h?.focus();
    h?.scrollIntoView();
  }
}

async function load() {
  turn += 1;
  const mine = turn;
  let why = '';
  try {
    const r = await fetch('/_hushwatch/attention', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(10000) });
    const v = await r.json().catch(() => ({}));
    if (mine !== turn) return;
    if (!r.ok) throw new Error(typeof v.error?.reason === 'string' ? v.error.reason : `the server answered ${r.status}`);
    if (!v.about) throw new Error('the answer makes no sense');
    last = { ...v, at: performance.now(), wall: Date.now() };
  } catch (e) {
    if (mine !== turn) return;
    why = `This page could not be loaded anew: ${plain(e.message)}`;
  }
  reached = !why;
  if ($('error').textContent !== why) $('error').textContent = why;
  $('error').hidden = !why;
  if (last) draw();
  else put('state', [el('h2', {}, 'Not known'), warn('Whether anything needs attention is not known: the server of this page gives no answer.')]);
}

window.addEventListener('hashchange', () => { go = MAC.test(location.hash.slice(1)); if (last) draw(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden) { if (last) draw(); load(); } });
setInterval(() => { if (!document.hidden) load(); }, 5000);
// What ends, ends without the server.
setInterval(() => { if (last && signature() !== drawn) draw(); }, 1000);
load();
