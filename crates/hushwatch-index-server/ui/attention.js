'use strict';
// Who is above Quiet, why, and what to look at first. This page only reads. What it says of
// a kind of sign are fixed texts that come with the report; all else in it may have been
// chosen by a stranger and goes through `said` (common.js).

// The engine calls every few seconds. After this long without it, what is here is the past.
const AWAY = 30e3;
// A server that was started so recently may just not have been called yet.
const YOUNG = 60e3;
const OURS = 600; // longest text of our own
const EVERY = 5e3; // from one question to the next
const PATIENCE = 10e3; // for an answer
const LOOK = 1e3; // how often it looks whether it is time for the next
// How old an answer can be though all goes well: the next one was only asked for when this one
// came, and may take as long. One that fails is known at once.
const OLDEST = 2 * PATIENCE + 2 * LOOK;
// Clocks that differ by more are worth a word.
const APART = 120e3;

let last = null; // the latest answer, and when it was asked for: { about, report, at, wall }
let reached = true; // whether the latest question was answered
let busy = false; // whether one is on its way
let asked = -EVERY; // when the latest was asked
let drawn = ''; // what depends on the time only, as it is on the screen
let go = MAC.test(location.hash.slice(1)); // the keyboard is to go to the device in the address

const own = (text) => plain(text, OURS);
const p = (...t) => el('p', {}, ...t);
const soft = (...t) => el('p', { class: 'soft' }, ...t);
const warn = (...t) => el('p', { class: 'warn' }, ...t);

// Time since the answer was asked for, as it can take long, and this computer can sleep in
// between. One of the two clocks may stand still meanwhile.
const passed = () => Math.max(0, performance.now() - last.at, Date.now() - last.wall);
const age = () => last.about.reported_ms_ago + passed();
// The time by the engine's clock, which all times in the report are from.
const now = () => last.report.made + age();
const past = () => last.about.away || age() > AWAY;
const over = (s) => s.until <= now();
// This page has nothing newer, whatever the engine did.
const deaf = () => !reached || passed() > OLDEST;

function title(h) {
  const d = h.device;
  if (d?.label) return [el('strong', {}, said(d.label)), ` (${plain(h.address)})`];
  if (d?.calls_itself) return ['calls itself ', said(d.calls_itself), ` (${plain(h.address)})`];
  if (d?.gateway_calls_it) return ['the gateway calls it ', said(d.gateway_calls_it), ` (${plain(h.address)})`];
  return [said(h.address)];
}

const anyOf = (all, more) => [all.map((d, i) => [i === 0 ? '' : i === all.length - 1 && !more ? ' or ' : ', ', called(d)]), more ? ` or one of ${more} more` : ''];

function called(d) {
  if (!d) return 'a device that the list of devices does not have, or not yet';
  const name = d.label ? [said(d.label), ' '] : d.calls_itself ? ['one that calls itself ', said(d.calls_itself), ' '] : d.gateway_calls_it ? ['one that the gateway calls ', said(d.gateway_calls_it), ' '] : [];
  return [name, `(${plain(d.mac)})`, d.behind ? ', or something whose traffic it passes on' : '', d.unsure ? ', which had more addresses than are kept, so maybe this one' : ''];
}

// Who had the address when this sign was seen, for a host that has not been one device.
function owner({ by, more, all }) {
  if (!by?.length) return p('Who had this address then is not known.');
  if (by.length + (more || 0) > 1) return p('Then it was that of ', anyOf(by, more), '. Which one did this, nobody can say.');
  return p('Then it was that of ', called(by[0]), all ? '.' : ', but not for all of that time, or that is not known.');
}

function sign(s, whose) {
  const text = Object.hasOwn(last.report.signs || {}, s.name) ? last.report.signs[s.name] : null;
  const ended = over(s);
  const sources = (s.sources || []).map((x, i) => [i ? ', ' : '', x === 'hushwatch' ? 'a report of hushwatch itself' : said(x)]);
  const proof = s.name === 'log' ? badge('told by the machine that was tried') : badge('answered');
  const until = !ended ? `counts until ${time(s.until)}` : past() ? `counted until ${time(s.until)}, unless it was seen again` : `ended ${time(s.until)}`;
  return el('li', { class: ended ? 'ended' : '' },
    el('div', {}, el('strong', { class: 'what' }, text ? own(text.title) : ['A sign that this page does not know: ', said(s.name)]), ' ',
      s.vote ? proof : badge('could be made up'), ended ? badge('ended') : null),
    s.what ? p('Latest: ', said(s.what)) : null,
    s.report ? p('Reported as ', said(s.report)) : null,
    whose ? owner(s.had || {}) : null,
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
  const where = h.inside ? 'In the home' : 'Not in the networks of the home';
  const mac = MAC.test(h.device?.mac) ? h.device.mac : null;
  const notes = [];
  const by = h.now?.by || [];
  const several = h.inside && h.device === undefined && (by.length > 0 || signs.some((x) => x.had?.by?.length));
  if (mac && h.device.behind) notes.push(p('This device passes on the traffic of others. It may be one of those.'));
  else if (h.device === null) notes.push(p('The list of devices does not have this device yet, or it was just deleted there.'));
  else if (several) {
    notes.push(p('No device is named above, because the list of devices does not have one and the same for this address from the first sign until now. At each sign it says whose it was then, as far as the list knows.'));
    notes.push(!by.length ? p('Now it is that of no device in the list.')
      : by.length + (h.now.more || 0) > 1 ? p('Now it may be that of ', anyOf(by, h.now.more), '. Nobody can say which.')
        : p('Now it is that of ', called(by[0]), '. That does not mean that this one did it.'));
  } else if (h.inside && !mac) notes.push(p('The list of devices does not say who has this address, or who had it.'));
  if (!h.inside) {
    notes.push(p('This address is not in the networks that the settings call the home. Strangers try every address on the internet, and one of your devices may also have called this one. Check which of yours it had to do with.'));
    if (/:/.test(h.address)) notes.push(p('It may still be one of your own devices: with IPv6 they often have public addresses. If this one begins as theirs do, name that network as internal under [rules] in the settings.'));
    // A stranger comes with the hardware address of the router.
    const seen = [h.now, ...signs.map((x) => x.had)].flatMap((x) => x?.by || []).filter((d) => d);
    const each = seen.filter((d, i) => seen.findIndex((x) => x.mac === d.mac) === i).slice(0, 4);
    if (each.length) notes.push(p('The list of devices saw this address with ', anyOf(each, 0), '. That is one of your own devices, or only the router through which a stranger was reached.'));
  }
  const ended = signs.filter(over).length;
  if (ended && !past()) notes.push(p(ended === signs.length ? 'All of this has ended.' : 'Something of this has ended, so the level may be lower now.'));
  const search = encodeURIComponent(JSON.stringify({ index: 'hushwatch-detections-*', q: '', range: '24h', from: '', to: '', filters: [{ field: 'entity', value: `addr:${h.address}`, not: false }] }));
  const about = plain(h.address);
  return el('article', { class: `${h.level === 'act' ? 'act' : 'watch'} ${past() ? 'past' : ''}` },
    el('h3', { tabindex: -1, 'data-mac': mac }, badge(level, h.level === 'act' ? 'bad' : 'good'), ' ', title(h)),
    p(since, ' ', where, '.'), notes,
    el('ul', {}, signs.map((x) => sign(x, several))),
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
  if (r.placeless) lacks.push(warn(`At least ${count(r.placeless, 'more host', 'more hosts')} tried to log in at a decoy with a planted name in the last 24 hours, and there was no room to follow them. They are only in the reports, as reflex_act.`));
  if (r.votes_lost) lacks.push(warn('In the last 24 hours there was no room for all that was found, so a host that should be at Act may be missing here.'));
  if (full.inside || full.outside) lacks.push(warn(`All places for hosts ${full.inside && full.outside ? 'in the home and outside' : full.inside ? 'in the home' : 'outside'} are taken, so some may be missing here.`));
  if (all.length) {
    out.push(soft('Act comes before Watch, and then the newest change is first: a new level, or a new sign.'),
      soft('"Could be made up": the sensor only listens. Another device may have sent this in the name of this one, or it is only unusual. It never leads to Act. "Answered": there was an exchange with answers, which is much harder to make up. "Told by the machine that was tried": the machine at which somebody tried to log in reported it, and named this address. It is not this host that said so.'));
  }
  out.push(
    part('Act', of('act').length + left.act, p('Two kinds of evidence that do not depend on each other, or a login at a decoy with a planted name. Look at these first. ', NOTHING), of('act')),
    part('Watch', of('watch').length + left.watch, p('Worth a look, and no proof that anything is wrong. ', NOTHING), of('watch')));
  return [[lacks, out].flat(Infinity), !all.length && !left.act && !left.watch];
}

const LOOKS = {
  connections: { none: 'No records of connections are read, so scans are not seen. An input with silent_secs = 0 does not count.' },
  signatures: { none: 'No signatures of known attacks are read. An input with silent_secs = 0 does not count, nor alerts of Wazuh without wazuh_rules under [rules.signatures].' },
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
  profiles: { off: 'Nobody is told when a device with a single purpose asks for a new name: that is switched off.', trouble: 'The kinds of devices cannot be used, so nobody is told when a device with a single purpose asks for a new name. The log of the engine says why.' },
};

function look(l) {
  if (l.state === 'on') return null;
  const text = Object.hasOwn(LOOKS, l.name) && Object.hasOwn(LOOKS[l.name], l.state) ? LOOKS[l.name][l.state] : null;
  if (!text) return el('li', {}, said(l.name), ': ', said(l.state));
  return el('li', {}, typeof text === 'function' ? text(l.learning) : text);
}

// What takes away from "nothing needs attention". The engine decides what does, so that the
// mark at the links to this page says the same. Some are told beside the hosts.
const names = (d) => [d.sources.map((x, i) => [i ? ', ' : '', said(x)]), d.more ? ` and ${d.more} more` : ''];
const DOUBTS = {
  reading: () => 'The engine is still reading older records, so the newest are not in here yet.',
  no_sources: () => 'It is not known yet which sources are heard.',
  no_connections: () => 'No records of connections are read, so nobody would notice a scan.',
  no_signatures: () => 'No signatures of known attacks are read, so nobody would notice one of those.',
  never_heard: (d) => ['Never heard: ', names(d), '. What only this would tell is missing here. If you do not have it, take it out of the settings of the engine.'],
  silent: (d) => ['Silent for too long: ', names(d), '. A silent sensor looks like a quiet network, so something may be missing here.'],
  overdue: (d) => ['Not heard for longer than usual: ', names(d), '. The engine may have been started only just now, and cannot say yet whether this is silent. Until then something may be missing here.'],
  deaf: (d) => ['No packets arrive at: ', names(d), '. The sensor runs, but says itself that it sees no traffic, as if a cable were pulled or the mirror port switched off. So nobody would notice a scan or an attack there. Check the cable, the mirror port of the switch, and the sensor.'],
  no_word: (d) => ['Not known whether packets arrive at: ', names(d), '. The sensor runs, but has not said lately how many packets it saw. After a start that takes some minutes. If this stays, its statistics are missing.'],
  nothing_from: (d) => ['Never a record of a connection from: ', names(d), '. The source is heard, but this file of it was always empty, so nobody would notice a scan there. If you do not have it, take it out of the settings of the engine.'],
  votes_lost: null, placeless: null, full: null,
};

const doubtful = () => !Array.isArray(last.report.doubts) || last.report.doubts.length > 0;

function trouble() {
  const all = last.report.doubts;
  const out = deaf() ? ['This page gets no answer from its server now, so there may be news that are not in here.'] : [];
  if (!Array.isArray(all)) return [...out, 'Whether something is missing here is not known.'];
  for (const d of all) {
    if (!Object.hasOwn(DOUBTS, d.why)) out.push(['Something may be missing here: ', said(d.why)]);
    else if (DOUBTS[d.why]) out.push(DOUBTS[d.why]({ ...d, sources: d.sources || [] }));
  }
  return out;
}

const missed = (s) => s.state === 'never_heard' && s.limit_secs !== null && s.limit_secs !== undefined;

function drawGaps() {
  const r = last.report;
  const sources = Object.entries(r.sources || {}).sort(([a], [b]) => (a < b ? -1 : 1));
  const heard = sources.slice(0, 100).map(([name, s]) => {
    const silent = s.state === 'silent' || missed(s);
    const when = s.state === 'never_heard' ? `never heard${silent ? ', and it should have been' : ''}` : `last heard ${time(r.made - (s.silent_secs || 0) * 1000)}`;
    return el('li', { class: silent ? 'bad' : '' }, said(name), `: ${when}${s.state === 'silent' ? ', silent for too long' : ''}`);
  });
  if (sources.length > 100) heard.push(el('li', {}, `and ${sources.length - 100} more`));
  const never = sources.filter(([, s]) => s.state === 'never_heard' && !missed(s)).length;
  const looks = Array.isArray(r.looks) ? r.looks.map(look) : [el('li', {}, 'Which detectors are on is not known.')];
  if (never) looks.push(el('li', {}, `${count(never, 'source was', 'sources were')} never heard. That is normal for a decoy that nobody touched.`));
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
  if (deaf()) return `This page got no answer from its server for ${span(passed())}, or this computer slept. What it knows is from ${time(report.made)}. What stands now is not known, and neither is whether the engine runs.`;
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

const signature = () => JSON.stringify([past(), deaf(), (last.report?.hosts || []).map((h) => (h.signs || []).map(over))]);

// All times in the report are by the clock of the engine.
function clocks() {
  const apart = Math.abs(now() - Date.now());
  return apart > APART ? [warn(`The clocks of the engine and of this computer are ${span(apart)} apart, so one of them is wrong. All times here are by the clock of the engine.`)] : [];
}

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
    state = [el('h2', {}, 'Not known'), warn(unknown()), clocks()];
    brief = 'Not known now.';
    if (report.reflex !== 'on') {
      view = [p('When it was last heard, reflex was switched off.')];
    } else {
      const [hosts, none] = drawHosts();
      view = none ? [p(`At that time ${doubtful() ? 'nothing was known that needed attention' : 'nothing needed attention'}. That says nothing about now.`), hosts]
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
    state.push(clocks(), why.map((x) => warn(x)));
    const calm = !why.length && !doubtful();
    if (none) {
      view = [el('h2', {}, !calm ? 'Nothing is known that needs attention' : 'Nothing needs attention'),
        p(!calm ? 'No host is at Watch or Act, but something may be missing here, for the reasons given on this page.' : 'No host is at Watch or Act now. This only holds for what is looked at; see below for what is not.'), hosts];
      brief = !calm ? 'Nothing is known that needs attention.' : 'Nothing needs attention.';
    } else {
      view = hosts;
      brief = `At Act: ${n('act').toLocaleString()}. At Watch: ${n('watch').toLocaleString()}.${calm ? '' : ' Something may be missing.'}`;
    }
    gaps = drawGaps();
  }
  const mac = location.hash.slice(1);
  if (MAC.test(mac)) {
    const there = (report?.hosts || []).some((h) => h.device?.mac === mac);
    const sure = report?.reflex === 'on' && !past();
    const maybe = (report?.hosts || []).some((h) => h.inside && [h.now, ...(h.signs || []).map((x) => x.had)].some((x) => x?.by?.some((d) => d?.mac === mac)));
    if (!there) view.unshift(p(maybe ? `The device ${mac} has or had an address for which something stands. Whether that was its doing, nobody can say; see below.` : sure ? `Nothing stands for the device ${mac} now.` : `Whether anything stands for the device ${mac} is not known.`));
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

// One question at a time: a slow server must not be asked anew before it has answered, or no
// answer would ever count.
async function load() {
  if (busy) return;
  busy = true;
  let why = '';
  const [at, wall] = [performance.now(), Date.now()];
  asked = at;
  const late = (e) => e.name === 'TimeoutError' || e.name === 'AbortError';
  try {
    const r = await fetch('/_hushwatch/attention', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(PATIENCE) });
    const v = await r.json().catch((e) => { if (late(e)) throw e; return {}; });
    if (!r.ok) throw new Error(typeof v.error?.reason === 'string' ? v.error.reason : `the server answered ${r.status}`);
    if (!v.about) throw new Error('the answer makes no sense');
    last = { ...v, at, wall };
  } catch (e) {
    why = `This page could not be loaded anew: ${late(e) ? `no answer within ${span(PATIENCE)}` : plain(e.message)}`;
  }
  busy = false;
  reached = !why;
  if ($('error').textContent !== why) $('error').textContent = why;
  $('error').hidden = !why;
  if (last) draw();
  else put('state', [el('h2', {}, 'Not known'), warn('Whether anything needs attention is not known: the server of this page gives no answer.')]);
}

window.addEventListener('hashchange', () => { go = MAC.test(location.hash.slice(1)); if (last) draw(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden) { if (last) draw(); load(); } });
setInterval(() => {
  if (!document.hidden && performance.now() - asked >= EVERY) load();
  // What ends, ends without the server.
  if (last && signature() !== drawn) draw();
}, LOOK);
load();
