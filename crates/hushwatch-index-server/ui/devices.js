'use strict';
// Nearly every text here was chosen by a stranger: a device names itself, and
// so does the place it talks to. Such a text reaches the page only through
// `said` or `plain`, which spell out what is invisible or changes the direction
// of writing, and only as text, never as HTML.

const $ = (id) => document.getElementById(id);
const WEEK = 7 * 86400e3;
const STEP = 50;
const LONGEST = 200;
// Without a new record for this long something is wrong. One comes every minute.
const OLD = 180e3;
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
// Control, format, private and unassigned characters, separators, what is
// ignored or empty when shown, and every space but the plain one.
const ODD = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/u;
const MARK = /\p{M}/u;

let page = null; // what the server said last
let shown = ''; // what is on the screen, to leave it alone if nothing is new
let display = null; // the hardware address of the device on the screen
let form = null; // what the form for changes is about: { mac, touched() }
const PATIENCE = 15e3; // for one answer
let read = null; // when the server was asked for `page`, by two clocks: { at, wall }
let asking = null; // what ends the load that runs, or null
let due = false; // what the person still waits to see on the screen
let busy = false; // an order is running
let keep = false; // the next change of the address is the page's own
let lost = false; // the last load failed
const room = {}; // how many entries of each list are shown
let owner = null; // the owner's sign-in, only in memory and not for long
let forget = 0;

function el(name, attrs = {}, ...children) {
  const e = document.createElement(name);
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v === 'function') e.addEventListener(k, v);
    else if (v !== null && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...children.flat(Infinity).filter((c) => c !== null).map((c) => (c instanceof Node ? c : String(c))));
  return e;
}

// The text in pieces: [is it spelled out, piece].
function pieces(text) {
  const out = [];
  let n = 0;
  let marks = 0;
  for (const c of String(text)) {
    if (n === LONGEST) { out.push([true, 'and more']); break; }
    n += 1;
    marks = MARK.test(c) ? marks + 1 : 0;
    // Two marks on a letter are writing. More of them cover other lines.
    const odd = ODD.test(c) || marks > 2;
    const s = odd ? `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}` : c;
    if (!odd && out.length && !out[out.length - 1][0]) out[out.length - 1][1] += s;
    else out.push([odd, s]);
  }
  return out;
}

const plain = (text) => pieces(text).map(([odd, s]) => (odd ? `[${s}]` : s)).join('');
// Kept apart from the words around it, so that it cannot turn them around.
const said = (text) => el('bdi', { class: 'said' }, pieces(text).map(([odd, s]) => (odd ? el('span', { class: 'odd', title: 'a character that cannot be seen' }, `[${s}]`) : s)));

const time = (ms) => {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};
function span(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 120) return `${s} s`;
  if (s < 7200) return `${Math.floor(s / 60)} min`;
  if (s < 172800) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} days`;
}
// An older engine may leave a number out.
const count = (n, one, many) => `${(n || 0).toLocaleString()} ${n === 1 ? one : many}`;
// The engine's clock at the time of the record, which the times in it are from.
const now = () => page.list.made;

// Time since the server was asked for what is shown: its answer can take long, and this
// computer can sleep, in which not every clock goes on.
const passed = () => Math.max(0, performance.now() - read.at, Date.now() - read.wall);

// Gives up a server that does not answer, or whatever waits for it would wait for good.
async function ask(path, options = {}, end = new AbortController()) {
  const late = setTimeout(() => end.abort(), PATIENCE);
  let r; let v;
  try {
    r = await fetch(`/_hushwatch/devices${path}`, { credentials: 'same-origin', cache: 'no-store', ...options, signal: end.signal });
    v = await r.json().catch(() => ({}));
  } catch (e) {
    if (!end.signal.aborted) throw e;
  } finally {
    clearTimeout(late);
  }
  if (end.signal.aborted) {
    const e = new Error(`the server has not answered for ${PATIENCE / 1000} seconds`);
    e.late = true;
    throw e;
  }
  if (r.ok) return v;
  const e = new Error(typeof v.error?.reason === 'string' ? v.error.reason : `the server answered ${r.status}`);
  e.status = r.status;
  throw e;
}

function tell(text) { $('said').textContent = text; }

function fail(text) {
  $('error').textContent = text;
  $('error').hidden = !text;
}

// The first entries, and a button for more.
function some(key, items, draw, name = 'ul', attrs = {}) {
  const list = el(name, attrs);
  const rest = el('button', { type: 'button', click: () => { room[key] = (room[key] || STEP) + STEP; more(true); } });
  let n = 0;
  const more = (focus) => {
    const first = n;
    for (; n < Math.min(items.length, room[key] || STEP); n += 1) list.append(draw(items[n]));
    rest.hidden = n >= items.length;
    rest.textContent = `Show more (${(items.length - n).toLocaleString()} left)`;
    if (focus) list.children[first]?.querySelector('a, button')?.focus();
  };
  more(false);
  return [name === 'tbody' ? el('table', {}, list) : list, rest];
}

const badge = (text, kind = '') => el('span', { class: `badge ${kind}` }, text);

// What a device is called, by whom. Only what the owner typed stands alone.
function title(d) {
  if (d.label) return [el('strong', {}, said(d.label))];
  if (d.calls_itself) return ['calls itself ', said(d.calls_itself)];
  if (d.gateway_calls_it) return ['the gateway calls it ', said(d.gateway_calls_it)];
  return [d.mac];
}

// The same with the hardware address, which no other device has.
const called = (d) => [title(d), d.label || d.calls_itself || d.gateway_calls_it ? ` (${d.mac})` : ''];

function link(mac) {
  const d = page.list.devices.find((x) => x.mac === mac);
  return d ? el('a', { href: `#${mac}` }, called(d)) : mac;
}

function badges(d) {
  return [
    now() - d.first < WEEK ? badge('new', 'good') : null,
    d.confirmed === null ? badge('not confirmed') : null,
    d.passes_on ? badge('passes on traffic of others') : null,
    d.disputed ? badge('address disputed', 'bad') : null,
  ];
}

function row(d) {
  const facts = [d.mac];
  if (d.address) facts.push(d.address);
  const extra = d.label && d.calls_itself ? [' \u00b7 calls itself ', said(d.calls_itself)] : [];
  return el('li', {}, el('a', { href: `#${d.mac}` }, title(d)), ' ', badges(d),
    el('div', { class: 'soft' }, facts.join(' \u00b7 '), extra),
    el('div', { class: 'soft' }, `first seen ${time(d.first)} \u00b7 last seen ${time(d.last)}`));
}

function part(name, about, ...body) {
  return el('section', {}, el('h2', {}, name), about ? el('p', { class: 'soft' }, about) : null, ...body);
}

const DONE = { confirmed: 'confirmed', named: 'named and confirmed', single: 'marked as having a single purpose:', several: 'marked as having no single purpose:', kind: 'said what kind of device it is:', deleted: 'deleted a device', missing: 'asked to delete a device that was not there' };
// What to call a kind. An engine of another version may know other ones.
const kindOf = (name) => (page.list.kinds || []).find((k) => k.name === name)?.title ?? name;
function change(c) {
  const known = Object.hasOwn(DONE, c.what) ? DONE[c.what] : 'changed something';
  const gone = c.what !== 'deleted' && c.what !== 'missing' && c.mac === null;
  return el('li', {}, `${time(c.at)}: `, said(c.by), ` ${known} `, c.mac ? link(c.mac) : gone ? 'a device that is deleted now' : null,
    c.what === 'kind' && c.mac ? [' is ', c.kind ? said(kindOf(c.kind)) : 'of no kind'] : null);
}

function same(s) {
  const how = s.one_after_the_other ? 'One was gone when the other came.' : 'Both were there at the same time.';
  return el('li', {}, link(s.devices[0]), ' and ', link(s.devices[1]), ' both call themselves ', said(s.name), `. ${how}`);
}

// What the list is worth: how old it is, and whether the sources are heard.
function drawState() {
  const { about, list } = page;
  const lines = [];
  const warn = (...t) => lines.push(el('p', { class: 'warn' }, ...t));
  if (!list) {
    warn(about.engine_away ? 'The engine has not reported since the server of this page was started. ' : 'The engine is running and has not handed over its record yet. ',
      'So there is nothing to show; that does not mean that there are no devices.');
    $('state').replaceChildren(...lines);
    return;
  }
  const age = about.list_ms_ago + passed();
  if (about.engine_away) {
    warn(`The engine is not running: it was last heard ${span(about.engine_called_ms_ago + passed())} ago. What you see is as old as that, and nothing can be changed until it runs again.`);
  } else if (about.list_ms_ago > OLD) {
    // As the server said, for if that is what does not answer, it is not the engine's fault.
    warn(`The engine is running, but its last record is ${span(age)} old. Its log says why.`);
  }
  lines.push(el('p', {}, `As of ${time(list.made)}, ${span(age)} ago.`));
  const sources = Object.entries(list.sources || {}).sort(([a], [b]) => (a < b ? -1 : 1));
  let quiet = false;
  const heard = sources.slice(0, 100).map(([name, s]) => {
    const never = s.state === 'never_heard';
    const silent = s.state === 'silent';
    quiet ||= silent;
    const when = never ? 'never heard' : `heard ${span((s.silent_secs || 0) * 1000 + age)} ago`;
    return el('li', { class: silent ? 'bad' : '' }, said(name), `: ${when}${silent ? ', too long' : ''}`);
  });
  if (quiet) warn('A source is silent. A silent sensor looks like a quiet network, so devices may be missing here.');
  lines.push(el('h2', {}, 'Sources'), el('ul', { class: 'inline' }, heard),
    el('p', { class: 'soft' }, 'The sensor only sees what passes the gateway. Two devices that talk directly within one network are not seen.'));
  $('state').replaceChildren(...lines);
}

function drawList() {
  const { list } = page;
  const text = $('text').value.trim().toLowerCase();
  const hit = (d) => [d.mac, d.address, d.label, d.calls_itself, d.gateway_calls_it].some((x) => x && x.toLowerCase().includes(text));
  const all = list.devices.filter(hit);
  const of = (f) => all.filter(f);
  const open = of((d) => !d.made_up && d.confirmed === null);
  const phones = of((d) => d.made_up);
  const known = of((d) => !d.made_up && d.confirmed !== null);
  const s = list.status || {};
  const group = (key, items, none) => (items.length ? some(key, items, row, 'ul', { class: 'rows' }) : [el('p', {}, text ? 'None with this text.' : none)]);
  const parts = [
    part(`Not confirmed yet (${open.length})`, 'Newest first. Open one to say what it is.', ...group('open', open, 'Every device here is confirmed.')),
    part(`With an address they made up (${phones.length})`,
      `Mostly phones. They use another address in each network and may change it, so one phone can be here more than once. Dropped ${list.made_up_days} days after they were last seen, unless confirmed.`,
      ...group('phones', phones, 'None.')),
    part(`Confirmed (${known.length})`, null, ...group('known', known, 'None yet.')),
  ];
  if (list.may_be.length && !text) {
    parts.push(part('May be the same device', 'Only a suggestion. Anybody can choose a name, so it proves nothing, and nothing is put together here.', ...some('same', list.may_be, same)));
  }
  if (!text) {
    const today = s.guests_today || 0;
    const before = s.guests_the_day_before;
    parts.push(part('Guests', null, el('p', {}, list.guests_known
      ? `${count(today, 'guest', 'guests')} today${typeof before === 'number' ? `, ${before.toLocaleString()} the day before` : ''}. Guests are counted, not described.`
      : 'No guest network is set, so guests are listed like everybody else.')));
    const notes = [];
    const note = (n, t) => { if (n > 0) notes.push(el('li', {}, t)); };
    note(s.disputed_addresses, `${count(s.disputed_addresses, 'address is', 'addresses are')} disputed: more than one device may be using it, so what comes from there is written down for none.`);
    note((s.events_without_room || 0) + (s.events_without_room_made_up || 0), 'There was no room for some new devices, so this list is not complete.');
    note(s.leases_from_other_servers, 'Addresses were given out by a DHCP server that is not in the settings.');
    note(s.save_errors, 'The engine could not save its record at times. Its log says why.');
    note(s.unreadable_files, 'The files of some devices were damaged. They are recorded anew.');
    if (notes.length) parts.push(part('Good to know', null, el('ul', {}, notes)));
    if (list.changes.length) parts.push(part('Changes', null, ...some('changes', [...list.changes].reverse(), change)));
  }
  $('view').replaceChildren(...parts);
}

const table = (key, heads, items, cells) => {
  const [t, rest] = some(key, items, (x) => el('tr', {}, cells(x).map((c) => el('td', {}, c))), 'tbody');
  t.prepend(el('thead', {}, el('tr', {}, heads.map((h) => el('th', { scope: 'col' }, h)))));
  return [t, rest];
};

function drawDevice(d) {
  const old = now() - d.first > WEEK;
  // Only news if the device itself is not new.
  const fresh = (ms) => (old && now() - ms < WEEK ? [' ', badge('new', 'good')] : []);
  const day = (x) => fresh(Date.parse(`${x.first}T00:00:00Z`));
  const unsure = (x) => (x.unsure ? ' (or what is behind it)' : '');
  const parts = [el('p', {}, el('a', { href: '#' }, 'All devices')),
    el('h2', { id: 'title', tabindex: -1 }, title(d)), el('p', {}, badges(d)),
    // The form is below lists that can be long.
    el('p', {}, el('button', { type: 'button', id: 'to-form', click: () => $('name')?.focus() }, d.confirmed === null ? 'Name or confirm it' : 'Change it'))];
  const facts = [['Hardware address', d.mac + (d.made_up ? ' (made up by the device)' : '')], ['First seen', time(d.first)], ['Last seen', time(d.last)],
    ['Confirmed', d.confirmed === null ? 'not yet' : time(d.confirmed)],
    ['Single purpose', d.single ? 'yes' : 'no'],
    ['Kind', d.kind ? said(kindOf(d.kind)) : 'not said']];
  if (d.vlans.length) facts.push(['VLAN', d.vlans.map((v) => v.id).join(', ')]);
  if (d.dhcp) {
    const h = d.dhcp;
    facts.push(['DHCP', `${count(h.exchanges, 'exchange', 'exchanges')}, last ${time(h.last)}${h.server ? `, server ${h.server}` : ''}${h.requested ? `, asked for ${h.requested}` : ''}`]);
  }
  parts.push(el('dl', {}, facts.map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));
  if (d.passes_on) {
    parts.push(el('p', {}, d.passing
      ? `It was seen with addresses that cannot be its own, ${time(d.passing.first)} to ${time(d.passing.last)}. It passes on traffic of others, as a router does, or somebody forged a packet.`
      : 'The settings say that it is a router. It passes on traffic of others.'));
  }
  if (d.may_be.length) {
    parts.push(part('May be the same device as another one', 'Only a suggestion. A name proves nothing, and nothing is put together here.', el('ul', {}, d.may_be.map(same))));
  }
  parts.push(part('Names', 'A device can call itself anything.', d.names.length
    ? table('names', ['Name', 'First', 'Last'], d.names, (n) => [[n.by === 'itself' ? 'calls itself ' : 'the gateway calls it ', said(n.text), fresh(n.first)], time(n.first), time(n.last)])
    : el('p', {}, 'It gave none.')));
  const how = { given: 'was given', behind: 'behind it was', seen: 'was seen with' };
  parts.push(part('Addresses', null, d.addresses.length
    ? table('addresses', ['Address', 'From', 'To'], [...d.addresses].sort((a, b) => b.to - a.to), (a) => [
      [`${how[a.how] || ''} ${a.address}`, fresh(a.from), a.disputed ? [' ', badge('disputed', 'bad'), ' another device uses it too'] : []], time(a.from), time(a.to)])
    : el('p', {}, 'None known.')));
  if (d.services.length) {
    const proto = { 6: 'tcp', 17: 'udp' };
    parts.push(part('Offers', 'Somebody asked there and was answered.', table('services', ['Service', 'First day', 'Last day'], d.services,
      (o) => [[`${proto[o.proto] || `protocol ${o.proto}`} ${o.port}${unsure(o)}`, day(o)], o.first, o.last])));
  }
  const to = (t) => (t.name !== undefined ? said(t.name) : t.device ? ['device ', link(t.device), t.behind ? ' or what is behind it' : ''] : t.address);
  parts.push(part(`Talks to (${d.talks.length})`, `Kept for ${page.list.destination_days} days after the last contact, by the day (UTC).`, d.left_out
    ? el('p', {}, 'Left out here, because the record is very large. The command "hushwatch-engine devices" shows them.')
    : d.talks.length ? table('talks', ['To', 'First day', 'Last day'], d.talks, (t) => [[to(t), unsure(t), day(t)], t.first, t.last]) : el('p', {}, 'Nobody that was seen.')));
  if (d.not_kept) parts.push(el('p', {}, `${count(d.not_kept, 'time', 'times')} an address, a service or a destination found no room.`));
  if (d.changes.length) parts.push(part('Changes', null, el('ul', {}, [...d.changes].reverse().map(change))));
  $('view').replaceChildren(...parts);
}

function signed() {
  if (Date.now() > forget) owner = null;
  return owner;
}

// A change goes with the owner's sign-in, also when the page is open as reader.
// Then nothing the browser remembers is sent.
function as() {
  return signed() ? { credentials: 'omit', headers: { authorization: owner } } : { headers: {} };
}

// What the address names, which is ahead of the screen while a page loads.
const asked = () => location.hash.slice(1);

// Nobody knows what became of an order without an answer.
async function askOrder(path, options) {
  try {
    return await ask(path, options);
  } catch (e) {
    if (e.late) e.message += '. Look again later whether it was changed';
    throw e;
  }
}

async function order(mac, what, body) {
  if (mac !== display || mac !== asked()) throw new Error('this form was about another device than the one you asked for. Nothing was changed');
  const who = as();
  forget = Date.now() + 900e3;
  const r = await askOrder(`/${mac}/${what}`, {
    ...who, method: 'POST', headers: { ...who.headers, 'content-type': 'application/json', 'x-hushwatch': 'change' }, body: JSON.stringify(body),
  });
  for (let i = 0; i < 120; i += 1) {
    await new Promise((f) => { setTimeout(f, 500); });
    const o = await askOrder(`/order/${encodeURIComponent(r.order)}`, who);
    if (o.state === 'done') return;
    if (o.state === 'failed') throw new Error(plain(o.text));
    if (o.state === 'unknown') break;
  }
  throw new Error('the engine has not answered. Look again later whether it was changed');
}

function drawChange(d) {
  const { about } = page;
  const box = $('change');
  const may = about.may_change;
  const name = el('input', { id: 'name', maxlength: 64, autocomplete: 'off', spellcheck: 'false' });
  name.value = d.label || '';
  name.defaultValue = name.value;
  const user = el('input', { id: 'owner', autocomplete: 'username', spellcheck: 'false', value: 'owner' });
  const pass = el('input', { id: 'password', type: 'password', autocomplete: 'current-password' });
  const sign = el('fieldset', { hidden: may || !!signed() }, el('legend', {}, 'Sign in to change something'),
    el('p', { class: 'soft' }, 'This page is open for looking only. The password is kept until you leave or reload the page, at most 15 minutes after the last change.'),
    el('label', {}, 'User ', user), ' ', el('label', {}, 'Password ', pass));
  const run = async (what, body, then) => {
    if (busy) return;
    fail('');
    if (!may && !signed()) {
      sign.hidden = false;
      if (!pass.value) { pass.focus(); fail('Type the password of the owner first.'); return; }
      const bytes = new TextEncoder().encode(`${user.value}:${pass.value}`);
      owner = `Basic ${btoa(String.fromCharCode(...bytes))}`;
      forget = Date.now() + 900e3;
    }
    busy = true;
    lock();
    name.readOnly = true;
    // The person may go on to another device before the answer comes.
    const here = () => asked() === d.mac;
    tell('Waiting for the engine');
    try {
      await order(d.mac, what, body);
      pass.value = '';
      sign.hidden = true;
      if (what === 'confirm') name.defaultValue = name.value;
      if (here()) {
        then();
      } else {
        tell(`${d.mac}: ${what === 'delete' ? 'the device was deleted.' : 'saved.'}`);
        load(false);
      }
    } catch (e) {
      if (e.status === 401 || e.status === 403) { owner = null; sign.hidden = may; }
      tell('');
      const why = e.status === 401 ? 'That user or password is not right. Nothing was changed.' : `Not done: ${e.message}`;
      fail(here() ? why : `${d.mac}: ${why}`);
    } finally {
      busy = false;
      name.readOnly = false;
      lock();
    }
  };
  // Also the form of another device, if that is what is there now.
  const lock = () => { for (const b of box.querySelectorAll('button')) b.disabled = busy; };
  const kept = page.alerts_kept_days ? `for ${count(page.alerts_kept_days, 'day', 'days')}` : 'until the disk space set for it is used up';
  const sure = el('div', { class: 'sure', hidden: true, role: 'group', 'aria-label': 'Delete this device' },
    el('p', {}, 'Delete ', called(d), '?'),
    el('p', {}, 'Everything in the record about it goes: its names, addresses and destinations, and its place among the destinations of others. If it is still on the network, it comes back as a new one.'),
    el('p', {}, `Not deleted: alerts and detections that name it, which are kept ${kept}, the logs of the manager and the sensor, and, if the engine is set to count behaviour over time, the counts for its addresses. That a device was deleted stays noted, with your name and without its address.`),
    el('button', { type: 'button', id: 'delete', class: 'danger', click: () => run('delete', {}, () => { keep = true; location.hash = ''; tell('The device was deleted.'); }) }, 'Delete it'), ' ',
    el('button', { type: 'button', id: 'keep', click: () => { sure.hidden = true; ask1.focus(); } }, 'Keep it'));
  const ask1 = el('button', { type: 'button', id: 'ask', click: () => { sure.hidden = false; $('keep').focus(); } }, 'Delete\u2026');
  // A name half typed stays, so this may not wait for a new form.
  let single = d.single;
  const label = () => (single ? 'It has more than one purpose' : 'It has a single purpose');
  const mark = el('button', { type: 'button', id: 'single', click: () => {
    const yes = !single;
    run('single', { yes }, () => { single = yes; mark.textContent = label(); tell('Saved.'); load(true); });
  } }, label());
  const kind = el('select', { id: 'kind' }, el('option', { value: '' }, 'none'),
    (page.list.kinds || []).map((k) => el('option', { value: k.name }, plain(k.title))));
  // One that this list does not have stays until it is changed.
  if (d.kind && ![...kind.options].some((o) => o.value === d.kind)) kind.append(el('option', { value: d.kind }, plain(d.kind)));
  let was = d.kind || '';
  kind.value = was;
  const checks = { on: 'Connections that do not fit this kind are reported. Nothing is blocked.',
    failed: 'Nothing is held against it now: there is a mistake in the file of your own rules. The log of the engine says where.' };
  // An older engine knows no kinds.
  const kinds = page.list.kinds ? el('form', { id: 'kinds', submit: (e) => {
    e.preventDefault();
    const to = kind.value;
    run('kind', { kind: to || null }, () => { was = to; tell('Saved.'); load(true); });
  } }, el('p', {}, el('label', {}, 'Kind of device ', kind), ' ', el('button', { type: 'submit' }, 'Save the kind')),
  el('p', { class: 'soft' }, Object.hasOwn(checks, page.list.profiles) ? checks[page.list.profiles] : 'Only a note: the engine is not set to hold connections against the kind of a device.')) : null;
  box.replaceChildren(...[el('h2', {}, d.confirmed === null ? 'What is it?' : 'Change'),
    el('form', { id: 'naming', submit: (e) => {
      e.preventDefault();
      run('confirm', { name: name.value }, () => { tell('Saved.'); load(true); });
    } }, sign, el('p', {}, el('label', {}, 'Name ', name), ' ', el('button', { type: 'submit' }, d.confirmed === null ? 'Confirm' : 'Save')),
    el('p', { class: 'soft' }, 'Such as "Printer in the hall". Confirming means that you know this device. It may be left without a name.')),
    el('p', {}, mark, ' ', el('span', { class: 'soft' }, 'For a camera, a television or a plug: then every name it asks for that it never asked for before is reported.')),
    kinds, ask1, sure].filter((x) => x));
  lock();
  form = { mac: d.mac, touched: () => !sure.hidden || pass.value !== '' || user.value !== user.defaultValue || name.value !== name.defaultValue || kind.value !== was };
}

function dropForm() {
  form = null;
  $('change').replaceChildren();
}

// Keeps what the person is doing in it, but never for another device.
function renewForm(d, how) {
  if (form?.mac === d.mac && (form.touched() || (!how && $('change').contains(document.activeElement)))) return false;
  drawChange(d);
  return true;
}

// Loads what the address names. `how` is false for the timer, 'moved' after the
// person went somewhere, and true if the same is to be shown anew. Only one runs
// at a time: the timer waits for it, however slow the server is, or no answer
// would ever be shown. What the person asks for ends it and takes its place.
async function load(how) {
  if (!how && asking) return;
  asking?.abort();
  const mine = asking = new AbortController();
  if (how && due !== 'moved') due = how;
  const mac = asked();
  const one = MAC.test(mac);
  const since = { at: performance.now(), wall: Date.now() };
  try {
    const p = await ask('', {}, mine);
    const d = one && p.list ? await ask(`/${mac}`, {}, mine).catch((e) => { if (e.status === 404) return null; throw e; }) : null;
    if (mine !== asking || mac !== asked()) return;
    page = p;
    read = since;
    if (lost) fail('');
    lost = false;
    drawState();
    const todo = due;
    due = false;
    const what = JSON.stringify([mac, p.list, d, p.about.may_change, $('text').value]);
    if (what === shown) return;
    shown = what;
    display = d ? d.mac : null;
    const at = document.activeElement?.getAttribute?.('href');
    if (!p.list) {
      $('view').replaceChildren();
    } else if (d) {
      drawDevice(d);
    } else if (one) {
      $('view').replaceChildren(el('p', {}, el('a', { href: '#' }, 'All devices')), el('h2', { id: 'title', tabindex: -1 }, 'There is no such device'), el('p', {}, `${mac} is not in the record. It was deleted, or dropped after it was not seen for long.`));
    } else {
      drawList();
    }
    const fresh = d ? renewForm(d, todo) : true;
    if (!d) dropForm();
    $('find').hidden = one;
    document.title = `${d ? plain(d.label || d.mac) : 'Devices'} - hushwatch`;
    // Whoever goes on by keyboard stays where he was.
    if (at && at !== '#') [...document.querySelectorAll('#view a')].find((a) => a.getAttribute('href') === at)?.focus();
    if (todo && one && fresh) $('title')?.focus();
    if (todo === 'moved') scrollTo(0, 0);
  } catch (e) {
    if (mine !== asking) return;
    lost = true;
    fail(`The devices could not be loaded: ${plain(e.message)}`);
  } finally {
    if (asking === mine) asking = null;
  }
}

$('find').addEventListener('submit', (e) => e.preventDefault());
$('text').addEventListener('input', () => { if (page?.list && !MAC.test(asked())) { drawList(); shown = ''; } });
window.addEventListener('hashchange', () => {
  // What is on the screen is not what was asked for any more.
  dropForm();
  display = null;
  shown = '';
  fail('');
  if (!keep && !busy) tell('');
  keep = false;
  load('moved');
});
function look() {
  if (document.hidden) return;
  // It gets older also while no answer comes.
  if (page) drawState();
  if (!busy) load(false);
}
setInterval(look, 10000);
document.addEventListener('visibilitychange', look);
load('moved');
