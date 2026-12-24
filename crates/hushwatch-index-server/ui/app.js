'use strict';
// Events hold text written by strangers. It only ever reaches the page
// through textContent and attributes set by name, never as HTML.

const $ = (id) => document.getElementById(id);
const TIME = '@timestamp';
const PAGE = 50;
const DEEPEST = 10000;
const SETS = [
  ['wazuh-alerts-*', 'Wazuh alerts', ['rule.description', 'rule.level', 'rule.groups', 'agent.name', 'data.srcip', 'data.dstip', 'location'],
    ['rule.level', 'rule.description', 'data.srcip']],
  ['hushwatch-detections-*', 'hushwatch detections', ['rule', 'confidence', 'entity'], ['rule', 'confidence', 'entity', 'summary']],
  ['*,-.*', 'Everything', ['_none'], []],
];
// Columns the index keeps for Wazuh alerts: the number of the message's
// template, the version of the masks it was made with, and the template.
const TEMPLATE = '@hushwatch:template';
const VERSION = `${TEMPLATE}_version`;
const TEXT = `${TEMPLATE}_text`;
const GROUPS = 200;
const SOURCES = 20;
const state = { index: SETS[0][0], view: 'events', q: '', range: '24h', from: '', to: '', filters: [], facets: null };
let shown = 0;
let turn = 0;

function el(name, attrs = {}, ...children) {
  const e = name === 'rect' ? document.createElementNS('http://www.w3.org/2000/svg', name) : document.createElement(name);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  e.append(...children.map((c) => (c instanceof Node ? c : String(c))));
  return e;
}

const set = () => SETS.find((s) => s[0] === state.index) || SETS[0];
const grouped = () => state.view === 'templates' && state.index === SETS[0][0];
const facets = () => (state.facets || set()[2]).filter((f) => f !== '_none');
const time = (ms) => {
  const d = new Date(ms);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};

async function ask(path, body) {
  const r = await fetch(path, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(body || {}),
  });
  const v = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(v.error?.reason || `the server answered ${r.status}`);
  return v;
}

function bounds() {
  const units = { m: 60e3, h: 3600e3, d: 86400e3 };
  const now = Date.now();
  if (state.range === 'all') return [null, null];
  if (state.range === 'set') return [state.from ? +new Date(state.from) : null, state.to ? +new Date(state.to) : null];
  return [now - parseInt(state.range, 10) * units[state.range.slice(-1)], now];
}

function query([from, to]) {
  const must = [];
  const not = [];
  if (from !== null || to !== null) {
    const r = { format: 'epoch_millis' };
    if (from !== null) r.gte = from;
    if (to !== null) r.lte = to;
    must.push({ range: { [TIME]: r } });
  }
  if (state.q.trim()) must.push({ query_string: { query: state.q, default_field: '_all', default_operator: 'AND' } });
  for (const f of state.filters) (f.not ? not : must).push({ term: { [f.field]: { value: f.value } } });
  return { bool: { filter: must, must_not: not } };
}

const STEPS = [1e3, 5e3, 10e3, 30e3, 60e3, 300e3, 600e3, 1800e3, 3600e3, 3 * 3600e3, 12 * 3600e3, 86400e3, 7 * 86400e3, 30 * 86400e3];

async function search() {
  const mine = ++turn;
  const path = `/${encodeURIComponent(state.index)}/_search?ignore_unavailable=true`;
  $('error').hidden = true;
  $('status').textContent = 'Searching';
  try {
    let span = bounds();
    if (span[0] === null || span[1] === null) {
      const r = await ask(path, { size: 0, query: query(span), aggs: { a: { min: { field: TIME } }, b: { max: { field: TIME } } } });
      span = [span[0] ?? r.aggregations.a.value ?? Date.now(), span[1] ?? r.aggregations.b.value ?? Date.now()];
    }
    const step = STEPS.find((s) => (span[1] - span[0]) / s <= 120) || 365 * 86400e3;
    const aggs = { time: { date_histogram: { field: TIME, fixed_interval: `${step}ms`, min_doc_count: 1 } } };
    facets().forEach((f, i) => { aggs[`f${i}`] = { terms: { field: f, size: 8 } }; });
    if (grouped()) Object.assign(aggs, GROUPING);
    const r = await ask(path, {
      size: grouped() ? 0 : PAGE, query: query(bounds()), aggs, track_total_hits: true,
      sort: [{ [TIME]: { order: 'desc', unmapped_type: 'date' } }],
    });
    if (mine !== turn) return;
    const total = r.hits.total.value;
    $('status').textContent = `${total.toLocaleString()} event${total === 1 ? '' : 's'} in ${r.took} ms`;
    drawChart(r.aggregations.time.buckets, span, step);
    drawFacets(r.aggregations);
    shown = 0;
    $('events').tBodies[0].replaceChildren();
    if (grouped()) {
      drawGroups(r.aggregations);
    } else {
      drawHead();
      addEvents(r.hits.hits, total);
    }
  } catch (e) {
    if (mine === turn) fail(e);
  }
}

function fail(e) {
  $('status').textContent = '';
  $('error').textContent = `The search failed: ${e.message}`;
  $('error').hidden = false;
}

async function more() {
  const mine = turn;
  try {
    const r = await ask(`/${encodeURIComponent(state.index)}/_search?ignore_unavailable=true`, {
      from: shown, size: Math.min(PAGE, DEEPEST - shown), query: query(bounds()), track_total_hits: true,
      sort: [{ [TIME]: { order: 'desc', unmapped_type: 'date' } }],
    });
    if (mine === turn) addEvents(r.hits.hits, r.hits.total.value);
  } catch (e) {
    fail(e);
  }
}

function drawChart(buckets, [from, to], step) {
  const chart = $('chart');
  const start = Math.floor(from / step) * step;
  const n = Math.max(1, Math.floor(to / step) - Math.floor(from / step) + 1);
  const max = Math.max(1, ...buckets.map((b) => b.doc_count));
  chart.setAttribute('viewBox', `0 0 ${n} 100`);
  chart.replaceChildren();
  for (const b of buckets) {
    const x = (b.key - start) / step;
    const h = (b.doc_count / max) * 100;
    const name = document.createElementNS('http://www.w3.org/2000/svg', 'title');
    name.textContent = `${time(b.key)}: ${b.doc_count.toLocaleString()}`;
    const zoom = () => {
      state.range = 'set';
      state.from = time(b.key).replace(' ', 'T');
      state.to = time(b.key + step).replace(' ', 'T');
      go();
    };
    chart.append(el('rect', { x: x + 0.08, y: 100 - h, width: 0.84, height: h }),
      el('rect', { x, y: 0, width: 1, height: 100, class: 'hit', onclick: zoom }, name));
  }
  const [a, b] = $('axis').children;
  a.textContent = time(from);
  b.textContent = `highest bar ${max.toLocaleString()}    ${time(to)}`;
}

function drawFacets(aggs) {
  $('facets').replaceChildren(...facets().map((f, i) => {
    const a = aggs[`f${i}`];
    const drop = () => { state.facets = facets().filter((x) => x !== f); if (!state.facets.length) state.facets = ['_none']; go(); };
    const rows = a.buckets.map((b) => {
      const v = b.key_as_string ?? b.key;
      return el('button', { type: 'button', class: 'facet', title: `Only ${v}`, onclick: () => addFilter(f, v, false) },
        el('span', {}, v), el('span', {}, b.doc_count.toLocaleString()));
    });
    if (a.sum_other_doc_count) rows.push(el('div', { class: 'facet' }, el('span', {}, 'other values'), el('span', {}, a.sum_other_doc_count.toLocaleString())));
    return el('section', {}, el('h2', {}, f, el('button', { type: 'button', 'aria-label': `Remove ${f}`, onclick: drop }, '\u00d7')), ...rows);
  }));
}

function addFilter(field, value, not) {
  if (!state.filters.some((f) => f.field === field && f.value === value && f.not === not)) state.filters.push({ field, value, not });
  go();
}

function at(o, path) {
  if (o == null || path === '') return o;
  if (Array.isArray(o)) return o.map((x) => at(x, path)).filter((x) => x !== undefined);
  if (path in o) return o[path];
  for (let i = path.indexOf('.'); i > 0; i = path.indexOf('.', i + 1)) {
    const v = o[path.slice(0, i)];
    if (v !== undefined && typeof v === 'object') return at(v, path.slice(i + 1));
  }
  return undefined;
}

const words = (v) => (v === undefined || v === null ? '' : typeof v === 'object' && !Array.isArray(v) ? JSON.stringify(v) : [].concat(v).join(', '));

const GROUPING = {
  groups: {
    terms: { field: TEMPLATE, size: GROUPS },
    aggs: {
      text: { terms: { field: TEXT, size: 1 } },
      from: { terms: { field: 'location', size: SOURCES }, aggs: { first: { min: { field: TIME } }, last: { max: { field: TIME } } } },
    },
  },
  versions: { terms: { field: VERSION, size: 10 } },
  none: { missing: { field: TEMPLATE } },
  dropped: { filter: { bool: { filter: [{ exists: { field: VERSION } }], must_not: [{ exists: { field: TEMPLATE } }] } } },
};

// One row for each template and source: the same words from another machine
// or file are another thing.
function drawGroups(aggs) {
  const rows = [];
  for (const g of aggs.groups.buckets) {
    const text = g.text.buckets[0]?.key ?? '';
    let rest = g.doc_count;
    for (const s of g.from.buckets) {
      rest -= s.doc_count;
      rows.push({ n: s.doc_count, first: s.first.value, last: s.last.value, id: g.key, source: s.key, text });
    }
    if (rest > 0) rows.push({ n: rest, first: null, last: null, id: g.key, source: null, text });
  }
  rows.sort((a, b) => b.n - a.n);
  const notes = [];
  const add = (n, what) => { if (n) notes.push(`${n.toLocaleString()} ${what}`); };
  add(aggs.groups.sum_other_doc_count, 'in rarer groups that are not listed');
  add(aggs.dropped.doc_count, 'without a group: their source, or all together, had used up the room for different messages');
  add(aggs.none.doc_count - aggs.dropped.doc_count, 'without a group: no message, or stored before messages were grouped');
  if (aggs.versions.buckets.length > 1) notes.push('the rules for grouping changed in this time, so the same message can be listed twice');
  $('status').append(...notes.map((n) => `; ${n}`));
  $('events').tHead.replaceChildren(el('tr', {}, ...['Count', 'First seen', 'Last seen', 'location', 'Message'].map((c) => el('th', {}, c))));
  $('events').tBodies[0].replaceChildren(...rows.map((r) => {
    const open = () => {
      state.view = 'events';
      const add = (field, value) => { if (!state.filters.some((f) => f.field === field && f.value === value && !f.not)) state.filters.push({ field, value, not: false }); };
      add(TEMPLATE, r.id);
      if (r.source !== null) add('location', r.source);
      go();
    };
    return el('tr', { class: 'event group', tabindex: 0, title: 'Show these events', onclick: open, onkeydown: (e) => { if (e.key === 'Enter') open(); } },
      el('td', {}, r.n.toLocaleString()), el('td', {}, r.first === null ? '' : time(r.first)), el('td', {}, r.last === null ? '' : time(r.last)),
      el('td', {}, r.source ?? 'other or none'), el('td', {}, r.text));
  }));
  $('more').hidden = true;
}

function drawHead() {
  $('events').tHead.replaceChildren(el('tr', {}, el('th', {}, 'Time'), ...set()[3].map((c) => el('th', {}, c)), ...(set()[3].length ? [] : [el('th', {}, 'Event')])));
}

function addEvents(hits, total) {
  const cols = set()[3];
  const body = $('events').tBodies[0];
  for (const h of hits) {
    const s = h._source;
    const cells = cols.length ? cols.map((c) => el('td', {}, words(at(s, c)))) : [el('td', {}, JSON.stringify(s).slice(0, 300))];
    const when = at(s, TIME) ?? at(s, 'timestamp');
    const row = el('tr', { class: 'event', tabindex: 0, 'aria-expanded': 'false' }, el('td', {}, when ? time(when) : ''), ...cells);
    const toggle = () => {
      if (row.nextSibling?.classList.contains('detail')) row.nextSibling.remove();
      else row.after(detail(h, row.children.length));
      row.setAttribute('aria-expanded', String(!!row.nextSibling?.classList.contains('detail')));
    };
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', (e) => { if (e.key === 'Enter') toggle(); });
    body.append(row);
  }
  shown += hits.length;
  $('more').hidden = !hits.length || shown >= Math.min(total, DEEPEST);
}

function flat(v, path, out) {
  if (v !== null && typeof v === 'object' && !Array.isArray(v)) {
    for (const [k, x] of Object.entries(v)) flat(x, path ? `${path}.${k}` : k, out);
  } else {
    out.push([path, v]);
  }
  return out;
}

function detail(h, span) {
  const rows = flat(h._source, '', [['_index', h._index], ['_id', h._id]]).map(([k, v]) => {
    const one = Array.isArray(v) ? v[0] : v;
    const can = !k.startsWith('_') && one !== null && one !== undefined && typeof one !== 'object';
    const buttons = can ? [
      el('button', { type: 'button', title: 'Only events with this value', 'aria-label': `Only ${k}`, onclick: () => addFilter(k, one, false) }, '+'), ' ',
      el('button', { type: 'button', title: 'No events with this value', 'aria-label': `Without ${k}`, onclick: () => addFilter(k, one, true) }, '\u2212'),
    ] : [];
    return el('tr', {}, el('td', {}, k), el('td', {}, el('pre', {}, typeof v === 'object' ? JSON.stringify(v) : v)), el('td', {}, ...buttons));
  });
  return el('tr', { class: 'detail' }, el('td', { colspan: span }, el('table', {}, el('tbody', {}, ...rows))));
}

function drawForm() {
  $('index').value = state.index;
  $('view').value = state.view;
  $('view').hidden = state.index !== SETS[0][0];
  $('query').value = state.q;
  $('range').value = state.range;
  $('from').value = state.from;
  $('to').value = state.to;
  $('set').hidden = state.range !== 'set';
  $('filters').replaceChildren(...state.filters.map((f, i) => el('button', {
    type: 'button', title: 'Remove this filter', onclick: () => { state.filters.splice(i, 1); go(); },
  }, `${f.not ? 'not ' : ''}${f.field}: ${f.value} \u00d7`)));
}

// The state is in the address, so that a search can be kept or gone back to.
function go() {
  const h = `#${encodeURIComponent(JSON.stringify(state))}`;
  if (location.hash === h) { drawForm(); search(); } else location.hash = h;
}

function load() {
  state.view = 'events';
  try {
    const s = JSON.parse(decodeURIComponent(location.hash.slice(1)));
    for (const k of ['index', 'q', 'range', 'from', 'to']) if (typeof s[k] === 'string') state[k] = s[k];
    if (!SETS.some((x) => x[0] === state.index)) state.index = SETS[0][0];
    if (s.view === 'templates') state.view = s.view;
    if (![...$('range').options].some((o) => o.value === state.range)) state.range = '24h';
    state.filters = (Array.isArray(s.filters) ? s.filters : []).filter((f) => f && typeof f.field === 'string' && typeof f.value !== 'object')
      .map((f) => ({ field: f.field, value: f.value, not: !!f.not }));
    state.facets = Array.isArray(s.facets) ? s.facets.filter((f) => typeof f === 'string').slice(0, 30) : null;
  } catch { /* a fresh page, or an address someone changed */ }
  drawForm();
  search();
  fields();
}

async function fields() {
  try {
    const r = await ask(`/${encodeURIComponent(state.index)}/_field_caps?fields=*&ignore_unavailable=true`);
    const names = Object.entries(r.fields).filter(([k, t]) => !k.startsWith('_') && Object.values(t).every((x) => x.aggregatable)).map(([k]) => k);
    $('fields').replaceChildren(...names.map((n) => el('option', { value: n })));
  } catch { /* only the suggestions are missing */ }
}

$('index').append(...SETS.map(([v, name]) => el('option', { value: v }, name)));
$('form').addEventListener('submit', (e) => {
  e.preventDefault();
  Object.assign(state, { q: $('query').value, range: $('range').value, from: $('from').value, to: $('to').value });
  go();
});
$('index').addEventListener('change', () => { state.index = $('index').value; state.facets = null; go(); });
$('view').addEventListener('change', () => { state.view = $('view').value; go(); });
$('range').addEventListener('change', () => { state.range = $('range').value; if (state.range !== 'set') go(); else drawForm(); });
$('add').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = $('field').value.trim();
  if (f && !facets().includes(f)) state.facets = [f, ...facets()];
  $('field').value = '';
  go();
});
$('more').addEventListener('click', more);
window.addEventListener('hashchange', load);
setInterval(() => { if ($('live').checked && !document.hidden && !document.querySelector('.detail') && shown <= PAGE) search(); }, 10000);
load();
