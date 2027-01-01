'use strict';
// For the pages about devices and about what needs attention.
//
// Nearly every text there was chosen by a stranger. Such a text reaches a page
// only through `said` or `plain`, which spell out what is invisible or changes
// the direction of writing, and only as text, never as HTML.

const $ = (id) => document.getElementById(id);
const LONGEST = 200;
const MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
// Control, format, private and unassigned characters, separators, what is
// ignored or empty when shown, and every space but the plain one.
const ODD = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]|(?! )\p{Zs}/u;
const MARK = /\p{M}/u;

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
function pieces(text, longest = LONGEST) {
  const out = [];
  let n = 0;
  let marks = 0;
  for (const c of String(text)) {
    if (n === longest) { out.push([true, 'and more']); break; }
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

const plain = (text, longest) => pieces(text, longest).map(([odd, s]) => (odd ? `[${s}]` : s)).join('');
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
const badge = (text, kind = '') => el('span', { class: `badge ${kind}` }, text);
