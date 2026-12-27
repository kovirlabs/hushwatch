'use strict';
// Says at the link to the page about attention how many hosts are there. It says nothing only
// if that page would say that nothing needs attention, or if this user may not see it.
(() => {
  const mark = document.querySelector('.mark');
  const show = (text) => { if (mark.textContent !== text) mark.textContent = text; };
  async function look() {
    if (document.hidden) return;
    try {
      const r = await fetch('/_hushwatch/attention/count', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(10000) });
      if (r.status === 403) { show(''); return; }
      const v = r.ok ? await r.json() : { state: 'unknown' };
      const n = (Number(v.act) || 0) + (Number(v.watch) || 0);
      if (v.state === 'on') show(n > 0 ? ` (${n} now)` : v.doubt === false ? '' : ' (not sure)');
      else show(v.state === 'off' ? ' (off)' : ' (not known)');
    } catch { show(' (not known)'); }
  }
  // What was on the screen before it was hidden may be old.
  document.addEventListener('visibilitychange', () => { if (!document.hidden) { show(' (not known)'); look(); } });
  setInterval(look, 15000);
  show(' (not known)');
  look();
})();
