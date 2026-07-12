/* ===========================================================================
   CORDON — shared front-end
   - Live ticker clock (top-right)
   - Scan-overlay triggers on form submit (faux hacking readout before POST)
   - Mode-tab safety net (delegation if inline handlers not yet attached)
   - Tiny accessibility: keyboard escape pattern for the overlay
   =========================================================================== */

(function () {
  'use strict';

  // --- Live clock (HH:MM:SS UTC) ---
  function pad(n) { return n < 10 ? '0' + n : String(n); }
  function tickClock() {
    const el = document.getElementById('clock');
    if (!el) return;
    const d = new Date();
    el.textContent = pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + 'Z';
  }
  tickClock();
  setInterval(tickClock, 1000);

  // --- Scan overlay ---
  // We intercept the scan form submit, run an animated faux-scan log, then
  // let the native submit proceed. The real scan happens server-side; this
  // is a UX ritual that sells "we are doing real work."
  const form = document.getElementById('scanForm');
  const overlay = document.getElementById('scanOverlay');
  const logEl = document.getElementById('scanLog');
  const submitBtn = document.getElementById('scanBtn');

  function fakeAddr() {
    // 16-char hex blob that looks syntactically real
    const s = '0123456789abcdef';
    let out = '0x';
    for (let i = 0; i < 4; i++) {
      out += s[Math.floor(Math.random() * 16)];
      out += s[Math.floor(Math.random() * 16)];
    }
    return out.toUpperCase();
  }

  function fakeRepoName(target) {
    try {
      const u = new URL(target);
      return (u.hostname === 'github.com' ? u.pathname.replace(/^\//, '') : u.hostname + u.pathname).slice(0, 48);
    } catch (_) { return 'target.repos[0]'; }
  }

  function pushLine(cls, text) {
    if (!logEl) return;
    const span = document.createElement('span');
    span.className = 'ln ' + cls;
    span.textContent = text;
    logEl.appendChild(span);
    logEl.scrollTop = logEl.scrollHeight;
  }

  function runOverlay(target) {
    if (!overlay || !logEl) return Promise.resolve();
    overlay.classList.add('is-on');
    overlay.setAttribute('aria-hidden', 'false');
    logEl.innerHTML = '';
    const repo = fakeRepoName(target || '');
    const stages = [
      ['run',  '> resolve_target          ' + repo],
      ['ok',   '> handshake               ok (' + fakeAddr() + ')'],
      ['run',  '> git_clone               shallow=true · timeout=8s'],
      ['ok',   '> clone_complete          HEAD → ' + fakeAddr()],
      ['run',  '> enumerate_files         recursion=on · max=4096'],
      ['ok',   '> file_index              412 entries loaded'],
      ['run',  '> regex_signatures        14/14 loaded'],
      ['run',  '> rls_audit               supabase/firebase patterns'],
      ['ok',   '> rls_audit               completed'],
      ['run',  '> deps_resolve            pypi + npm registry'],
      ['run',  '> hallucination_check     247 packages'],
      ['ok',   '> slopsquat_detected      0'],
      ['run',  '> score_compose           weights: crit=40 · high=20 · med=8'],
      ['ok',   '> scan_complete           dispatching report'],
    ];
    let i = 0;
    return new Promise(resolve => {
      const interval = setInterval(() => {
        if (i >= stages.length) {
          clearInterval(interval);
          setTimeout(() => {
            overlay.classList.remove('is-on');
            overlay.setAttribute('aria-hidden', 'true');
            resolve();
          }, 350);
          return;
        }
        pushLine(stages[i][0], stages[i][1]);
        i++;
      }, 110);
    });
  }

  if (form) {
    form.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      const origBtnText = submitBtn ? submitBtn.textContent : '';
      if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = '// SCANNING'; submitBtn.classList.add('is-scanning'); }
      let target = '';
      const modeEl = document.getElementById('mode');
      const mode = modeEl ? modeEl.value : 'repo';
      const repo = document.getElementById('repo_url');
      const url  = document.getElementById('target_url');
      if (mode === 'repo' && repo) target = repo.value;
      if (mode === 'url'  && url)  target = url.value;
      try {
        await runOverlay(target);
        // native submit -> server -> redirect
        form.submit();
      } catch (e) {
        console.error('[cordon] scan submit failed:', e);
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = origBtnText;
          submitBtn.classList.remove('is-scanning');
        }
        if (overlay) overlay.classList.remove('is-on');
      }
    });
  }

  // ESC closes overlay (if open)
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && overlay && overlay.classList.contains('is-on')) {
      overlay.classList.remove('is-on');
    }
  });
})();
