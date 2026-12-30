/* NetGuardian AI v2.0 — Core Shell, CSRF Fetch Helper, Command Palette & XSS-safe Utils */

window.NG = (function () {
  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({ 'X-CSRF-Token': getCsrfToken() }, options.headers || {});
    if (options.body && typeof options.body === 'object' && !(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    let data = null;
    try { data = await resp.json(); } catch (_) { data = null; }
    if (!resp.ok) {
      throw new Error((data && (data.error || data.reply)) || `HTTP ${resp.status}`);
    }
    return data;
  }

  function toast(msg, kind = 'info') {
    let box = document.getElementById('toastBox');
    if (!box) {
      box = document.createElement('div');
      box.id = 'toastBox';
      box.className = 'toast-container';
      document.body.appendChild(box);
    }
    const el = document.createElement('div');
    el.className = 'toast';
    if (kind === 'error') el.style.borderColor = '#ef4444';
    if (kind === 'success') el.style.borderColor = '#10b981';
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function loadDemoLab(btn) {
    if (btn) { btn.disabled = true; btn.textContent = 'Seeding Lab...'; }
    try {
      const res = await apiFetch('/api/demo/seed', { method: 'POST' });
      toast(`Campus Lab loaded: ${res.hosts} hosts, ${res.findings} findings (SIMULATION)`, 'success');
      setTimeout(() => { window.location.href = '/dashboard'; }, 450);
    } catch (err) {
      toast('Failed to load demo lab: ' + err.message, 'error');
      if (btn) { btn.disabled = false; btn.textContent = 'Load Campus Lab Demo'; }
    }
  }

  function initTabs() {
    document.querySelectorAll('[data-tab-group]').forEach(group => {
      const btns = group.querySelectorAll('.tab-btn');
      btns.forEach(btn => {
        btn.addEventListener('click', () => {
          const target = btn.getAttribute('data-tab');
          btns.forEach(b => b.classList.remove('active'));
          btn.classList.add('active');
          const scope = group.parentElement || document;
          scope.querySelectorAll(`.tab-panel[data-panel-group="${group.getAttribute('data-tab-group')}"]`).forEach(p => {
            p.classList.toggle('active', p.getAttribute('data-panel') === target);
          });
          // Trigger resize so canvases inside newly revealed tabs redraw sharply
          window.dispatchEvent(new Event('resize'));
        });
      });
    });
  }

  function initClock() {
    const el = document.getElementById('utcClock');
    if (!el) return;
    const tick = () => {
      const d = new Date();
      el.textContent = d.toISOString().slice(11, 19) + ' UTC';
    };
    tick();
    setInterval(tick, 1000);
  }

  function initCommandPalette() {
    const backdrop = document.getElementById('cmdBackdrop');
    const trigger = document.getElementById('cmdTrigger');
    const input = document.getElementById('cmdInput');
    const resultsBox = document.getElementById('cmdResults');
    if (!backdrop || !input || !resultsBox) return;

    const open = () => { backdrop.classList.add('open'); input.value = ''; input.focus(); runSearch(''); };
    const close = () => backdrop.classList.remove('open');

    if (trigger) trigger.addEventListener('click', open);
    backdrop.addEventListener('click', e => { if (e.target === backdrop) close(); });
    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); open(); }
      if (e.key === 'Escape' && backdrop.classList.contains('open')) close();
    });

    let timer;
    async function runSearch(q) {
      try {
        const res = await apiFetch('/api/search?q=' + encodeURIComponent(q));
        resultsBox.innerHTML = '';
        if (!res.results.length) {
          const empty = document.createElement('div');
          empty.className = 'cmd-item text-muted';
          empty.textContent = 'No matching hosts, findings, or pages.';
          resultsBox.appendChild(empty);
          return;
        }
        res.results.forEach(item => {
          const a = document.createElement('a');
          a.className = 'cmd-item';
          a.href = item.url;
          const left = document.createElement('div');
          const strong = document.createElement('div');
          strong.className = 'fw-bold';
          strong.textContent = item.title;
          const sub = document.createElement('div');
          sub.className = 'small text-muted';
          sub.textContent = item.meta;
          left.appendChild(strong);
          left.appendChild(sub);
          const badge = document.createElement('span');
          badge.className = 'badge badge-info';
          badge.textContent = item.kind;
          a.appendChild(left);
          a.appendChild(badge);
          resultsBox.appendChild(a);
        });
      } catch (_) {}
    }
    input.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(() => runSearch(input.value), 120);
    });
  }

  function initMobileNav() {
    const toggle = document.getElementById('mobileNavBtn');
    const sidebar = document.getElementById('appSidebar');
    if (toggle && sidebar) {
      toggle.addEventListener('click', () => sidebar.classList.toggle('open'));
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initClock();
    initCommandPalette();
    initMobileNav();
  });

  return { escapeHtml, apiFetch, toast, loadDemoLab, getCsrfToken };
})();
