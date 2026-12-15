// Theme: system (default), light or dark, kept in localStorage. The inline script in <head> (themeJS in web.go) applies it before first paint.
function setTheme(t) {
  if (t === 'system') { delete document.documentElement.dataset.theme; localStorage.removeItem('theme'); } else { document.documentElement.dataset.theme = t; localStorage.setItem('theme', t); }
  document.querySelectorAll('[data-theme-set]').forEach((b) => b.setAttribute('aria-checked', b.dataset.themeSet === t));
  // status bar follows the chosen theme; "system" keeps each meta's own colour for its media query
  document.querySelectorAll('meta[name=theme-color]').forEach((m) => {
    m.dataset.own ??= m.content;
    m.content = t === 'system' ? m.dataset.own : t === 'dark' ? '#0e0f11' : '#f7f7f8';
  });
}
document.addEventListener('DOMContentLoaded', () => {
  setTheme(document.documentElement.dataset.theme || 'system');
  document.querySelectorAll('dialog[data-open]').forEach((d) => d.showModal()); // server-rendered popups, e.g. two-factor setup
});
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-theme-set]');
  if (b) setTheme(b.dataset.themeSet);
  document.querySelectorAll('details.menu[open]').forEach((m) => { if (b || !m.contains(e.target)) m.open = false; });
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') document.querySelectorAll('details.menu[open]').forEach((m) => { m.open = false; m.querySelector('summary').focus(); });
});
// Recovery codes are shown once: Escape must not dismiss them.
document.addEventListener('cancel', (e) => { if (e.target.matches('dialog[data-lock]')) e.preventDefault(); }, true);

// Alpine components (the CSP build allows no inline code, so they live here) and the device dialog.
document.addEventListener('alpine:init', () => {
  Alpine.data('confirm', () => ({
    open: false,
    toggle() { this.open = !this.open; },
    close() { this.open = false; },
  }));
  Alpine.data('reveal', () => ({
    shown: false,
    get type() { return this.shown ? 'text' : 'password'; },
    toggle() { this.shown = !this.shown; this.$el.setAttribute('aria-label', this.shown ? 'Hide password' : 'Show password'); },
  }));
  Alpine.data('copy', () => ({
    label: '',
    done: false,
    init() { this.label = this.$root.dataset.label || 'Copy'; },
    async copy() {
      const text = this.$refs.src.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
      } catch { // no clipboard API on plain-http pages (a LAN address): copy through a hidden textarea
        const t = document.createElement('textarea');
        t.value = text;
        t.style.position = 'fixed';
        t.style.opacity = '0';
        document.body.append(t);
        t.select();
        const ok = document.execCommand('copy');
        t.remove();
        if (!ok) {
          getSelection().selectAllChildren(this.$refs.src);
          this.label = 'Press Ctrl+C';
          return;
        }
      }
      const base = this.$root.dataset.label || 'Copy';
      this.done = true;
      this.label = 'Copied';
      setTimeout(() => { this.done = false; this.label = base; }, 1600);
    },
  }));
  // Server responses carry HX-Trigger {"toast":{msg,ok}}; htmx fires it as a DOM event.
  Alpine.data('toasts', () => ({
    items: [],
    n: 0,
    init() { document.body.addEventListener('toast', (e) => this.add(e.detail)); },
    add(d) {
      const id = ++this.n;
      this.items.push({ id, msg: d.msg, ok: d.ok });
      setTimeout(() => this.remove(id), d.ok ? 3500 : 7000);
    },
    remove(id) { this.items = this.items.filter((t) => t.id !== id); },
  }));
});

const modal = () => document.getElementById('modal');
document.addEventListener('htmx:afterSwap', (e) => {
  if (e.detail.target.id === 'modal-body' && !modal().open) modal().showModal();
});
document.addEventListener('saved', () => modal()?.close());
document.addEventListener('click', (e) => {
  e.target.closest('[data-close]')?.closest('dialog[open]')?.close();
  const o = e.target.closest('[data-dialog]');
  if (o) document.getElementById(o.dataset.dialog).showModal();
});
// Click on the backdrop closes any popup, except locked ones. The click must also start there,
// so a text selection dragged out of the card doesn't close it; the rect check skips the card's padding.
const outside = (e) => {
  const d = e.target;
  if (d.tagName !== 'DIALOG' || !d.open || d.matches('[data-lock]')) return false;
  const r = d.getBoundingClientRect();
  return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
};
let downOutside = null;
document.addEventListener('pointerdown', (e) => { downOutside = outside(e) ? e.target : null; });
document.addEventListener('click', (e) => { if (downOutside && downOutside === e.target && outside(e)) e.target.close(); downOutside = null; });
// Server-rendered popups live at their own URL: closing one goes back.
document.addEventListener('close', (e) => { if (e.target.dataset.back) location.href = e.target.dataset.back; }, true);
document.addEventListener('close', (e) => {
  if (e.target.id === 'modal') document.getElementById('modal-body').replaceChildren();
}, true);

// The grid polls every 2 seconds; sending back the version it shows lets the server answer "unchanged".
document.addEventListener('htmx:configRequest', (e) => {
  if (e.detail.elt.id === 'grid' && e.detail.elt.dataset.v) e.detail.headers['X-Grid'] = e.detail.elt.dataset.v;
});
document.addEventListener('htmx:afterRequest', (e) => {
  const v = e.detail.elt.id === 'grid' && e.detail.successful && e.detail.xhr.getResponseHeader('X-Grid');
  if (v) e.detail.elt.dataset.v = v;
});
// Don't replace the device grid while a confirm is open or the tab is hidden.
document.addEventListener('htmx:beforeRequest', (e) => {
  const el = e.detail.elt;
  if (el.id === 'grid' && (document.hidden || el.querySelector('[data-armed="true"]'))) e.preventDefault();
});

// On-screen keyboard: browsers shrink only the visual viewport, so bottom sheets would sit behind it.
// Expose its height (--kb) and the visible height (--vvh) to CSS, and keep the focused field in view.
const vv = window.visualViewport;
if (vv) {
  const fit = () => {
    const kb = Math.max(0, Math.round(innerHeight - vv.height - vv.offsetTop));
    const root = document.documentElement;
    root.style.setProperty('--kb', kb + 'px');
    root.style.setProperty('--vvh', vv.height + 'px');
    root.toggleAttribute('data-kb', kb > 80); // smaller gaps are toolbars, not a keyboard
    if (kb > 80) document.activeElement?.closest('dialog')?.contains(document.activeElement) && document.activeElement.scrollIntoView({ block: 'nearest' });
  };
  vv.addEventListener('resize', fit);
  vv.addEventListener('scroll', fit);
}

// Installed app: lock zoom (iOS ignores user-scalable but honours maximum-scale and gesture events).
if (matchMedia('(display-mode: standalone)').matches || navigator.standalone) {
  document.querySelector('meta[name=viewport]').content += ', maximum-scale=1, user-scalable=no';
  document.addEventListener('gesturestart', (e) => e.preventDefault());
}

// Auth forms: spinner on the submit button, and no double posts while the page loads.
document.addEventListener('submit', (e) => {
  if (!e.target.closest('main.auth')) return;
  if (e.target.dataset.sent) return e.preventDefault();
  e.target.dataset.sent = '1';
  e.target.querySelector('.btn.primary')?.classList.add('busy');
});
addEventListener('pageshow', () => document.querySelectorAll('main.auth form').forEach((f) => { delete f.dataset.sent; f.querySelector('.busy')?.classList.remove('busy'); }));
