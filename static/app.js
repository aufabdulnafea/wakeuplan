// Alpine components (the CSP build allows no inline code, so they live here) and the device dialog.
document.addEventListener('alpine:init', () => {
  Alpine.data('confirm', () => ({
    open: false,
    toggle() { this.open = !this.open; },
    close() { this.open = false; },
  }));
  Alpine.data('copy', () => ({
    label: 'Copy',
    copy() {
      navigator.clipboard.writeText(this.$refs.src.textContent).then(() => {
        this.label = 'Copied';
        setTimeout(() => { this.label = 'Copy'; }, 1500);
      });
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
  const d = modal();
  if (d?.open && (e.target === d || e.target.closest('[data-close]'))) d.close();
});
document.addEventListener('close', (e) => {
  if (e.target.id === 'modal') document.getElementById('modal-body').replaceChildren();
}, true);

// Don't replace the device grid while a confirm is open or the tab is hidden.
document.addEventListener('htmx:beforeRequest', (e) => {
  const el = e.detail.elt;
  if (el.id === 'grid' && (document.hidden || el.querySelector('[data-armed="true"]'))) e.preventDefault();
});
