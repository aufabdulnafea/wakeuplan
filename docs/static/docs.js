// Docs site behaviour: the table of contents and the search dialog (adapted from the Tessera docs).

document.addEventListener('DOMContentLoaded', () => {
  // On this page: every h2 with an id, highlighted while it is in view
  const toc = document.getElementById('toc');
  const heads = [...document.querySelectorAll('.doc>h2[id]')];
  if (toc && heads.length > 1) {
    for (const h of heads) {
      const a = document.createElement('a');
      a.href = '#' + h.id;
      a.textContent = h.textContent;
      const li = document.createElement('li');
      li.append(a);
      toc.append(li);
    }
    const links = [...toc.querySelectorAll('a')];
    const spy = () => {
      let cur = 0;
      heads.forEach((h, i) => { if (h.getBoundingClientRect().top < 120) cur = i; });
      links.forEach((a, i) => a.toggleAttribute('aria-current', i === cur));
    };
    addEventListener('scroll', spy, { passive: true });
    spy();
  }
  document.querySelector('.side a[aria-current]')?.scrollIntoView({ block: 'center' });
});

// Search: Ctrl/⌘ K or "/" opens it; typing filters; arrows move; Enter opens the selected page.
const search = () => document.getElementById('search');
document.addEventListener('keydown', (e) => {
  const typing = e.target.closest?.('input,textarea,select,[contenteditable]');
  if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) {
    e.preventDefault();
    openDialog(search());
  }
});
const shown = () => [...search().querySelectorAll('.search-list li')].filter((li) => !li.hidden);
const select = (li) => {
  search().querySelectorAll('li.sel').forEach((x) => x.classList.remove('sel'));
  li?.classList.add('sel');
  li?.scrollIntoView({ block: 'nearest' });
};
document.addEventListener('input', (e) => {
  if (!e.target.closest('#search')) return;
  const q = e.target.value.trim().toLowerCase();
  search().querySelectorAll('.search-list li').forEach((li) => { li.hidden = q !== '' && !li.textContent.toLowerCase().includes(q); });
  search().querySelector('.search-none').hidden = shown().length > 0;
  select(shown()[0]);
});
document.addEventListener('keydown', (e) => {
  if (!e.target.closest?.('#search input')) return;
  const items = shown(), i = items.findIndex((li) => li.classList.contains('sel'));
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    select(items[(i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]);
  } else if (e.key === 'Enter') {
    const a = (items[i] || items[0])?.querySelector('a');
    if (a) location.href = a.href;
  }
});

