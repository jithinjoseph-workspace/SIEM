/**
 * Global AegisSec custom dropdown listbox enhancer for native <select> elements
 * outside navbars/topbars. Prevents the OS native blue popup in Chromium/Windows
 * and renders the unified AegisSec dark/purple listbox while keeping Angular
 * [(ngModel)] / (change) bindings working transparently.
 */

let installed = false;
let activeSelect: HTMLSelectElement | null = null;
let activeListbox: HTMLUListElement | null = null;

function isExcluded(el: EventTarget | null): el is HTMLSelectElement {
  if (!(el instanceof HTMLSelectElement)) return true;
  if (el.multiple || el.disabled) return true;
  if (el.closest('app-navbar, .topbar')) return true;
  return false;
}

function closeListbox() {
  if (activeSelect) {
    activeSelect.classList.remove('aegis-select-open');
    activeSelect.removeAttribute('aria-expanded');
    activeSelect = null;
  }
  if (activeListbox) {
    activeListbox.remove();
    activeListbox = null;
  }
}

function selectOption(sel: HTMLSelectElement, index: number) {
  const opt = sel.options[index];
  if (!opt || opt.disabled) return;
  if (sel.selectedIndex !== index) {
    sel.selectedIndex = index;
    opt.selected = true;
    sel.dispatchEvent(new Event('input', { bubbles: true }));
    sel.dispatchEvent(new Event('change', { bubbles: true }));
  }
  closeListbox();
  sel.focus();
}

function positionListbox(sel: HTMLSelectElement, ul: HTMLUListElement) {
  const rect = sel.getBoundingClientRect();
  const minWidth = Math.max(rect.width, 190);
  const maxWidth = Math.min(minWidth, window.innerWidth - 16);
  const left = Math.max(8, Math.min(rect.left, window.innerWidth - maxWidth - 8));

  ul.style.width = `${maxWidth}px`;
  ul.style.left = `${left}px`;

  const spaceBelow = window.innerHeight - rect.bottom - 10;
  const spaceAbove = rect.top - 10;
  const listHeight = Math.min(ul.scrollHeight || 220, 280);

  if (spaceBelow >= listHeight || spaceBelow >= spaceAbove) {
    ul.style.top = `${rect.bottom + 6}px`;
    ul.style.bottom = 'auto';
    ul.style.maxHeight = `${Math.max(120, Math.min(280, spaceBelow))}px`;
  } else {
    ul.style.top = 'auto';
    ul.style.bottom = `${window.innerHeight - rect.top + 6}px`;
    ul.style.maxHeight = `${Math.max(120, Math.min(280, spaceAbove))}px`;
  }
}

function openListbox(sel: HTMLSelectElement) {
  if (activeSelect === sel && activeListbox) {
    closeListbox();
    return;
  }
  closeListbox();

  const ul = document.createElement('ul');
  ul.className = 'aegis-select-listbox';
  ul.setAttribute('role', 'listbox');

  const options = Array.from(sel.options);
  options.forEach((opt, idx) => {
    const li = document.createElement('li');
    li.className = 'aegis-select-option';
    li.setAttribute('role', 'option');
    const isSelected = idx === sel.selectedIndex;
    li.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    if (isSelected) li.classList.add('is-selected');
    if (opt.disabled) li.classList.add('is-disabled');

    const leftWrap = document.createElement('span');
    leftWrap.className = 'aegis-select-opt-main';

    const dot = document.createElement('span');
    dot.className = 'aegis-select-opt-dot';
    dot.setAttribute('aria-hidden', 'true');

    const text = document.createElement('span');
    text.className = 'aegis-select-opt-label';
    text.textContent = opt.textContent?.trim() ?? opt.label ?? '';

    leftWrap.appendChild(dot);
    leftWrap.appendChild(text);
    li.appendChild(leftWrap);

    if (isSelected) {
      const check = document.createElement('span');
      check.className = 'aegis-select-opt-check';
      check.setAttribute('aria-hidden', 'true');
      check.innerHTML =
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
      li.appendChild(check);
    }

    li.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!opt.disabled) selectOption(sel, idx);
    });

    ul.appendChild(li);
  });

  document.body.appendChild(ul);
  positionListbox(sel, ul);

  const selectedEl = ul.querySelector('.is-selected') as HTMLElement | null;
  if (selectedEl) {
    selectedEl.scrollIntoView({ block: 'nearest' });
  }

  sel.classList.add('aegis-select-open');
  sel.setAttribute('aria-expanded', 'true');
  activeSelect = sel;
  activeListbox = ul;
}

export function installAegisSelects() {
  if (installed || typeof document === 'undefined') return;
  installed = true;

  document.addEventListener(
    'mousedown',
    (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (activeListbox && target && activeListbox.contains(target)) {
        return;
      }
      if (e.button === 0 && !isExcluded(target)) {
        e.preventDefault();
        const sel = target as HTMLSelectElement;
        sel.focus();
        openListbox(sel);
        return;
      }
      if (activeListbox) {
        closeListbox();
      }
    },
    true
  );

  document.addEventListener(
    'keydown',
    (e: KeyboardEvent) => {
      const target = e.target;
      if (activeListbox && activeSelect) {
        if (e.key === 'Escape' || e.key === 'Tab') {
          closeListbox();
          return;
        }
        const opts = Array.from(activeSelect.options);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          const dir = e.key === 'ArrowDown' ? 1 : -1;
          let next = activeSelect.selectedIndex;
          for (let step = 0; step < opts.length; step++) {
            next = (next + dir + opts.length) % opts.length;
            if (!opts[next].disabled) break;
          }
          if (opts[next] && !opts[next].disabled) {
            activeSelect.selectedIndex = next;
            opts[next].selected = true;
            activeSelect.dispatchEvent(new Event('input', { bubbles: true }));
            activeSelect.dispatchEvent(new Event('change', { bubbles: true }));
            // Re-render selection state
            const sel = activeSelect;
            closeListbox();
            openListbox(sel);
          }
          return;
        }
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          closeListbox();
          return;
        }
      } else if (!isExcluded(target)) {
        if (e.key === ' ' || e.key === 'Enter' || e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          openListbox(target as HTMLSelectElement);
        }
      }
    },
    true
  );

  window.addEventListener('resize', () => closeListbox(), { passive: true });
  document.addEventListener(
    'scroll',
    (e: Event) => {
      if (activeListbox && e.target instanceof Node && activeListbox.contains(e.target)) {
        return;
      }
      if (activeListbox) closeListbox();
    },
    true
  );
}
