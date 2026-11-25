// Global command palette (VS Code style Ctrl+K / Cmd+K).
// Fuzzy-searches registered actions and runs the picked one.
window.Palette = (function () {
  'use strict';

  // Module state
  var getItemsFn = null;
  var overlay = null;
  var input = null;
  var listEl = null;
  var rawItems = [];
  var filteredItems = [];
  var activeIndex = 0;
  var isOpen = false;

  function init(options) {
    if (!options || typeof options.getItems !== 'function') return;
    getItemsFn = options.getItems;
    buildOverlay();
    bindGlobalKeys();
  }

  // Build the hidden overlay once and append it to the body.
  function buildOverlay() {
    if (overlay || !document.body) return;

    overlay = document.createElement('div');
    overlay.className = 'palette-overlay hidden';

    var box = document.createElement('div');
    box.className = 'palette-box';

    input = document.createElement('input');
    input.className = 'palette-input';
    input.type = 'text';
    input.placeholder = 'Type a command…';

    listEl = document.createElement('div');
    listEl.className = 'palette-list';

    box.appendChild(input);
    box.appendChild(listEl);
    overlay.appendChild(box);
    document.body.appendChild(overlay);

    // Backdrop click closes; clicks inside the box are ignored.
    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) close();
    });

    input.addEventListener('input', function () {
      activeIndex = 0;
      render();
    });

    input.addEventListener('keydown', onInputKeydown);
  }

  function bindGlobalKeys() {
    document.addEventListener('keydown', function (e) {
      var isToggle = (e.ctrlKey || e.metaKey) && (e.key === 'k' || e.key === 'K');
      if (isToggle) {
        e.preventDefault();
        if (isOpen) close();
        else open();
        return;
      }
      if (e.key === 'Escape' && isOpen) {
        e.preventDefault();
        close();
      }
    });
  }

  // Fetch fresh items every open so the list is always current.
  function open() {
    if (isOpen || !overlay) return;
    var raw = getItemsFn();
    rawItems = Array.isArray(raw) ? raw : [];
    input.value = '';
    activeIndex = 0;
    isOpen = true;
    overlay.classList.remove('hidden');
    render();
    input.focus();
  }

  function close() {
    if (!isOpen || !overlay) return;
    isOpen = false;
    overlay.classList.add('hidden');
    input.value = '';
  }

  function onInputKeydown(e) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      moveActive(1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      moveActive(-1);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (filteredItems[activeIndex]) runItem(filteredItems[activeIndex]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      close();
    }
  }

  // Move highlight with wrap-around.
  function moveActive(delta) {
    var count = filteredItems.length;
    if (count === 0) return;
    activeIndex = (activeIndex + delta + count) % count;
    render();
    scrollActiveIntoView();
  }

  function filterItems() {
    var query = input.value || '';
    var result = [];
    for (var i = 0; i < rawItems.length; i++) {
      var item = rawItems[i];
      if (!item) continue;
      var hay = (item.label || '') + ' ' + (item.hint || '');
      if (fuzzyMatch(query, hay)) result.push(item);
    }
    return result;
  }

  // Subsequence match: every query char appears in order; substring fallback.
  function fuzzyMatch(query, text) {
    if (!query) return true;
    var q = query.toLowerCase();
    var t = (text || '').toLowerCase();
    var qi = 0;
    for (var ti = 0; ti < t.length; ti++) {
      if (t.charAt(ti) === q.charAt(qi)) qi++;
      if (qi === q.length) return true;
    }
    return t.indexOf(q) !== -1;
  }

  function render() {
    filteredItems = filterItems();

    // Keep active index inside bounds.
    if (activeIndex >= filteredItems.length) activeIndex = filteredItems.length - 1;
    if (activeIndex < 0) activeIndex = 0;

    listEl.textContent = '';

    if (filteredItems.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No matching commands';
      listEl.appendChild(empty);
      return;
    }

    filteredItems.forEach(function (item, index) {
      var row = document.createElement('div');
      row.className = index === activeIndex ? 'palette-item palette-item-active' : 'palette-item';

      var label = document.createElement('span');
      label.className = 'palette-label';
      label.textContent = item.label || '';

      var hint = document.createElement('span');
      hint.className = 'palette-hint';
      hint.textContent = item.hint || '';

      row.appendChild(label);
      row.appendChild(hint);

      row.addEventListener('click', function () {
        runItem(item);
      });

      listEl.appendChild(row);
    });
  }

  function scrollActiveIntoView() {
    var activeEl = listEl.querySelector('.palette-item-active');
    if (activeEl && typeof activeEl.scrollIntoView === 'function') {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  }

  // Run the action then close; a throwing action never breaks the palette.
  function runItem(item) {
    try {
      if (item && typeof item.run === 'function') item.run();
    } catch (err) {
      if (window.console && typeof console.error === 'function') {
        console.error('Palette action failed', err);
      }
    }
    close();
  }

  return { init: init };
})();
