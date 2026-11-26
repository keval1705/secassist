(function () {
// Threat Intelligence view — vanilla DOM, offline. No live reputation lookups (needs an API key).

function makeEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

// Offline indicator-type detection via regex only — never a reputation verdict
const INDICATOR_PATTERNS = [
  { type: 'IPv4', regex: /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/ },
  { type: 'URL', regex: /^(?:https?|ftp):\/\/[^\s]+$/i },
  { type: 'MD5', regex: /^[a-f0-9]{32}$/i },
  { type: 'SHA1', regex: /^[a-f0-9]{40}$/i },
  { type: 'SHA256', regex: /^[a-f0-9]{64}$/i },
  { type: 'domain', regex: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i },
];

function detectIndicatorType(value) {
  const trimmed = String(value === undefined || value === null ? '' : value).trim();
  for (let i = 0; i < INDICATOR_PATTERNS.length; i++) {
    if (INDICATOR_PATTERNS[i].regex.test(trimmed)) return INDICATOR_PATTERNS[i].type;
  }
  return 'unknown';
}

function buildHeader() {
  const header = makeEl('div', 'dash-header');
  header.appendChild(makeEl('h1', null, 'Threat Intelligence'));
  header.appendChild(makeEl('p', 'dash-sub', 'Offline reference + indicator triage. Live reputation needs an API key.'));
  return header;
}

// Static notice — this is never a verdict, just an availability note
const REPUTATION_NOTICE = 'Live reputation lookup is unavailable offline — configure a VirusTotal/AbuseIPDB API key in Settings to enable it.';

function buildIocSection(onSearchKb, onReputation) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'Indicator triage'));

  const input = makeEl('input', 'ti-input');
  input.setAttribute('placeholder', 'Paste an IP, domain, URL or hash');

  const classifyBtn = makeEl('button', 'btn', 'Classify');

  const result = makeEl('div', 'ti-result');

  // Render the detected type, offline; live reputation only when a key is configured
  function classify() {
    result.replaceChildren();
    const value = input.value.trim();
    if (!value) return;

    const type = detectIndicatorType(value);
    result.appendChild(makeEl('div', 'ti-result-type', 'Detected type: ' + type));

    if (typeof onReputation === 'function') {
      const repBtn = makeEl('button', 'btn', 'Check live reputation');
      const repOut = makeEl('div', 'ti-result-notice', '');
      repBtn.addEventListener('click', async () => {
        repOut.textContent = 'Looking up…';
        const r = await onReputation(value);
        if (!r || r.status === 'needs_key') {
          repOut.textContent = r?.detail || REPUTATION_NOTICE;
        } else if (r.status === 'error') {
          repOut.textContent = 'Lookup failed: ' + (r.detail || 'unknown');
        } else {
          repOut.textContent = `Verdict: ${r.verdict?.toUpperCase() || '?'} · ${r.source || ''} · `
            + `${r.malicious != null ? `malicious ${r.malicious}${r.total ? '/' + r.total : ''}` : ''} ${r.detail || ''}`.trim();
        }
      });
      result.appendChild(repBtn);
      result.appendChild(repOut);
    } else {
      result.appendChild(makeEl('div', 'ti-result-notice', REPUTATION_NOTICE));
    }

    if (typeof onSearchKb === 'function') {
      const kbBtn = makeEl('button', 'btn', 'Search knowledge base for this indicator');
      kbBtn.addEventListener('click', () => onSearchKb(value));
      result.appendChild(kbBtn);
    }
  }

  classifyBtn.addEventListener('click', classify);
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') classify();
  });

  section.appendChild(input);
  section.appendChild(classifyBtn);
  section.appendChild(result);
  return section;
}

// Build one technique row as a link opening the MITRE reference in a new tab
function buildTechRow(technique) {
  const item = technique || {};
  const row = makeEl('a', 'ti-tech');
  row.setAttribute('href', item.url || '#');
  row.setAttribute('target', '_blank');
  row.setAttribute('rel', 'noopener');
  row.appendChild(makeEl('span', 'ti-tech-id', item.id || 'T----'));
  row.appendChild(makeEl('span', 'ti-tech-name', item.name || 'Unnamed technique'));
  return row;
}

// Group techniques by tactic, preserving first-seen order
function groupByTactic(techniques) {
  const order = [];
  const byTactic = {};
  for (let i = 0; i < techniques.length; i++) {
    const tactic = (techniques[i] && techniques[i].tactic) || 'Uncategorized';
    if (!byTactic[tactic]) {
      byTactic[tactic] = [];
      order.push(tactic);
    }
    byTactic[tactic].push(techniques[i]);
  }
  return { order, byTactic };
}

function renderTechList(listEl, techniques) {
  listEl.replaceChildren();

  if (techniques.length === 0) {
    listEl.appendChild(makeEl('div', 'empty-state', 'No matching techniques.'));
    return;
  }

  const grouped = groupByTactic(techniques);
  for (let i = 0; i < grouped.order.length; i++) {
    const tactic = grouped.order[i];
    const block = makeEl('div', 'ti-tactic');
    block.appendChild(makeEl('h3', 'ti-tactic-name', tactic));
    const rows = grouped.byTactic[tactic];
    for (let j = 0; j < rows.length; j++) {
      block.appendChild(buildTechRow(rows[j]));
    }
    listEl.appendChild(block);
  }
}

// Case-insensitive match on id, name and tactic
function matchesQuery(technique, query) {
  if (!query) return true;
  const item = technique || {};
  const haystack = [item.id, item.name, item.tactic]
    .map((part) => String(part === undefined || part === null ? '' : part).toLowerCase())
    .join(' ');
  return haystack.indexOf(query) !== -1;
}

function buildMitreSection(techniques) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'MITRE ATT&CK techniques'));

  if (techniques.length === 0) {
    section.appendChild(makeEl('div', 'empty-state', 'No technique reference loaded.'));
    return section;
  }

  const search = makeEl('input', 'ti-mitre-search');
  search.setAttribute('placeholder', 'Search techniques (id, name, tactic)');

  const list = makeEl('div', 'ti-mitre-list');

  // Filter live as the user types
  function applyFilter() {
    const query = search.value.trim().toLowerCase();
    const filtered = techniques.filter((technique) => matchesQuery(technique, query));
    renderTechList(list, filtered);
  }

  search.addEventListener('input', applyFilter);

  section.appendChild(search);
  section.appendChild(list);
  renderTechList(list, techniques);
  return section;
}

function render({ container, techniques, onSearchKb, onReputation }) {
  if (!container) return;
  container.replaceChildren();

  const list = Array.isArray(techniques) ? techniques : [];

  container.appendChild(buildHeader());
  container.appendChild(buildIocSection(onSearchKb, onReputation));
  container.appendChild(buildMitreSection(list));
}

window.ThreatIntel = { render };

})();
