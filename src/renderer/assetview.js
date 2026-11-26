(function () {
// Attack Surface view — vanilla DOM, no innerHTML with parsed (untrusted) tool output

function makeEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = text;
  return node;
}

function truncate(value, max) {
  const str = value === undefined || value === null ? '' : String(value);
  if (str.length <= max) return str;
  return str.slice(0, max) + '…';
}

// Normalize an untrusted severity string to a known chip key
function severityKey(value) {
  const known = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
  const key = String(value === undefined || value === null ? '' : value).toLowerCase().trim();
  return known.indexOf(key) === -1 ? 'unknown' : key;
}

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];

function severityRank(value) {
  const idx = SEVERITY_ORDER.indexOf(severityKey(value));
  return idx === -1 ? SEVERITY_ORDER.length : idx;
}

// Build the 4 tile counts from inventory when summary is null
function buildSummary(inventory, summary) {
  if (summary) return summary;

  const hosts = Array.isArray(inventory.hosts) ? inventory.hosts : [];
  const subdomains = Array.isArray(inventory.subdomains) ? inventory.subdomains : [];
  const vulns = Array.isArray(inventory.vulns) ? inventory.vulns : [];

  let portCount = 0;
  for (let i = 0; i < hosts.length; i++) {
    const ports = hosts[i] && Array.isArray(hosts[i].ports) ? hosts[i].ports : [];
    portCount += ports.length;
  }

  return {
    hostCount: hosts.length,
    portCount: portCount,
    subdomainCount: subdomains.length,
    vulnCount: vulns.length,
  };
}

function buildHeader() {
  const header = makeEl('div', 'dash-header');
  header.appendChild(makeEl('h1', null, 'Attack Surface'));
  header.appendChild(makeEl('p', 'dash-sub', 'Inventory built from your executed scans — no external data.'));
  return header;
}

function buildTile(value, label) {
  const tile = makeEl('div', 'stat-tile');
  const shown = value === undefined || value === null ? '—' : value;
  tile.appendChild(makeEl('div', 'stat-value', shown));
  tile.appendChild(makeEl('div', 'stat-label', label));
  return tile;
}

function buildStatRow(summary) {
  const row = makeEl('div', 'stat-row');
  row.appendChild(buildTile(summary.hostCount, 'Hosts'));
  row.appendChild(buildTile(summary.portCount, 'Open ports'));
  row.appendChild(buildTile(summary.subdomainCount, 'Subdomains'));
  row.appendChild(buildTile(summary.vulnCount, 'Vulnerabilities'));
  return row;
}

function buildFinding(vuln, onSetStatus) {
  const item = vuln || {};
  const sev = severityKey(item.severity);

  const finding = makeEl('div', 'asset-finding');

  const head = makeEl('div', 'asset-finding-head');
  head.appendChild(makeEl('span', 'chip sev-' + sev, sev.toUpperCase()));
  head.appendChild(makeEl('span', 'asset-finding-title', item.title || 'Untitled finding'));
  finding.appendChild(head);

  const meta = makeEl('div', 'asset-finding-meta');
  if (item.cve) meta.appendChild(makeEl('span', 'asset-finding-cve', item.cve));
  meta.appendChild(makeEl('span', 'asset-finding-asset', 'Asset: ' + (item.asset || 'n/a')));
  meta.appendChild(makeEl('span', 'asset-finding-source', 'Source: ' + (item.source || 'n/a')));
  meta.appendChild(makeEl('span', 'asset-finding-confidence', 'Confidence: ' + (item.confidence || 'unknown')));
  finding.appendChild(meta);

  // Status + triage buttons (open / false positive / fixed), saved per finding
  if (typeof onSetStatus === 'function' && item.sig) {
    const row = makeEl('div', 'finding-status-row');
    const chip = makeEl('span', 'chip status-' + (item.status || 'open'), (item.status || 'open').replace('_', ' '));
    row.appendChild(chip);
    [['open', 'Open'], ['false_positive', 'False positive'], ['fixed', 'Fixed']].forEach(function (pair) {
      const b = makeEl('button', 'btn finding-status-btn', pair[1]);
      b.addEventListener('click', function () {
        onSetStatus(item.sig, pair[0]);
        chip.textContent = pair[0].replace('_', ' ');
        chip.className = 'chip status-' + pair[0];
      });
      row.appendChild(b);
    });
    finding.appendChild(row);
  }

  if (item.evidence) {
    finding.appendChild(makeEl('pre', 'exec-out', truncate(item.evidence, 300)));
  }

  return finding;
}

function buildFindingsSection(vulns, onSetStatus) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'Findings by severity'));

  if (vulns.length === 0) {
    section.appendChild(makeEl('div', 'empty-state', "No findings yet. Run nuclei / nmap vuln scripts and they'll appear here."));
    return section;
  }

  const ordered = vulns.slice().sort((a, b) => severityRank(a && a.severity) - severityRank(b && b.severity));
  for (let i = 0; i < ordered.length; i++) {
    section.appendChild(buildFinding(ordered[i], onSetStatus));
  }

  return section;
}

function buildHost(host) {
  const item = host || {};
  const row = makeEl('div', 'asset-host');

  row.appendChild(makeEl('strong', 'asset-host-name', item.host || 'unknown host'));

  const ports = Array.isArray(item.ports) ? item.ports : [];
  const portList = makeEl('div', 'asset-host-ports');
  for (let i = 0; i < ports.length; i++) {
    const port = ports[i] || {};
    const label = (port.port === undefined || port.port === null ? '?' : port.port) + '/' + (port.service || 'unknown');
    portList.appendChild(makeEl('span', 'chip', label));
    if (port.product) {
      portList.appendChild(makeEl('span', 'asset-host-product', port.product));
    }
  }
  row.appendChild(portList);

  return row;
}

function buildHostsSection(hosts) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'Hosts & services'));

  if (hosts.length === 0) {
    section.appendChild(makeEl('div', 'empty-state', 'No hosts discovered yet. Run a port scan to populate this.'));
    return section;
  }

  for (let i = 0; i < hosts.length; i++) {
    section.appendChild(buildHost(hosts[i]));
  }

  return section;
}

function buildSubdomainsSection(subdomains) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'Subdomains'));

  const list = makeEl('div', 'chip-list');
  const shown = subdomains.slice(0, 100);
  for (let i = 0; i < shown.length; i++) {
    list.appendChild(makeEl('span', 'chip', shown[i]));
  }
  section.appendChild(list);

  if (subdomains.length > shown.length) {
    section.appendChild(makeEl('div', 'asset-more', '+' + (subdomains.length - shown.length) + ' more'));
  }

  return section;
}

function render({ container, data, onNavigate, onSetStatus }) {
  if (!container) return;
  container.replaceChildren();

  const safe = data || {};
  const inventory = safe.inventory || {};
  const hosts = Array.isArray(inventory.hosts) ? inventory.hosts : [];
  const subdomains = Array.isArray(inventory.subdomains) ? inventory.subdomains : [];
  const vulns = Array.isArray(inventory.vulns) ? inventory.vulns : [];
  const summary = buildSummary(inventory, safe.summary || null);

  container.appendChild(buildHeader());
  container.appendChild(buildStatRow(summary));
  container.appendChild(buildFindingsSection(vulns, onSetStatus));
  container.appendChild(buildHostsSection(hosts));

  // Subdomains section only when non-empty
  if (subdomains.length > 0) {
    container.appendChild(buildSubdomainsSection(subdomains));
  }

  // onNavigate reserved for quick links added by the shell
  void onNavigate;
}

window.AssetView = { render };

})();
