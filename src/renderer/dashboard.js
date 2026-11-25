(function () {
// Security Operations dashboard — vanilla DOM, no innerHTML with data values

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

function countRunning(jobs) {
  let running = 0;
  for (let i = 0; i < jobs.length; i++) {
    if (jobs[i] && jobs[i].execution_status === 'running') running++;
  }
  return running;
}

function buildHeader() {
  const header = makeEl('div', 'dash-header');
  header.appendChild(makeEl('h1', null, 'Security Operations'));
  header.appendChild(makeEl('p', 'dash-sub', 'Welcome back. Here is your current engagement at a glance.'));
  return header;
}

function buildTile(value, label, extraClass) {
  const tile = makeEl('div', 'stat-tile');
  if (extraClass) tile.classList.add(extraClass);
  tile.appendChild(makeEl('div', 'stat-value', value));
  tile.appendChild(makeEl('div', 'stat-label', label));
  return tile;
}

function buildStatRow(connection, jobs) {
  const row = makeEl('div', 'stat-row');

  const connected = connection && connection.connected ? true : false;
  const connValue = connected ? 'Connected' : 'Offline';
  const connLabel = (connection && connection.host) || 'not configured';
  row.appendChild(buildTile(connValue, connLabel, connected ? 'stat-ok' : 'stat-off'));

  const toolCount = connection && connection.toolCount !== undefined && connection.toolCount !== null
    ? connection.toolCount
    : '—';
  row.appendChild(buildTile(toolCount, 'Kali tools'));

  row.appendChild(buildTile(countRunning(jobs), 'running now'));
  row.appendChild(buildTile(jobs.length, 'jobs tracked'));

  return row;
}

function pickModes(modes) {
  const wanted = ['pentest', 'agent', 'osint', 'webtarget', 'reverse', 'logs'];
  const picked = [];
  for (let i = 0; i < wanted.length; i++) {
    const match = modes.find((m) => m && m.id === wanted[i]);
    if (match) picked.push(match);
  }
  if (picked.length === 0) return modes.slice(0, 6);
  return picked;
}

function buildCard(mode, onNavigate) {
  const card = makeEl('button', 'dash-card');
  card.type = 'button';
  card.appendChild(makeEl('div', 'dash-card-title', mode.label));
  card.appendChild(makeEl('div', 'dash-card-desc', mode.desc));
  card.addEventListener('click', () => {
    if (typeof onNavigate === 'function') onNavigate(mode.id);
  });
  return card;
}

function buildGrid(modes, onNavigate) {
  const grid = makeEl('div', 'dash-grid');
  const cards = pickModes(modes);
  for (let i = 0; i < cards.length; i++) {
    grid.appendChild(buildCard(cards[i], onNavigate));
  }
  return grid;
}

function buildActivityRow(entry) {
  const row = makeEl('div', 'activity-row');
  const time = entry && entry.at ? String(entry.at).slice(0, 19) : '';
  row.appendChild(makeEl('span', 'activity-time', time));
  row.appendChild(makeEl('span', 'activity-event', entry ? entry.event : ''));
  row.appendChild(makeEl('span', 'activity-command', truncate(entry ? entry.command : '', 80)));
  return row;
}

function buildActivitySection(activity) {
  const section = makeEl('div', 'dash-section');
  section.appendChild(makeEl('h2', null, 'Recent activity'));

  const list = makeEl('div', 'activity-list');
  if (activity.length === 0) {
    list.appendChild(makeEl('div', 'empty-state', 'No activity yet. Approved tool runs will appear here.'));
  } else {
    const latest = activity.slice(-8).reverse();
    for (let i = 0; i < latest.length; i++) {
      list.appendChild(buildActivityRow(latest[i]));
    }
  }

  section.appendChild(list);
  return section;
}

function render({ container, data, onNavigate }) {
  if (!container) return;
  container.replaceChildren();

  const safe = data || {};
  const connection = safe.connection || null;
  const jobs = Array.isArray(safe.jobs) ? safe.jobs : [];
  const activity = Array.isArray(safe.activity) ? safe.activity : [];
  const modes = Array.isArray(safe.modes) ? safe.modes : [];

  container.appendChild(buildHeader());
  container.appendChild(buildStatRow(connection, jobs));
  container.appendChild(buildGrid(modes, onNavigate));
  container.appendChild(buildActivitySection(activity));
}

window.Dashboard = { render };

})();
