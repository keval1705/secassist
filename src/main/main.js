const fs = require('fs');
const os = require('os');
const path = require('path');
const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const config = require('./config');
const { MAX_ATTACH_CHARS } = require('./config');
const rag = require('./rag');
const { TOOLS } = require('./tools');
const { MODES, langReminder } = require('./prompts');
const engine = require('./engine');
const models = require('./models');
const { fetchUrl } = require('./fetchurl');
const { loadSettings, saveSettings } = require('./settings');
const { runOnKali, healthCheck } = require('./runner');
const lessons = require('./lessons');

// requestId → AbortController of a running chat stream
const activeChats = new Map();
let mainWindow = null;

function send(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 900,
    minHeight: 600,
    title: 'SecAssist',
    icon: path.join(__dirname, '..', '..', 'build', 'icon.png'),
    backgroundColor: '#0f1419',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  mainWindow.removeMenu();
  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));

  // The UI never navigates or opens new windows (blocks links inside model output)
  mainWindow.webContents.on('will-navigate', (event) => event.preventDefault());
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
}

ipcMain.handle('system:info', () => ({
  platform: process.platform,
  arch: process.arch,
  ramGb: Math.round(os.totalmem() / 1024 ** 3),
  cpuCount: os.cpus().length,
  cpuModel: os.cpus()?.[0]?.model,
  engineInstalled: engine.isEngineInstalled(),
  modes: Object.entries(MODES).map(([id, mode]) => ({ id, label: mode.label, desc: mode.desc })),
}));

ipcMain.handle('models:list', () => models.listModels());
ipcMain.handle('models:add', (event, { name, repo, file, sizeGb, minRamGb }) => {
  try {
    return { ok: true, model: models.addUserModel({ name, repo, file, sizeGb, minRamGb }) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('models:download', async (event, { modelId }) => {
  await models.downloadModel({
    modelId,
    onProgress: (progress) => send('models:progress', { modelId, ...progress }),
  });
});

ipcMain.handle('models:cancel', (event, { modelId }) => models.cancelDownload(modelId));

ipcMain.handle('models:remove', (event, { modelId }) => {
  // Release the file lock first if this model is loaded (Windows cannot delete open files)
  engine.stopServer();
  models.removeModel(modelId);
});

ipcMain.handle('shot:capture', async (event, { url }) => {
  try {
    return { ok: true, ...(await require('./screenshot').captureUrl(url)) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('scan:import', async () => {
  const picked = await dialog.showOpenDialog(mainWindow, {
    title: 'Pick a scan file (nmap .xml, nuclei .jsonl, or any scan output)',
    properties: ['openFile'],
  });
  if (picked.canceled || !picked.filePaths?.length) {
    return null;
  }
  const content = require('fs').readFileSync(picked.filePaths[0], 'utf8');
  const scanimport = require('./scanimport');
  const summary = scanimport.summarize(content);
  // Auto CVE/exploit leads for an nmap import
  if (summary.kind === 'nmap') {
    const cve = require('./cve');
    const services = [];
    for (const host of scanimport.parseNmapXml(content)) {
      for (const p of host.ports) {
        services.push({ service: p.service, product: p.product, version: p.version });
      }
    }
    const leads = cve.enrich(services);
    if (leads.length) {
      summary.text += `\n\n${cve.summarize(leads)}`;
    }
  }
  return { name: require('path').basename(picked.filePaths[0]), ...summary };
});

ipcMain.handle('file:open', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    properties: ['openFile'],
  });
  if (result.canceled || !result.filePaths?.length) {
    return null;
  }
  const filePath = result.filePaths[0];
  const content = fs.readFileSync(filePath, 'utf8');
  return {
    name: path.basename(filePath),
    path: filePath,
    content: content.slice(0, MAX_ATTACH_CHARS),
    truncated: content.length > MAX_ATTACH_CHARS,
    totalChars: content.length,
  };
});

// Writes fixed code back to a file the user attached (backs up the original first)
ipcMain.handle('file:save', (event, { filePath, content }) => {
  try {
    if (!filePath) {
      return { ok: false, error: 'No file path' };
    }
    if (fs.existsSync(filePath)) {
      fs.copyFileSync(filePath, `${filePath}.bak`);
    }
    fs.writeFileSync(filePath, content, 'utf8');
    return { ok: true, backup: `${filePath}.bak` };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('url:fetch', (event, { url }) => fetchUrl(url));

ipcMain.handle('settings:get', () => loadSettings());
ipcMain.handle('settings:save', (event, { settings }) => saveSettings(settings));
const loot = require('./loot');

const verify = require('./verify');

ipcMain.handle('kali:run', async (event, { command, expect }) => {
  // Tell the UI a job started so it can show a running indicator + cancel button
  const result = await runOnKali(command, { onJob: (job) => send('job:start', job) });
  send('job:done', { job_id: result.job_id, execution_status: result.execution_status });
  // Verification: judge success/failure so the agent can adapt
  const combined = `${result.stdout || ''}\n${result.stderr || ''}`;
  const v = verify.evaluate({ output: combined, code: result.code, expect });
  result.verdict = v.verdict;
  result.verdictReason = v.reason;
  // Self-learning: remember whether this command worked on this target
  if (result.code !== null) {
    lessons.addLesson({
      target: result.target,
      command,
      outcome: result.ok ? 'worked' : 'failed',
      note: result.ok ? '' : (result.stderr || '').trim().slice(0, 120),
    });
    // Loot: auto-capture creds/hashes/tokens from the output
    loot.extractFrom(`${result.stdout || ''}\n${result.stderr || ''}`, command.slice(0, 80));
  }
  // Privesc: if the output looks like privesc enum, attach a ranked summary
  if (/NOPASSWD|cap_setuid|linpeas|SUID|lse_|exploit suggester/i.test(combined)) {
    const privesc = require('./privesc');
    const findings = privesc.parseLinux(combined);
    if (findings.length) {
      result.privesc = privesc.summarize(findings);
    }
  }
  // CVE enrichment: match detected service versions in the output against the offline CVE DB
  const cves = require('./cveEnrich').enrichText(combined);
  if (cves.length) {
    result.cves = cves;
  }
  return result;
});

const hashcrack = require('./hashcrack');

ipcMain.handle('cmd:classify', (event, { command }) => {
  const risk = require('./commandrisk').classify(command);
  const { autoRecon } = loadSettings();
  return { ...risk, autoRun: Boolean(autoRecon && risk.auto) };
});

// 3-tier risk + whether the configured policy needs approval
ipcMain.handle('cmd:risklevel', (event, { command }) => {
  const risklevel = require('./risklevel');
  const rl = risklevel.level(command);
  const { riskPolicy } = loadSettings();
  return { ...rl, needsApproval: risklevel.requiresApproval({ level: rl.level, policy: riskPolicy }) };
});

const mcpClient = require('./mcpClient');
ipcMain.handle('mcp:status', () => mcpClient.status());
ipcMain.handle('mcp:connect', () => mcpClient.connectConfigured());
ipcMain.handle('mcp:saveServer', async (event, { name, command, args, env }) => {
  const settings = loadSettings();
  const list = (settings.mcpServers || []).filter((s) => s.name !== name);
  list.push({ name, command, args: args || [], env: env || {} });
  saveSettings({ ...settings, mcpServers: list });
  return mcpClient.connectServer({ name, command, args, env });
});
ipcMain.handle('mcp:removeServer', async (event, { name }) => {
  const settings = loadSettings();
  saveSettings({ ...settings, mcpServers: (settings.mcpServers || []).filter((s) => s.name !== name) });
  await mcpClient.disconnectServer(name);
  return { ok: true };
});
ipcMain.handle('mcp:call', (event, { fullName, args }) => {
  const parsed = mcpClient.parseToolName(fullName);
  if (!parsed) {
    return { ok: false, error: `Bad MCP tool name: ${fullName}` };
  }
  return mcpClient.callTool({ server: parsed.server, name: parsed.name, args });
});

const jobs = require('./jobs');
ipcMain.handle('jobs:list', (event, { limit } = {}) => jobs.listJobs(limit || 100));
ipcMain.handle('jobs:cancel', (event, { jobId }) => jobs.cancelJob(jobId));

// Offline MITRE ATT&CK technique reference
ipcMain.handle('mitre:list', () => require('./mitre').TECHNIQUES);

// Offline CVE enrichment (match a product/version or scan text)
ipcMain.handle('cve:enrich', (event, { text, product, version }) => {
  const cveEnrich = require('./cveEnrich');
  return text ? cveEnrich.enrichText(text) : cveEnrich.lookup({ product, version });
});

// OWASP WSTG methodology checklist
ipcMain.handle('methodology:list', () => require('./methodology').WSTG);

// CIS hardening checklist (defensive)
ipcMain.handle('cis:list', () => require('./cis').CIS);

// Payload library (authorized test payloads)
ipcMain.handle('payloads:list', () => require('./payloads').PAYLOADS);

// Common Kali wordlist paths
ipcMain.handle('wordlists:list', () => require('./wordlists').WORDLISTS);

// Evidence gallery: screenshots captured for this project (returned as data URLs for CSP)
ipcMain.handle('evidence:list', () => {
  const dir = path.join(config.workDir(), 'screenshots');
  try {
    const files = fs.readdirSync(dir).filter((f) => /\.png$/i.test(f));
    const stat = (f) => fs.statSync(path.join(dir, f)).mtimeMs;
    return files
      .sort((a, b) => stat(b) - stat(a))
      .slice(0, 60)
      .map((f) => ({
        name: f,
        at: new Date(stat(f)).toISOString(),
        dataUrl: `data:image/png;base64,${fs.readFileSync(path.join(dir, f)).toString('base64')}`,
      }));
  } catch (err) {
    return [];
  }
});

// CVSS v3.1 base score calculator
ipcMain.handle('cvss:score', (event, metrics) => require('./cvss').score(metrics || {}));
ipcMain.handle('cvss:metrics', () => require('./cvss').METRICS);

// Per-project engagement notes (plain markdown on the data drive)
function notesPath() {
  return path.join(config.workDir(), 'notes.md');
}
ipcMain.handle('notes:get', () => {
  try {
    return fs.readFileSync(notesPath(), 'utf8');
  } catch (err) {
    return '';
  }
});
ipcMain.handle('notes:save', (event, { text }) => {
  try {
    fs.writeFileSync(notesPath(), String(text || ''));
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

// Custom per-mode system-prompt editor
ipcMain.handle('prompts:list', () => require('./promptOverrides').listPrompts());
ipcMain.handle('prompts:save', (event, { modeId, prompt }) => {
  try {
    return require('./promptOverrides').saveOverride({ modeId, prompt });
  } catch (err) {
    return { ok: false, error: err.message };
  }
});
ipcMain.handle('prompts:reset', (event, { modeId }) => require('./promptOverrides').resetOverride(modeId));

// Workflow builder: step templates + command construction
ipcMain.handle('workflow:templates', () => require('./workflow').STEP_TEMPLATES);
ipcMain.handle('workflow:build', (event, { template, target }) => require('./workflow').buildCommand({ template, target }));

// Live threat-intel reputation (uses the user's own VirusTotal/AbuseIPDB keys)
ipcMain.handle('rep:lookup', (event, { indicator }) => {
  const { vtKey, abuseKey } = loadSettings();
  return require('./reputation').lookup({ indicator, vtKey, abuseKey });
});

// Build a pentest report (markdown + html + csv) from current jobs/loot findings
ipcMain.handle('report:generate', (event, { title, operator } = {}) => {
  const reportBuilder = require('./reportBuilder');
  const { assets, inventory } = gatherInventory();
  // False-positives are excluded from the report
  const findings = inventory.vulns.filter((v) => v.status !== 'false_positive').map((v) => ({
    title: v.title,
    severity: v.severity,
    confidence: v.confidence,
    asset: v.asset,
    evidence: v.evidence,
    cve: v.cve,
    source: v.source,
    remediation: v.cve ? `Patch/upgrade the affected component (${v.cve}).` : 'Review and remediate per the evidence.',
  }));
  const data = {
    title: title || 'SecAssist Assessment Report',
    target: inventory.hosts.map((h) => h.host).join(', ') || 'N/A',
    operator: operator || 'SecAssist',
    date: new Date().toISOString().slice(0, 10),
    findings,
    hosts: inventory.hosts,
    summary: assets.summary(inventory),
  };
  return {
    markdown: reportBuilder.buildMarkdown(data),
    html: reportBuilder.buildHtml(data),
    csv: reportBuilder.buildCsv(findings),
    counts: { findings: findings.length, hosts: inventory.hosts.length },
  };
});

// Findings imported from Burp/ZAP exports, stored alongside the project data
function importedFindingsPath() {
  return path.join(config.workDir(), 'imported-findings.json');
}

function readImportedFindings() {
  try {
    return JSON.parse(fs.readFileSync(importedFindingsPath(), 'utf8'));
  } catch (err) {
    return [];
  }
}

// A stable signature for a finding, used to remember its status across scans
function findingSig(v) {
  return `${v?.severity || ''}|${v?.cve || v?.title || ''}|${v?.asset || ''}`;
}

function findingStatusPath() {
  return path.join(config.workDir(), 'finding-status.json');
}

function readFindingStatus() {
  try {
    return JSON.parse(fs.readFileSync(findingStatusPath(), 'utf8'));
  } catch (err) {
    return {};
  }
}

// Aggregate from jobs, merge imported Burp/ZAP findings, attach saved status
function gatherInventory() {
  const assets = require('./assets');
  const inventory = assets.aggregate(jobs.listJobs(500));
  const imported = readImportedFindings();
  if (imported.length) {
    inventory.vulns = inventory.vulns.concat(imported);
  }
  const statusMap = readFindingStatus();
  inventory.vulns = inventory.vulns.map((v) => ({ ...v, sig: findingSig(v), status: statusMap[findingSig(v)] || 'open' }));
  return { assets, inventory };
}

// Assessment snapshots for progress comparison
function snapshotsPath() {
  return path.join(config.workDir(), 'snapshots.json');
}
function readSnapshots() {
  try {
    return JSON.parse(fs.readFileSync(snapshotsPath(), 'utf8'));
  } catch (err) {
    return [];
  }
}
function snapshotOf(inventory) {
  return {
    at: new Date().toISOString(),
    hosts: inventory.hosts.map((h) => h.host),
    vulns: inventory.vulns.filter((v) => v.status !== 'false_positive').map((v) => ({ sig: v.sig, title: v.title, severity: v.severity, asset: v.asset })),
  };
}
ipcMain.handle('snapshot:save', () => {
  const { inventory } = gatherInventory();
  const list = readSnapshots();
  list.push(snapshotOf(inventory));
  try {
    fs.writeFileSync(snapshotsPath(), JSON.stringify(list.slice(-50), null, 2));
    return { ok: true, count: list.length };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});
// Diff the latest saved snapshot vs the current state
ipcMain.handle('snapshot:diff', () => {
  const list = readSnapshots();
  if (!list.length) {
    return { ok: false, error: 'No saved snapshot yet — save one first' };
  }
  const prev = list[list.length - 1];
  const { inventory } = gatherInventory();
  const now = snapshotOf(inventory);
  const prevVuln = new Set(prev.vulns.map((v) => v.sig));
  const nowVuln = new Set(now.vulns.map((v) => v.sig));
  const prevHost = new Set(prev.hosts);
  const nowHost = new Set(now.hosts);
  return {
    ok: true,
    since: prev.at,
    newVulns: now.vulns.filter((v) => !prevVuln.has(v.sig)),
    goneVulns: prev.vulns.filter((v) => !nowVuln.has(v.sig)),
    newHosts: now.hosts.filter((h) => !prevHost.has(h)),
    goneHosts: prev.hosts.filter((h) => !nowHost.has(h)),
  };
});

// Mark a finding open / false_positive / fixed
ipcMain.handle('finding:setStatus', (event, { sig, status }) => {
  const map = readFindingStatus();
  if (status === 'open') {
    delete map[sig];
  } else {
    map[sig] = status;
  }
  try {
    fs.writeFileSync(findingStatusPath(), JSON.stringify(map, null, 2));
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

// Attack-surface inventory aggregated from executed jobs + imported findings
ipcMain.handle('assets:get', () => {
  const { assets, inventory } = gatherInventory();
  return { inventory, summary: assets.summary(inventory) };
});

// Import a Burp Suite or OWASP ZAP export → parse → store findings
ipcMain.handle('scan:importReport', async () => {
  const picked = await dialog.showOpenDialog(mainWindow, {
    title: 'Import a Burp Suite or OWASP ZAP export',
    filters: [{ name: 'Scan export', extensions: ['xml', 'json'] }],
    properties: ['openFile'],
  });
  if (picked.canceled || !picked.filePaths?.length) {
    return { canceled: true };
  }
  const content = fs.readFileSync(picked.filePaths[0], 'utf8');
  const parsed = require('./burpImport').detectAndParse(content);
  if (parsed.format === 'unknown' || !parsed.findings.length) {
    return { ok: false, format: parsed.format, error: 'Not a recognized Burp/ZAP export, or no findings' };
  }
  const existing = readImportedFindings();
  const merged = existing.concat(parsed.findings).slice(-2000);
  fs.writeFileSync(importedFindingsPath(), JSON.stringify(merged, null, 2));
  return { ok: true, format: parsed.format, count: parsed.findings.length, total: merged.length };
});

// Connection health + tool count for the dashboard / connection panel
ipcMain.handle('kali:health', async () => {
  const health = await healthCheck();
  const tools = kalitools.load();
  return { ...health, toolCount: tools?.installed?.length || 0, lastCheck: new Date().toISOString() };
});

ipcMain.handle('loot:list', () => loot.readAll());
ipcMain.handle('rules:gen', (event, { strings, title }) => {
  const dr = require('./detectrules');
  return {
    yara: dr.yaraRule({ name: title || 'secassist_iocs', strings: strings || [] }),
    sigma: dr.sigmaRule({ title: title || 'SecAssist IOC match', product: 'any', selection: { payload: (strings || [])[0] || '' } }),
  };
});
ipcMain.handle('hash:crack', async (event, { hash }) => {
  const type = hashcrack.detectHashType(hash);
  if (!type.mode && type.mode !== 0) {
    return { ok: false, type: type.name, output: `Cannot auto-crack: hash type is ${type.name}` };
  }
  const command = hashcrack.buildHashcatCommand(hash, type.mode);
  const result = await runOnKali(command);
  const cracked = hashcrack.parseCracked(result.stdout);
  // Cracked plaintext goes back into loot
  for (const item of cracked) {
    loot.addLoot({ type: 'cred', value: `${item.hash.slice(0, 12)}…:${item.plain}`, source: 'hashcat', note: `${type.name} cracked` });
  }
  return { ok: true, type: type.name, mode: type.mode, cracked, output: result.stdout || result.stderr };
});
ipcMain.handle('loot:add', (event, { item }) => loot.addLoot(item));

const revshell = require('./revshell');
ipcMain.handle('revshell:generate', (event, { lhost, lport, shell }) => ({
  payloads: revshell.generate({ lhost, lport, shell }),
  listeners: revshell.listeners({ lport }),
  ttyUpgrade: revshell.TTY_UPGRADE,
}));

ipcMain.handle('lessons:list', () => lessons.readAll());
ipcMain.handle('audit:list', () => require('./audit').readAudit());

const kalitools = require('./kalitools');
ipcMain.handle('kali:detectTools', async () => {
  const result = await runOnKali(kalitools.detectCommand());
  if (!result.ok) {
    return { ok: false, error: result.stderr || 'Could not reach Kali' };
  }
  const parsed = kalitools.parseAndSave(result.stdout);
  return { ok: true, ...parsed };
});
ipcMain.handle('kali:toolsStatus', () => kalitools.load());

const msf = require('./msf');
const { checkScope } = require('./scope');
const { appendAudit } = require('./audit');

ipcMain.handle('msf:exec', async (event, { command }) => {
  const { msf: cfg, scope } = loadSettings();
  if (!cfg.host) {
    return { ok: false, output: 'Metasploit RPC is not configured. Open Settings and set the msfrpcd host.' };
  }
  // Same scope guard as the SSH runner (blocks set RHOSTS <out-of-scope>)
  const scopeCheck = checkScope(command, scope);
  if (!scopeCheck.allowed) {
    appendAudit({ event: 'blocked', target: `msf@${cfg.host}`, command, reason: scopeCheck.reason });
    return { ok: false, blocked: true, output: `BLOCKED by scope guard: ${scopeCheck.reason}` };
  }
  try {
    const output = await msf.consoleExec(cfg, command);
    appendAudit({ event: 'msf', target: `msf@${cfg.host}`, command });
    loot.extractFrom(output, `msf: ${command.slice(0, 60)}`);
    return { ok: true, output };
  } catch (err) {
    msf.reset(cfg);
    return { ok: false, output: err.message };
  }
});

ipcMain.handle('msf:test', async () => {
  const { msf: cfg } = loadSettings();
  if (!cfg.host) {
    return { ok: false, error: 'Set the msfrpcd host first' };
  }
  try {
    return await msf.testConnection(cfg);
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('rag:status', () => rag.status());
ipcMain.handle('rag:query', async (event, { text }) => {
  // Hybrid (BM25 + semantic) when embeddings are built, else BM25
  if (rag.loadVectors() && fs.existsSync(config.embedModelPath())) {
    try {
      const serverBin = await engine.ensureEngine({ onProgress: () => {} });
      await engine.startEmbedServer({ serverBin, modelPath: config.embedModelPath() });
      const [queryVec] = await engine.embed([text]);
      return rag.hybridSearch(text, queryVec);
    } catch (err) {
      return rag.search(text);
    }
  }
  return rag.search(text);
});

ipcMain.handle('rag:buildEmbeddings', async () => {
  try {
    const { downloadFile } = require('./download');
    if (!fs.existsSync(config.embedModelPath())) {
      send('rag:status', { status: 'Downloading embedding model…' });
      await downloadFile({
        url: config.embedModelUrl(),
        dest: config.embedModelPath(),
        onProgress: (p) => send('rag:progress', { name: config.EMBED_MODEL.file, ...p }),
      });
    }
    const serverBin = await engine.ensureEngine({ onProgress: () => {} });
    await engine.startEmbedServer({ serverBin, modelPath: config.embedModelPath() });
    const result = await rag.embedAndStore({
      embedFn: (texts) => engine.embed(texts),
      onProgress: (p) => send('rag:progress', { name: 'embedding chunks', doneBytes: p.done, totalBytes: p.total }),
    });
    return { ok: true, ...result };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});
ipcMain.handle('rag:download', async () => {
  try {
    const result = await rag.downloadSources({
      onProgress: (p) => send('rag:progress', p),
    });
    return { ok: true, ...result };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('rag:ingest', async () => {
  const picked = await dialog.showOpenDialog(mainWindow, {
    title: 'Pick the folder with HackTricks .md files and/or exploit-db files_exploits.csv',
    properties: ['openDirectory'],
  });
  if (picked.canceled || !picked.filePaths?.length) {
    return { canceled: true };
  }
  return rag.ingestFolder(picked.filePaths[0]);
});

ipcMain.handle('report:save', async (event, { markdown, html, csv, defaultName }) => {
  const picked = await dialog.showSaveDialog(mainWindow, {
    defaultPath: defaultName,
    filters: [{ name: 'Markdown', extensions: ['md'] }],
  });
  if (picked.canceled || !picked.filePath) {
    return { canceled: true };
  }
  const mdPath = picked.filePath;
  const base = mdPath.replace(/\.md$/i, '');
  fs.writeFileSync(mdPath, markdown);

  // Sidecar HTML + CSV next to the Markdown
  let htmlPath = null;
  let csvPath = null;
  if (html) {
    htmlPath = `${base}.html`;
    try {
      fs.writeFileSync(htmlPath, html);
    } catch (err) {
      htmlPath = null;
    }
  }
  if (csv) {
    csvPath = `${base}.csv`;
    try {
      fs.writeFileSync(csvPath, csv);
    } catch (err) {
      csvPath = null;
    }
  }

  // PDF via an offscreen window → printToPDF (no external dependency)
  let pdfPath = `${base}.pdf`;
  try {
    const win = new BrowserWindow({ show: false, webPreferences: { sandbox: true } });
    await win.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html || markdown));
    const pdf = await win.webContents.printToPDF({ printBackground: true, pageSize: 'A4' });
    fs.writeFileSync(pdfPath, pdf);
    win.destroy();
  } catch (err) {
    pdfPath = null;
  }
  return { mdPath, pdfPath, htmlPath, csvPath };
});

ipcMain.handle('pivot:generate', (event, { tool, lhost, lport, targetNet }) =>
  require('./pivot').generate({ tool, lhost, lport, targetNet }));

const scheduler = require('./scheduler');
ipcMain.handle('schedule:start', (event, { target, intervalMin }) => {
  const scanimport = require('./scanimport');
  return scheduler.start({
    target,
    intervalMs: Math.max(1, Number(intervalMin) || 10) * 60000,
    runFn: async (t) => {
      const res = await runOnKali(`nmap -sV -oX - ${t}`);
      return scanimport.parseNmapXml(res.stdout || '');
    },
    onResult: (r) => send('schedule:result', r),
  });
});
ipcMain.handle('schedule:stop', () => scheduler.stop());
ipcMain.handle('schedule:status', () => scheduler.status());

ipcMain.handle('scan:diff', async () => {
  const picked = await dialog.showOpenDialog(mainWindow, {
    title: 'Pick TWO nmap XML files (old scan, then new scan)',
    properties: ['openFile', 'multiSelections'],
  });
  if (picked.canceled || (picked.filePaths?.length || 0) < 2) {
    return { ok: false, error: 'Pick two nmap XML files' };
  }
  const scanimport = require('./scanimport');
  const scandiff = require('./scandiff');
  const fsmod = require('fs');
  const [a, b] = picked.filePaths.map((f) => scanimport.parseNmapXml(fsmod.readFileSync(f, 'utf8')));
  return { ok: true, text: scandiff.summarize(scandiff.diffScans(a, b)) };
});

const projects = require('./projects');
ipcMain.handle('projects:list', () => projects.listProjects(config.dataDir()));
ipcMain.handle('projects:create', (event, { name }) => {
  const entry = projects.createProject(config.dataDir(), name);
  config.setActiveProject(entry.slug);
  rag.resetCaches();
  return entry;
});
ipcMain.handle('projects:switch', (event, { slug }) => {
  projects.setActive(config.dataDir(), slug);
  config.setActiveProject(slug);
  rag.resetCaches();
  engine.stopServer();
  return projects.listProjects(config.dataDir());
});

const recon = require('./recon');
ipcMain.handle('recon:first', (event, { target }) => recon.firstStep(target));
ipcMain.handle('recon:next', (event, { target, nmapOutput }) => recon.nextSteps(target, nmapOutput));

const osint = require('./osint');
ipcMain.handle('osint:run', (event, args) => osint.runOsint(args));

ipcMain.handle('doctor:run', () => require('./doctor').diagnose());
ipcMain.handle('doctor:fixEngine', async () => {
  try {
    await engine.ensureEngine({ onProgress: (p) => send('engine:progress', p) });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.message };
  }
});

ipcMain.handle('data:info', () => ({ dataDir: config.dataDir(), drives: config.listDrives() }));
ipcMain.handle('data:setDir', (event, { dir }) => {
  engine.stopServer();
  return config.setDataDir(dir);
});
ipcMain.handle('data:pickDir', async () => {
  const picked = await dialog.showOpenDialog(mainWindow, {
    title: 'Pick a folder on any drive to store models, engine and RAG index',
    properties: ['openDirectory', 'createDirectory'],
  });
  if (picked.canceled || !picked.filePaths?.length) {
    return { canceled: true };
  }
  engine.stopServer();
  return { dataDir: config.setDataDir(picked.filePaths[0]) };
});

ipcMain.handle('chat:send', async (event, { requestId, modelId, modeId, messages }) => {
  // Auto model-router (opt-in): swap to a faster/stronger installed model for this mode
  const routedId = models.pickModel({ modeId, requestedId: modelId, autoRoute: loadSettings().autoRoute });
  const model = models.findModel(routedId);
  const mode = MODES[modeId] || MODES.chat;
  const controller = new AbortController();
  activeChats.set(requestId, controller);

  try {
    send('chat:status', { requestId, status: 'Preparing engine…' });
    const serverBin = await engine.ensureEngine({
      onProgress: (progress) => send('engine:progress', progress),
    });

    send('chat:status', { requestId, status: `Loading ${model.name}…` });
    await engine.startServer({
      serverBin,
      modelPath: models.modelPath(model),
    });

    send('chat:status', { requestId, status: 'Thinking…' });
    // Ground + self-learning: inject RAG references and past lessons for the latest message
    const lastUser = [...messages].reverse().find((m) => m.role === 'user')?.content || '';
    const systemContent = [require('./promptOverrides').effectivePrompt(modeId), kalitools.note(), loot.note(), rag.ragNote(lastUser), lessons.lessonsNote(lastUser), langReminder(lastUser)]
      .filter(Boolean)
      .join('\n\n');
    await engine.streamChat({
      messages: [{ role: 'system', content: systemContent }].concat(messages),
      onToken: (token) => send('chat:token', { requestId, token }),
      signal: controller.signal,
    });
  } catch (err) {
    if (err.name !== 'AbortError') {
      throw err;
    }
  } finally {
    activeChats.delete(requestId);
  }
});

ipcMain.handle('chat:stop', (event, { requestId }) => activeChats.get(requestId)?.abort());

// One agent step: model may return tool_calls for the renderer to execute (with approval)
ipcMain.handle('chat:once', async (event, { requestId, modelId, modeId, messages }) => {
  // Auto-route: agent mode needs a tool-capable model
  const route = models.routeModel({ modeId, requestedId: modelId });
  if (route.switched) {
    send('chat:status', { requestId, status: `Agent mode → using ${models.findModel(route.modelId).name} (tool-capable)` });
  }
  const model = models.findModel(route.modelId);
  const mode = MODES[modeId] || MODES.chat;
  const controller = new AbortController();
  activeChats.set(requestId, controller);
  try {
    send('chat:status', { requestId, status: 'Preparing engine…' });
    const serverBin = await engine.ensureEngine({
      onProgress: (progress) => send('engine:progress', progress),
    });
    await engine.startServer({ serverBin, modelPath: models.modelPath(model) });

    send('chat:status', { requestId, status: 'Thinking…' });
    const lastUser = [...messages].reverse().find((m) => m.role === 'user')?.content || '';
    const systemContent = [require('./promptOverrides').effectivePrompt(modeId), kalitools.note(), require('./toolinstall').note(), loot.note(), mcpClient.note(), rag.ragNote(lastUser), lessons.lessonsNote(lastUser), langReminder(lastUser)]
      .filter(Boolean)
      .join('\n\n');
    const message = await engine.chatOnceStream({
      messages: [{ role: 'system', content: systemContent }].concat(messages),
      responseFormat: { type: 'json_object' },   // force valid JSON → reliable tool-calling
      onToken: (token) => send('chat:token', { requestId, token }),
      signal: controller.signal,
    });
    return { message };
  } catch (err) {
    if (err.name === 'AbortError') {
      return { message: { role: 'assistant', content: '' }, aborted: true };
    }
    throw err;
  } finally {
    activeChats.delete(requestId);
    send('chat:status', { requestId, status: '' });
  }
});

app.whenReady().then(() => {
  config.initDataDir();   // first run → pick the largest drive, then remember it
  createWindow();
  mcpClient.connectConfigured().catch(() => {});   // bring up any configured MCP servers
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('before-quit', () => engine.stopServer());
