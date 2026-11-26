const fs = require('fs');
const path = require('path');
const { dataDir } = require('./config');

function settingsPath() {
  return path.join(dataDir(), 'settings.json');
}

const DEFAULTS = {
  ssh: {
    host: '',
    port: 22,
    user: 'kali',
    identityFile: '',
  },
  scope: [],   // allowed targets: IPs, CIDRs, hostnames — empty = unrestricted
  autoRecon: false,   // auto-run read-only recon; offensive/destructive always needs approval
  autoRoute: false,   // auto-pick fastest/strongest installed model per mode
  allowedPorts: [],   // empty = any port in scope
  allowedTools: [],   // empty = any tool; non-empty = allowlist enforced
  riskPolicy: {
    autoLow: true,     // LOW risk can auto-run
    autoMedium: false, // MEDIUM needs approval (HIGH always needs approval)
  },
  windowStart: '',     // ISO start of authorized test window (empty = no limit)
  windowEnd: '',
  vtKey: '',           // VirusTotal API key (user's own) for live reputation
  abuseKey: '',        // AbuseIPDB API key (user's own)
  mcpServers: [],      // external MCP servers: [{ name, command, args:[], env:{} }]
  msf: {
    host: '',
    port: 55553,
    user: 'msf',
    pass: '',
    ssl: true,
  },
};

function normalize(saved) {
  return {
    ssh: { ...DEFAULTS.ssh, ...(saved?.ssh || {}) },
    scope: Array.isArray(saved?.scope) ? saved.scope : [],
    autoRecon: Boolean(saved?.autoRecon),
    autoRoute: Boolean(saved?.autoRoute),
    allowedPorts: Array.isArray(saved?.allowedPorts) ? saved.allowedPorts : [],
    allowedTools: Array.isArray(saved?.allowedTools) ? saved.allowedTools : [],
    riskPolicy: { ...DEFAULTS.riskPolicy, ...(saved?.riskPolicy || {}) },
    windowStart: saved?.windowStart || '',
    windowEnd: saved?.windowEnd || '',
    vtKey: saved?.vtKey || '',
    abuseKey: saved?.abuseKey || '',
    mcpServers: Array.isArray(saved?.mcpServers) ? saved.mcpServers : [],
    msf: { ...DEFAULTS.msf, ...(saved?.msf || {}) },
  };
}

function loadSettings() {
  try {
    const raw = fs.readFileSync(settingsPath(), 'utf8');
    return normalize(JSON.parse(raw));
  } catch (err) {
    return normalize({});
  }
}

function saveSettings(next) {
  const merged = normalize(next);
  fs.writeFileSync(settingsPath(), JSON.stringify(merged, null, 2));
  return merged;
}

module.exports = { loadSettings, saveSettings };
