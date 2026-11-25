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
  msf: {
    host: '',
    port: 55553,
    user: 'msf',
    pass: '',
    ssl: true,
  },
};

function loadSettings() {
  try {
    const raw = fs.readFileSync(settingsPath(), 'utf8');
    const saved = JSON.parse(raw);
    return {
      ssh: { ...DEFAULTS.ssh, ...(saved.ssh || {}) },
      scope: Array.isArray(saved.scope) ? saved.scope : [],
      msf: { ...DEFAULTS.msf, ...(saved.msf || {}) },
      autoRecon: Boolean(saved.autoRecon),
    };
  } catch (err) {
    return { ssh: { ...DEFAULTS.ssh }, scope: [], msf: { ...DEFAULTS.msf }, autoRecon: false };
  }
}

function saveSettings(next) {
  const merged = {
    ssh: { ...DEFAULTS.ssh, ...(next?.ssh || {}) },
    scope: Array.isArray(next?.scope) ? next.scope : [],
    msf: { ...DEFAULTS.msf, ...(next?.msf || {}) },
    autoRecon: Boolean(next?.autoRecon),
  };
  fs.writeFileSync(settingsPath(), JSON.stringify(merged, null, 2));
  return merged;
}

module.exports = { loadSettings, saveSettings };
