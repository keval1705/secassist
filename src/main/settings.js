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
    };
  } catch (err) {
    return { ssh: { ...DEFAULTS.ssh }, scope: [], msf: { ...DEFAULTS.msf } };
  }
}

function saveSettings(next) {
  const merged = {
    ssh: { ...DEFAULTS.ssh, ...(next?.ssh || {}) },
    scope: Array.isArray(next?.scope) ? next.scope : [],
    msf: { ...DEFAULTS.msf, ...(next?.msf || {}) },
  };
  fs.writeFileSync(settingsPath(), JSON.stringify(merged, null, 2));
  return merged;
}

module.exports = { loadSettings, saveSettings };
