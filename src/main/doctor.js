const fs = require('fs');
const path = require('path');
const engine = require('./engine');
const config = require('./config');
const models = require('./models');
const { loadSettings } = require('./settings');

function freeGb(dir) {
  try {
    const st = fs.statfsSync(dir);
    return (st.bsize * st.bfree) / 1024 ** 3;
  } catch (err) {
    return null;
  }
}

function canWrite(dir) {
  try {
    const f = path.join(dir, '.wtest');
    fs.writeFileSync(f, 'x');
    fs.rmSync(f);
    return true;
  } catch (err) {
    return false;
  }
}

// Checks the app's health and says what's wrong + how to fix it
function diagnose() {
  const data = config.dataDir();
  const installed = models.listModels().filter((m) => m.installed);
  const ssh = loadSettings().ssh;
  const free = freeGb(data);
  const hasEngine = engine.isEngineInstalled();

  return [
    {
      id: 'engine',
      label: 'AI engine (llama-server)',
      ok: hasEngine,
      detail: hasEngine ? 'installed' : 'not installed',
      fix: hasEngine ? null : 'engine',
      fixLabel: 'Download engine',
    },
    {
      id: 'model',
      label: 'A model is downloaded',
      ok: installed.length > 0,
      detail: installed.length ? `${installed.length} installed` : 'none downloaded',
      fix: installed.length ? null : 'models',
      fixLabel: 'Open Manage models',
    },
    {
      id: 'disk',
      label: 'Free disk space',
      ok: free == null || free > 5,
      detail: free == null ? 'unknown' : `${free.toFixed(0)} GB free at ${data}`,
      fix: (free != null && free <= 5) ? 'storage' : null,
      fixLabel: 'Change storage drive',
    },
    {
      id: 'writable',
      label: 'Data folder writable',
      ok: canWrite(data),
      detail: data,
      fix: canWrite(data) ? null : 'storage',
      fixLabel: 'Change storage drive',
    },
    {
      id: 'ssh',
      label: 'Kali SSH configured',
      ok: Boolean(ssh.host && ssh.user),
      detail: ssh.host ? `${ssh.user}@${ssh.host}` : 'not set (needed to run tools)',
      fix: (ssh.host && ssh.user) ? null : 'ssh',
      fixLabel: 'Open Kali SSH settings',
    },
  ];
}

module.exports = { diagnose };
