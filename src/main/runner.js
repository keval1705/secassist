const { spawn } = require('child_process');
const { loadSettings } = require('./settings');
const { checkScope } = require('./scope');
const { appendAudit } = require('./audit');

const RUN_TIMEOUT_MS = 120000;

function buildSshArgs(ssh, command) {
  const args = [
    '-p', String(ssh.port || 22),
    '-o', 'BatchMode=yes',           // never prompt — fail clearly if key auth is not set up
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', `ConnectTimeout=10`,
  ];
  if (ssh.identityFile) {
    args.push('-i', ssh.identityFile);
  }
  args.push(`${ssh.user}@${ssh.host}`, command);
  return args;
}

// Runs one user-approved command on the configured Kali box over SSH
function runOnKali(command) {
  return new Promise((resolve) => {
    const settings = loadSettings();
    const { ssh } = settings;
    if (!ssh.host || !ssh.user) {
      resolve({ ok: false, stdout: '', stderr: 'Kali SSH is not configured. Open Settings and set host + user.', code: null });
      return;
    }
    if (!command || !command.trim()) {
      resolve({ ok: false, stdout: '', stderr: 'Empty command', code: null });
      return;
    }

    // Scope guard: refuse commands aimed at hosts outside the allowed scope
    const scopeCheck = checkScope(command, settings.scope);
    if (!scopeCheck.allowed) {
      appendAudit({ event: 'blocked', target: `${ssh.user}@${ssh.host}`, command, reason: scopeCheck.reason });
      resolve({ ok: false, blocked: true, stdout: '', stderr: `BLOCKED by scope guard: ${scopeCheck.reason}`, code: null });
      return;
    }

    const proc = spawn('ssh', buildSshArgs(ssh, command), { windowsHide: true });
    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      proc.kill();
    }, RUN_TIMEOUT_MS);

    proc.stdout.on('data', (chunk) => {
      stdout = (stdout + chunk).slice(0, 20000);
    });
    proc.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk).slice(0, 20000);
    });
    proc.on('error', (err) => {
      clearTimeout(timer);
      resolve({ ok: false, stdout, stderr: `Could not start ssh: ${err.message}`, code: null });
    });
    proc.on('close', (code) => {
      clearTimeout(timer);
      const target = `${ssh.user}@${ssh.host}`;
      if (timedOut) {
        appendAudit({ event: 'timeout', target, command, code });
        resolve({ ok: false, stdout, stderr: `${stderr}\n[killed after ${RUN_TIMEOUT_MS / 1000}s]`, code });
        return;
      }
      appendAudit({ event: 'ran', target, command, code, scope: scopeCheck.reason });
      resolve({ ok: code === 0, stdout, stderr, code, target });
    });
  });
}

module.exports = { runOnKali };
