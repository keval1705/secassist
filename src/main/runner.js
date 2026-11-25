const { spawn } = require('child_process');
const { loadSettings } = require('./settings');
const { checkPolicy } = require('./scopePolicy');
const { validate } = require('./argvalidate');
const risklevel = require('./risklevel');
const jobs = require('./jobs');
const { appendAudit } = require('./audit');

const RUN_TIMEOUT_MS = 120000;

function firstToken(command) {
  return (command || '').trim().replace(/^sudo\s+/, '').split(/\s+/)[0]?.split('/').pop() || 'cmd';
}

function buildSshArgs(ssh, command) {
  const args = [
    '-p', String(ssh.port || 22),
    '-o', 'BatchMode=yes',           // never prompt — fail clearly if key auth is not set up
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', 'ConnectTimeout=10',
  ];
  if (ssh.identityFile) {
    args.push('-i', ssh.identityFile);
  }
  args.push(`${ssh.user}@${ssh.host}`, command);
  return args;
}

// Runs one user-approved command on the configured Kali box over SSH.
// opts.onJob(job) fires once the job exists so the UI can show a cancel control.
function runOnKali(command, opts = {}) {
  return new Promise((resolve) => {
    const settings = loadSettings();
    const { ssh } = settings;
    const target = ssh?.host ? `${ssh.user}@${ssh.host}` : 'unconfigured';
    const rl = risklevel.level(command);
    const job = jobs.createJob({ tool: firstToken(command), target, command, riskLevel: rl.level });
    jobs.setApproval({ jobId: job.job_id, approvalStatus: 'approved' });

    const done = (extra) => resolve({ job_id: job.job_id, execution_status: jobs.getJob(job.job_id)?.execution_status, risk_level: rl.level, ...extra });

    if (!ssh?.host || !ssh?.user) {
      jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.FAILED });
      done({ ok: false, stdout: '', stderr: 'Kali SSH is not configured. Open Settings and set host + user.', code: null });
      return;
    }
    if (!command || !command.trim()) {
      jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.FAILED });
      done({ ok: false, stdout: '', stderr: 'Empty command', code: null });
      return;
    }

    // Scope + port/tool/time-window policy guard (host-only when no extra policy is set)
    const policy = checkPolicy({
      command,
      scope: settings.scope,
      allowedPorts: settings.allowedPorts,
      allowedTools: settings.allowedTools,
      windowStart: settings.windowStart,
      windowEnd: settings.windowEnd,
    });
    if (!policy.allowed) {
      jobs.addError({ jobId: job.job_id, message: policy.reason });
      jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.BLOCKED });
      appendAudit({ event: 'blocked', target, command, reason: policy.reason, job_id: job.job_id });
      done({ ok: false, blocked: true, stdout: '', stderr: `BLOCKED by scope guard: ${policy.reason}`, code: null, target });
      return;
    }

    // Argument / injection sanity check — record risky commands, don't silently block
    const av = validate({ command, allowlist: settings.allowedTools });
    if (!av.ok) {
      jobs.addError({ jobId: job.job_id, message: av.reason });
      jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.BLOCKED });
      appendAudit({ event: 'blocked', target, command, reason: av.reason, job_id: job.job_id });
      done({ ok: false, blocked: true, stdout: '', stderr: `BLOCKED: ${av.reason}`, code: null, target });
      return;
    }
    if (av.risky) {
      jobs.addError({ jobId: job.job_id, message: av.reason });
    }

    jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.RUNNING });
    const proc = spawn('ssh', buildSshArgs(ssh, command), { windowsHide: true });
    jobs.registerCanceler({ jobId: job.job_id, fn: () => proc.kill() });
    opts.onJob?.(jobs.getJob(job.job_id));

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
      jobs.completeJob({ jobId: job.job_id, code: null, stdout, stderr: `Could not start ssh: ${err.message}`, status: jobs.STATUS.FAILED });
      done({ ok: false, stdout, stderr: `Could not start ssh: ${err.message}`, code: null, target });
    });
    proc.on('close', (code) => {
      clearTimeout(timer);
      const current = jobs.getJob(job.job_id);
      // A cancel sets CANCELLED before close fires — don't overwrite it
      if (current?.execution_status === jobs.STATUS.CANCELLED) {
        appendAudit({ event: 'cancelled', target, command, code, job_id: job.job_id });
        done({ ok: false, cancelled: true, stdout, stderr: `${stderr}\n[cancelled]`, code, target });
        return;
      }
      if (timedOut) {
        jobs.completeJob({ jobId: job.job_id, code, stdout, stderr, status: jobs.STATUS.TIMED_OUT });
        appendAudit({ event: 'timeout', target, command, code, job_id: job.job_id });
        done({ ok: false, timedOut: true, stdout, stderr: `${stderr}\n[killed after ${RUN_TIMEOUT_MS / 1000}s]`, code, target });
        return;
      }
      jobs.completeJob({ jobId: job.job_id, code, stdout, stderr });
      appendAudit({ event: 'ran', target, command, code, scope: policy.reason, job_id: job.job_id, risk: rl.level });
      done({ ok: code === 0, stdout, stderr, code, target });
    });
  });
}

module.exports = { runOnKali };
