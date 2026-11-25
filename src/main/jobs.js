const fs = require('fs');
const path = require('path');
const { workDir } = require('./config');

// Lifecycle states a tool execution can be in
const STATUS = {
  QUEUED: 'queued',
  AWAITING_APPROVAL: 'awaiting_approval',
  RUNNING: 'running',
  COMPLETED: 'completed',
  FAILED: 'failed',
  CANCELLED: 'cancelled',
  TIMED_OUT: 'timed_out',
  BLOCKED: 'blocked',
};

// Terminal states that get an end_time stamped
const TERMINAL = [
  STATUS.COMPLETED,
  STATUS.FAILED,
  STATUS.CANCELLED,
  STATUS.TIMED_OUT,
  STATUS.BLOCKED,
];

// In-memory registries keyed by job_id
const jobs = new Map();
const cancelers = new Map();

function jobsPath() {
  return path.join(workDir(), 'jobs.jsonl');
}

// Append-only JSONL trail of job snapshots; persistence must never break a run
function persist(job) {
  const line = JSON.stringify({ at: new Date().toISOString(), ...job });
  try {
    fs.appendFileSync(jobsPath(), `${line}\n`);
  } catch (err) {}
}

function createJob({ tool, target, command, riskLevel }) {
  const job = {
    job_id: require('crypto').randomUUID(),
    tool_name: tool,
    target,
    command_summary: (command || '').slice(0, 120),
    start_time: null,
    end_time: null,
    exit_code: null,
    stdout: '',
    stderr: '',
    execution_status: STATUS.QUEUED,
    approval_status: 'pending',
    risk_level: riskLevel || 'LOW',
    errors: [],
  };
  jobs.set(job.job_id, job);
  persist(job);
  return job;
}

function setStatus({ jobId, status }) {
  const job = jobs.get(jobId);
  if (!job) {
    return null;
  }
  job.execution_status = status;
  if (status === STATUS.RUNNING && !job?.start_time) {
    job.start_time = new Date().toISOString();
  }
  if (TERMINAL.includes(status)) {
    job.end_time = new Date().toISOString();
  }
  persist(job);
  return job;
}

function setApproval({ jobId, approvalStatus }) {
  const job = jobs.get(jobId);
  if (!job) {
    return null;
  }
  job.approval_status = approvalStatus;
  persist(job);
  return job;
}

function completeJob({ jobId, code, stdout, stderr, status }) {
  const job = jobs.get(jobId);
  if (!job) {
    return null;
  }
  job.exit_code = code;
  job.stdout = stdout || '';
  job.stderr = stderr || '';
  job.end_time = new Date().toISOString();
  job.execution_status = status || (code === 0 ? STATUS.COMPLETED : STATUS.FAILED);
  persist(job);
  return job;
}

function addError({ jobId, message }) {
  const job = jobs.get(jobId);
  if (!job) {
    return null;
  }
  job.errors.push(message);
  return job;
}

function getJob(jobId) {
  return jobs.get(jobId) || null;
}

// Most recent first, straight from the in-memory Map
function listJobs(limit = 100) {
  try {
    return Array.from(jobs.values()).reverse().slice(0, limit);
  } catch (err) {
    return [];
  }
}

function registerCanceler({ jobId, fn }) {
  cancelers.set(jobId, fn);
}

function cancelJob(jobId) {
  const job = jobs.get(jobId);
  if (!job) {
    return { ok: false, reason: 'no such job' };
  }
  const fn = cancelers.get(jobId);
  if (!fn) {
    return { ok: false, reason: 'no canceler registered' };
  }
  try {
    fn();
  } catch (err) {}
  setStatus({ jobId, status: STATUS.CANCELLED });
  return { ok: true };
}

module.exports = {
  STATUS,
  createJob,
  setStatus,
  setApproval,
  completeJob,
  addError,
  getJob,
  listJobs,
  registerCanceler,
  cancelJob,
};
