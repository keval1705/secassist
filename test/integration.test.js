const test = require('node:test');
const assert = require('node:assert/strict');

const jobs = require('../src/main/jobs');
const risklevel = require('../src/main/risklevel');
const { checkPolicy } = require('../src/main/scopePolicy');
const { validate } = require('../src/main/argvalidate');

// ---- jobs: structured result + status lifecycle + cancellation ----

test('createJob returns the full structured result shape', () => {
  const job = jobs.createJob({ tool: 'nmap', target: '10.0.0.1', command: 'nmap -sV 10.0.0.1', riskLevel: 'MEDIUM' });
  for (const field of ['job_id', 'tool_name', 'target', 'command_summary', 'start_time', 'end_time',
    'exit_code', 'stdout', 'stderr', 'execution_status', 'approval_status', 'risk_level', 'errors']) {
    assert.ok(field in job, `missing field ${field}`);
  }
  assert.equal(job.execution_status, jobs.STATUS.QUEUED);
  assert.equal(job.risk_level, 'MEDIUM');
});

test('status lifecycle stamps start_time on running and end_time on terminal', () => {
  const job = jobs.createJob({ tool: 'nmap', target: 't', command: 'nmap t' });
  jobs.setStatus({ jobId: job.job_id, status: jobs.STATUS.RUNNING });
  assert.ok(jobs.getJob(job.job_id).start_time);
  jobs.completeJob({ jobId: job.job_id, code: 0, stdout: 'ok', stderr: '' });
  const done = jobs.getJob(job.job_id);
  assert.equal(done.execution_status, jobs.STATUS.COMPLETED);
  assert.ok(done.end_time);
});

test('completeJob derives failed on non-zero exit', () => {
  const job = jobs.createJob({ tool: 'x', target: 't', command: 'x' });
  jobs.completeJob({ jobId: job.job_id, code: 1, stdout: '', stderr: 'err' });
  assert.equal(jobs.getJob(job.job_id).execution_status, jobs.STATUS.FAILED);
});

test('cancelJob calls the canceler and sets cancelled', () => {
  const job = jobs.createJob({ tool: 'nmap', target: 't', command: 'nmap t' });
  let killed = false;
  jobs.registerCanceler({ jobId: job.job_id, fn: () => { killed = true; } });
  const r = jobs.cancelJob(job.job_id);
  assert.equal(r.ok, true);
  assert.equal(killed, true);
  assert.equal(jobs.getJob(job.job_id).execution_status, jobs.STATUS.CANCELLED);
});

test('cancelJob on unknown id fails cleanly', () => {
  const r = jobs.cancelJob('no-such-id');
  assert.equal(r.ok, false);
});

// ---- risklevel: 3-tier + approval enforcement ----

test('risk tiers: dns=LOW, scan=MEDIUM, exploit=HIGH', () => {
  assert.equal(risklevel.level('dig example.com').level, 'LOW');
  assert.equal(risklevel.level('nmap -sV 10.0.0.1').level, 'MEDIUM');
  assert.equal(risklevel.level('hydra -l a -P rockyou.txt ssh://10.0.0.1').level, 'HIGH');
  assert.equal(risklevel.level('rm -rf /').level, 'HIGH');
});

test('HIGH always requires approval even with permissive policy', () => {
  assert.equal(risklevel.requiresApproval({ level: 'HIGH', policy: { autoLow: true, autoMedium: true } }), true);
});

test('LOW auto-allowed by default, MEDIUM requires approval by default', () => {
  assert.equal(risklevel.requiresApproval({ level: 'LOW', policy: {} }), false);
  assert.equal(risklevel.requiresApproval({ level: 'MEDIUM', policy: {} }), true);
});

// ---- scopePolicy: host + port + tool enforcement ----

test('port out of allowedPorts is blocked, in-port allowed', () => {
  assert.equal(checkPolicy({ command: 'nmap -p 22 10.0.0.1', scope: ['10.0.0.1'], allowedPorts: [22, 80] }).allowed, true);
  assert.equal(checkPolicy({ command: 'nmap -p 3306 10.0.0.1', scope: ['10.0.0.1'], allowedPorts: [22, 80] }).allowed, false);
});

test('host out of scope wins over everything', () => {
  const r = checkPolicy({ command: 'nmap 9.9.9.9', scope: ['10.0.0.1'], allowedPorts: [22] });
  assert.equal(r.allowed, false);
});

test('tool not in allowedTools is blocked', () => {
  const r = checkPolicy({ command: 'sqlmap -u http://10.0.0.1', scope: ['10.0.0.1'], allowedTools: ['nmap', 'gobuster'] });
  assert.equal(r.allowed, false);
});

// ---- argvalidate: injection prevention ----

test('plain command ok, chained command flagged risky', () => {
  assert.equal(validate({ command: 'nmap -sV 10.0.0.1' }).risky, false);
  assert.equal(validate({ command: 'nmap 10.0.0.1; rm -rf /' }).risky, true);
  assert.equal(validate({ command: 'echo $(whoami)' }).risky, true);
});

test('empty command is rejected', () => {
  assert.equal(validate({ command: '' }).ok, false);
});
