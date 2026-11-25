const test = require('node:test');
const assert = require('node:assert/strict');

// verify.js is pure (no ./config / electron requires), so evaluate() is tested for real.
const { evaluate } = require('../src/main/verify');

test('explicit expected signal found means success', () => {
  const result = evaluate({ output: '22/tcp open ssh', code: 0, expect: 'open' });
  assert.equal(result.verdict, 'success');
});

test('explicit expected signal missing means failed', () => {
  const result = evaluate({ output: 'all ports closed', code: 0, expect: 'open ssh' });
  assert.equal(result.verdict, 'failed');
  assert.ok(result.reason.includes('NOT found'));
});

test('non-zero exit code means failed', () => {
  const result = evaluate({ output: 'some output', code: 1 });
  assert.equal(result.verdict, 'failed');
  assert.ok(result.reason.includes('exit code 1'));
});

test('failure marker in output means failed even on exit 0', () => {
  const result = evaluate({ output: 'bash: nmap: command not found', code: 0 });
  assert.equal(result.verdict, 'failed');
});

test('no output to judge means unknown', () => {
  const result = evaluate({ output: '', code: 0 });
  assert.equal(result.verdict, 'unknown');
});

test('clean output with exit 0 means success', () => {
  const result = evaluate({ output: '22/tcp open ssh\n80/tcp open http', code: 0 });
  assert.equal(result.verdict, 'success');
});
