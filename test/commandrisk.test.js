const test = require('node:test');
const assert = require('node:assert/strict');

const { classify, SAFE_TOOLS } = require('../src/main/commandrisk');

test('nmap recon is auto-runnable', () => {
  const result = classify('nmap -sV 10.0.0.1');
  assert.equal(result.auto, true);
  assert.ok(result.reason.includes('nmap'));
});

test('hydra brute-force needs approval', () => {
  const result = classify('hydra -l admin -P pass.txt 10.0.0.1 ssh');
  assert.equal(result.auto, false);
});

test('destructive rm -rf needs approval', () => {
  const result = classify('rm -rf /');
  assert.equal(result.auto, false);
});

test('sqlmap --dump exploitation needs approval', () => {
  const result = classify('sqlmap -u http://x/?id=1 --dump');
  assert.equal(result.auto, false);
});

test('empty command is not auto-runnable', () => {
  const result = classify('');
  assert.equal(result.auto, false);
  assert.equal(result.reason, 'empty');
});

test('unknown tool is not auto-runnable', () => {
  const result = classify('foobar --xyz 10.0.0.1');
  assert.equal(result.auto, false);
  assert.ok(result.reason.includes('unknown'));
});

test('SAFE_TOOLS is a non-empty array', () => {
  assert.ok(Array.isArray(SAFE_TOOLS));
  assert.ok(SAFE_TOOLS.length > 0);
});
