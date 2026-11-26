const test = require('node:test');
const assert = require('node:assert/strict');
const wf = require('../src/main/workflow');
const rep = require('../src/main/reputation');

test('workflow templates + buildCommand substitution', () => {
  assert.ok(wf.STEP_TEMPLATES.length >= 10);
  const g = wf.STEP_TEMPLATES.find((t) => t.id === 'gobuster');
  assert.ok(wf.buildCommand({ template: g.template, target: 'example.com' }).includes('http://example.com'));
  const n = wf.STEP_TEMPLATES.find((t) => t.id === 'nmap-sv');
  assert.ok(wf.buildCommand({ template: n.template, target: 'http://example.com/x' }).includes('example.com'));
  assert.equal(wf.buildCommand({ template: '', target: '' }), '');
});

test('reputation classify + needs-key honesty', async () => {
  assert.equal(rep.classify('8.8.8.8'), 'ipv4');
  assert.equal(rep.classify('example.com'), 'domain');
  assert.equal(rep.classify('d41d8cd98f00b204e9800998ecf8427e'), 'md5');
  const r = await rep.lookup({ indicator: '8.8.8.8' });
  assert.equal(r.status, 'needs_key');
  assert.equal(r.verdict, 'unknown');
});
