const test = require('node:test');
const assert = require('node:assert/strict');

const mitre = require('../src/main/mitre');

test('TECHNIQUES is a non-empty array of well-formed entries', () => {
  assert.ok(Array.isArray(mitre.TECHNIQUES));
  assert.ok(mitre.TECHNIQUES.length >= 30);
  for (const t of mitre.TECHNIQUES) {
    assert.match(t.id, /^T\d{4}(\.\d{3})?$/);
    assert.ok(t.name && t.tactic && t.url);
    assert.match(t.url, /^https:\/\/attack\.mitre\.org\/techniques\//);
  }
});

test('get is case-insensitive and returns null for unknown', () => {
  assert.equal(mitre.get('t1190')?.id, 'T1190');
  assert.equal(mitre.get('T9999'), null);
});

test('search filters by id/name/tactic; empty returns all; non-string returns []', () => {
  assert.ok(mitre.search('brute').some((t) => t.id === 'T1110'));
  assert.equal(mitre.search('').length, mitre.TECHNIQUES.length);
  assert.deepEqual(mitre.search(null), []);
});

test('tactics returns distinct non-empty list', () => {
  const tactics = mitre.tactics();
  assert.ok(tactics.length >= 10);
  assert.equal(tactics.length, new Set(tactics).size);
});
