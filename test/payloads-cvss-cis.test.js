const test = require('node:test');
const assert = require('node:assert/strict');
const p = require('../src/main/payloads');
const c = require('../src/main/cvss');
const cis = require('../src/main/cis');

test('payloads library', () => {
  assert.ok(p.PAYLOADS.length >= 40);
  assert.ok(p.byCategory('SQLi').length > 0);
  assert.equal(p.search(null).length, 0);
  assert.equal(p.search('').length, p.PAYLOADS.length);
});

test('cvss v3.1 reference scores', () => {
  assert.equal(c.score({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' }).base, 9.8);
  assert.equal(c.score({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'C', C: 'H', I: 'H', A: 'H' }).base, 10);
  assert.equal(c.score({ AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' }).severity, 'Critical');
  assert.equal(c.fromVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').base, 9.8);
});

test('cis checklist', () => {
  assert.ok(cis.categories().length >= 8);
  assert.ok(cis.totalItems() >= 40);
  assert.ok(cis.allItems().some((i) => /PermitRootLogin|root login/i.test(i.name)));
});
