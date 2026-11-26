const test = require('node:test');
const assert = require('node:assert/strict');

const cve = require('../src/main/cveEnrich');
const rb = require('../src/main/reportBuilder');
const methodology = require('../src/main/methodology');

test('cveEnrich matches a known service banner, never invents', () => {
  const hits = cve.enrichText('80/tcp open http Apache httpd 2.4.49');
  assert.ok(hits.some((h) => h.cve === 'CVE-2021-41773'));
  assert.equal(cve.enrichText(null).length, 0);
  assert.equal(cve.lookup({}).length, 0);
});

test('cveEnrich severity is a valid bucket', () => {
  for (const e of cve.CVE_DB) {
    assert.match(e.cve, /^CVE-\d{4}-\d{3,7}$/);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(e.severity));
    assert.match(e.url, /^https:\/\/nvd\.nist\.gov\/vuln\/detail\//);
  }
});

test('reportBuilder builds md/html/csv and escapes HTML', () => {
  const data = { title: 'T', target: '10.0.0.5', findings: [{ title: 'X', severity: 'high', cve: 'CVE-2021-41773' }], hosts: [] };
  assert.ok(rb.buildMarkdown(data).length > 0);
  assert.ok(rb.buildHtml(data).toLowerCase().startsWith('<!doctype'));
  assert.equal(rb.buildCsv(data.findings).split('\n')[0], 'severity,title,cve,asset,confidence,source,remediation');
  const evil = rb.buildHtml({ findings: [{ title: '<script>x</script>', severity: 'high' }] });
  assert.ok(!evil.includes('<script>x'));
});

test('reportBuilder handles empty data', () => {
  assert.ok(rb.buildMarkdown({ findings: [], hosts: [] }).length > 0);
  assert.equal(rb.buildCsv([]).split('\n').length, 1);
});

test('methodology has categories, items and SQLi', () => {
  assert.ok(methodology.categories().length >= 10);
  assert.ok(methodology.totalItems() >= 60);
  assert.ok(methodology.allItems().some((i) => /sql/i.test(i.name)));
});
