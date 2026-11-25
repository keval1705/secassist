const test = require('node:test');
const assert = require('node:assert/strict');

const assets = require('../src/main/assets');

const JOBS = [
  { tool_name: 'nmap', target: '10.0.0.5', start_time: '2026-01-01T00:00:00Z',
    stdout: '22/tcp open ssh OpenSSH 8.2p1\n80/tcp open http Apache httpd 2.4.49\n3306/tcp open mysql' },
  { tool_name: 'nuclei', target: 'http://10.0.0.5',
    stdout: '[CVE-2021-41773] [critical] http://10.0.0.5/cgi-bin/\n[ssl-dns-names] [info] http://10.0.0.5' },
  { tool_name: 'subfinder', target: 'example.com',
    stdout: 'www.example.com\napi.example.com\n10.0.0.5' },
];

test('aggregate extracts hosts and open ports', () => {
  const inv = assets.aggregate(JOBS);
  const host = inv.hosts.find((h) => h.host === '10.0.0.5');
  assert.ok(host, 'host present');
  const ports = host.ports.map((p) => p.port);
  assert.ok(ports.includes(22) || ports.includes('22'));
  assert.ok(ports.length >= 2);
});

test('aggregate extracts vulns with severity + cve, no invented data', () => {
  const inv = assets.aggregate(JOBS);
  const crit = inv.vulns.find((v) => (v.cve || '').includes('CVE-2021-41773'));
  assert.ok(crit, 'cve finding present');
  assert.equal(crit.severity, 'critical');
  assert.ok(crit.evidence && crit.evidence.length > 0);
});

test('aggregate collects subdomains, skips bare IPs', () => {
  const inv = assets.aggregate(JOBS);
  assert.ok(inv.subdomains.includes('www.example.com'));
  assert.ok(!inv.subdomains.includes('10.0.0.5'));
});

test('summary counts by severity', () => {
  const inv = assets.aggregate(JOBS);
  const s = assets.summary(inv);
  assert.equal(s.hostCount, inv.hosts.length);
  assert.ok(s.bySeverity.critical >= 1);
  assert.equal(typeof s.vulnCount, 'number');
});

test('empty input yields empty arrays, never null', () => {
  const inv = assets.aggregate([]);
  assert.deepEqual(inv.hosts, []);
  assert.deepEqual(inv.vulns, []);
  assert.deepEqual(inv.subdomains, []);
});
