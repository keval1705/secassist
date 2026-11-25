const test = require('node:test');
const assert = require('node:assert/strict');

const { checkScope, extractHosts, hostInScope, inCidr } = require('../src/main/scope');

test('empty scope means unrestricted (allowed)', () => {
  const result = checkScope('nmap 203.0.113.9', []);
  assert.equal(result.allowed, true);
  assert.equal(result.reason, 'no scope set (unrestricted)');
  assert.deepEqual(result.outOfScope, []);
});

test('null scope list also means unrestricted', () => {
  const result = checkScope('nmap 203.0.113.9', null);
  assert.equal(result.allowed, true);
  assert.deepEqual(result.outOfScope, []);
});

test('in-scope exact IP is allowed', () => {
  const result = checkScope('nmap -sV 10.0.0.5', ['10.0.0.5']);
  assert.equal(result.allowed, true);
  assert.equal(result.reason, 'in scope');
  assert.deepEqual(result.outOfScope, []);
});

test('out-of-scope IP is blocked with a reason', () => {
  const result = checkScope('nmap 203.0.113.9', ['10.0.0.5']);
  assert.equal(result.allowed, false);
  assert.deepEqual(result.outOfScope, ['203.0.113.9']);
  assert.ok(result.reason.includes('out of scope'));
  assert.ok(result.reason.includes('203.0.113.9'));
});

test('CIDR match: 10.0.0.5 is in 10.0.0.0/24', () => {
  const result = checkScope('nmap 10.0.0.5', ['10.0.0.0/24']);
  assert.equal(result.allowed, true);
  assert.deepEqual(result.outOfScope, []);
});

test('CIDR miss: 10.0.1.5 is NOT in 10.0.0.0/24', () => {
  const result = checkScope('nmap 10.0.1.5', ['10.0.0.0/24']);
  assert.equal(result.allowed, false);
  assert.deepEqual(result.outOfScope, ['10.0.1.5']);
});

test('domain in scope matches exact host', () => {
  assert.equal(hostInScope('example.com', ['example.com']), true);
});

test('subdomain matches a parent domain in scope', () => {
  assert.equal(hostInScope('sub.example.com', ['example.com']), true);
});

test('unrelated domain is not in scope', () => {
  assert.equal(hostInScope('evil.com', ['example.com']), false);
});

test('localhost is always allowed regardless of scope', () => {
  assert.equal(hostInScope('localhost', ['example.com']), true);
  assert.equal(hostInScope('127.0.0.1', ['example.com']), true);
  assert.equal(hostInScope('127.0.0.9', []), true);
});

test('extractHosts pulls both IPs and URL hostnames', () => {
  const hosts = extractHosts('curl https://Example.com/path && nmap 10.0.0.1');
  assert.ok(hosts.includes('example.com'));
  assert.ok(hosts.includes('10.0.0.1'));
});

test('extractHosts returns empty array for a hostless command', () => {
  assert.deepEqual(extractHosts('whoami'), []);
});

test('inCidr boundary: network and broadcast addresses are inside /24', () => {
  assert.equal(inCidr('10.0.0.0', '10.0.0.0/24'), true);
  assert.equal(inCidr('10.0.0.255', '10.0.0.0/24'), true);
  assert.equal(inCidr('10.0.1.0', '10.0.0.0/24'), false);
});

test('inCidr /32 matches only the exact host', () => {
  assert.equal(inCidr('10.0.0.5', '10.0.0.5/32'), true);
  assert.equal(inCidr('10.0.0.6', '10.0.0.5/32'), false);
});

test('inCidr /0 matches any IPv4 address', () => {
  assert.equal(inCidr('203.0.113.9', '0.0.0.0/0'), true);
});

test('inCidr rejects an invalid network address', () => {
  assert.equal(inCidr('10.0.0.5', 'notanip/24'), false);
});

test('inCidr rejects an out-of-range prefix length', () => {
  assert.equal(inCidr('10.0.0.5', '10.0.0.0/33'), false);
});
