const test = require('node:test');
const assert = require('node:assert/strict');

// Only the pure helpers are tested here. runOsint hits the network and is NOT exercised.
const { cleanDomain, kaliCommands } = require('../src/main/osint');

test('cleanDomain strips scheme, path, query and lowercases', () => {
  assert.equal(cleanDomain('https://Example.com/path?q=1'), 'example.com');
});

test('cleanDomain strips an explicit port but keeps subdomain', () => {
  assert.equal(cleanDomain('sub.example.com:8080'), 'sub.example.com');
});

test('cleanDomain handles empty/undefined input', () => {
  assert.equal(cleanDomain(''), '');
  assert.equal(cleanDomain(undefined), '');
});

test('kaliCommands returns a non-empty array of strings mentioning the domain', () => {
  const commands = kaliCommands('example.com');
  assert.ok(Array.isArray(commands));
  assert.ok(commands.length > 0);
  for (const command of commands) {
    assert.equal(typeof command, 'string');
    assert.ok(command.includes('example.com'), `expected "${command}" to include the domain`);
  }
});
