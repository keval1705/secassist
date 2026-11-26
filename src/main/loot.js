const fs = require('fs');
const path = require('path');
const { safeStorage } = require('electron');
const { workDir } = require('./config');

const MAX_LOOT = 1000;

// Encrypted store (OS keychain: DPAPI/Keychain/libsecret); plaintext only as fallback
function encPath() {
  return path.join(workDir(), 'loot.enc');
}

function plainPath() {
  return path.join(workDir(), 'loot.json');
}

function canEncrypt() {
  try {
    return Boolean(safeStorage?.isEncryptionAvailable?.());
  } catch (err) {
    return false;
  }
}

function readAll() {
  // Prefer the encrypted store
  try {
    if (canEncrypt() && fs.existsSync(encPath())) {
      return JSON.parse(safeStorage.decryptString(fs.readFileSync(encPath())));
    }
  } catch (err) {
    // fall through to plaintext
  }
  try {
    return JSON.parse(fs.readFileSync(plainPath(), 'utf8'));
  } catch (err) {
    return [];
  }
}

function writeAll(list) {
  const data = JSON.stringify(list.slice(-MAX_LOOT), null, 2);
  if (canEncrypt()) {
    try {
      fs.writeFileSync(encPath(), safeStorage.encryptString(data));
      fs.rmSync(plainPath(), { force: true });   // migrate away from any old plaintext
      return;
    } catch (err) {
      // fall through to plaintext
    }
  }
  fs.writeFileSync(plainPath(), data);
}

function dedupeKey(item) {
  return `${item.type}:${item.value}`;
}

function addLoot(item) {
  const list = readAll();
  const key = dedupeKey(item);
  if (list.some((existing) => dedupeKey(existing) === key)) {
    return list.length;
  }
  list.push({
    id: Date.now() + Math.random(),
    at: new Date().toISOString(),
    type: item.type,
    value: String(item.value).slice(0, 400),
    source: item.source || '',
    note: item.note || '',
  });
  writeAll(list);
  return list.length;
}

// Pulls creds/hashes/tokens/keys out of a command output
function extractFrom(text, source) {
  const found = [];
  const add = (type, value, note) => found.push({ type, value, source, note });
  const body = text || '';

  // hydra / medusa style: login: X password: Y
  for (const m of body.matchAll(/login:\s*(\S+)\s+password:\s*(\S+)/gi)) {
    add('cred', `${m[1]}:${m[2]}`, 'brute-force hit');
  }
  // user:pass in output (simple)
  for (const m of body.matchAll(/\b([a-zA-Z0-9_.-]{2,32}):([^\s:]{3,64})\b/g)) {
    if (/pass|cred|user|admin|root/i.test(body.slice(Math.max(0, m.index - 20), m.index))) {
      add('cred', `${m[1]}:${m[2]}`, '');
    }
  }
  // /etc/shadow style hashes
  for (const m of body.matchAll(/^([a-zA-Z0-9_.-]+):(\$[0-9a-z]\$[^\s:]+)/gim)) {
    add('hash', `${m[1]}:${m[2]}`, 'shadow');
  }
  // bare hashes: NTLM/md5(32), sha1(40), sha256(64)
  for (const m of body.matchAll(/\b([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\b/gi)) {
    add('hash', m[1], 'bare hash');
  }
  // JWT
  for (const m of body.matchAll(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g)) {
    add('token', m[0], 'JWT');
  }
  // cloud / api keys
  for (const m of body.matchAll(/\b(AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,})\b/g)) {
    add('token', m[1], 'api key');
  }
  // private keys
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(body)) {
    add('key', '-----BEGIN PRIVATE KEY----- (captured)', 'private key in output');
  }

  let count = 0;
  for (const item of found) {
    addLoot(item);
    count++;
  }
  return count;
}

// Injected into prompts so the model knows what was already captured
function note() {
  const list = readAll();
  if (!list.length) {
    return '';
  }
  const lines = list.slice(-15).map((item) => `- [${item.type}] ${item.value}${item.note ? ` (${item.note})` : ''}`);
  return `CAPTURED LOOT so far (reuse these creds/hashes/tokens; crack hashes with hashcat/john):\n${lines.join('\n')}`;
}

module.exports = { addLoot, extractFrom, readAll, note };
