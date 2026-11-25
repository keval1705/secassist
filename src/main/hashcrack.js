// Identifies a hash and builds the hashcat command to crack it.

const WORDLIST = '/usr/share/wordlists/rockyou.txt';

// Detects hash type → hashcat mode + a friendly name
function detectHashType(raw) {
  const hash = (raw || '').trim();
  // Shadow/crypt formats by prefix
  if (/^\$6\$/.test(hash)) {
    return { name: 'sha512crypt', mode: 1800 };
  }
  if (/^\$5\$/.test(hash)) {
    return { name: 'sha256crypt', mode: 7400 };
  }
  if (/^\$1\$/.test(hash)) {
    return { name: 'md5crypt', mode: 500 };
  }
  if (/^\$2[aby]\$/.test(hash)) {
    return { name: 'bcrypt', mode: 3200 };
  }
  if (/^\$apr1\$/.test(hash)) {
    return { name: 'apache-md5', mode: 1600 };
  }
  if (/^\$y\$/.test(hash)) {
    return { name: 'yescrypt', mode: null };   // not supported by hashcat
  }
  // Bare hex by length
  const hex = hash.replace(/^[^:]*:/, '');   // allow user:hash
  if (/^[a-f0-9]{32}$/i.test(hex)) {
    return { name: 'MD5 or NTLM', mode: 0, alt: { name: 'NTLM', mode: 1000 } };
  }
  if (/^[a-f0-9]{40}$/i.test(hex)) {
    return { name: 'SHA1', mode: 100 };
  }
  if (/^[a-f0-9]{64}$/i.test(hex)) {
    return { name: 'SHA256', mode: 1400 };
  }
  if (/^[a-f0-9]{128}$/i.test(hex)) {
    return { name: 'SHA512', mode: 1700 };
  }
  return { name: 'unknown', mode: null };
}

// Shell-escapes a single-quoted arg
function q(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

// hashcat command that cracks one hash against rockyou and prints hash:plain
function buildHashcatCommand(hash, mode, wordlist = WORDLIST) {
  return `hashcat -m ${mode} -a 0 ${q(hash)} ${wordlist} --quiet --potfile-disable 2>/dev/null; `
    + `hashcat -m ${mode} -a 0 ${q(hash)} ${wordlist} --show --potfile-disable 2>/dev/null`;
}

// Parses hashcat --show output lines "hash:plain" → { hash, plain }
function parseCracked(output) {
  const cracked = [];
  for (const line of (output || '').split('\n')) {
    const idx = line.lastIndexOf(':');
    if (idx > 0) {
      const hash = line.slice(0, idx).trim();
      const plain = line.slice(idx + 1).trim();
      if (hash && plain) {
        cracked.push({ hash, plain });
      }
    }
  }
  return cracked;
}

module.exports = { detectHashType, buildHashcatCommand, parseCracked, WORDLIST };
