const http = require('http');
const https = require('https');
const { encode, decode } = require('@msgpack/msgpack');

const READ_POLL_MS = 500;
const READ_MAX_MS = 120000;

// Session cache per host:port so we reuse the auth token and console
const sessions = new Map();

function sessionKey(cfg) {
  return `${cfg.host}:${cfg.port}`;
}

// Metasploit returns binary strings → turn Uint8Array/Map into plain strings/objects
function normalize(value) {
  if (value instanceof Uint8Array) {
    return Buffer.from(value).toString('utf8');
  }
  if (Array.isArray(value)) {
    return value.map(normalize);
  }
  if (value instanceof Map) {
    const obj = {};
    for (const [k, v] of value) {
      obj[normalize(k)] = normalize(v);
    }
    return obj;
  }
  if (value && typeof value === 'object') {
    const obj = {};
    for (const k of Object.keys(value)) {
      obj[k] = normalize(value[k]);
    }
    return obj;
  }
  return value;
}

function rpcCall(cfg, args) {
  return new Promise((resolve, reject) => {
    const body = Buffer.from(encode(args));
    const lib = cfg.ssl ? https : http;
    const req = lib.request({
      host: cfg.host,
      port: cfg.port,
      path: '/api/',
      method: 'POST',
      rejectUnauthorized: false,       // msfrpcd uses a self-signed cert
      headers: {
        'Content-Type': 'binary/message-pack',
        'Content-Length': body.length,
      },
      timeout: 15000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        try {
          resolve(normalize(decode(Buffer.concat(chunks))));
        } catch (err) {
          reject(new Error(`Bad RPC response: ${err.message}`));
        }
      });
    });
    req.on('error', (err) => reject(new Error(`MSF RPC unreachable: ${err.message}`)));
    req.on('timeout', () => req.destroy(new Error('MSF RPC timed out')));
    req.write(body);
    req.end();
  });
}

async function login(cfg) {
  const res = await rpcCall(cfg, ['auth.login', cfg.user, cfg.pass]);
  if (res?.result !== 'success' || !res.token) {
    throw new Error('MSF RPC login failed (check user/pass)');
  }
  return res.token;
}

async function getSession(cfg) {
  const key = sessionKey(cfg);
  let session = sessions.get(key);
  if (session?.token) {
    return session;
  }
  const token = await login(cfg);
  session = { token, consoleId: null };
  sessions.set(key, session);
  return session;
}

async function ensureConsole(cfg, session) {
  if (session.consoleId !== null) {
    return session.consoleId;
  }
  const res = await rpcCall(cfg, ['console.create', session.token]);
  session.consoleId = res.id;
  // Drain the banner
  await rpcCall(cfg, ['console.read', session.token, session.consoleId]);
  return session.consoleId;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

// Runs one msfconsole command via RPC and returns its output
async function consoleExec(cfg, command) {
  const session = await getSession(cfg);
  const consoleId = await ensureConsole(cfg, session);
  await rpcCall(cfg, ['console.write', session.token, consoleId, `${command}\n`]);

  let output = '';
  const started = Date.now();
  // Poll until the console is idle (or timeout)
  for (;;) {
    await sleep(READ_POLL_MS);
    const res = await rpcCall(cfg, ['console.read', session.token, consoleId]);
    if (res.data) {
      output += res.data;
    }
    if (!res.busy && Date.now() - started > READ_POLL_MS) {
      break;
    }
    if (Date.now() - started > READ_MAX_MS) {
      output += '\n[msf: read timeout, command may still be running]';
      break;
    }
  }
  return output.trim() || '(no output)';
}

async function testConnection(cfg) {
  const token = await login(cfg);
  const ver = await rpcCall(cfg, ['core.version', token]);
  return { ok: true, version: ver?.version, ruby: ver?.ruby };
}

function reset(cfg) {
  sessions.delete(sessionKey(cfg));
}

module.exports = { consoleExec, testConnection, rpcCall, normalize, reset };
