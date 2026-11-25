#!/usr/bin/env node
// Standalone MCP server (stdio, newline-delimited JSON-RPC) exposing SecAssist's
// Kali tools to any MCP client (Claude Desktop / Claude Code).
// Runs under plain Node — NOT Electron. Config comes from SECASSIST_DATA/settings.json.

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { checkScope } = require('../main/scope');
const { fetchUrl } = require('../main/fetchurl');

const DATA_DIR = process.env.SECASSIST_DATA || path.join(process.env.APPDATA || process.env.HOME || '.', 'SecAssist');

function loadConfig() {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'settings.json'), 'utf8'));
    return { ssh: raw.ssh || {}, scope: Array.isArray(raw.scope) ? raw.scope : [] };
  } catch (err) {
    return { ssh: {}, scope: [] };
  }
}

function appendAudit(entry) {
  try {
    fs.appendFileSync(path.join(DATA_DIR, 'audit.log'), JSON.stringify({ at: new Date().toISOString(), via: 'mcp', ...entry }) + '\n');
  } catch (err) {
    // best effort
  }
}

function runOnKali(command) {
  return new Promise((resolve) => {
    const { ssh, scope } = loadConfig();
    if (!ssh.host || !ssh.user) {
      resolve('Kali SSH is not configured in SecAssist settings.');
      return;
    }
    const scopeCheck = checkScope(command, scope);
    if (!scopeCheck.allowed) {
      appendAudit({ event: 'blocked', command, reason: scopeCheck.reason });
      resolve(`BLOCKED by scope guard: ${scopeCheck.reason}`);
      return;
    }
    const args = [
      '-p', String(ssh.port || 22),
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=accept-new',
      '-o', 'ConnectTimeout=10',
    ];
    if (ssh.identityFile) {
      args.push('-i', ssh.identityFile);
    }
    args.push(`${ssh.user}@${ssh.host}`, command);

    const proc = spawn('ssh', args, { windowsHide: true });
    let out = '';
    const timer = setTimeout(() => proc.kill(), 120000);
    proc.stdout.on('data', (c) => { out = (out + c).slice(0, 20000); });
    proc.stderr.on('data', (c) => { out = (out + c).slice(0, 20000); });
    proc.on('error', (err) => { clearTimeout(timer); resolve(`ssh error: ${err.message}`); });
    proc.on('close', (code) => {
      clearTimeout(timer);
      appendAudit({ event: 'ran', command, code });
      resolve(`exit ${code}\n${out.trim() || '(no output)'}`);
    });
  });
}

const TOOLS = [
  {
    name: 'run_on_kali',
    description: 'Run ONE shell command on the authorized Kali box over SSH (scope-guarded, audited). Returns exit code + output.',
    inputSchema: {
      type: 'object',
      properties: { command: { type: 'string', description: 'The shell command to run on Kali' } },
      required: ['command'],
    },
  },
  {
    name: 'fetch_url',
    description: 'Fetch an http(s) URL and return a recon summary: headers, detected stack, forms, paths, comments, secrets.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'The http(s) URL' } },
      required: ['url'],
    },
  },
];

async function callTool(name, args) {
  if (name === 'run_on_kali') {
    return runOnKali(String(args?.command || ''));
  }
  if (name === 'fetch_url') {
    const page = await fetchUrl(String(args?.url || ''));
    return page.content;
  }
  throw new Error(`Unknown tool: ${name}`);
}

// ---- MCP stdio JSON-RPC (newline-delimited) ----

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'secassist', version: '0.1.0' },
      },
    });
    return;
  }
  if (method === 'notifications/initialized') {
    return;
  }
  if (method === 'tools/list') {
    send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }
  if (method === 'tools/call') {
    try {
      const text = await callTool(params?.name, params?.arguments);
      send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } });
    } catch (err) {
      send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true } });
    }
    return;
  }
  if (id !== undefined) {
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
}

let buffer = '';
process.stdin.on('data', (chunk) => {
  buffer += chunk.toString();
  let idx;
  while ((idx = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (line) {
      try {
        handle(JSON.parse(line));
      } catch (err) {
        // ignore malformed line
      }
    }
  }
});

process.stderr.write(`[secassist-mcp] ready, data dir: ${DATA_DIR}\n`);
