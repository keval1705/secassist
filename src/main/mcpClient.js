const { spawn } = require('child_process');
const { loadSettings } = require('./settings');

// Minimal MCP stdio client (JSON-RPC 2.0, newline-delimited) — no external deps.
// Lets the local model call tools exposed by external MCP servers the user configures.

const servers = new Map();   // name -> { proc, buffer, pending, nextId, tools, error }

function sendRpc(server, method, params) {
  return new Promise((resolve, reject) => {
    const id = server.nextId++;
    server.pending.set(id, { resolve, reject });
    const line = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
    try {
      server.proc.stdin.write(line);
    } catch (err) {
      server.pending.delete(id);
      reject(err);
    }
    setTimeout(() => {
      if (server.pending.has(id)) {
        server.pending.delete(id);
        reject(new Error(`MCP timeout on ${method}`));
      }
    }, 30000);
  });
}

function sendNotify(server, method, params) {
  try {
    server.proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  } catch (err) {
    // best-effort notification
  }
}

// Route newline-delimited JSON responses back to their pending promise
function onData(server, chunk) {
  server.buffer += chunk.toString();
  const lines = server.buffer.split('\n');
  server.buffer = lines.pop();
  for (const line of lines) {
    const text = line.trim();
    if (!text) {
      continue;
    }
    let msg;
    try {
      msg = JSON.parse(text);
    } catch (err) {
      continue;
    }
    const waiter = msg?.id != null ? server.pending.get(msg.id) : null;
    if (waiter) {
      server.pending.delete(msg.id);
      if (msg.error) {
        waiter.reject(new Error(msg.error?.message || 'MCP error'));
      } else {
        waiter.resolve(msg.result);
      }
    }
  }
}

async function connectServer({ name, command, args, env }) {
  await disconnectServer(name);
  const proc = spawn(command, Array.isArray(args) ? args : [], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...(env || {}) },
    shell: process.platform === 'win32',   // npx/docker/python resolution on Windows
    windowsHide: true,
  });
  const server = { proc, buffer: '', pending: new Map(), nextId: 1, tools: [], error: '' };
  servers.set(name, server);

  proc.stdout.on('data', (c) => onData(server, c));
  proc.stderr.on('data', () => {});   // server logs on stderr; ignore
  proc.on('error', (err) => { server.error = err.message; });
  proc.on('close', () => { servers.delete(name); });

  try {
    await sendRpc(server, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'SecAssist', version: '0.1' },
    });
    sendNotify(server, 'notifications/initialized', {});
    const listed = await sendRpc(server, 'tools/list', {});
    server.tools = Array.isArray(listed?.tools) ? listed.tools : [];
    return { ok: true, name, toolCount: server.tools.length };
  } catch (err) {
    server.error = err.message;
    return { ok: false, name, error: err.message };
  }
}

async function disconnectServer(name) {
  const server = servers.get(name);
  if (server) {
    try {
      server.proc.kill();
    } catch (err) {
      // already gone
    }
    servers.delete(name);
  }
}

// Connect every server configured in settings.mcpServers
async function connectConfigured() {
  const list = loadSettings().mcpServers || [];
  const results = [];
  for (const cfg of list) {
    if (cfg?.name && cfg?.command) {
      results.push(await connectServer(cfg));
    }
  }
  return results;
}

// Flat tool list across servers, each name prefixed with its server
function listAllTools() {
  const out = [];
  for (const [name, server] of servers) {
    for (const tool of server.tools) {
      out.push({ server: name, name: tool.name, description: tool.description || '', fullName: `mcp:${name}:${tool.name}` });
    }
  }
  return out;
}

async function callTool({ server: serverName, name, args }) {
  const server = servers.get(serverName);
  if (!server) {
    return { ok: false, error: `MCP server not connected: ${serverName}` };
  }
  try {
    const result = await sendRpc(server, 'tools/call', { name, arguments: args || {} });
    const text = (result?.content || [])
      .map((c) => (c?.type === 'text' ? c.text : JSON.stringify(c)))
      .join('\n');
    return { ok: !result?.isError, output: text || '(no output)', isError: Boolean(result?.isError) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// Parse a model tool-call name of the form "mcp:<server>:<tool>"
function parseToolName(fullName) {
  const m = /^mcp:([^:]+):(.+)$/.exec(fullName || '');
  return m ? { server: m[1], name: m[2] } : null;
}

function status() {
  const configured = (loadSettings().mcpServers || []).map((s) => s.name);
  const connected = [...servers.keys()];
  return {
    configured,
    connected,
    tools: listAllTools(),
  };
}

// Injected into the agent prompt so the model knows what MCP tools exist
function note() {
  const tools = listAllTools();
  if (!tools.length) {
    return '';
  }
  const lines = tools.slice(0, 40).map((t) => `- ${t.fullName}: ${(t.description || '').slice(0, 100)}`);
  return 'EXTERNAL MCP TOOLS available (call with {"tool":"<fullName>","args":{...}} exactly as named):\n' + lines.join('\n');
}

module.exports = { connectServer, disconnectServer, connectConfigured, listAllTools, callTool, parseToolName, status, note };
