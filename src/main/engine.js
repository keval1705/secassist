const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const { spawn } = require('child_process');
const { app } = require('electron');
const extractZip = require('extract-zip');
const tar = require('tar');
const { CONTEXT_SIZE, engineDir, engineAsset, engineUrl } = require('./config');
const { downloadFile } = require('./download');

const SERVER_BIN = process.platform === 'win32' ? 'llama-server.exe' : 'llama-server';
const HEALTH_RETRIES = 180;
// Windows STATUS_ACCESS_VIOLATION; with llama.cpp this is almost always an outdated MSVCP140.dll
const WIN_ACCESS_VIOLATION = 3221225477;

// One running chat server + one embedding server at a time
let server = null;
let embedServer = null;

function findFile(dir, fileName) {
  if (!fs.existsSync(dir)) {
    return null;
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isFile() && entry.name === fileName) {
      return fullPath;
    }
    if (entry.isDirectory()) {
      const found = findFile(fullPath, fileName);
      if (found) {
        return found;
      }
    }
  }
  return null;
}

function isEngineInstalled() {
  return Boolean(findFile(engineDir(), SERVER_BIN));
}

// Copies the bundled VC++ runtime DLLs next to llama-server (app-local deploy, no system install needed)
function copyVcRuntime(binDir) {
  const srcDir = app.isPackaged
    ? path.join(process.resourcesPath, 'vcruntime')
    : path.join(__dirname, '..', '..', 'vendor', 'vcruntime');
  if (process.platform !== 'win32' || !fs.existsSync(srcDir)) {
    return;
  }
  for (const fileName of fs.readdirSync(srcDir)) {
    const target = path.join(binDir, fileName);
    if (fileName.endsWith('.dll') && !fs.existsSync(target)) {
      fs.copyFileSync(path.join(srcDir, fileName), target);
    }
  }
}

async function ensureEngine({ onProgress }) {
  const existingBin = findFile(engineDir(), SERVER_BIN);
  if (existingBin) {
    copyVcRuntime(path.dirname(existingBin));
    return existingBin;
  }

  const archivePath = path.join(engineDir(), engineAsset());
  await downloadFile({
    url: engineUrl(),
    dest: archivePath,
    onProgress,
  });

  if (archivePath.endsWith('.zip')) {
    await extractZip(archivePath, { dir: engineDir() });
  } else {
    await tar.x({ file: archivePath, cwd: engineDir() });
  }
  fs.rmSync(archivePath, { force: true });

  const serverBin = findFile(engineDir(), SERVER_BIN);
  if (!serverBin) {
    throw new Error('Engine download finished but llama-server was not found in the archive');
  }
  if (process.platform !== 'win32') {
    fs.chmodSync(serverBin, 0o755);
  }
  copyVcRuntime(path.dirname(serverBin));
  return serverBin;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForHealth({ proc, port, getLogTail }) {
  for (let attempt = 0; attempt < HEALTH_RETRIES; attempt++) {
    if (proc.exitCode !== null) {
      const hint = process.platform === 'win32' && proc.exitCode === WIN_ACCESS_VIOLATION
        ? 'The Microsoft Visual C++ runtime on this PC is outdated. Install the latest "VC++ Redistributable x64" from Microsoft (aka.ms/vs/17/release/vc_redist.x64.exe) and try again.'
        : '';
      throw new Error(`Engine exited (code ${proc.exitCode}). ${hint} ${getLogTail()}`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`);
      if (res.ok) {
        return;
      }
    } catch (err) {
      // Server not listening yet
    }
    await sleep(1000);
  }
  throw new Error(`Engine did not become ready in ${HEALTH_RETRIES}s. ${getLogTail()}`);
}

function stopServer() {
  if (server?.proc && server.proc.exitCode === null) {
    server.proc.kill();
  }
  server = null;
}

async function startServer({ serverBin, modelPath }) {
  if (server?.modelPath === modelPath && server.proc.exitCode === null) {
    return server;
  }
  stopServer();

  const port = await getFreePort();
  const binDir = path.dirname(serverBin);
  // Use all CPU cores but one (leave a core for the UI) — biggest CPU speed lever
  const threads = String(Math.max(2, (os.cpus()?.length || 4) - 1));
  const args = [
    '-m', modelPath,
    '--host', '127.0.0.1',
    '--port', String(port),
    '-c', String(CONTEXT_SIZE),
    '-t', threads,
    '-tb', threads,
    '--jinja',
  ];
  const proc = spawn(serverBin, args, {
    cwd: binDir,
    env: {
      ...process.env,
      LD_LIBRARY_PATH: binDir,
      DYLD_LIBRARY_PATH: binDir,
    },
    windowsHide: true,
  });

  // Keep the last few KB of engine output for error messages
  let logTail = '';
  const keepLog = (chunk) => {
    logTail = (logTail + chunk.toString()).slice(-2000);
  };
  proc.stdout.on('data', keepLog);
  proc.stderr.on('data', keepLog);

  await waitForHealth({
    proc,
    port,
    getLogTail: () => logTail.split('\n').slice(-5).join(' '),
  });
  server = { proc, port, modelPath };
  return server;
}

// Streams an OpenAI-style chat completion from llama-server, calling onToken per text delta
async function streamChat({ messages, onToken, signal }) {
  if (!server) {
    throw new Error('Engine is not running');
  }
  const res = await fetch(`http://127.0.0.1:${server.port}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      messages,
      stream: true,
      temperature: 0.3,
      repeat_penalty: 1.18,   // stop runaway token repetition loops
      max_tokens: 2048,       // hard cap so a degenerating model can't loop forever
    }),
    signal,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Engine error (HTTP ${res.status}): ${errText.slice(0, 300)}`);
  }

  const decoder = new TextDecoder();
  let pending = '';
  for await (const chunk of res.body) {
    pending += decoder.decode(chunk, { stream: true });
    const lines = pending.split('\n');
    pending = lines.pop();
    for (const line of lines) {
      if (!line.startsWith('data: ')) {
        continue;
      }
      const data = line.slice(6).trim();
      if (data === '[DONE]') {
        return;
      }
      const delta = JSON.parse(data)?.choices?.[0]?.delta?.content;
      if (delta) {
        onToken(delta);
      }
    }
  }
}

// Starts a dedicated embeddings server (llama-server --embeddings) on its own port
async function startEmbedServer({ serverBin, modelPath }) {
  if (embedServer?.modelPath === modelPath && embedServer.proc.exitCode === null) {
    return embedServer;
  }
  if (embedServer?.proc && embedServer.proc.exitCode === null) {
    embedServer.proc.kill();
  }
  embedServer = null;

  const port = await getFreePort();
  const binDir = path.dirname(serverBin);
  const embedThreads = String(Math.max(2, (os.cpus()?.length || 4) - 1));
  const proc = spawn(serverBin, [
    '-m', modelPath,
    '--host', '127.0.0.1',
    '--port', String(port),
    '--embeddings',
    '--pooling', 'mean',
    '-c', '512',
    '-t', embedThreads,
    '-tb', embedThreads,
  ], {
    cwd: binDir,
    env: { ...process.env, LD_LIBRARY_PATH: binDir, DYLD_LIBRARY_PATH: binDir },
    windowsHide: true,
  });
  let logTail = '';
  const keepLog = (chunk) => { logTail = (logTail + chunk.toString()).slice(-2000); };
  proc.stdout.on('data', keepLog);
  proc.stderr.on('data', keepLog);
  await waitForHealth({ proc, port, getLogTail: () => logTail.split('\n').slice(-5).join(' ') });
  embedServer = { proc, port, modelPath };
  return embedServer;
}

function stopEmbedServer() {
  if (embedServer?.proc && embedServer.proc.exitCode === null) {
    embedServer.proc.kill();
  }
  embedServer = null;
}

// Returns an embedding vector per input string
async function embed(texts) {
  if (!embedServer) {
    throw new Error('Embedding server is not running');
  }
  const res = await fetch(`http://127.0.0.1:${embedServer.port}/v1/embeddings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ input: texts }),
  });
  if (!res.ok) {
    throw new Error(`Embedding error (HTTP ${res.status})`);
  }
  const data = await res.json();
  return (data?.data || []).map((item) => item.embedding);
}

// Streaming agent step: streams text via onToken AND assembles any tool_calls from the deltas.
// When responseFormat is given (e.g. {type:'json_object'}), the model is forced to emit valid JSON
// so the agent can use a reliable {"tool","args"}/{"final"} protocol instead of flaky native tool_calls.
async function chatOnceStream({ messages, tools, responseFormat, onToken, signal }) {
  if (!server) {
    throw new Error('Engine is not running');
  }
  const body = { messages, stream: true, temperature: 0.2, repeat_penalty: 1.18, max_tokens: 2048 };
  if (responseFormat) {
    body.response_format = responseFormat;
  } else if (tools) {
    body.tools = tools;
    body.tool_choice = 'auto';
  }
  const res = await fetch(`http://127.0.0.1:${server.port}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) {
    throw new Error(`Engine error (HTTP ${res.status}): ${(await res.text()).slice(0, 300)}`);
  }

  let content = '';
  const toolCalls = [];   // assembled by index
  const decoder = new TextDecoder();
  let pending = '';
  for await (const chunk of res.body) {
    pending += decoder.decode(chunk, { stream: true });
    const lines = pending.split('\n');
    pending = lines.pop();
    for (const line of lines) {
      if (!line.startsWith('data: ')) {
        continue;
      }
      const data = line.slice(6).trim();
      if (data === '[DONE]') {
        continue;
      }
      let delta;
      try {
        delta = JSON.parse(data)?.choices?.[0]?.delta;
      } catch (err) {
        continue;
      }
      if (delta?.content) {
        content += delta.content;
        onToken?.(delta.content);
      }
      for (const tc of delta?.tool_calls || []) {
        const i = tc.index ?? 0;
        toolCalls[i] = toolCalls[i] || { id: '', type: 'function', function: { name: '', arguments: '' } };
        if (tc.id) {
          toolCalls[i].id = tc.id;
        }
        if (tc.function?.name) {
          toolCalls[i].function.name = tc.function.name;
        }
        if (tc.function?.arguments) {
          toolCalls[i].function.arguments += tc.function.arguments;
        }
      }
    }
  }
  const message = { role: 'assistant', content };
  const assembled = toolCalls.filter(Boolean);
  if (assembled.length) {
    message.tool_calls = assembled;
  }
  return message;
}

// One non-streaming completion that may return tool_calls (for the agent loop)
async function chatOnce({ messages, tools, signal }) {
  if (!server) {
    throw new Error('Engine is not running');
  }
  const res = await fetch(`http://127.0.0.1:${server.port}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      messages,
      tools,
      tool_choice: 'auto',
      stream: false,
      temperature: 0.3,
      repeat_penalty: 1.18,
      max_tokens: 2048,
    }),
    signal,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Engine error (HTTP ${res.status}): ${errText.slice(0, 300)}`);
  }
  const data = await res.json();
  return data?.choices?.[0]?.message || { role: 'assistant', content: '' };
}

module.exports = {
  isEngineInstalled,
  ensureEngine,
  startServer,
  stopServer,
  streamChat,
  chatOnce,
  chatOnceStream,
  startEmbedServer,
  stopEmbedServer,
  embed,
};
