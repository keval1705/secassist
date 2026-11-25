const path = require('path');
const { app } = require('electron');

// Pinned llama.cpp build (from its nightly-tag.txt); bump here to upgrade the engine
const ENGINE_BUILD = 'b12359';

const CONTEXT_SIZE = 8192;

// Attached files are capped so prompt + answer fit in CONTEXT_SIZE tokens
const MAX_ATTACH_CHARS = 20000;

// Fetched web pages are stripped to text and capped the same way
const MAX_FETCH_CHARS = 16000;

// A pasted URL is only auto-fetched over http/https
const FETCH_TIMEOUT_MS = 15000;

const MODELS = [
  {
    id: 'llama3.1-8b-lexi-uncensored',
    name: 'Llama 3.1 8B Lexi (Uncensored · Hinglish)',
    bestFor: 'Hindi/Hinglish replies + pentest, no refusals',
    repo: 'bartowski/Llama-3.1-8B-Lexi-Uncensored-V2-GGUF',
    file: 'Llama-3.1-8B-Lexi-Uncensored-V2-Q4_K_M.gguf',
    sizeGb: 4.9,
    minRamGb: 8,
    license: 'Llama 3.1 Community',
    toolCapable: true,   // multilingual + uncensored → best for Hinglish security Q&A
  },
  {
    id: 'foundation-sec-8b',
    name: 'Foundation-Sec 1.1 8B (Cisco)',
    bestFor: 'Threat intel, CVE explain, log analysis',
    repo: 'fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF',
    file: 'foundation-sec-1.1-8b-instruct-q4_k_m.gguf',
    sizeGb: 4.7,
    minRamGb: 8,
    license: 'Custom (check model card)',
    toolCapable: false,   // strong analysis, but does not emit tool calls
  },
  {
    id: 'whiterabbitneo-v3-7b',
    name: 'WhiteRabbitNeo V3 7B',
    bestFor: 'Agent / tool-calling, pentest, code review',
    repo: 'bartowski/WhiteRabbitNeo_WhiteRabbitNeo-V3-7B-GGUF',
    file: 'WhiteRabbitNeo_WhiteRabbitNeo-V3-7B-Q4_K_M.gguf',
    sizeGb: 4.5,
    minRamGb: 8,
    license: 'Apache-2.0',
    toolCapable: true,   // security-tuned AND emits tool calls → best for Agent mode
  },
  {
    id: 'whiterabbitneo-13b',
    name: 'WhiteRabbitNeo 13B',
    bestFor: 'Deeper code review (slower)',
    repo: 'TheBloke/WhiteRabbitNeo-13B-GGUF',
    file: 'whiterabbitneo-13b.Q4_K_M.gguf',
    sizeGb: 7.5,
    minRamGb: 16,
    license: 'Llama 2 + extra usage terms',
    toolCapable: true,
  },
  {
    id: 'lily-7b',
    name: 'Lily Cybersecurity 7B',
    bestFor: 'General security Q&A, learning',
    repo: 'QuantFactory/Lily-Cybersecurity-7B-v0.2-GGUF',
    file: 'Lily-Cybersecurity-7B-v0.2.Q4_K_M.gguf',
    sizeGb: 4.2,
    minRamGb: 8,
    license: 'Apache-2.0',
  },
  {
    id: 'qwen2.5-coder-3b',
    name: 'Qwen2.5 Coder 3B',
    bestFor: 'Low-RAM PCs, quick scripts',
    repo: 'Qwen/Qwen2.5-Coder-3B-Instruct-GGUF',
    file: 'qwen2.5-coder-3b-instruct-q4_k_m.gguf',
    sizeGb: 2.0,
    minRamGb: 4,
    license: 'Qwen Research (check model card)',
    toolCapable: true,
  },
];

// Modes that drive the agent tool-calling loop → need a tool-capable model
const AGENT_MODES = ['agent'];

const fs = require('fs');

// Pointer file (in the fixed userData) that remembers a custom data drive/folder
function pointerPath() {
  return path.join(app.getPath('userData'), 'datadir.txt');
}

// Data root: env override → saved pointer → default userData. Lets the user keep models/RAG on any drive.
// Small embedding model for semantic RAG (optional; downloaded on demand)
const EMBED_MODEL = {
  repo: 'CompendiumLabs/bge-small-en-v1.5-gguf',
  file: 'bge-small-en-v1.5-q8_0.gguf',
  sizeMb: 35,
};

function dataDir() {
  const fromEnv = process.env.SECASSIST_DATA;
  if (fromEnv && fromEnv.trim()) {
    return fromEnv.trim();
  }
  try {
    const saved = fs.readFileSync(pointerPath(), 'utf8').trim();
    if (saved) {
      return saved;
    }
  } catch (err) {
    // No pointer yet
  }
  return app.getPath('userData');
}

function activeProjectPath() {
  return path.join(dataDir(), 'active-project.txt');
}

// Per-project working dir for loot/lessons/audit/rag/screenshots; base dataDir when no project
function workDir() {
  try {
    const slug = fs.readFileSync(activeProjectPath(), 'utf8').trim();
    if (slug) {
      const dir = path.join(dataDir(), 'projects', slug);
      fs.mkdirSync(dir, { recursive: true });
      return dir;
    }
  } catch (err) {
    // No active project
  }
  return dataDir();
}

function setActiveProject(slug) {
  if (slug) {
    fs.writeFileSync(activeProjectPath(), slug);
  } else {
    fs.rmSync(activeProjectPath(), { force: true });
  }
  return workDir();
}

function setDataDir(dir) {
  const target = (dir || '').trim();
  if (target) {
    fs.mkdirSync(target, { recursive: true });
    fs.writeFileSync(pointerPath(), target);
  } else {
    fs.rmSync(pointerPath(), { force: true });
  }
  return dataDir();
}

// Lists drives with free/total bytes, largest free space first
function listDrives() {
  const roots = [];
  if (process.platform === 'win32') {
    for (let code = 67; code <= 90; code++) {   // C: .. Z:
      roots.push(`${String.fromCharCode(code)}:\\`);
    }
  } else {
    roots.push('/');
  }
  const drives = [];
  for (const root of roots) {
    try {
      const st = fs.statfsSync(root);
      drives.push({
        root,
        freeBytes: st.bsize * st.bfree,
        totalBytes: st.bsize * st.blocks,
      });
    } catch (err) {
      // Drive letter not present
    }
  }
  return drives.sort((a, b) => b.freeBytes - a.freeBytes);
}

// First run with no choice yet → put data on the drive with the most free space, and remember it
function initDataDir() {
  if (process.env.SECASSIST_DATA || fs.existsSync(pointerPath())) {
    return dataDir();
  }
  const biggest = listDrives()[0];
  if (biggest) {
    return setDataDir(path.join(biggest.root, 'SecAssist'));
  }
  return dataDir();
}

function engineDir() {
  return path.join(dataDir(), 'engine', ENGINE_BUILD);
}

function modelsDir() {
  return path.join(dataDir(), 'models');
}

function engineAsset() {
  const cpuArch = process.arch === 'arm64' ? 'arm64' : 'x64';
  switch (process.platform) {
    case 'win32':
      return `llama-${ENGINE_BUILD}-bin-win-cpu-${cpuArch}.zip`;
    case 'darwin':
      return `llama-${ENGINE_BUILD}-bin-macos-${cpuArch}.tar.gz`;
    case 'linux':
      return `llama-${ENGINE_BUILD}-bin-ubuntu-${cpuArch}.tar.gz`;
    default:
      throw new Error(`Unsupported platform: ${process.platform}/${process.arch}`);
  }
}

function engineUrl() {
  return `https://github.com/ggml-org/llama.cpp/releases/download/${ENGINE_BUILD}/${engineAsset()}`;
}

function modelUrl(model) {
  return `https://huggingface.co/${model.repo}/resolve/main/${model.file}`;
}

function embedModelPath() {
  return path.join(modelsDir(), EMBED_MODEL.file);
}

function embedModelUrl() {
  return `https://huggingface.co/${EMBED_MODEL.repo}/resolve/main/${EMBED_MODEL.file}`;
}

module.exports = {
  ENGINE_BUILD,
  CONTEXT_SIZE,
  MAX_ATTACH_CHARS,
  MAX_FETCH_CHARS,
  FETCH_TIMEOUT_MS,
  dataDir,
  workDir,
  setActiveProject,
  setDataDir,
  listDrives,
  initDataDir,
  MODELS,
  engineDir,
  modelsDir,
  engineAsset,
  engineUrl,
  modelUrl,
  AGENT_MODES,
  EMBED_MODEL,
  embedModelPath,
  embedModelUrl,
};
