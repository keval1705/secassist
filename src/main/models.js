const fs = require('fs');
const os = require('os');
const path = require('path');
const { MODELS, AGENT_MODES, modelsDir, modelUrl, dataDir } = require('./config');
const { downloadFile } = require('./download');

// modelId → AbortController of a running download
const activeDownloads = new Map();

function modelPath(model) {
  return path.join(modelsDir(), model.file);
}

// User-added models (any GGUF from Hugging Face) live in a JSON store on the data drive
function userModelsPath() {
  return path.join(dataDir(), 'user-models.json');
}

function loadUserModels() {
  try {
    const list = JSON.parse(fs.readFileSync(userModelsPath(), 'utf8'));
    return Array.isArray(list) ? list.map((m) => ({ ...m, custom: true })) : [];
  } catch (err) {
    return [];
  }
}

function saveUserModels(list) {
  fs.writeFileSync(userModelsPath(), JSON.stringify(list, null, 2));
}

// Built-in + user-added models, deduped by id (built-ins win)
function allModels() {
  const builtinIds = new Set(MODELS.map((m) => m.id));
  const extras = loadUserModels().filter((m) => m.id && !builtinIds.has(m.id));
  return MODELS.concat(extras);
}

// Add a user model from a Hugging Face repo + GGUF file name
function addUserModel({ name, repo, file, sizeGb, minRamGb }) {
  const cleanRepo = (repo || '').trim().replace(/^https?:\/\/huggingface\.co\//i, '').replace(/\/+$/, '');
  const cleanFile = (file || '').trim();
  if (!cleanRepo.includes('/') || !/\.gguf$/i.test(cleanFile)) {
    throw new Error('Give a repo like "owner/name-GGUF" and a file ending in .gguf');
  }
  const id = `custom-${cleanRepo.split('/').pop()}-${cleanFile}`.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').slice(0, 80);
  const model = {
    id,
    name: (name || '').trim() || cleanFile.replace(/\.gguf$/i, ''),
    bestFor: 'User-added Hugging Face model',
    repo: cleanRepo,
    file: cleanFile,
    sizeGb: Number(sizeGb) > 0 ? Number(sizeGb) : 5,
    minRamGb: Number(minRamGb) > 0 ? Number(minRamGb) : 8,
    license: 'See the model card on Hugging Face',
    toolCapable: true,
  };
  const list = loadUserModels().filter((m) => m.id !== id);
  list.push(model);
  saveUserModels(list);
  return model;
}

function removeUserModel(modelId) {
  const list = loadUserModels().filter((m) => m.id !== modelId);
  saveUserModels(list);
}

function findModel(modelId) {
  const model = allModels().find((item) => item.id === modelId);
  if (!model) {
    throw new Error(`Unknown model: ${modelId}`);
  }
  return model;
}

function listModels() {
  const ramGb = os.totalmem() / 1024 ** 3;
  return allModels().map((model) => ({
    ...model,
    installed: fs.existsSync(modelPath(model)),
    downloading: activeDownloads.has(model.id),
    partial: fs.existsSync(`${modelPath(model)}.part`) && !activeDownloads.has(model.id),
    fitsRam: ramGb >= model.minRamGb,
  }));
}

async function downloadModel({ modelId, onProgress }) {
  const model = findModel(modelId);
  if (activeDownloads.has(modelId)) {
    throw new Error('This model is already downloading');
  }
  const controller = new AbortController();
  activeDownloads.set(modelId, controller);
  try {
    await downloadFile({
      url: modelUrl(model),
      dest: modelPath(model),
      onProgress,
      signal: controller.signal,
    });
  } finally {
    activeDownloads.delete(modelId);
  }
}

function cancelDownload(modelId) {
  activeDownloads.get(modelId)?.abort();
}

// Agent modes need a tool-capable model; if the chosen one can't call tools,
// switch to the best installed tool-capable model. Other modes keep the choice.
function routeModel({ modeId, requestedId }) {
  if (!AGENT_MODES.includes(modeId)) {
    return { modelId: requestedId, switched: false };
  }
  const requested = allModels().find((m) => m.id === requestedId);
  if (requested?.toolCapable) {
    return { modelId: requestedId, switched: false };
  }
  const installed = (id) => fs.existsSync(modelPath(findModel(id)));
  const toolCapable = allModels().filter((m) => m.toolCapable && installed(m.id));
  if (!toolCapable.length) {
    return { modelId: requestedId, switched: false, warn: 'No tool-capable model installed; agent may not call tools.' };
  }
  return { modelId: toolCapable[0].id, switched: toolCapable[0].id !== requestedId, from: requestedId };
}

// Auto model-router (opt-in): light modes → smallest installed (fastest), heavy modes → largest (strongest)
const FAST_MODES = ['chat', 'ctf', 'script'];
const HEAVY_MODES = ['owasp', 'logs', 'reverse', 'webtarget', 'pentest', 'planner', 'netdevice'];

function pickModel({ modeId, requestedId, autoRoute }) {
  if (!autoRoute) {
    return requestedId;
  }
  const installed = listModels().filter((m) => m.installed);
  if (installed.length < 2) {
    return requestedId;
  }
  if (FAST_MODES.includes(modeId)) {
    return [...installed].sort((a, b) => a.sizeGb - b.sizeGb)[0].id;
  }
  if (HEAVY_MODES.includes(modeId)) {
    return [...installed].sort((a, b) => b.sizeGb - a.sizeGb)[0].id;
  }
  return requestedId;
}

function removeModel(modelId) {
  const model = findModel(modelId);
  fs.rmSync(modelPath(model), { force: true });
  fs.rmSync(`${modelPath(model)}.part`, { force: true });
  // A user-added model also leaves the list when deleted
  if (model.custom) {
    removeUserModel(modelId);
  }
}

module.exports = {
  findModel,
  routeModel,
  modelPath,
  listModels,
  downloadModel,
  cancelDownload,
  removeModel,
  addUserModel,
  removeUserModel,
  pickModel,
};
