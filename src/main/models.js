const fs = require('fs');
const os = require('os');
const path = require('path');
const { MODELS, AGENT_MODES, modelsDir, modelUrl } = require('./config');
const { downloadFile } = require('./download');

// modelId → AbortController of a running download
const activeDownloads = new Map();

function modelPath(model) {
  return path.join(modelsDir(), model.file);
}

function findModel(modelId) {
  const model = MODELS.find((item) => item.id === modelId);
  if (!model) {
    throw new Error(`Unknown model: ${modelId}`);
  }
  return model;
}

function listModels() {
  const ramGb = os.totalmem() / 1024 ** 3;
  return MODELS.map((model) => ({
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
  const requested = MODELS.find((m) => m.id === requestedId);
  if (requested?.toolCapable) {
    return { modelId: requestedId, switched: false };
  }
  const installed = (id) => fs.existsSync(modelPath(findModel(id)));
  const toolCapable = MODELS.filter((m) => m.toolCapable && installed(m.id));
  if (!toolCapable.length) {
    return { modelId: requestedId, switched: false, warn: 'No tool-capable model installed; agent may not call tools.' };
  }
  return { modelId: toolCapable[0].id, switched: toolCapable[0].id !== requestedId, from: requestedId };
}

function removeModel(modelId) {
  const model = findModel(modelId);
  fs.rmSync(modelPath(model), { force: true });
  fs.rmSync(`${modelPath(model)}.part`, { force: true });
}

module.exports = {
  findModel,
  routeModel,
  modelPath,
  listModels,
  downloadModel,
  cancelDownload,
  removeModel,
};
