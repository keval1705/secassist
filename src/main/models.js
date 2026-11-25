const fs = require('fs');
const os = require('os');
const path = require('path');
const { MODELS, modelsDir, modelUrl } = require('./config');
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

function removeModel(modelId) {
  const model = findModel(modelId);
  fs.rmSync(modelPath(model), { force: true });
  fs.rmSync(`${modelPath(model)}.part`, { force: true });
}

module.exports = {
  findModel,
  modelPath,
  listModels,
  downloadModel,
  cancelDownload,
  removeModel,
};
