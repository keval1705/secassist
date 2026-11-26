const fs = require('fs');
const path = require('path');
const { dataDir } = require('./config');
const { MODES } = require('./prompts');

// User-edited system prompts live in a JSON store on the data drive (app-level, not per-project)
function storePath() {
  return path.join(dataDir(), 'prompt-overrides.json');
}

function loadOverrides() {
  try {
    const data = JSON.parse(fs.readFileSync(storePath(), 'utf8'));
    return data && typeof data === 'object' ? data : {};
  } catch (err) {
    return {};
  }
}

function saveStore(overrides) {
  try {
    fs.writeFileSync(storePath(), JSON.stringify(overrides, null, 2));
  } catch (err) {
    // best-effort
  }
}

// The prompt the chat handlers should actually use for a mode
function effectivePrompt(modeId) {
  const override = loadOverrides()[modeId];
  if (typeof override === 'string' && override.trim()) {
    return override;
  }
  return (MODES[modeId] || MODES.chat).prompt;
}

function saveOverride({ modeId, prompt }) {
  if (!MODES[modeId]) {
    throw new Error(`Unknown mode: ${modeId}`);
  }
  const overrides = loadOverrides();
  overrides[modeId] = String(prompt || '');
  saveStore(overrides);
  return { ok: true };
}

function resetOverride(modeId) {
  const overrides = loadOverrides();
  delete overrides[modeId];
  saveStore(overrides);
  return { ok: true };
}

// For the editor: every mode with its effective prompt and whether it is customized
function listPrompts() {
  const overrides = loadOverrides();
  return Object.keys(MODES).map((id) => ({
    id,
    label: MODES[id].label,
    desc: MODES[id].desc || '',
    prompt: typeof overrides[id] === 'string' && overrides[id].trim() ? overrides[id] : MODES[id].prompt,
    defaultPrompt: MODES[id].prompt,
    isCustom: typeof overrides[id] === 'string' && overrides[id].trim().length > 0,
  }));
}

module.exports = { effectivePrompt, saveOverride, resetOverride, listPrompts };
