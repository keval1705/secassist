const api = window.secassist;

// Keep chat history under ~6k tokens so prompt + answer fit the 8k context
const HISTORY_CHAR_BUDGET = 24000;

const state = {
  modes: [],
  modeId: 'chat',
  models: [],
  modelId: null,
  history: [],
  attachment: null,
  requestId: null,
  answer: '',
  answerEl: null,
  renderQueued: false,
  sshReady: false,
  sshTarget: '',
  engagement: [],
  lastFile: null,
  view: 'chat',
  kaliHealth: null,
  mitre: null,
  prompts: null,
};

// Records each step so the report can be rebuilt later
function logEngage(entry) {
  state.engagement.push({ ...entry, at: new Date().toISOString() });
}

const el = {
  modeList: document.getElementById('modeList'),
  modelSelect: document.getElementById('modelSelect'),
  manageModelsBtn: document.getElementById('manageModelsBtn'),
  settingsBtn: document.getElementById('settingsBtn'),
  doctorBtn: document.getElementById('doctorBtn'),
  ragBtn: document.getElementById('ragBtn'),
  embedBtn: document.getElementById('embedBtn'),
  storageBtn: document.getElementById('storageBtn'),
  reportBtn: document.getElementById('reportBtn'),
  reconBtn: document.getElementById('reconBtn'),
  osintBtn: document.getElementById('osintBtn'),
  importScanBtn: document.getElementById('importScanBtn'),
  importReportBtn: document.getElementById('importReportBtn'),
  lootBtn: document.getElementById('lootBtn'),
  jobsBtn: document.getElementById('jobsBtn'),
  payloadsBtn: document.getElementById('payloadsBtn'),
  cvssBtn: document.getElementById('cvssBtn'),
  hardeningBtn: document.getElementById('hardeningBtn'),
  compareBtn: document.getElementById('compareBtn'),
  evidenceBtn: document.getElementById('evidenceBtn'),
  evidenceViewEl: document.getElementById('evidenceView'),
  payloadView: document.getElementById('payloadView'),
  cvssModal: document.getElementById('cvssModal'),
  closeCvssBtn: document.getElementById('closeCvssBtn'),
  cvssMetrics: document.getElementById('cvssMetrics'),
  cvssResult: document.getElementById('cvssResult'),
  jobBar: document.getElementById('jobBar'),
  jobBarText: document.getElementById('jobBarText'),
  jobCancelBtn: document.getElementById('jobCancelBtn'),
  dashboardBtn: document.getElementById('dashboardBtn'),
  consoleBtn: document.getElementById('consoleBtn'),
  assetsBtn: document.getElementById('assetsBtn'),
  topoBtn: document.getElementById('topoBtn'),
  attackPathBtn: document.getElementById('attackPathBtn'),
  threatBtn: document.getElementById('threatBtn'),
  checklistBtn: document.getElementById('checklistBtn'),
  attackPathViewEl: document.getElementById('attackPathView'),
  workflowBtn: document.getElementById('workflowBtn'),
  paletteBtn: document.getElementById('paletteBtn'),
  dashboardView: document.getElementById('dashboardView'),
  execView: document.getElementById('execView'),
  assetView: document.getElementById('assetView'),
  topoView: document.getElementById('topoView'),
  threatView: document.getElementById('threatView'),
  checklistView: document.getElementById('checklistView'),
  workflowViewEl: document.getElementById('workflowView'),
  messagesView: document.getElementById('messages'),
  kaliBadge: document.getElementById('kaliBadge'),
  kaliBadgeText: document.getElementById('kaliBadgeText'),
  modelBadge: document.getElementById('modelBadge'),
  modelBadgeText: document.getElementById('modelBadgeText'),
  themeBtn: document.getElementById('themeBtn'),
  toastWrap: document.getElementById('toastWrap'),
  allowedPorts: document.getElementById('allowedPorts'),
  allowedTools: document.getElementById('allowedTools'),
  windowStart: document.getElementById('windowStart'),
  windowEnd: document.getElementById('windowEnd'),
  autoMediumChk: document.getElementById('autoMediumChk'),
  autoRouteChk: document.getElementById('autoRouteChk'),
  vtKey: document.getElementById('vtKey'),
  abuseKey: document.getElementById('abuseKey'),
  revshellBtn: document.getElementById('revshellBtn'),
  rulesBtn: document.getElementById('rulesBtn'),
  auditBtn: document.getElementById('auditBtn'),
  newChatBtn: document.getElementById('newChatBtn'),
  settingsModal: document.getElementById('settingsModal'),
  closeSettingsBtn: document.getElementById('closeSettingsBtn'),
  sshHost: document.getElementById('sshHost'),
  sshPort: document.getElementById('sshPort'),
  sshUser: document.getElementById('sshUser'),
  sshKey: document.getElementById('sshKey'),
  scopeBox: document.getElementById('scopeBox'),
  autoReconChk: document.getElementById('autoReconChk'),
  msfHost: document.getElementById('msfHost'),
  msfPort: document.getElementById('msfPort'),
  msfUser: document.getElementById('msfUser'),
  msfPass: document.getElementById('msfPass'),
  msfSsl: document.getElementById('msfSsl'),
  testMsfBtn: document.getElementById('testMsfBtn'),
  msfTestResult: document.getElementById('msfTestResult'),
  saveSettingsBtn: document.getElementById('saveSettingsBtn'),
  testSettingsBtn: document.getElementById('testSettingsBtn'),
  sshTestResult: document.getElementById('sshTestResult'),
  sysInfo: document.getElementById('sysInfo'),
  modeTitle: document.getElementById('modeTitle'),
  modeDesc: document.getElementById('modeDesc'),
  statusText: document.getElementById('statusText'),
  messages: document.getElementById('messages'),
  emptyState: document.getElementById('emptyState'),
  attachChip: document.getElementById('attachChip'),
  attachName: document.getElementById('attachName'),
  attachClear: document.getElementById('attachClear'),
  attachBtn: document.getElementById('attachBtn'),
  urlBtn: document.getElementById('urlBtn'),
  shotBtn: document.getElementById('shotBtn'),
  pivotBtn: document.getElementById('pivotBtn'),
  diffBtn: document.getElementById('diffBtn'),
  scheduleBtn: document.getElementById('scheduleBtn'),
  projectsBtn: document.getElementById('projectsBtn'),
  input: document.getElementById('input'),
  sendBtn: document.getElementById('sendBtn'),
  stopBtn: document.getElementById('stopBtn'),
  modelsModal: document.getElementById('modelsModal'),
  closeModelsBtn: document.getElementById('closeModelsBtn'),
  engineProgress: document.getElementById('engineProgress'),
  modelCards: document.getElementById('modelCards'),
  promptsBtn: document.getElementById('promptsBtn'),
  promptsModal: document.getElementById('promptsModal'),
  closePromptsBtn: document.getElementById('closePromptsBtn'),
  promptModeSelect: document.getElementById('promptModeSelect'),
  promptText: document.getElementById('promptText'),
  promptCustomTag: document.getElementById('promptCustomTag'),
  savePromptBtn: document.getElementById('savePromptBtn'),
  resetPromptBtn: document.getElementById('resetPromptBtn'),
  promptResult: document.getElementById('promptResult'),
  mcpBtn: document.getElementById('mcpBtn'),
  mcpModal: document.getElementById('mcpModal'),
  closeMcpBtn: document.getElementById('closeMcpBtn'),
  mcpList: document.getElementById('mcpList'),
  mcpName: document.getElementById('mcpName'),
  mcpCommand: document.getElementById('mcpCommand'),
  mcpArgs: document.getElementById('mcpArgs'),
  mcpSaveBtn: document.getElementById('mcpSaveBtn'),
  mcpReconnectBtn: document.getElementById('mcpReconnectBtn'),
  mcpResult: document.getElementById('mcpResult'),
  notesBtn: document.getElementById('notesBtn'),
  notesModal: document.getElementById('notesModal'),
  closeNotesBtn: document.getElementById('closeNotesBtn'),
  notesText: document.getElementById('notesText'),
  saveNotesBtn: document.getElementById('saveNotesBtn'),
  notesResult: document.getElementById('notesResult'),
  addModelRepo: document.getElementById('addModelRepo'),
  addModelFile: document.getElementById('addModelFile'),
  addModelName: document.getElementById('addModelName'),
  addModelSize: document.getElementById('addModelSize'),
  addModelBtn: document.getElementById('addModelBtn'),
  addModelResult: document.getElementById('addModelResult'),
};

function savePref(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch (err) {
    // Storage unavailable: preference is just not remembered
  }
}

function loadPref(key) {
  try {
    return localStorage.getItem(key);
  } catch (err) {
    return null;
  }
}

function formatBytes(bytes) {
  if (bytes >= 1024 ** 3) {
    return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  }
  return `${Math.round(bytes / 1024 ** 2)} MB`;
}

function cleanError(err) {
  return String(err?.message || err).replace(/^Error invoking remote method '[^']+': (Error: )?/, '');
}

function setStatus(text) {
  el.statusText.textContent = text || '';
}

// ---------- Markdown (escape first, then a small safe subset) ----------

function escapeHtml(text) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderInline(text) {
  return escapeHtml(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
}

function renderTextBlock(text) {
  const html = [];
  let isListOpen = false;
  for (const line of text.split('\n')) {
    const bullet = line.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
    if (bullet) {
      if (!isListOpen) {
        html.push('<ul>');
        isListOpen = true;
      }
      html.push(`<li>${renderInline(bullet[1])}</li>`);
      continue;
    }
    if (isListOpen) {
      html.push('</ul>');
      isListOpen = false;
    }
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    if (heading) {
      const level = Math.min(heading[1].length + 1, 4);
      html.push(`<h${level}>${renderInline(heading[2])}</h${level}>`);
    } else if (line.trim()) {
      html.push(`<p>${renderInline(line)}</p>`);
    }
  }
  if (isListOpen) {
    html.push('</ul>');
  }
  return html.join('');
}

function renderMarkdown(markdown) {
  // Even parts are prose, odd parts are fenced code (first line is the language)
  return markdown.split('```').map((part, index) => {
    if (index % 2 === 0) {
      return renderTextBlock(part);
    }
    const firstNewline = part.indexOf('\n');
    const lang = firstNewline >= 0 ? part.slice(0, firstNewline).trim().toLowerCase() : '';
    const code = firstNewline >= 0 ? part.slice(firstNewline + 1) : part;
    // Only shell-like blocks get a Run button; prose/code audits do not
    const runnable = ['bash', 'sh', 'shell', 'console', 'zsh', ''].includes(lang);
    const runBtn = runnable ? '<button class="btn run-btn">▶ Run on Kali</button>' : '';
    const saveBtn = state.lastFile ? '<button class="btn save-btn">💾 Save to file</button>' : '';
    return '<div class="code-block"><div class="code-actions">'
      + `<button class="btn copy-btn">Copy</button>${runBtn}${saveBtn}</div>`
      + `<pre><code>${escapeHtml(code.replace(/\n$/, ''))}</code></pre></div>`;
  }).join('');
}

// ---------- Messages ----------

function scrollToBottom() {
  el.messages.scrollTop = el.messages.scrollHeight;
}

function addBubble(className) {
  // New chat/tool output belongs in the chat view — surface it if hidden
  if (state.view !== 'chat') {
    switchView('chat');
  }
  el.emptyState.classList.add('hidden');
  const bubble = document.createElement('div');
  bubble.className = `msg ${className}`;
  // Dismiss button for tool-output / command panels
  if (className.includes('msg-cmd') || className.includes('msg-error')) {
    const close = document.createElement('button');
    close.className = 'bubble-close';
    close.textContent = '×';
    close.title = 'Dismiss';
    close.addEventListener('click', () => bubble.remove());
    bubble.appendChild(close);
  }
  el.messages.appendChild(bubble);
  scrollToBottom();
  return bubble;
}

function addUserBubble({ text, fileName }) {
  const bubble = addBubble('msg-user');
  if (fileName) {
    const fileTag = document.createElement('span');
    fileTag.className = 'msg-file';
    fileTag.textContent = fileName;
    bubble.appendChild(fileTag);
  }
  bubble.appendChild(document.createTextNode(text));
}

function renderAnswer() {
  state.renderQueued = false;
  if (state.answerEl) {
    state.answerEl.innerHTML = renderMarkdown(state.answer);
    scrollToBottom();
  }
}

function queueAnswerRender() {
  if (!state.renderQueued) {
    state.renderQueued = true;
    requestAnimationFrame(renderAnswer);
  }
}

function trimHistory(history) {
  const kept = [];
  let usedChars = 0;
  for (let i = history.length - 1; i >= 0; i--) {
    usedChars += history[i]?.content?.length || 0;
    if (kept.length > 0 && usedChars > HISTORY_CHAR_BUDGET) {
      break;
    }
    kept.unshift(history[i]);
  }
  return kept;
}

function setBusy(isBusy) {
  el.sendBtn.classList.toggle('hidden', isBusy);
  el.stopBtn.classList.toggle('hidden', !isBusy);
  el.input.disabled = isBusy;
  el.attachBtn.disabled = isBusy;
}

function clearAttachment() {
  state.attachment = null;
  el.attachChip.classList.add('hidden');
}

async function sendMessage() {
  const text = el.input.value.trim();
  const attachment = state.attachment;
  if (!text && !attachment) {
    return;
  }
  if (!state.modelId) {
    openModels();
    setStatus('Download a model first');
    return;
  }

  let content = text;
  if (attachment) {
    const truncNote = attachment.truncated
      ? ` (showing first ${attachment.content.length} of ${attachment.totalChars} chars)`
      : '';
    const label = attachment.kind === 'url' ? 'Fetched URL' : 'Attached file';
    const ask = text || (attachment.kind === 'url' ? 'Give me the full web test-case checklist for this target.' : 'Analyze this file.');
    content = `${label}: ${attachment.name}${truncNote}\n\`\`\`\n${attachment.content}\n\`\`\`\n\n${ask}`;
  }

  const bubbleFile = attachment ? `${attachment.kind === 'url' ? '🌐' : '📎'} ${attachment.name}` : null;
  const displayText = text || (attachment?.kind === 'url' ? 'Full web test-case checklist' : 'Analyze this file.');
  el.input.value = '';
  clearAttachment();
  addUserBubble({ text: displayText, fileName: bubbleFile });
  logEngage({ type: 'user', mode: state.modeId, text: displayText });
  if (state.modeId === 'agent') {
    await runAgentTurn(content);
  } else {
    await runTurn(content);
  }
}

const MAX_AGENT_STEPS = 10;

// Agent loop: model calls tools; run_on_kali needs approval, fetch_url/search_kb run read-only
async function runAgentTurn(content) {
  if (state.requestId) {
    return;
  }
  state.history.push({ role: 'user', content });
  const messages = trimHistory(state.history).slice();
  setBusy(true);

  try {
    for (let step = 0; step < MAX_AGENT_STEPS; step++) {
      state.requestId = crypto.randomUUID();
      // Live-stream this step's text into a fresh bubble
      state.answer = '';
      state.answerEl = addBubble('msg-assistant');
      const { message, aborted } = await api.chatOnce({
        requestId: state.requestId,
        modelId: state.modelId,
        modeId: state.modeId,
        messages,
      });
      state.requestId = null;
      renderAnswer();
      if (aborted) {
        if (!state.answer) {
          state.answerEl.remove();
        }
        state.answerEl = null;
        break;
      }
      messages.push({ role: 'assistant', content: message.content || '' });
      state.answerEl.remove();   // raw JSON is not shown; we render the action/answer ourselves
      state.answerEl = null;

      // Agent speaks JSON: {"tool","args"} to act, or {"final"} to finish
      const action = parseAgentJson(message.content);
      if (!action || action.final !== undefined) {
        let text = action?.final || message.content || '(no answer)';
        // A weak model that emitted broken/partial JSON instead of a clean tool-call
        if (!action && /^[\s`]*\{?\s*"?tool"?\s*:/.test(message.content || '')) {
          text = 'Model valid tool-call JSON nahi bana paya (output toot gaya). '
            + 'Dobara bhejo, ya sirf explanation chahiye to **Pentest** / **General** mode use karo (Agent mode tool-execution ke liye hai).';
        }
        const bubble = addBubble('msg-assistant');
        bubble.innerHTML = renderMarkdown(String(text));
        logEngage({ type: 'assistant', text: String(text) });
        state.history.push({ role: 'assistant', content: String(text) });
        scrollToBottom();
        break;
      }

      const call = {
        id: `call_${step}`,
        function: { name: action.tool, arguments: JSON.stringify(action.args || {}) },
      };
      const result = await runToolCall(call);
      messages.push({ role: 'user', content: `Result of ${action.tool}:\n${result}\nNext step (JSON only).` });
    }
  } catch (err) {
    const bubble = addBubble('msg-error');
    bubble.textContent = cleanError(err);
  } finally {
    state.requestId = null;
    setBusy(false);
    setStatus('');
    el.input.focus();
  }
}

// Parses the agent's JSON reply: {"tool","args"} to act, or {"final"} to finish
function parseAgentJson(content) {
  if (!content) {
    return null;
  }
  try {
    return JSON.parse(content);
  } catch (err) {
    const m = content.match(/\{[\s\S]*\}/);
    if (m) {
      try {
        return JSON.parse(m[0]);
      } catch (err2) {
        return null;
      }
    }
    return null;
  }
}

// Extracts tool calls a model wrote as ```json {"name","arguments"}``` in its text
function parseContentToolCalls(content) {
  if (!content) {
    return [];
  }
  const calls = [];
  const blocks = [];
  const fence = /```(?:json)?\s*([\s\S]*?)```/g;
  let m;
  while ((m = fence.exec(content))) {
    blocks.push(m[1]);
  }
  if (!blocks.length) {
    blocks.push(content);
  }
  for (const block of blocks) {
    const jsonMatch = block.match(/\{[\s\S]*?"name"[\s\S]*?\}\s*$/) || block.match(/\{[\s\S]*"name"[\s\S]*\}/);
    if (!jsonMatch) {
      continue;
    }
    try {
      const obj = JSON.parse(jsonMatch[0]);
      if (obj && obj.name) {
        calls.push({
          id: `call_${Math.random().toString(36).slice(2, 10)}`,
          type: 'function',
          function: { name: obj.name, arguments: JSON.stringify(obj.arguments || obj.parameters || {}) },
        });
      }
    } catch (err) {
      // not valid JSON, skip
    }
  }
  return calls;
}

async function runToolCall(call) {
  const name = call.function?.name;
  let args = {};
  try {
    args = JSON.parse(call.function?.arguments || '{}');
  } catch (err) {
    return 'Invalid tool arguments';
  }

  if (name === 'run_on_kali') {
    const command = (args.command || '').trim();
    if (!command) {
      return 'No command provided';
    }
    if (!state.sshReady) {
      openSettings();
      return 'Kali SSH is not configured; command not run.';
    }
    const risk = await api.classifyCommand(command);
    if (risk.autoRun) {
      renderToolNote(`⚡ auto-run (${risk.reason}): ${command.slice(0, 70)}`);
    } else if (!window.confirm(`Agent wants to run on ${state.sshTarget}:\n\n${command}\n\n${args.purpose || ''}`)) {
      return 'User DENIED this command. Suggest a safer alternative.';
    }
    setStatus(`Running: ${command}`);
    const result = await api.runOnKali(command, args.expect);
    const out = [result.stdout, result.stderr].filter(Boolean).join('\n').trim() || '(no output)';
    renderCommandResult({ command, result, out });
    if (result.cves?.length) {
      renderToolNote(`🛡️ ${result.cves.length} known CVE(s) matched: ${result.cves.map((c) => `${c.cve} [${c.severity}]`).join(', ')}`);
    }
    logEngage({ type: 'command', command, target: result.target || state.sshTarget, code: result.code, output: out });
    // Verification verdict guides the agent to proceed or fall back
    const verdict = result.verdict ? `\nVERDICT: ${result.verdict.toUpperCase()} (${result.verdictReason}). If FAILED, try a fallback.` : '';
    const privesc = result.privesc ? `\n${result.privesc}` : '';
    const cves = result.cves?.length
      ? `\nKNOWN CVEs (offline DB) for detected versions: ${result.cves.map((c) => `${c.cve} [${c.severity}] ${c.summary}`).join('; ')}`
      : '';
    return `exit ${result.code}\n${out.slice(0, 6000)}${verdict}${privesc}${cves}`;
  }

  if (name === 'msf_console') {
    const command = (args.command || '').trim();
    if (!command) {
      return 'No command provided';
    }
    if (!window.confirm(`Agent wants to run in Metasploit:\n\n${command}\n\n${args.purpose || ''}`)) {
      return 'User DENIED this Metasploit command. Suggest an alternative.';
    }
    setStatus(`msf: ${command}`);
    const result = await api.msfExec(command);
    renderCommandResult({ command: `msf> ${command}`, result: { ok: result.ok, code: result.ok ? 0 : 1, target: 'metasploit' }, out: result.output });
    logEngage({ type: 'command', command: `msf> ${command}`, target: 'metasploit', code: result.ok ? 0 : 1, output: result.output });
    return result.output.slice(0, 6000);
  }

  if (name === 'fetch_url') {
    setStatus(`Fetching ${args.url}`);
    try {
      const page = await api.fetchUrl(args.url);
      renderToolNote(`🌐 fetched ${page.name}`);
      logEngage({ type: 'fetch', url: args.url });
      return page.content.slice(0, 8000);
    } catch (err) {
      return `Fetch failed: ${cleanError(err)}`;
    }
  }

  if (name === 'search_kb') {
    const hits = await api.ragQuery(args.query || '');
    renderToolNote(`📚 search_kb: ${args.query} → ${hits.length} hits`);
    logEngage({ type: 'kb', query: args.query, count: hits.length });
    if (!hits.length) {
      return 'No results in the offline knowledge base.';
    }
    return hits.map((h) => `### ${h.title}\n${h.text}`).join('\n\n').slice(0, 6000);
  }

  // External MCP-server tool (mcp:<server>:<tool>)
  if (name?.startsWith('mcp:')) {
    renderToolNote(`🔌 MCP ${name}`);
    const r = await api.mcpCall(name, args);
    logEngage({ type: 'mcp', tool: name });
    return r?.ok ? (r.output || '(no output)').slice(0, 6000) : `MCP error: ${r?.error || 'failed'}`;
  }

  return `Unknown tool: ${name}`;
}

function renderToolNote(text) {
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = text;
  bubble.appendChild(head);
  scrollToBottom();
}

// Pushes one user message, streams the model's reply, keeps history consistent
async function runTurn(content) {
  if (state.requestId) {
    return;
  }
  state.history.push({ role: 'user', content });
  state.requestId = crypto.randomUUID();
  state.answer = '';
  state.answerEl = addBubble('msg-assistant');
  setBusy(true);

  try {
    await api.sendChat({
      requestId: state.requestId,
      modelId: state.modelId,
      modeId: state.modeId,
      messages: trimHistory(state.history),
    });
    renderAnswer();
    if (state.answer) {
      state.history.push({ role: 'assistant', content: state.answer });
      logEngage({ type: 'assistant', text: state.answer });
    } else {
      state.answerEl.textContent = '(no answer)';
    }
  } catch (err) {
    // Drop the failed turn so the user can retry it
    state.history.pop();
    state.answerEl.className = 'msg msg-error';
    state.answerEl.textContent = cleanError(err);
  } finally {
    state.requestId = null;
    state.answerEl = null;
    setBusy(false);
    setStatus('');
    el.input.focus();
  }
}

// ---------- Modes & model picker ----------

function renderModes() {
  el.modeList.innerHTML = '';
  for (const mode of state.modes) {
    const button = document.createElement('button');
    button.className = `mode-btn${mode.id === state.modeId ? ' active' : ''}`;
    button.textContent = mode.label;
    button.title = mode.desc || '';
    button.addEventListener('click', () => {
      state.modeId = mode.id;
      savePref('modeId', mode.id);
      renderModes();
      switchView('chat');
    });
    el.modeList.appendChild(button);
  }
  const activeMode = state.modes.find((mode) => mode.id === state.modeId);
  el.modeTitle.textContent = activeMode?.label || '';
  el.modeDesc.textContent = activeMode?.desc || '';
}

function renderModelSelect() {
  const installed = state.models.filter((model) => model.installed);
  if (!installed.some((model) => model.id === state.modelId)) {
    state.modelId = installed[0]?.id || null;
  }
  el.modelSelect.innerHTML = '';
  if (!installed.length) {
    const option = document.createElement('option');
    option.textContent = 'No model — download one';
    el.modelSelect.appendChild(option);
    el.modelSelect.disabled = true;
    return;
  }
  el.modelSelect.disabled = false;
  for (const model of installed) {
    const option = document.createElement('option');
    option.value = model.id;
    option.textContent = model.name;
    option.selected = model.id === state.modelId;
    el.modelSelect.appendChild(option);
  }
}

// ---------- Models modal ----------

function renderModelCards() {
  el.modelCards.innerHTML = '';
  for (const model of state.models) {
    const card = document.createElement('div');
    card.className = `model-card${model.fitsRam && !model.installed ? ' recommended' : ''}`;
    card.dataset.id = model.id;

    const info = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'model-name';
    name.textContent = model.name;
    const badge = document.createElement('span');
    if (model.installed) {
      badge.className = 'badge badge-ok';
      badge.textContent = 'Installed';
    } else if (model.fitsRam) {
      badge.className = 'badge badge-ok';
      badge.textContent = 'Fits your RAM';
    } else {
      badge.className = 'badge badge-warn';
      badge.textContent = `Needs ${model.minRamGb} GB RAM`;
    }
    name.appendChild(badge);
    const meta = document.createElement('div');
    meta.className = 'model-meta';
    meta.textContent = `${model.bestFor} · ${model.sizeGb} GB · License: ${model.license}`;
    const progressText = document.createElement('div');
    progressText.className = 'model-meta progress-text';
    info.append(name, meta, progressText);

    const actions = document.createElement('div');
    actions.className = 'model-actions';
    if (model.installed) {
      actions.append(
        makeButton({ label: 'Use', className: 'btn btn-primary', onClick: () => useModel(model.id) }),
        makeButton({ label: 'Delete', className: 'btn btn-danger', onClick: () => removeModel(model.id, model.name) }),
      );
    } else if (model.downloading) {
      actions.append(makeButton({ label: 'Cancel', className: 'btn btn-danger', onClick: () => api.cancelDownload(model.id) }));
    } else if (model.partial) {
      // Leftover .part from an interrupted download — let the user resume or clean it up
      actions.append(
        makeButton({ label: 'Resume', className: 'btn', onClick: () => downloadModel(model.id) }),
        makeButton({ label: 'Delete partial', className: 'btn btn-danger', onClick: () => removeModel(model.id, `${model.name} (partial download)`) }),
      );
    } else {
      actions.append(makeButton({ label: 'Download', className: 'btn', onClick: () => downloadModel(model.id) }));
    }

    card.append(info, actions);
    if (model.downloading) {
      const progress = document.createElement('div');
      progress.className = 'progress';
      progress.innerHTML = '<div class="progress-bar"></div>';
      card.appendChild(progress);
    }
    el.modelCards.appendChild(card);
  }
}

function makeButton({ label, className, onClick }) {
  const button = document.createElement('button');
  button.className = className;
  button.textContent = label;
  button.addEventListener('click', onClick);
  return button;
}

async function refreshModels() {
  state.models = await api.listModels();
  renderModelSelect();
  renderModelCards();
  updateModelBadge();
}

function openModels() {
  el.modelsModal.classList.remove('hidden');
  refreshModels();
}

function useModel(modelId) {
  state.modelId = modelId;
  savePref('modelId', modelId);
  renderModelSelect();
  updateModelBadge();
  el.modelsModal.classList.add('hidden');
}

async function downloadModel(modelId) {
  const downloadPromise = api.downloadModel(modelId);
  await refreshModels();
  try {
    await downloadPromise;
    if (!state.modelId) {
      state.modelId = modelId;
      savePref('modelId', modelId);
    }
  } catch (err) {
    const message = cleanError(err);
    if (!/abort/i.test(message)) {
      setStatus(`Download failed: ${message}`);
    }
  }
  await refreshModels();
  updateModelBadge();
}

async function removeModel(modelId, label) {
  if (!window.confirm(`Delete ${label || 'this model'} from disk? You can re-download it later.`)) {
    return;
  }
  await api.removeModel(modelId);
  await refreshModels();
  updateModelBadge();
}

// ---------- Events ----------

api.onModelProgress(({ modelId, doneBytes, totalBytes }) => {
  const card = el.modelCards.querySelector(`[data-id="${CSS.escape(modelId)}"]`);
  const percent = totalBytes ? Math.round((doneBytes / totalBytes) * 100) : 0;
  const bar = card?.querySelector('.progress-bar');
  const text = card?.querySelector('.progress-text');
  if (bar) {
    bar.style.width = `${percent}%`;
  }
  if (text) {
    text.textContent = `${formatBytes(doneBytes)} / ${formatBytes(totalBytes)} (${percent}%) — resumes if interrupted`;
  }
});

api.onEngineProgress(({ doneBytes, totalBytes }) => {
  const message = `Downloading engine ${formatBytes(doneBytes)} / ${formatBytes(totalBytes)}`;
  setStatus(message);
  el.engineProgress.textContent = message;
  el.engineProgress.classList.toggle('hidden', doneBytes >= totalBytes);
});

api.onChatStatus(({ requestId, status }) => {
  if (requestId === state.requestId) {
    setStatus(status);
  }
});

api.onChatToken(({ requestId, token }) => {
  if (requestId === state.requestId) {
    if (!state.answer) {
      setStatus('Answering…');
    }
    state.answer += token;
    queueAnswerRender();
  }
});

el.sendBtn.addEventListener('click', sendMessage);
el.stopBtn.addEventListener('click', () => api.stopChat(state.requestId));

el.input.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    sendMessage();
  }
});

el.attachBtn.addEventListener('click', async () => {
  try {
    const file = await api.openFile();
    if (!file) {
      return;
    }
    state.attachment = { ...file, kind: 'file' };
    state.lastFile = { path: file.path, name: file.name };   // for "Save to file"
    showAttachChip('📎', file);
  } catch (err) {
    setStatus(`Could not read file: ${cleanError(err)}`);
  }
});

el.shotBtn.addEventListener('click', async () => {
  const url = el.input.value.trim().split(/\s+/)[0];
  if (!/^https?:\/\//i.test(url)) {
    setStatus('Type a http(s):// URL in the box, then click 📷');
    return;
  }
  el.shotBtn.disabled = true;
  setStatus(`Screenshotting ${url}…`);
  const result = await api.captureScreenshot(url);
  el.shotBtn.disabled = false;
  if (!result.ok) {
    setStatus(`Screenshot failed: ${(result.error || '').slice(0, 60)}`);
    return;
  }
  el.input.value = '';
  setStatus(`Saved: ${result.path}`);
  const bubble = addBubble('msg-assistant');
  const cap = document.createElement('div');
  cap.className = 'msg-file';
  cap.textContent = `📷 ${result.host}`;
  const img = document.createElement('img');
  img.src = result.dataUrl;
  img.style.maxWidth = '100%';
  img.style.borderRadius = '6px';
  bubble.append(cap, img);
  logEngage({ type: 'assistant', text: `Screenshot of ${result.host} saved to ${result.path}` });
  scrollToBottom();
});

el.pivotBtn.addEventListener('click', async () => {
  const tool = (window.prompt('Pivot tool: chisel / ligolo / ssh', 'chisel') || 'chisel').trim();
  const lhost = window.prompt('Your LHOST (Kali IP):', state.sshTarget.split('@')[1] || '');
  if (!lhost) {
    return;
  }
  const lport = window.prompt('Listener port:', '8000') || '8000';
  const targetNet = window.prompt('Target internal subnet (for ligolo route):', '172.16.0.0/24') || '';
  const r = await api.genPivot(tool, lhost.trim(), lport.trim(), targetNet.trim());
  const md = `# Pivot via ${tool}\n## Listener (on Kali)\n\`\`\`\n${r.listener}\n\`\`\`\n## Agent (on the pivot host)\n\`\`\`\n${r.agent}\n\`\`\`\n## Steps\n${(r.steps || []).map((s) => `- ${s}`).join('\n')}`;
  const bubble = addBubble('msg-assistant');
  bubble.innerHTML = renderMarkdown(md);
  scrollToBottom();
});

el.diffBtn.addEventListener('click', async () => {
  const result = await api.diffScans();
  if (!result.ok) {
    setStatus(result.error || 'Diff cancelled');
    return;
  }
  const bubble = addBubble('msg-cmd');
  const pre = document.createElement('pre');
  pre.className = 'cmd-out';
  pre.textContent = result.text;
  bubble.appendChild(pre);
  scrollToBottom();
});

api.onScheduleResult?.((r) => {
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = `⏰ Re-scan ${r.target} (run ${r.run || '?'}) — ${r.changed ? 'CHANGES DETECTED' : 'no change'}`;
  const pre = document.createElement('pre');
  pre.className = 'cmd-out';
  pre.textContent = r.text || '';
  bubble.append(head, pre);
  scrollToBottom();
  // Alert on real changes: toast + a desktop notification
  if (r.changed) {
    toast(`⚠️ ${r.target}: attack surface changed`, 'err');
    try {
      if (Notification?.permission === 'granted') {
        new Notification('SecAssist — change detected', { body: `${r.target}: new ports/services since last scan` });
      } else if (Notification?.permission !== 'denied') {
        Notification.requestPermission();
      }
    } catch (err) {
      // notifications unavailable — toast already shown
    }
  }
});

el.scheduleBtn.addEventListener('click', async () => {
  const status = await api.scheduleStatus();
  if (status.running) {
    await api.scheduleStop();
    setStatus(`Stopped scheduled re-scan of ${status.target}`);
    return;
  }
  if (!state.sshReady) {
    openSettings();
    return;
  }
  const target = window.prompt('Schedule periodic re-scan — target IP/host:', '');
  if (!target || !target.trim()) {
    return;
  }
  const mins = window.prompt('Interval in minutes:', '15') || '15';
  const r = await api.scheduleStart(target.trim(), Number(mins));
  setStatus(`Scheduled nmap re-scan of ${r.target} every ${mins} min — changes will alert here`);
});

el.projectsBtn.addEventListener('click', async () => {
  const data = await api.listProjects();
  const names = data.projects.map((p) => `${p.slug === data.active ? '● ' : '  '}${p.name} (${p.slug})`).join('\n');
  const choice = window.prompt(
    `Projects (● = active):\n${names || '(none yet)'}\n\n`
    + 'Type a NEW project name to create it, or an existing slug to switch, or blank to cancel:',
    '',
  );
  if (!choice || !choice.trim()) {
    return;
  }
  const slug = choice.trim();
  const existing = data.projects.find((p) => p.slug === slug);
  if (existing) {
    await api.switchProject(slug);
    setStatus(`Switched to project ${slug} — its loot/lessons/RAG are now active`);
  } else {
    const entry = await api.createProject(choice.trim());
    setStatus(`Created + switched to project ${entry.slug}`);
  }
  // Clear the on-screen transcript too — the new project starts fresh
  resetChat();
});

el.urlBtn.addEventListener('click', async () => {
  const url = el.input.value.trim().split(/\s+/)[0];
  if (!/^https?:\/\//i.test(url)) {
    setStatus('Type a http(s):// URL in the box, then click 🌐');
    return;
  }
  el.urlBtn.disabled = true;
  setStatus(`Fetching ${url}…`);
  try {
    const page = await api.fetchUrl(url);
    state.attachment = { ...page, kind: 'url' };
    showAttachChip('🌐', page);
    el.input.value = '';
    setStatus('');
  } catch (err) {
    setStatus(`Fetch failed: ${cleanError(err)}`);
  } finally {
    el.urlBtn.disabled = false;
  }
});

function showAttachChip(icon, item) {
  el.attachName.textContent = item.truncated
    ? `${icon} ${item.name} (first ${item.content.length} of ${item.totalChars} chars)`
    : `${icon} ${item.name}`;
  el.attachChip.classList.remove('hidden');
}

el.attachClear.addEventListener('click', clearAttachment);

// ---------- Kali SSH settings ----------

async function loadSshSettings() {
  const settings = await api.getSettings();
  const ssh = settings.ssh || {};
  el.sshHost.value = ssh.host || '';
  el.sshPort.value = ssh.port || 22;
  el.sshUser.value = ssh.user || 'kali';
  el.sshKey.value = ssh.identityFile || '';
  el.scopeBox.value = (settings.scope || []).join('\n');
  el.autoReconChk.checked = Boolean(settings.autoRecon);
  el.autoRouteChk.checked = Boolean(settings.autoRoute);
  el.vtKey.value = settings.vtKey || '';
  el.abuseKey.value = settings.abuseKey || '';
  el.allowedPorts.value = (settings.allowedPorts || []).join(',');
  el.allowedTools.value = (settings.allowedTools || []).join(',');
  el.windowStart.value = settings.windowStart || '';
  el.windowEnd.value = settings.windowEnd || '';
  el.autoMediumChk.checked = Boolean(settings.riskPolicy?.autoMedium);
  const msf = settings.msf || {};
  el.msfHost.value = msf.host || '';
  el.msfPort.value = msf.port || 55553;
  el.msfUser.value = msf.user || 'msf';
  el.msfPass.value = msf.pass || '';
  el.msfSsl.checked = msf.ssl !== false;
  state.sshReady = Boolean(ssh.host && ssh.user);
  state.sshTarget = state.sshReady ? `${ssh.user}@${ssh.host}` : '';
}

function openSettings() {
  el.sshTestResult.textContent = '';
  el.settingsModal.classList.remove('hidden');
}

el.settingsBtn.addEventListener('click', openSettings);

el.doctorBtn.addEventListener('click', async () => {
  const checks = await api.runDoctor();
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  const problems = checks.filter((c) => !c.ok).length;
  head.textContent = problems ? `Self-check — ${problems} issue(s) found` : 'Self-check — all good ✓';
  bubble.appendChild(head);

  for (const c of checks) {
    const row = document.createElement('div');
    row.className = 'drive-row';
    const label = document.createElement('span');
    label.innerHTML = `${c.ok ? '✅' : '⚠️'} <b>${c.label}</b> — ${c.detail}`;
    row.appendChild(label);
    if (!c.ok && c.fix) {
      row.appendChild(makeButton({
        label: c.fixLabel,
        className: 'btn btn-tool',
        onClick: async () => {
          if (c.fix === 'engine') {
            setStatus('Downloading AI engine…');
            const r = await api.fixEngine();
            setStatus(r.ok ? 'Engine installed ✓' : `Failed: ${r.error}`);
          } else if (c.fix === 'models') {
            openModels();
          } else if (c.fix === 'storage') {
            el.storageBtn.click();
          } else if (c.fix === 'ssh') {
            openSettings();
          }
        },
      }));
    }
    bubble.appendChild(row);
  }
  scrollToBottom();
});

api.onRagProgress(({ name, doneBytes, totalBytes }) => {
  const pct = totalBytes ? Math.round((doneBytes / totalBytes) * 100) : 0;
  if (name === 'embedding chunks') {
    setStatus(`Embedding chunks: ${doneBytes} / ${totalBytes} (${pct}%)`);
  } else {
    setStatus(`Downloading ${name}: ${formatBytes(doneBytes)} / ${formatBytes(totalBytes)} (${pct}%)`);
  }
});

el.ragBtn.addEventListener('click', async () => {
  const download = window.confirm('OK = download HackTricks + exploit-db now (large, can be a few hundred MB).\n'
    + 'Cancel = pick a local folder you already have (HackTricks .md and/or files_exploits.csv).');
  if (download) {
    setStatus('Starting download…');
    const result = await api.ragDownload();
    setStatus(result.ok ? `RAG ready: ${result.chunks} chunks indexed` : `Download failed: ${(result.error || '').slice(0, 80)}`);
    return;
  }
  setStatus('Pick the HackTricks / exploit-db folder…');
  const result = await api.ragIngest();
  if (result?.canceled) {
    setStatus('');
    return;
  }
  setStatus(`RAG ready: ${result.chunks} chunks indexed`);
});

// Escapes a value for a Markdown table cell
function mdCell(text) {
  return String(text || '').replace(/\n/g, ' ').replace(/\|/g, '\\|').slice(0, 200);
}

function buildReportMarkdown() {
  const now = new Date();
  const commands = state.engagement.filter((e) => e.type === 'command');
  const lines = [];
  lines.push('# SecAssist Engagement Report');
  lines.push('');
  lines.push(`- **Date:** ${now.toLocaleString()}`);
  lines.push(`- **Kali target:** ${state.sshTarget || 'n/a'}`);
  lines.push(`- **Commands run:** ${commands.length}`);
  lines.push('');
  lines.push('> Authorized testing only. This report records actions taken by the operator through SecAssist.');
  lines.push('');

  if (commands.length) {
    lines.push('## Commands executed on Kali');
    lines.push('');
    lines.push('| # | Target | Exit | Command |');
    lines.push('|---|---|---|---|');
    commands.forEach((c, i) => {
      lines.push(`| ${i + 1} | ${mdCell(c.target)} | ${c.code} | \`${mdCell(c.command)}\` |`);
    });
    lines.push('');
  }

  lines.push('## Full transcript');
  lines.push('');
  for (const e of state.engagement) {
    if (e.type === 'user') {
      lines.push(`### 👤 Operator\n${e.text}\n`);
    } else if (e.type === 'assistant') {
      lines.push(`### 🤖 SecAssist\n${e.text}\n`);
    } else if (e.type === 'command') {
      lines.push(`### 💻 Command on ${e.target} (exit ${e.code})\n\`\`\`\n${e.command}\n\n${(e.output || '').slice(0, 4000)}\n\`\`\`\n`);
    } else if (e.type === 'fetch') {
      lines.push(`### 🌐 Fetched ${e.url}\n`);
    } else if (e.type === 'kb') {
      lines.push(`### 📚 KB search: ${e.query} (${e.count} hits)\n`);
    }
  }
  return lines.join('\n');
}

function reportHtml(markdown) {
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  // Reuse the chat markdown renderer for a styled, printable page
  const body = renderMarkdown(markdown);
  return `<!doctype html><html><head><meta charset="utf-8"><style>
    body { font-family: system-ui, sans-serif; color: #111; margin: 32px; line-height: 1.5; }
    h1 { border-bottom: 2px solid #3ddc97; padding-bottom: 6px; }
    h3 { margin-top: 18px; color: #0a7; }
    pre { background: #f4f6f8; border: 1px solid #ddd; padding: 10px; overflow-x: auto; white-space: pre-wrap; }
    table { border-collapse: collapse; width: 100%; }
    th, td { border: 1px solid #ccc; padding: 6px; text-align: left; font-size: 13px; }
    .copy-btn, .run-btn { display: none; }
  </style></head><body>${body}<!--${esc('')}--></body></html>`;
}

el.reportBtn.addEventListener('click', async () => {
  // Structured, findings-based report (CVE-enriched) built from executed jobs/scans
  const gen = await api.generateReport({ title: 'SecAssist Assessment Report' });
  if (!gen.counts.findings && !state.engagement.length) {
    setStatus('Nothing to report yet — run a scan or a command first');
    return;
  }
  // Append the command narrative (engagement log) when present
  let markdown = gen.markdown;
  if (state.engagement.length) {
    markdown += `\n\n---\n\n${buildReportMarkdown()}`;
  }
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
  const result = await api.saveReport({
    markdown,
    html: gen.html,
    csv: gen.csv,
    defaultName: `secassist-report-${stamp}.md`,
  });
  if (result?.canceled) {
    return;
  }
  const extra = [result.pdfPath && 'PDF', result.htmlPath && 'HTML', result.csvPath && 'CSV'].filter(Boolean).join(' + ');
  setStatus(`Report saved: ${result.mdPath}${extra ? ` + ${extra}` : ''} · ${gen.counts.findings} findings`);
});

el.importScanBtn.addEventListener('click', async () => {
  const scan = await api.importScan();
  if (!scan) {
    return;
  }
  // Feed the parsed scan as an attachment for the next question (planner/agent uses it)
  state.attachment = { name: scan.name, content: scan.text, kind: 'file', truncated: false };
  showAttachChip('📄', { name: `${scan.name} (${scan.kind})`, truncated: false });
  setStatus(`Imported ${scan.kind} scan — ask a question or switch to Attack Planner`);
});

el.importReportBtn.addEventListener('click', async () => {
  setStatus('Pick a Burp Suite or OWASP ZAP export (.xml/.json)…');
  const r = await api.importReport();
  if (r?.canceled) {
    setStatus('');
    return;
  }
  if (!r?.ok) {
    toast(r?.error || 'Import failed', 'err');
    setStatus('');
    return;
  }
  toast(`Imported ${r.count} ${r.format.toUpperCase()} finding(s)`, 'ok');
  setStatus(`Imported ${r.count} findings — open Attack Surface to see them`);
  if (state.view === 'assets') {
    openAssets();
  }
});

el.reconBtn.addEventListener('click', async () => {
  const target = el.input.value.trim().split(/\s+/)[0];
  if (!target) {
    setStatus('Type a target IP/host in the box, then click Recon chain');
    return;
  }
  if (!state.sshReady) {
    openSettings();
    return;
  }
  if (!window.confirm(`Run an automated recon chain against ${target}?\nEach command still needs your approval.`)) {
    return;
  }
  el.input.value = '';
  logEngage({ type: 'user', text: `Recon chain: ${target}` });
  await runReconChain(target);
});

// Deterministic recon: nmap first, then web/ftp/smb steps based on what nmap found
async function runReconChain(target) {
  if (state.requestId) {
    return;
  }
  setBusy(true);
  try {
    const first = await api.reconFirst(target);
    if (!window.confirm(`Run on ${state.sshTarget}:\n\n${first}`)) {
      return;
    }
    const { out: nmapOut } = await execKaliCommand(first);

    const steps = await api.reconNext(target, nmapOut);
    renderToolNote(`Recon plan: ${steps.length} follow-up step(s) based on open services`);
    for (const step of steps) {
      if (!window.confirm(`Run on ${state.sshTarget}:\n\n${step}`)) {
        continue;
      }
      await execKaliCommand(step);
    }

    // One summary turn with the model over everything gathered
    await runTurn('Summarize the recon findings from the commands above: open services, likely entry points, '
      + 'and the top 3 next moves. Keep it short.');
  } catch (err) {
    const bubble = addBubble('msg-error');
    bubble.textContent = cleanError(err);
  } finally {
    setBusy(false);
    setStatus('');
  }
}

el.osintBtn.addEventListener('click', async () => {
  const target = el.input.value.trim().split(/\s+/)[0];
  if (!target || !target.includes('.')) {
    setStatus('Type a domain like example.com in the box, then click OSINT');
    return;
  }
  if (state.requestId) {
    return;
  }
  el.input.value = '';
  setBusy(true);
  setStatus(`Passive OSINT on ${target}…`);
  try {
    const result = await api.runOsint({ target });
    logEngage({ type: 'user', text: `OSINT: ${result.domain}` });
    const bubble = addBubble('msg-cmd');
    const head = document.createElement('div');
    head.className = 'cmd-head';
    head.textContent = `OSINT ${result.domain} — ${result.counts.subdomains} subdomains, `
      + `${result.counts.ips} IPs, ${result.counts.exposures} exposed`;
    bubble.appendChild(head);
    const pre = document.createElement('pre');
    pre.className = 'cmd-out';
    pre.textContent = result.report;
    bubble.appendChild(pre);
    scrollToBottom();

    await runTurn('This is passive OSINT (public sources) for an authorized assessment. '
      + 'Summarize the attack surface: most interesting subdomains, exposed services/CVEs worth '
      + 'a closer look, and the top 3 next passive recon moves. Keep it short.\n\n'
      + result.report);
  } catch (err) {
    const bubble = addBubble('msg-error');
    bubble.textContent = cleanError(err);
  } finally {
    setBusy(false);
    setStatus('');
  }
});

// ---------- Running-job bar + cancel ----------
api.onJobStart((job) => {
  state.activeJobId = job?.job_id || null;
  el.jobBarText.textContent = `Running ${job?.tool_name || 'command'} [${job?.risk_level || '?'}] on ${job?.target || ''}`;
  el.jobCancelBtn.disabled = false;
  el.jobBar.classList.remove('hidden');
  refreshActiveDataView();
});

api.onJobDone(() => {
  state.activeJobId = null;
  el.jobBar.classList.add('hidden');
  refreshActiveDataView();
});

// Re-render whichever data view is open so job/activity counts stay live
function refreshActiveDataView() {
  if (state.view === 'exec') {
    openConsole();
  } else if (state.view === 'dashboard') {
    openDashboard();
  } else if (state.view === 'assets') {
    openAssets();
  }
}

el.jobCancelBtn.addEventListener('click', async () => {
  if (!state.activeJobId) {
    return;
  }
  el.jobCancelBtn.disabled = true;
  const r = await api.cancelJob(state.activeJobId);
  el.jobBar.classList.add('hidden');
  setStatus(r?.ok ? 'Job cancelled' : `Cancel failed: ${r?.reason || 'unknown'}`);
});

// ---------- Views: chat / dashboard / exec console ----------

function switchView(name) {
  state.view = name;
  const chat = name === 'chat';
  el.dashboardView.classList.toggle('view-active', name === 'dashboard');
  el.execView.classList.toggle('view-active', name === 'exec');
  el.assetView.classList.toggle('view-active', name === 'assets');
  el.topoView.classList.toggle('view-active', name === 'topology');
  el.threatView.classList.toggle('view-active', name === 'threat');
  el.checklistView.classList.toggle('view-active', name === 'checklist');
  el.workflowViewEl.classList.toggle('view-active', name === 'workflow');
  el.payloadView.classList.toggle('view-active', name === 'payloads');
  el.attackPathViewEl.classList.toggle('view-active', name === 'attackpath');
  el.evidenceViewEl.classList.toggle('view-active', name === 'evidence');
  el.messagesView.classList.toggle('hidden', !chat);
  document.querySelector('.composer').classList.toggle('hidden', !chat);
}

// Evidence gallery — screenshots captured for this project
async function openEvidence() {
  switchView('evidence');
  const shots = await api.listEvidence();
  el.evidenceViewEl.replaceChildren();
  const header = document.createElement('div');
  header.className = 'dash-header';
  const h1 = document.createElement('h1');
  h1.textContent = 'Evidence';
  const sub = document.createElement('p');
  sub.className = 'dash-sub';
  sub.textContent = `${shots.length} screenshot(s) — captured with the 📷 button.`;
  header.append(h1, sub);
  el.evidenceViewEl.appendChild(header);
  if (!shots.length) {
    el.evidenceViewEl.appendChild(Object.assign(document.createElement('div'), { className: 'empty-state', textContent: 'No screenshots yet. Use the 📷 button on a URL to capture proof.' }));
    return;
  }
  const grid = document.createElement('div');
  grid.className = 'evidence-grid';
  for (const s of shots) {
    const card = document.createElement('div');
    card.className = 'evidence-card';
    const img = document.createElement('img');
    img.src = s.dataUrl;
    img.loading = 'lazy';
    const cap = document.createElement('div');
    cap.className = 'evidence-cap';
    cap.textContent = `${s.name} · ${s.at.slice(0, 16).replace('T', ' ')}`;
    card.append(img, cap);
    grid.appendChild(card);
  }
  el.evidenceViewEl.appendChild(grid);
}

// Attack-path graph from the current inventory
async function openAttackPath() {
  switchView('attackpath');
  const { inventory } = await api.getAssets();
  window.AttackPath.render({ container: el.attackPathViewEl, inventory });
}

// Payload library — categories + copy-to-clipboard
async function openPayloads() {
  switchView('payloads');
  const payloads = await api.getPayloads();
  el.payloadView.replaceChildren();
  const header = document.createElement('div');
  header.className = 'dash-header';
  const h1 = document.createElement('h1');
  h1.textContent = 'Payload library';
  const sub = document.createElement('p');
  sub.className = 'dash-sub';
  sub.textContent = 'Standard test payloads for authorized testing — click any to copy.';
  header.append(h1, sub);
  el.payloadView.appendChild(header);

  const cats = [...new Set(payloads.map((p) => p.category))];
  for (const cat of cats) {
    const section = document.createElement('div');
    section.className = 'dash-section';
    const ch = document.createElement('h2');
    ch.textContent = cat;
    section.appendChild(ch);
    for (const p of payloads.filter((x) => x.category === cat)) {
      const row = document.createElement('div');
      row.className = 'payload-row';
      const code = document.createElement('code');
      code.className = 'payload-code';
      code.textContent = p.payload;
      const label = document.createElement('span');
      label.className = 'payload-note';
      label.textContent = `${p.label}${p.note ? ' — ' + p.note : ''}`;
      const copy = document.createElement('button');
      copy.className = 'btn payload-copy';
      copy.textContent = 'Copy';
      copy.addEventListener('click', () => {
        navigator.clipboard.writeText(p.payload).then(() => {
          copy.textContent = 'Copied';
          setTimeout(() => { copy.textContent = 'Copy'; }, 1000);
        });
      });
      row.append(code, label, copy);
      section.appendChild(row);
    }
    el.payloadView.appendChild(section);
  }

  // Wordlist quick-picker — common Kali paths, copy into commands
  const wordlists = await api.getWordlists();
  const wlCats = [...new Set(wordlists.map((w) => w.category))];
  const wlHead = document.createElement('h2');
  wlHead.textContent = '— Wordlists —';
  el.payloadView.appendChild(wlHead);
  for (const cat of wlCats) {
    const section = document.createElement('div');
    section.className = 'dash-section';
    const ch = document.createElement('h2');
    ch.textContent = `Wordlists: ${cat}`;
    section.appendChild(ch);
    for (const w of wordlists.filter((x) => x.category === cat)) {
      const row = document.createElement('div');
      row.className = 'payload-row';
      const code = document.createElement('code');
      code.className = 'payload-code';
      code.textContent = w.path;
      const label = document.createElement('span');
      label.className = 'payload-note';
      label.textContent = `${w.name}${w.note ? ' — ' + w.note : ''}`;
      const copy = document.createElement('button');
      copy.className = 'btn payload-copy';
      copy.textContent = 'Copy';
      copy.addEventListener('click', () => {
        navigator.clipboard.writeText(w.path).then(() => {
          copy.textContent = 'Copied';
          setTimeout(() => { copy.textContent = 'Copy'; }, 1000);
        });
      });
      row.append(code, label, copy);
      section.appendChild(row);
    }
    el.payloadView.appendChild(section);
  }
}

// CVSS v3.1 calculator modal — live score from dropdowns
async function openCvss() {
  const meta = await api.cvssMetrics();
  el.cvssMetrics.replaceChildren();
  const picks = {};
  const recompute = async () => {
    const r = await api.cvssScore(picks);
    el.cvssResult.textContent = `Base ${r.base} · ${r.severity}`;
    el.cvssResult.className = `cvss-result sev-${(r.severity || '').toLowerCase()}`;
    el.cvssResult.title = r.vector;
    el.cvssResult.dataset.vector = r.vector;
  };
  for (const key of Object.keys(meta)) {
    const wrap = document.createElement('label');
    wrap.className = 'field';
    const span = document.createElement('span');
    span.textContent = meta[key].name;
    const sel = document.createElement('select');
    sel.className = 'model-select';
    for (const opt of meta[key].options) {
      const o = document.createElement('option');
      o.value = opt.value;
      o.textContent = opt.label;
      sel.appendChild(o);
    }
    picks[key] = meta[key].options[0]?.value;
    sel.addEventListener('change', () => { picks[key] = sel.value; recompute(); });
    wrap.append(span, sel);
    el.cvssMetrics.appendChild(wrap);
  }
  const vectorBtn = document.createElement('button');
  vectorBtn.className = 'btn';
  vectorBtn.textContent = 'Copy vector';
  vectorBtn.addEventListener('click', () => navigator.clipboard.writeText(el.cvssResult.dataset.vector || ''));
  el.cvssMetrics.appendChild(vectorBtn);
  await recompute();
  el.cvssModal.classList.remove('hidden');
}

// Workflow builder — runs the chosen step sequence on Kali, step by step
async function openWorkflow() {
  switchView('workflow');
  const templates = await api.workflowTemplates();
  window.WorkflowView.render({
    container: el.workflowViewEl,
    templates,
    onRun: async ({ target, steps }) => {
      if (!target || !steps.length) {
        return;
      }
      if (!state.sshReady) {
        toast('Set up Kali SSH first', 'err');
        openSettings();
        return;
      }
      switchView('chat');
      renderToolNote(`▶ Workflow on ${target} — ${steps.length} step(s)`);
      for (const step of steps) {
        const command = await api.workflowBuild(step.template, target);
        const risk = await api.classifyCommand(command);
        if (!risk.autoRun && !window.confirm(`Workflow step (${step.label}) on ${state.sshTarget}:\n\n${command}`)) {
          renderToolNote(`⏭ skipped: ${step.label}`);
          continue;
        }
        await execKaliCommand(command);
      }
      await runTurn('Summarize the workflow results above: what was found, the top risks, and the next move. Keep it short.');
    },
  });
}

// OWASP WSTG methodology checklist — tested-state remembered per machine
function loadCheckState(storeKey) {
  try {
    return JSON.parse(localStorage.getItem(storeKey) || '{}') || {};
  } catch (err) {
    return {};
  }
}

// Shared renderer for the WSTG + CIS checklists (separate saved state per storeKey)
function renderChecklist({ data, title, storeKey }) {
  switchView('checklist');
  const checked = loadCheckState(storeKey);
  const total = data.reduce((sum, cat) => sum + (cat.items?.length || 0), 0);
  const done = Object.values(checked).filter(Boolean).length;
  el.checklistView.replaceChildren();

  const header = document.createElement('div');
  header.className = 'dash-header';
  const h1 = document.createElement('h1');
  h1.textContent = title;
  const sub = document.createElement('p');
  sub.className = 'dash-sub';
  sub.textContent = `${done} / ${total} marked done — progress saved automatically.`;
  header.append(h1, sub);
  el.checklistView.appendChild(header);

  for (const cat of data) {
    const section = document.createElement('div');
    section.className = 'dash-section';
    const ch = document.createElement('h2');
    ch.textContent = `${cat.name} (${cat.items?.length || 0})`;
    section.appendChild(ch);
    for (const item of cat.items || []) {
      const row = document.createElement('label');
      row.className = 'check-row';
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = Boolean(checked[item.id]);
      box.addEventListener('change', () => {
        const next = loadCheckState(storeKey);
        next[item.id] = box.checked;
        try {
          localStorage.setItem(storeKey, JSON.stringify(next));
        } catch (err) {
          // ignore storage failure
        }
        sub.textContent = `${Object.values(next).filter(Boolean).length} / ${total} marked done — progress saved automatically.`;
      });
      const label = document.createElement('span');
      label.textContent = `${item.id} · ${item.name}`;
      row.append(box, label);
      section.appendChild(row);
    }
    el.checklistView.appendChild(section);
  }
}

async function openChecklist() {
  renderChecklist({ data: await api.getMethodology(), title: 'Testing Checklist (OWASP WSTG)', storeKey: 'secassist-checklist' });
}

async function openHardening() {
  renderChecklist({ data: await api.getCis(), title: 'Hardening Checklist (CIS)', storeKey: 'secassist-hardening' });
}

// Network topology from real scan inventory
async function openTopology() {
  switchView('topology');
  const { inventory } = await api.getAssets();
  window.Topology.render({
    container: el.topoView,
    inventory,
    onSelectHost: (host) => toast(`${host.host} — ${host.ports?.length || 0} open port(s)`, 'info'),
  });
}

// Threat-intel workspace: offline MITRE reference + indicator triage (no fake reputation)
async function openThreatIntel() {
  switchView('threat');
  if (!state.mitre) {
    state.mitre = await api.getMitre();
  }
  window.ThreatIntel.render({
    container: el.threatView,
    techniques: state.mitre || [],
    onReputation: (indicator) => api.repLookup(indicator),
    onSearchKb: async (query) => {
      switchView('chat');
      renderToolNote(`Knowledge-base search: ${query}`);
      const hits = await api.ragQuery(query);
      const bubble = addBubble('msg-cmd');
      const pre = document.createElement('pre');
      pre.className = 'cmd-out';
      pre.textContent = hits?.length
        ? hits.map((h) => `### ${h.title || ''}\n${h.text || ''}`).join('\n\n---\n\n').slice(0, 4000)
        : 'No results in the local knowledge base (add HackTricks/exploit-db in RAG data).';
      bubble.appendChild(pre);
      scrollToBottom();
    },
  });
}

// Attack-surface inventory built from executed jobs
async function openAssets() {
  switchView('assets');
  const { inventory, summary } = await api.getAssets();
  window.AssetView.render({
    container: el.assetView,
    data: { inventory, summary },
    onNavigate: (view) => { if (view === 'console') { openConsole(); } },
    onSetStatus: (sig, status) => api.setFindingStatus(sig, status),
  });
}

// Small non-blocking toast
function toast(message, kind) {
  const t = document.createElement('div');
  t.className = `toast toast-${kind || 'info'}`;
  t.textContent = message;
  el.toastWrap.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

// Live Kali connection badge from a real health check
async function refreshKaliBadge() {
  el.kaliBadgeText.textContent = 'Kali: checking…';
  const h = await api.kaliHealth();
  state.kaliHealth = h;
  const ok = Boolean(h?.connected);
  el.kaliBadge.classList.toggle('badge-ok', ok);
  el.kaliBadge.classList.toggle('badge-off', !ok);
  el.kaliBadgeText.textContent = ok ? `Kali: ${h.host}` : 'Kali: offline';
  if (state.view === 'dashboard') {
    openDashboard();
  }
  return h;
}

function updateModelBadge() {
  const m = state.models.find((model) => model.id === state.modelId);
  el.modelBadgeText.textContent = `Model: ${m?.name ? m.name.split(' ')[0] : 'none'}`;
  el.modelBadge.classList.toggle('badge-ok', Boolean(m));
}

async function openDashboard() {
  switchView('dashboard');
  const [jobs, activity] = await Promise.all([api.listJobs(100), api.listAudit()]);
  window.Dashboard.render({
    container: el.dashboardView,
    data: {
      connection: state.kaliHealth,
      jobs,
      activity,
      modes: state.modes,
    },
    onNavigate: (modeId) => {
      state.modeId = modeId;
      savePref('modeId', modeId);
      renderModes();
      switchView('chat');
    },
  });
}

async function openConsole() {
  switchView('exec');
  const jobs = await api.listJobs(100);
  window.ExecConsole.render({
    container: el.execView,
    jobs,
    onCancel: async (jobId) => {
      const r = await api.cancelJob(jobId);
      toast(r?.ok ? 'Job cancelled' : `Cancel failed: ${r?.reason || 'unknown'}`, r?.ok ? 'ok' : 'err');
      openConsole();
    },
  });
}

el.dashboardBtn.addEventListener('click', openDashboard);
el.consoleBtn.addEventListener('click', openConsole);
el.assetsBtn.addEventListener('click', openAssets);
el.topoBtn.addEventListener('click', openTopology);
el.attackPathBtn.addEventListener('click', openAttackPath);
el.evidenceBtn.addEventListener('click', openEvidence);
el.threatBtn.addEventListener('click', openThreatIntel);
el.checklistBtn.addEventListener('click', openChecklist);
el.workflowBtn.addEventListener('click', openWorkflow);
el.payloadsBtn.addEventListener('click', openPayloads);
el.cvssBtn.addEventListener('click', openCvss);
el.hardeningBtn.addEventListener('click', openHardening);

// Compare current findings/hosts vs the last saved snapshot
el.compareBtn.addEventListener('click', async () => {
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = 'Assessment compare';
  bubble.appendChild(head);
  const d = await api.diffSnapshot();
  const pre = document.createElement('pre');
  pre.className = 'cmd-out';
  if (!d.ok) {
    pre.textContent = d.error;
  } else {
    const lines = [`Since last snapshot (${d.since?.slice(0, 16).replace('T', ' ')}):`, ''];
    lines.push(`NEW findings (${d.newVulns.length}):`);
    lines.push(d.newVulns.length ? d.newVulns.map((v) => `+ [${v.severity}] ${v.title} @ ${v.asset}`).join('\n') : '  (none)');
    lines.push('', `RESOLVED/gone findings (${d.goneVulns.length}):`);
    lines.push(d.goneVulns.length ? d.goneVulns.map((v) => `- [${v.severity}] ${v.title} @ ${v.asset}`).join('\n') : '  (none)');
    lines.push('', `NEW hosts: ${d.newHosts.join(', ') || '(none)'}`);
    lines.push(`Gone hosts: ${d.goneHosts.join(', ') || '(none)'}`);
    pre.textContent = lines.join('\n');
  }
  bubble.appendChild(pre);
  const saveBtn = makeButton({
    label: 'Save snapshot now',
    className: 'btn',
    onClick: async () => {
      const r = await api.saveSnapshot();
      toast(r?.ok ? `Snapshot saved (#${r.count})` : 'Save failed', r?.ok ? 'ok' : 'err');
    },
  });
  bubble.appendChild(saveBtn);
  scrollToBottom();
});
el.closeCvssBtn.addEventListener('click', () => el.cvssModal.classList.add('hidden'));
el.jobsBtn.addEventListener('click', openConsole);

// Command palette (Ctrl+K) — actions are rebuilt fresh each open
function paletteItems() {
  const items = [
    { id: 'view-dashboard', label: 'Go to Dashboard', hint: 'View', run: openDashboard },
    { id: 'view-console', label: 'Open Execution Console', hint: 'View', run: openConsole },
    { id: 'view-assets', label: 'Open Attack Surface', hint: 'View', run: openAssets },
    { id: 'view-topo', label: 'Open Network Topology', hint: 'View', run: openTopology },
    { id: 'view-attackpath', label: 'Open Attack Path graph', hint: 'View', run: openAttackPath },
    { id: 'view-threat', label: 'Open Threat Intelligence', hint: 'View', run: openThreatIntel },
    { id: 'view-checklist', label: 'Open Testing Checklist', hint: 'View', run: openChecklist },
    { id: 'view-workflow', label: 'Open Workflow builder', hint: 'View', run: openWorkflow },
    { id: 'view-payloads', label: 'Open Payload library', hint: 'View', run: openPayloads },
    { id: 'view-hardening', label: 'Open Hardening checklist', hint: 'View', run: openHardening },
    { id: 'act-cvss', label: 'CVSS calculator', hint: 'Action', run: openCvss },
    { id: 'view-evidence', label: 'Open Evidence gallery', hint: 'View', run: openEvidence },
    { id: 'act-compare', label: 'Compare assessment snapshot', hint: 'Action', run: () => el.compareBtn.click() },
    { id: 'act-report', label: 'Generate report', hint: 'Action', run: () => el.reportBtn.click() },
    { id: 'act-prompts', label: 'Edit mode prompts', hint: 'Action', run: openPrompts },
    { id: 'act-notes', label: 'Open engagement notes', hint: 'Action', run: openNotes },
    { id: 'act-export', label: 'Export chat to Markdown', hint: 'Action', run: exportChat },
    { id: 'act-settings', label: 'Open Kali SSH settings', hint: 'Action', run: openSettings },
    { id: 'act-health', label: 'Check Kali connection', hint: 'Action', run: () => el.kaliBadge.click() },
    { id: 'act-models', label: 'Manage models', hint: 'Action', run: openModels },
    { id: 'act-newchat', label: 'New chat', hint: 'Action', run: () => el.newChatBtn.click() },
  ];
  for (const mode of state.modes) {
    items.push({
      id: `mode-${mode.id}`,
      label: `Mode: ${mode.label}`,
      hint: 'Mode',
      run: () => { state.modeId = mode.id; savePref('modeId', mode.id); renderModes(); switchView('chat'); },
    });
  }
  return items;
}
window.Palette.init({ getItems: paletteItems });
// Light / dark theme toggle, remembered per machine
function applyTheme(theme) {
  const light = theme === 'light';
  document.body.classList.toggle('theme-light', light);
  el.themeBtn.textContent = light ? '☀ Light' : '🌙 Dark';
  try {
    localStorage.setItem('secassist-theme', light ? 'light' : 'dark');
  } catch (err) {
    // ignore storage failures
  }
}

el.themeBtn.addEventListener('click', () => {
  applyTheme(document.body.classList.contains('theme-light') ? 'dark' : 'light');
});

(() => {
  let saved = 'dark';
  try {
    saved = localStorage.getItem('secassist-theme') || 'dark';
  } catch (err) {
    // ignore
  }
  applyTheme(saved);
})();

el.paletteBtn.addEventListener('click', () => {
  const ev = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true });
  document.dispatchEvent(ev);
});
el.kaliBadge.addEventListener('click', async () => {
  const h = await refreshKaliBadge();
  toast(h?.connected ? `Connected: ${h.os || h.host}` : `Offline: ${h?.reason || 'not configured'}`, h?.connected ? 'ok' : 'err');
});

el.lootBtn.addEventListener('click', async () => {
  const loot = await api.listLoot();
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = `Loot — ${loot.length} captured (creds/hashes/tokens). Hashes get a Crack button.`;
  bubble.appendChild(head);
  if (!loot.length) {
    const pre = document.createElement('pre');
    pre.className = 'cmd-out';
    pre.textContent = 'No loot yet. Creds/hashes/tokens from command output are auto-collected.';
    bubble.appendChild(pre);
  }
  for (const item of loot) {
    const row = document.createElement('div');
    row.className = 'cmd-out';
    row.style.display = 'flex';
    row.style.justifyContent = 'space-between';
    row.style.gap = '8px';
    const label = document.createElement('span');
    label.textContent = `[${item.type}] ${item.value}${item.note ? `  (${item.note})` : ''}`;
    row.appendChild(label);
    if (item.type === 'hash') {
      row.appendChild(makeButton({
        label: 'Crack',
        className: 'btn run-btn',
        onClick: async (ev) => {
          if (!state.sshReady) {
            openSettings();
            return;
          }
          const value = item.value.includes(':') ? item.value.split(':').pop() : item.value;
          if (!window.confirm(`Run hashcat on Kali for this hash?\n${value}`)) {
            return;
          }
          ev.target.textContent = 'cracking…';
          const res = await api.crackHash(value);
          ev.target.textContent = 'Crack';
          const out = res.cracked?.length
            ? `CRACKED (${res.type}): ${res.cracked.map((c) => c.plain).join(', ')}`
            : `${res.type}: ${(res.output || 'not cracked').slice(0, 120)}`;
          renderToolNote(`🔓 ${out}`);
        },
      }));
    }
    bubble.appendChild(row);
  }
  scrollToBottom();
});

el.revshellBtn.addEventListener('click', async () => {
  const lhost = window.prompt('Reverse shell — your LHOST (Kali IP):', state.sshTarget.split('@')[1] || '');
  if (!lhost) {
    return;
  }
  const lport = window.prompt('LPORT:', '4444') || '4444';
  const result = await api.genRevShell(lhost.trim(), lport.trim(), 'all');
  const lines = ['# Reverse shell payloads (fire on the authorized target)'];
  for (const [name, payload] of Object.entries(result.payloads)) {
    lines.push(`\n## ${name}\n\`\`\`\n${payload}\n\`\`\``);
  }
  lines.push('\n# Listener — run ONE on your Kali (ideally in tmux)');
  result.listeners.forEach((l) => lines.push(`\`\`\`\n${l}\n\`\`\``));
  lines.push('\n# TTY upgrade after catching the shell');
  lines.push('```\n' + result.ttyUpgrade.join('\n') + '\n```');
  const bubble = addBubble('msg-assistant');
  bubble.innerHTML = renderMarkdown(lines.join('\n'));
  scrollToBottom();
});

el.rulesBtn.addEventListener('click', async () => {
  // Build detection rules from captured loot (hashes/tokens/creds as IOCs)
  const loot = await api.listLoot();
  const strings = loot.map((l) => l.value).filter(Boolean).slice(0, 20);
  if (!strings.length) {
    setStatus('No IOCs yet — capture loot or add indicators first');
    return;
  }
  const rules = await api.genRules(strings, 'secassist_engagement');
  const bubble = addBubble('msg-assistant');
  bubble.innerHTML = renderMarkdown(`# Detection rules from captured IOCs\n## YARA\n\`\`\`\n${rules.yara}\n\`\`\`\n## Sigma\n\`\`\`\n${rules.sigma}\n\`\`\``);
  scrollToBottom();
});

el.auditBtn.addEventListener('click', async () => {
  const entries = await api.listAudit();
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = `Audit log — ${entries.length} entries (newest first)`;
  const pre = document.createElement('pre');
  pre.className = 'cmd-out';
  pre.textContent = entries.length
    ? entries.map((e) => `${e.at?.slice(0, 19)}  [${e.event}]  ${e.target || ''}  ${e.command || ''}${e.event === 'blocked' ? `  (${e.reason})` : e.code !== undefined ? `  exit ${e.code}` : ''}`).join('\n')
    : 'No commands run yet.';
  bubble.append(head, pre);
  scrollToBottom();
});

el.embedBtn.addEventListener('click', async () => {
  const rag = await api.ragStatus();
  if (!rag.ready) {
    setStatus('Build the text index first (RAG knowledge)');
    return;
  }
  if (!window.confirm('Build semantic embeddings for the knowledge base? Downloads a small (~35 MB) embedding model, '
    + 'then processes every chunk on CPU — can take a while for large corpora.')) {
    return;
  }
  setStatus('Building embeddings…');
  const result = await api.ragBuildEmbeddings();
  setStatus(result.ok ? `Embeddings ready: ${result.vectors} vectors (search is now hybrid)` : `Failed: ${(result.error || '').slice(0, 80)}`);
});

el.storageBtn.addEventListener('click', async () => {
  const info = await api.dataInfo();
  const gb = (b) => (b / 1024 ** 3).toFixed(0);
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = `Model / data storage — pick a drive (current: ${info.dataDir})`;
  bubble.appendChild(head);

  for (const d of info.drives) {
    const row = document.createElement('div');
    row.className = 'drive-row';
    const isCurrent = info.dataDir.toLowerCase().startsWith(d.root.toLowerCase());
    const label = document.createElement('span');
    label.innerHTML = `<b>${d.root}</b> — ${gb(d.freeBytes)} GB free / ${gb(d.totalBytes)} GB`
      + (isCurrent ? ' <span style="color:var(--accent)">● current</span>' : '');
    const btn = makeButton({
      label: isCurrent ? 'In use' : 'Use this drive',
      className: 'btn btn-tool',
      onClick: async () => {
        if (isCurrent) {
          return;
        }
        const target = `${d.root}SecAssist`;
        await api.setDataDir(target);
        await refreshModels();
        updateModelBadge();
        refreshKaliBadge();
        if (state.view === 'dashboard') {
          openDashboard();
        }
        bubble.remove();
        setStatus(`Storage set to ${target} — models on this drive are now available.`);
      },
    });
    if (isCurrent) {
      btn.disabled = true;
    }
    row.append(label, btn);
    bubble.appendChild(row);
  }

  const custom = makeButton({
    label: 'Choose a custom folder…',
    className: 'btn btn-ghost',
    onClick: async () => {
      const result = await api.pickDataDir();
      if (!result?.canceled) {
        await refreshModels();
        refreshKaliBadge();
        if (state.view === 'dashboard') {
          openDashboard();
        }
        bubble.remove();
        setStatus(`Storage set to ${result.dataDir} — models on this drive are now available.`);
      }
    },
  });
  custom.style.marginTop = '8px';
  bubble.appendChild(custom);
  scrollToBottom();
});
el.closeSettingsBtn.addEventListener('click', () => el.settingsModal.classList.add('hidden'));

el.saveSettingsBtn.addEventListener('click', async () => {
  await api.saveSettings({
    ssh: {
      host: el.sshHost.value.trim(),
      port: Number(el.sshPort.value) || 22,
      user: el.sshUser.value.trim() || 'kali',
      identityFile: el.sshKey.value.trim(),
    },
    scope: el.scopeBox.value.split('\n').map((s) => s.trim()).filter(Boolean),
    autoRecon: el.autoReconChk.checked,
    autoRoute: el.autoRouteChk.checked,
    vtKey: el.vtKey.value.trim(),
    abuseKey: el.abuseKey.value.trim(),
    allowedPorts: el.allowedPorts.value.split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n > 0),
    allowedTools: el.allowedTools.value.split(',').map((s) => s.trim()).filter(Boolean),
    windowStart: el.windowStart.value || '',
    windowEnd: el.windowEnd.value || '',
    riskPolicy: { autoLow: true, autoMedium: el.autoMediumChk.checked },
    msf: {
      host: el.msfHost.value.trim(),
      port: Number(el.msfPort.value) || 55553,
      user: el.msfUser.value.trim() || 'msf',
      pass: el.msfPass.value,
      ssl: el.msfSsl.checked,
    },
  });
  await loadSshSettings();
  el.sshTestResult.textContent = 'Saved';
  refreshKaliBadge();
});

el.testSettingsBtn.addEventListener('click', async () => {
  await el.saveSettingsBtn.click();
  el.sshTestResult.textContent = 'Testing…';
  const result = await api.runOnKali('echo secassist-ok && uname -a');
  if (!result.ok) {
    el.sshTestResult.textContent = `Failed: ${(result.stderr || '').trim().slice(0, 80)}`;
    return;
  }
  el.sshTestResult.textContent = 'Connected — scanning installed tools…';
  const tools = await api.detectKaliTools();
  el.sshTestResult.textContent = tools.ok
    ? `OK — ${tools.installed.length} tools installed (${tools.missing.length} missing)`
    : `Connected, tool scan failed: ${(tools.error || '').slice(0, 50)}`;
});

el.testMsfBtn.addEventListener('click', async () => {
  await el.saveSettingsBtn.click();
  el.msfTestResult.textContent = 'Testing…';
  const result = await api.msfTest();
  el.msfTestResult.textContent = result.ok
    ? `OK: Metasploit ${result.version || ''}`
    : `Failed: ${(result.error || '').slice(0, 80)}`;
});

el.modelSelect.addEventListener('change', () => { useModel(el.modelSelect.value); updateModelBadge(); });
el.manageModelsBtn.addEventListener('click', openModels);

// ---------- Per-mode system-prompt editor ----------
async function openPrompts() {
  const prompts = await api.listPrompts();
  state.prompts = prompts;
  el.promptModeSelect.innerHTML = '';
  for (const p of prompts) {
    const option = document.createElement('option');
    option.value = p.id;
    option.textContent = `${p.label}${p.isCustom ? ' (custom)' : ''}`;
    el.promptModeSelect.appendChild(option);
  }
  const first = prompts.find((p) => p.id === state.modeId) || prompts[0];
  if (first) {
    el.promptModeSelect.value = first.id;
    showPrompt(first.id);
  }
  el.promptResult.textContent = '';
  el.promptsModal.classList.remove('hidden');
}

function showPrompt(modeId) {
  const p = (state.prompts || []).find((x) => x.id === modeId);
  if (!p) {
    return;
  }
  el.promptText.value = p.prompt;
  el.promptCustomTag.textContent = p.isCustom ? 'Prompt (customized)' : 'Prompt (default)';
}

// ---------- Engagement notes ----------
async function openNotes() {
  el.notesText.value = await api.getNotes();
  el.notesResult.textContent = '';
  el.notesModal.classList.remove('hidden');
}
// ---------- External MCP servers ----------
async function openMcp() {
  const status = await api.mcpStatus();
  el.mcpList.replaceChildren();
  const connected = new Set(status.connected);
  const toolsBy = {};
  for (const t of status.tools) {
    toolsBy[t.server] = (toolsBy[t.server] || 0) + 1;
  }
  if (!status.configured.length) {
    el.mcpList.appendChild(Object.assign(document.createElement('div'), { className: 'empty-state', textContent: 'No MCP servers yet. Add one below (e.g. Semgrep).' }));
  }
  for (const name of status.configured) {
    const row = document.createElement('div');
    row.className = 'drive-row';
    const label = document.createElement('span');
    const ok = connected.has(name);
    label.innerHTML = `<b>${name}</b> — ${ok ? `<span style="color:var(--ok)">connected · ${toolsBy[name] || 0} tools</span>` : '<span style="color:var(--danger)">not connected</span>'}`;
    const rm = makeButton({
      label: 'Remove',
      className: 'btn btn-danger',
      onClick: async () => { await api.mcpRemoveServer(name); openMcp(); },
    });
    row.append(label, rm);
    el.mcpList.appendChild(row);
  }
  el.mcpResult.textContent = '';
  el.mcpModal.classList.remove('hidden');
}
el.mcpBtn.addEventListener('click', openMcp);
el.closeMcpBtn.addEventListener('click', () => el.mcpModal.classList.add('hidden'));
el.mcpReconnectBtn.addEventListener('click', async () => {
  el.mcpResult.textContent = 'Connecting…';
  await api.mcpConnect();
  openMcp();
});
el.mcpSaveBtn.addEventListener('click', async () => {
  const name = el.mcpName.value.trim();
  const command = el.mcpCommand.value.trim();
  if (!name || !command) {
    el.mcpResult.textContent = 'Name + command required';
    return;
  }
  el.mcpResult.textContent = 'Connecting…';
  const args = el.mcpArgs.value.trim() ? el.mcpArgs.value.trim().split(/\s+/) : [];
  const r = await api.mcpSaveServer({ name, command, args });
  el.mcpResult.textContent = r?.ok ? `Connected — ${r.toolCount} tools` : `Failed: ${(r?.error || '').slice(0, 80)}`;
  el.mcpName.value = '';
  el.mcpCommand.value = '';
  el.mcpArgs.value = '';
  openMcp();
});

el.notesBtn.addEventListener('click', openNotes);
el.closeNotesBtn.addEventListener('click', () => el.notesModal.classList.add('hidden'));
el.saveNotesBtn.addEventListener('click', async () => {
  const r = await api.saveNotes(el.notesText.value);
  el.notesResult.textContent = r?.ok ? 'Saved ✓' : (r?.error || 'Save failed');
});

// Export the current chat transcript to a Markdown file
async function exportChat() {
  if (!state.history.length) {
    toast('Nothing to export yet', 'err');
    return;
  }
  const lines = [`# SecAssist chat — ${new Date().toISOString().slice(0, 16).replace('T', ' ')}`, ''];
  for (const m of state.history) {
    lines.push(`## ${m.role === 'user' ? 'You' : 'Assistant'}`, '', String(m.content || ''), '');
  }
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
  const r = await api.saveReport({ markdown: lines.join('\n'), defaultName: `secassist-chat-${stamp}.md` });
  if (!r?.canceled) {
    setStatus(`Chat exported: ${r.mdPath}`);
  }
}

el.promptsBtn.addEventListener('click', openPrompts);
el.closePromptsBtn.addEventListener('click', () => el.promptsModal.classList.add('hidden'));
el.promptModeSelect.addEventListener('change', () => showPrompt(el.promptModeSelect.value));

el.savePromptBtn.addEventListener('click', async () => {
  const modeId = el.promptModeSelect.value;
  const r = await api.savePrompt(modeId, el.promptText.value);
  el.promptResult.textContent = r?.ok ? 'Saved ✓' : (r?.error || 'Save failed');
  if (r?.ok) {
    state.prompts = await api.listPrompts();
    const idx = [...el.promptModeSelect.options].findIndex((o) => o.value === modeId);
    if (idx >= 0) {
      el.promptModeSelect.options[idx].textContent = `${state.prompts.find((p) => p.id === modeId)?.label} (custom)`;
    }
    el.promptCustomTag.textContent = 'Prompt (customized)';
  }
});

el.resetPromptBtn.addEventListener('click', async () => {
  const modeId = el.promptModeSelect.value;
  if (!window.confirm('Reset this mode prompt to the built-in default?')) {
    return;
  }
  await api.resetPrompt(modeId);
  state.prompts = await api.listPrompts();
  showPrompt(modeId);
  const idx = [...el.promptModeSelect.options].findIndex((o) => o.value === modeId);
  if (idx >= 0) {
    el.promptModeSelect.options[idx].textContent = state.prompts.find((p) => p.id === modeId)?.label || modeId;
  }
  el.promptResult.textContent = 'Reset to default ✓';
});

el.addModelBtn.addEventListener('click', async () => {
  el.addModelResult.textContent = 'Adding…';
  const r = await api.addModel({
    name: el.addModelName.value,
    repo: el.addModelRepo.value,
    file: el.addModelFile.value,
    sizeGb: el.addModelSize.value,
  });
  if (!r?.ok) {
    el.addModelResult.textContent = r?.error || 'Could not add';
    return;
  }
  el.addModelResult.textContent = `Added "${r.model.name}" — Download it above.`;
  el.addModelRepo.value = '';
  el.addModelFile.value = '';
  el.addModelName.value = '';
  el.addModelSize.value = '';
  await refreshModels();
});
el.closeModelsBtn.addEventListener('click', () => el.modelsModal.classList.add('hidden'));

function resetChat() {
  state.history = [];
  state.engagement = [];
  el.messages.querySelectorAll('.msg').forEach((node) => node.remove());
  el.emptyState.classList.remove('hidden');
  switchView('chat');
}

el.newChatBtn.addEventListener('click', resetChat);

el.messages.addEventListener('click', (event) => {
  const copyBtn = event.target.closest('.copy-btn');
  if (copyBtn) {
    const code = copyBtn.closest('.code-block')?.querySelector('code')?.textContent || '';
    navigator.clipboard.writeText(code).then(() => {
      copyBtn.textContent = 'Copied';
      setTimeout(() => {
        copyBtn.textContent = 'Copy';
      }, 1200);
    });
    return;
  }
  const runBtn = event.target.closest('.run-btn');
  if (runBtn) {
    const code = runBtn.closest('.code-block')?.querySelector('code')?.textContent || '';
    runOnKali(code.trim(), runBtn);
    return;
  }
  const saveBtn = event.target.closest('.save-btn');
  if (saveBtn) {
    const code = saveBtn.closest('.code-block')?.querySelector('code')?.textContent || '';
    saveCodeToFile(code, saveBtn);
  }
});

// Writes a code block back to the attached file (with a .bak backup)
async function saveCodeToFile(code, btn) {
  if (!state.lastFile?.path) {
    setStatus('Attach a file first (📎) so I know where to save');
    return;
  }
  if (!window.confirm(`Overwrite ${state.lastFile.path}?\nA backup (.bak) is created first.`)) {
    return;
  }
  btn.disabled = true;
  const result = await api.saveFile(state.lastFile.path, code);
  btn.disabled = false;
  if (result.ok) {
    btn.textContent = '✓ Saved';
    setStatus(`Saved to ${state.lastFile.path} (backup: ${result.backup})`);
  } else {
    setStatus(`Save failed: ${result.error}`);
  }
}

// Per-command approval: the user clicks Run, confirms the exact command, then output goes back to the model
async function runOnKali(command, runBtn) {
  if (!command || state.requestId) {
    return;
  }
  if (!state.sshReady) {
    setStatus('Set up Kali SSH in Settings first');
    openSettings();
    return;
  }
  const risk = await api.classifyCommand(command);
  if (!risk.autoRun && !window.confirm(`Run on ${state.sshTarget}:\n\n${command}`)) {
    return;
  }
  runBtn.disabled = true;
  runBtn.textContent = 'running…';
  const { out, result } = await execKaliCommand(command);
  runBtn.disabled = false;
  runBtn.textContent = '▶ Run on Kali';

  // Feed the output back so the model can decide the next step
  const verdict = result.verdict ? `Verdict: ${result.verdict.toUpperCase()} (${result.verdictReason}).\n` : '';
  const feedback = `I ran this on the authorized Kali host (${result.target || state.sshTarget}):\n`
    + `\`\`\`\n${command}\n\`\`\`\nExit code: ${result.code}\n${verdict}Output:\n\`\`\`\n${out.slice(0, 8000)}\n\`\`\`\n`
    + 'If it FAILED, give the best fallback; otherwise the next step.';
  await runTurn(feedback);
}

// Runs a command on Kali, renders + logs it, returns output (no model turn)
async function execKaliCommand(command) {
  setStatus(`Running: ${command}`);
  const result = await api.runOnKali(command);
  const out = [result.stdout, result.stderr].filter(Boolean).join('\n').trim() || '(no output)';
  renderCommandResult({ command, result, out });
  logEngage({ type: 'command', command, target: result.target || state.sshTarget, code: result.code, output: out });
  if (result.privesc) {
    renderToolNote(`⬆ ${result.privesc.split('\n')[0]} — ${result.privesc.split('\n').length - 1} finding(s)`);
  }
  setStatus('');
  return { out, result };
}

function renderCommandResult({ command, result, out }) {
  const bubble = addBubble('msg-cmd');
  const head = document.createElement('div');
  head.className = 'cmd-head';
  head.textContent = `$ ${command}  —  ${result.ok ? 'exit 0' : `exit ${result.code}`} on ${result.target || state.sshTarget}`;
  const pre = document.createElement('pre');
  pre.className = 'cmd-out';
  pre.textContent = out.slice(0, 6000);
  bubble.append(head, pre);
  scrollToBottom();
}

// ---------- Boot ----------

// Non-blocking: scan Kali tools on open and refresh the sysinfo line
async function autoDetectKaliTools(info) {
  setStatus('Connecting to Kali, scanning tools…');
  try {
    const tools = await api.detectKaliTools();
    if (tools.ok) {
      el.sysInfo.textContent = `${info.platform}/${info.arch} · ${info.ramGb} GB RAM · ${info.cpuCount} threads\n`
        + `Kali ${state.sshTarget}: ${tools.installed.length} tools installed`;
      setStatus(`Kali connected — ${tools.installed.length} tools ready`);
    } else {
      setStatus('Kali not reachable — check SSH settings');
    }
  } catch (err) {
    setStatus('');
  }
}

async function init() {
  // Immediate feedback that the window (re)loaded — shows on every launch/Ctrl+R
  toast(`SecAssist loaded ✓ · ${new Date().toLocaleTimeString()}`, 'ok');
  const info = await api.systemInfo();
  state.modes = info.modes;
  state.modeId = loadPref('modeId') || 'chat';
  state.modelId = loadPref('modelId');
  el.sysInfo.textContent = `${info.platform}/${info.arch} · ${info.ramGb} GB RAM · ${info.cpuCount} threads`;
  renderModes();
  await loadSshSettings();
  try {
    const dataInfo = await api.dataInfo();
    const rag = await api.ragStatus();
    const tools = await api.kaliToolsStatus();
    el.sysInfo.textContent = `${info.platform}/${info.arch} · ${info.ramGb} GB RAM · ${info.cpuCount} threads\n`
      + `data: ${dataInfo.dataDir}\n`
      + `RAG: ${rag.ready ? `${rag.chunks} chunks` : 'empty (add HackTricks/exploit-db)'}\n`
      + `Kali tools: ${tools?.installed?.length ? `${tools.installed.length} installed` : 'not scanned (Test SSH)'}`;
    // Auto-connect: if Kali SSH is set up, detect tools in the background on open
    if (state.sshReady) {
      autoDetectKaliTools(info);
    }
  } catch (err) {
    // Keep the basic sysinfo already set
  }
  await refreshModels();
  await refreshKaliBadge();
  openDashboard();
  if (!state.models.some((model) => model.installed)) {
    openModels();
  }
}

init();
