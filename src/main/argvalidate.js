// Lightweight argument validation + shell-injection guard — classify, don't hard-block.

// First token of a command, minus a leading sudo and any path prefix
function toolFromCommand(command) {
  const tokens = (command || '').trim().split(/\s+/);
  let first = tokens?.[0] || '';
  if (first === 'sudo') {
    first = tokens?.[1] || '';
  }
  return first.split('/').pop();
}

// Metacharacters that could sneak a SECOND command after the first
function hasChaining(command) {
  const text = command || '';
  // ; && || backtick $( — classic chaining / substitution
  if (/;|&&|\|\||`|\$\(/.test(text)) {
    return true;
  }
  // trailing pipe into a shell: | sh, | bash, | sudo
  if (/\|\s*(sh|bash|zsh|sudo)\b/i.test(text)) {
    return true;
  }
  return false;
}

// Command piped into a shell interpreter (remote-script execution smell)
function pipesToShell(command) {
  return /\|\s*(sh|bash|zsh)\b/i.test(command || '');
}

// { ok, risky, reason }
function validate({ command, allowlist } = {}) {
  const text = (command || '').trim();
  if (!text) {
    return { ok: false, reason: 'empty command' };
  }

  // Chaining / injection guard — flag but do not hard-fail (user may intend it)
  if (hasChaining(text)) {
    return { ok: true, risky: true, reason: 'contains shell chaining/substitution — review carefully' };
  }

  // Allowlist mode — first token must be known
  const tool = toolFromCommand(text);
  if (Array.isArray(allowlist) && allowlist.length) {
    if (!allowlist.includes(tool)) {
      return { ok: false, reason: `tool not in allowlist: ${tool}` };
    }
  }

  // Per-tool sanity checks — best-effort, each may raise risk
  if (tool === 'sqlmap') {
    if (/--os-shell|--os-pwn/.test(text)) {
      return { ok: true, risky: true, reason: 'sqlmap OS-shell is exploitation — high risk' };
    }
  }

  if (tool === 'curl' || tool === 'wget') {
    if (pipesToShell(text)) {
      return { ok: true, risky: true, reason: 'remote script execution' };
    }
  }

  return { ok: true, risky: false, reason: 'ok' };
}

module.exports = { validate };
