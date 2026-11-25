// Policy guard: layer port / tool / time-window limits on top of host scope.

const { checkScope } = require('./scope');

// Ports explicitly referenced by a command (nmap -p forms, --port, :PORT in URLs)
function extractPorts(command) {
  const ports = new Set();
  const text = command || '';

  // nmap style: -p80,443  -p 1-1000  --port 22  (port spec is one space-free token)
  for (const m of text.matchAll(/(?:-p\s*|--port[=\s]*)([0-9][0-9,\-]*)/gi)) {
    const group = (m[1] || '').trim();
    for (const part of group.split(',')) {
      const piece = part.trim();
      if (!piece) {
        continue;
      }
      if (piece.includes('-')) {
        // range like 1-1000 — record both bounds
        for (const bound of piece.split('-')) {
          const n = Number(bound.trim());
          if (Number.isInteger(n) && n > 0) {
            ports.add(n);
          }
        }
        continue;
      }
      const n = Number(piece);
      if (Number.isInteger(n) && n > 0) {
        ports.add(n);
      }
    }
  }

  // URL host:port — http://host:8080 or bare host:3306
  for (const m of text.matchAll(/(?:https?:\/\/)?[a-z0-9.\-]+:(\d{1,5})(?:\b|\/)/gi)) {
    const n = Number(m[1]);
    if (Number.isInteger(n) && n > 0) {
      ports.add(n);
    }
  }

  return [...ports];
}

// First token of a command, minus a leading sudo and any path prefix
function toolFromCommand(command) {
  const tokens = (command || '').trim().split(/\s+/);
  let first = tokens?.[0] || '';
  if (first === 'sudo') {
    first = tokens?.[1] || '';
  }
  return first.split('/').pop();
}

// { allowed, reason } — host scope wins, then ports, tool, time window
function checkPolicy({ command, scope, allowedPorts, allowedTools, windowStart, windowEnd, now } = {}) {
  const hostResult = checkScope(command, scope);
  if (!hostResult?.allowed) {
    return hostResult;
  }

  // Port check — only block ports the command explicitly names
  if (Array.isArray(allowedPorts) && allowedPorts.length) {
    const referenced = extractPorts(command);
    const outOfScope = referenced.filter((port) => !allowedPorts.includes(port));
    if (outOfScope.length) {
      return { allowed: false, reason: `port(s) out of scope: ${outOfScope.join(', ')}` };
    }
  }

  // Tool check — first token must be allowlisted
  if (Array.isArray(allowedTools) && allowedTools.length) {
    const tool = toolFromCommand(command);
    if (!allowedTools.includes(tool)) {
      return { allowed: false, reason: `tool not allowed: ${tool}` };
    }
  }

  // Time window — block anything outside [start, end]
  if (windowStart != null && windowEnd != null) {
    const nowMs = now != null ? new Date(now).getTime() : Date.now();
    const startMs = new Date(windowStart).getTime();
    const endMs = new Date(windowEnd).getTime();
    if (nowMs < startMs || nowMs > endMs) {
      return { allowed: false, reason: 'outside the authorized test window' };
    }
  }

  return { allowed: true, reason: 'policy ok' };
}

module.exports = { checkPolicy };
