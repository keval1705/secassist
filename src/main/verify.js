// Judges whether a command actually succeeded, so the agent can retry/fallback reliably.

const FAILURE_MARKERS = [
  /command not found/i,
  /not found/i,
  /no such file or directory/i,
  /permission denied/i,
  /connection refused/i,
  /could not resolve|name or service not known/i,
  /network is unreachable|no route to host/i,
  /0 results found|no results/i,
  /host seems down|0 hosts up|no hosts up/i,
  /authentication fail|login failed|access denied/i,
  /timed out|timeout/i,
  /segmentation fault/i,
];

// { verdict: 'success'|'failed'|'unknown', reason }
function evaluate({ output, code, expect }) {
  const text = output || '';

  // Explicit success signal from the model wins
  if (expect && String(expect).trim()) {
    let matched = false;
    try {
      matched = new RegExp(expect, 'i').test(text);
    } catch (err) {
      matched = text.toLowerCase().includes(String(expect).toLowerCase());
    }
    if (matched) {
      return { verdict: 'success', reason: `expected signal "${expect}" found` };
    }
    return { verdict: 'failed', reason: `expected signal "${expect}" NOT found` };
  }

  // Non-zero exit → failed
  if (code !== null && code !== undefined && code !== 0) {
    return { verdict: 'failed', reason: `exit code ${code}` };
  }

  // Generic failure markers in the output
  for (const marker of FAILURE_MARKERS) {
    if (marker.test(text)) {
      return { verdict: 'failed', reason: `output matched failure pattern: ${marker.source}` };
    }
  }

  if (!text.trim()) {
    return { verdict: 'unknown', reason: 'no output to judge' };
  }
  return { verdict: 'success', reason: 'exit 0 and no failure markers' };
}

module.exports = { evaluate, FAILURE_MARKERS };
