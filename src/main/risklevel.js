// 3-tier risk classifier (LOW / MEDIUM / HIGH) layered on the 2-tier commandrisk.
// Reuses commandrisk's danger verdict and SAFE_TOOLS list instead of duplicating them.

const { classify, SAFE_TOOLS } = require('./commandrisk');

// Pure lookups that stay LOW even though some are also scanning tools
const LOOKUP_TOOLS = ['dig', 'host', 'nslookup', 'whois', 'dnsrecon', 'dnsenum'];

// Read-only / local-info / version / dns signals → LOW
const LOW_SIGNALS = [
  /--version\b/,
  /(^|\s)-V(\s|$)/,
  /(^|\s)(id|whoami|uname)(\s|$)/,
  /(^|\s)(dig|host|nslookup|whois|dnsrecon|dnsenum)(\s|$)/,
];

// Explicit offensive / destructive / system-change signals → HIGH
const HIGH_SIGNALS = [
  /metasploit|msfconsole|msfvenom|meterpreter|\bexploit\b/,
  /sqlmap.*(--dump|--os-shell|--os-pwn|--sql-shell)/,
  /\bhydra\b|\bmedusa\b|\bncrack\b|\bpatator\b/,
  /(^|\s)nc\s+.*-l|chisel|ligolo|sliver|\bbeacon\b|\bimplant\b/,
  /\brm\b|\bdd\b|mkfs|shred|\bshutdown\b|\breboot\b/,
  /apt(-get)?\s+install|pip\s+install|\bsudo\b/,
];

function level(command) {
  const c = (command || '').trim();
  if (!c) {
    return { level: 'LOW', reason: 'empty command' };
  }

  // First tool (strip sudo + any path) for tool-aware checks
  const firstTool = c.replace(/^sudo\s+/, '').split(/\s+/)[0]?.split('/').pop();

  // HIGH: reuse the 2-tier classifier's danger verdict, plus explicit offensive signals
  const base = classify(c);
  const classifierHigh = base?.auto === false && base?.reason === 'offensive/destructive — needs approval';
  const explicitHigh = HIGH_SIGNALS.some((re) => re.test(c));
  if (classifierHigh || explicitHigh) {
    return {
      level: 'HIGH',
      reason: explicitHigh ? 'exploitation / brute-force / destructive / system-change' : base?.reason,
    };
  }

  // LOW: version checks, local info, or a plain dns/whois lookup
  const lowSignal = LOW_SIGNALS.some((re) => re.test(c));
  const lookupTool = LOOKUP_TOOLS.includes(firstTool) && SAFE_TOOLS.includes(firstTool);
  if (lowSignal || lookupTool) {
    return { level: 'LOW', reason: 'read-only / local info / dns / version lookup' };
  }

  // MEDIUM: active but non-destructive scanning with a known safe tool
  if (SAFE_TOOLS.includes(firstTool)) {
    return { level: 'MEDIUM', reason: `active scan (${firstTool})` };
  }

  // Unknown, non-destructive command → default to approval-required MEDIUM
  return { level: 'MEDIUM', reason: 'unclassified active command' };
}

// policy defaults: LOW auto-allowed, MEDIUM + HIGH require approval; HIGH always requires approval
function requiresApproval({ level, policy }) {
  if (level === 'HIGH') {
    return true;
  }
  const autoLow = policy?.autoLow !== false;
  const autoMedium = policy?.autoMedium === true;
  if (level === 'LOW') {
    return !autoLow;
  }
  if (level === 'MEDIUM') {
    return !autoMedium;
  }
  return true;
}

module.exports = { level, requiresApproval };
