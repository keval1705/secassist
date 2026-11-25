// Privilege-escalation scan output parser (linpeas / LES / manual enum)

// Severity ordering for sorting findings
const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

// Known SUID binaries that are commonly exploitable for privesc
const EXPLOITABLE_SUID = [
  "nmap",
  "vim",
  "find",
  "bash",
  "more",
  "less",
  "nano",
  "cp",
  "python",
  "perl",
  "awk",
  "env",
  "tar",
];

// Trim evidence to a short one-line snippet
function shortDetail(text) {
  const oneLine = String(text || "").replace(/\s+/g, " ").trim();
  if (oneLine.length <= 120) return oneLine;
  return oneLine.slice(0, 117) + "...";
}

// Split raw output into clean, non-empty lines
function toLines(output) {
  return String(output || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

// Detect sudo NOPASSWD entries
function matchSudoNopasswd(line) {
  if (!/NOPASSWD/.test(line)) return null;
  return {
    severity: "critical",
    category: "sudo",
    detail: shortDetail("sudo NOPASSWD entry: " + line),
  };
}

// Detect writable /etc/passwd or /etc/shadow
function matchWritablePasswdShadow(line) {
  const hitsSensitiveFile = /\/etc\/passwd|\/etc\/shadow/.test(line);
  const isWritable = /writable/i.test(line);
  if (!hitsSensitiveFile || !isWritable) return null;
  return {
    severity: "critical",
    category: "file-perms",
    detail: shortDetail("Writable sensitive file: " + line),
  };
}

// Detect exploitable SUID binaries (requires SUID context on the line)
function matchExploitableSuid(line) {
  if (!/suid/i.test(line)) return null;
  const lower = line.toLowerCase();
  const tool = EXPLOITABLE_SUID.find((name) => {
    const asPath = new RegExp("/usr/bin/" + name + "\\b");
    const asWord = new RegExp("\\b" + name + "\\b");
    // match a /usr/bin/<tool> path or a bare tool name near SUID context
    return asPath.test(lower) || asWord.test(lower);
  });
  if (!tool) return null;
  return {
    severity: "high",
    category: "suid",
    detail: shortDetail("Exploitable SUID binary (" + tool + "): " + line),
  };
}

// Detect Linux capabilities that grant setuid
function matchCapabilities(line) {
  if (!/cap_setuid/i.test(line)) return null;
  return {
    severity: "high",
    category: "capabilities",
    detail: shortDetail("Dangerous capability cap_setuid: " + line),
  };
}

// Detect writable cron paths
function matchWritableCron(line) {
  if (!/\/etc\/cron/.test(line)) return null;
  if (!/writable/i.test(line)) return null;
  return {
    severity: "high",
    category: "cron",
    detail: shortDetail("Writable cron path: " + line),
  };
}

// Detect old kernel versions flagged with an exploit / CVE
function matchKernel(line) {
  const isKernelLine = /Linux/.test(line) && /\b2\.6|\b3\.|\b4\.4/.test(line);
  const hasExploitHint = /exploit/i.test(line) || /CVE/.test(line);
  if (!isKernelLine || !hasExploitHint) return null;
  return {
    severity: "medium",
    category: "kernel",
    detail: shortDetail("Potentially exploitable kernel: " + line),
  };
}

// All per-line matchers, run in order
const MATCHERS = [
  matchSudoNopasswd,
  matchWritablePasswdShadow,
  matchExploitableSuid,
  matchCapabilities,
  matchWritableCron,
  matchKernel,
];

// Parse Linux privesc scan output into ranked findings
function parseLinux(output) {
  const findings = [];
  const lines = toLines(output);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (let m = 0; m < MATCHERS.length; m++) {
      const finding = MATCHERS[m](line);
      if (finding) findings.push(finding);
    }
  }
  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  return findings;
}

// Build a readable multi-line summary of findings
function summarize(findings) {
  const header = "PRIVESC FINDINGS (ranked):";
  if (!findings || findings.length === 0) {
    return header + "\n  none found";
  }
  const lines = findings.map((f) => {
    return "  [" + f.severity + "] " + f.category + " — " + f.detail;
  });
  return header + "\n" + lines.join("\n");
}

module.exports = {
  parseLinux,
  summarize,
};
