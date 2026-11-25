// Offline MITRE ATT&CK technique reference (static data).
// Used to map security findings to well-known ATT&CK techniques.

// Canonical ATT&CK Enterprise tactic order.
const TACTIC_ORDER = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
  'Impact',
];

// Build the attack.mitre.org URL (a sub-technique dot becomes a slash).
function techniqueUrl(id) {
  return `https://attack.mitre.org/techniques/${String(id).replace('.', '/')}/`;
}

// Real ATT&CK technique IDs, names and primary tactic (no invented entries).
const RAW_TECHNIQUES = [
  { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance' },
  { id: 'T1589', name: 'Gather Victim Identity Information', tactic: 'Reconnaissance' },
  { id: 'T1598', name: 'Phishing for Information', tactic: 'Reconnaissance' },

  { id: 'T1588', name: 'Obtain Capabilities', tactic: 'Resource Development' },
  { id: 'T1608', name: 'Stage Capabilities', tactic: 'Resource Development' },

  { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' },
  { id: 'T1133', name: 'External Remote Services', tactic: 'Initial Access' },
  { id: 'T1566', name: 'Phishing', tactic: 'Initial Access' },

  { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' },
  { id: 'T1059.001', name: 'PowerShell', tactic: 'Execution' },
  { id: 'T1203', name: 'Exploitation for Client Execution', tactic: 'Execution' },
  { id: 'T1204', name: 'User Execution', tactic: 'Execution' },

  { id: 'T1098', name: 'Account Manipulation', tactic: 'Persistence' },
  { id: 'T1136', name: 'Create Account', tactic: 'Persistence' },
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', tactic: 'Persistence' },

  { id: 'T1068', name: 'Exploitation for Privilege Escalation', tactic: 'Privilege Escalation' },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation' },
  { id: 'T1134', name: 'Access Token Manipulation', tactic: 'Privilege Escalation' },

  { id: 'T1078', name: 'Valid Accounts', tactic: 'Defense Evasion' },
  { id: 'T1070', name: 'Indicator Removal', tactic: 'Defense Evasion' },
  { id: 'T1562', name: 'Impair Defenses', tactic: 'Defense Evasion' },
  { id: 'T1027', name: 'Obfuscated Files or Information', tactic: 'Defense Evasion' },
  { id: 'T1055', name: 'Process Injection', tactic: 'Defense Evasion' },

  { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
  { id: 'T1003', name: 'OS Credential Dumping', tactic: 'Credential Access' },
  { id: 'T1555', name: 'Credentials from Password Stores', tactic: 'Credential Access' },
  { id: 'T1056', name: 'Input Capture', tactic: 'Credential Access' },

  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' },
  { id: 'T1083', name: 'File and Directory Discovery', tactic: 'Discovery' },
  { id: 'T1082', name: 'System Information Discovery', tactic: 'Discovery' },
  { id: 'T1087', name: 'Account Discovery', tactic: 'Discovery' },

  { id: 'T1021', name: 'Remote Services', tactic: 'Lateral Movement' },
  { id: 'T1210', name: 'Exploitation of Remote Services', tactic: 'Lateral Movement' },
  { id: 'T1570', name: 'Lateral Tool Transfer', tactic: 'Lateral Movement' },

  { id: 'T1005', name: 'Data from Local System', tactic: 'Collection' },
  { id: 'T1114', name: 'Email Collection', tactic: 'Collection' },

  { id: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control' },
  { id: 'T1105', name: 'Ingress Tool Transfer', tactic: 'Command and Control' },
  { id: 'T1573', name: 'Encrypted Channel', tactic: 'Command and Control' },

  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration' },
  { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration' },

  { id: 'T1486', name: 'Data Encrypted for Impact', tactic: 'Impact' },
  { id: 'T1485', name: 'Data Destruction', tactic: 'Impact' },
  { id: 'T1490', name: 'Inhibit System Recovery', tactic: 'Impact' },
];

// Final entries carry a derived url alongside id/name/tactic.
const TECHNIQUES = RAW_TECHNIQUES.map((t) => ({
  id: t?.id,
  name: t?.name,
  tactic: t?.tactic,
  url: techniqueUrl(t?.id),
}));

// Distinct tactic names present, in ATT&CK order.
function tactics() {
  return TACTIC_ORDER.filter((tactic) => TECHNIQUES.some((t) => t?.tactic === tactic));
}

// Entry whose id matches (case-insensitive), or null.
function get(id) {
  if (typeof id !== 'string') return null;
  const needle = id.trim().toLowerCase();
  return TECHNIQUES.find((t) => t?.id?.toLowerCase() === needle) || null;
}

// Entries whose id, name or tactic contains the query (case-insensitive).
function search(query) {
  if (typeof query !== 'string') return [];
  const needle = query.trim().toLowerCase();
  if (!needle) return TECHNIQUES.slice();
  return TECHNIQUES.filter((t) => {
    const haystack = `${t?.id} ${t?.name} ${t?.tactic}`.toLowerCase();
    return haystack.includes(needle);
  });
}

module.exports = { TECHNIQUES, tactics, get, search };
