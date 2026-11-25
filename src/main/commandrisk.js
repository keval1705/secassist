// Classifies a command as safe to auto-run (read-only recon) vs needs-approval
// (anything that exploits, writes, brute-forces, changes the system, or is destructive).
// Used by the optional "auto-run recon" mode. Default: when unsure, require approval.

// Read-only recon tools that are safe to auto-run (no target state change)
const SAFE_TOOLS = [
  'nmap', 'masscan', 'rustscan', 'whatweb', 'wafw00f', 'nikto', 'whois', 'dig', 'host',
  'nslookup', 'dnsrecon', 'dnsenum', 'subfinder', 'dnsx', 'httpx', 'wappalyzer',
  'gobuster', 'ffuf', 'feroxbuster', 'dirb', 'dirsearch', 'wfuzz', 'nuclei',
  'enum4linux-ng', 'enum4linux', 'smbmap', 'snmpwalk', 'onesixtyone', 'curl', 'wget',
  'ping', 'traceroute', 'arp-scan', 'netdiscover', 'searchsploit', 'theharvester',
];

// Anything matching these ALWAYS needs approval, even in auto mode
const DANGER = [
  /\brm\b|\bdd\b|mkfs|shred|\bshutdown\b|\breboot\b|:\(\)\s*\{/,          // destructive
  />>?|\btee\b|\bchmod\b|\bchown\b|\bmv\b|\bcp\b/,                          // writes / file changes
  /\bsudo\b|\bsu\b/,                                                        // privilege
  /apt(-get)?\s+install|pip\s+install|pipx\s+install|go\s+install|npm\s+install|git\s+clone|curl.*\|\s*(sudo\s*)?(bash|sh)/, // system change / remote-exec
  /sqlmap.*(--dump|--os-shell|--os-pwn|--file-write|--sql-shell|--passwords|--batch.*--dump)/, // sqli exploitation
  /\bhydra\b|\bmedusa\b|\bncrack\b|\bpatator\b|crackmapexec.*(-p |--pass)|netexec.*(-p |--pass)/, // online brute
  /msfconsole|msfvenom|meterpreter|metasploit|\bexploit\b|ysoserial|commix|\bxsser\b/,           // exploitation frameworks
  /(bash|sh|python\d?|perl|php|nc|ncat|socat)\s+.*(-i|-e|\/dev\/tcp|reverse|lhost|lport)/,        // reverse shells
  /\bnc\b.*-l|\bncat\b.*-l|pwncat|chisel|ligolo|sliver|\bbeacon\b|\bimplant\b/,                    // listeners / C2
  /hashcat|john\b|aircrack|wifite|reaver|bettercap|responder|mimikatz|secretsdump|kerberoast/,     // cracking / cred attacks
];

// { auto: boolean, reason }
function classify(command) {
  const c = (command || '').trim();
  if (!c) {
    return { auto: false, reason: 'empty' };
  }
  for (const d of DANGER) {
    if (d.test(c)) {
      return { auto: false, reason: 'offensive/destructive — needs approval' };
    }
  }
  // First token (the tool) must be a known read-only recon tool
  const tool = c.replace(/^sudo\s+/, '').split(/\s+/)[0].split('/').pop();
  if (SAFE_TOOLS.includes(tool)) {
    return { auto: true, reason: `read-only recon (${tool})` };
  }
  return { auto: false, reason: 'unknown command — needs approval' };
}

module.exports = { classify, SAFE_TOOLS };
