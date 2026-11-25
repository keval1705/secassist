const fs = require('fs');
const path = require('path');
const { dataDir } = require('./config');

// The pentest tools we care about; detection reports which are present on the Kali box
const TOOL_LIST = [
  'nmap', 'masscan', 'rustscan', 'whatweb', 'wafw00f', 'nikto', 'nuclei',
  'gobuster', 'ffuf', 'feroxbuster', 'dirb', 'dirsearch', 'wfuzz',
  'wpscan', 'joomscan', 'sqlmap', 'commix', 'nosqlmap',
  'hydra', 'medusa', 'ncrack', 'john', 'hashcat', 'crackmapexec', 'netexec',
  'enum4linux-ng', 'enum4linux', 'smbclient', 'smbmap', 'rpcclient', 'ldapsearch',
  'impacket-secretsdump', 'searchsploit', 'msfconsole', 'msfvenom',
  'bettercap', 'responder', 'tshark', 'tcpdump',
  'mongosh', 'mongo', 'redis-cli', 'psql', 'mysql', 'cqlsh',
  'aircrack-ng', 'wifite', 'reaver', 'curl', 'nc', 'ncat',
  // Modern / advanced offensive tooling
  'subfinder', 'dnsx', 'naabu', 'httpx', 'katana', 'hakrawler', 'gospider',
  'gau', 'waybackurls', 'arjun', 'dalfox', 'jwt_tool', 'graphw00f', 'kiterunner',
  'kerbrute', 'certipy', 'evil-winrm', 'pypykatz', 'lsassy', 'bloodhound-python',
  'chisel', 'ligolo-ng', 'socat', 'sliver', 'trufflehog', 'gitleaks',
  'scoutsuite', 'prowler', 'pacu', 'trivy', 'kube-hunter',
  'apktool', 'jadx', 'frida', 'objection', 'spiderfoot', 'recon-ng', 'mitmproxy', 'tplmap',
  // Cameras / IoT / firmware
  'cameradar', 'ffmpeg', 'ffprobe', 'snmpwalk', 'onesixtyone', 'binwalk', 'hydra',
  // Reverse engineering / binary / pwn
  'file', 'strings', 'checksec', 'nm', 'readelf', 'objdump', 'ltrace', 'strace',
  'ghidra', 'r2', 'radare2', 'rizin', 'gdb', 'gef', 'upx', 'die', 'yara', 'capa',
  'ropper', 'one_gadget', 'patchelf', 'qemu-user', 'xxd', 'ropgadget',
];

function storePath() {
  return path.join(dataDir(), 'kalitools.json');
}

// Shell command that prints each installed tool on its own line
function detectCommand() {
  return `for t in ${TOOL_LIST.join(' ')}; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done`;
}

function parseAndSave(stdout) {
  const installed = (stdout || '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => TOOL_LIST.includes(line));
  const missing = TOOL_LIST.filter((tool) => !installed.includes(tool));
  const result = { installed, missing, at: new Date().toISOString() };
  try {
    fs.writeFileSync(storePath(), JSON.stringify(result, null, 2));
  } catch (err) {
    // Cache write is best-effort
  }
  return result;
}

function load() {
  try {
    return JSON.parse(fs.readFileSync(storePath(), 'utf8'));
  } catch (err) {
    return null;
  }
}

// Injected into prompts so the model works with what Kali actually has
function note() {
  const data = load();
  if (!data?.installed?.length) {
    return '';
  }
  return 'KALI TOOLS on the connected box — '
    + `installed: ${data.installed.join(', ')}. `
    + (data.missing.length ? `NOT installed: ${data.missing.join(', ')}. ` : '')
    + 'Prefer tools that are installed. If a needed tool is missing, install it first with `sudo apt-get install -y <pkg>` (needs approval), then use it.';
}

module.exports = { TOOL_LIST, detectCommand, parseAndSave, load, note };
