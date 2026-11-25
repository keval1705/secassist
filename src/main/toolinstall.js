// Install method per tool — because not everything is "apt install".
// Used so the agent auto-installs a missing tool the RIGHT way, then retries.

const INSTALL = {
  // pipx (python apps)
  netexec: 'pipx install netexec || sudo apt-get install -y netexec',
  certipy: 'pipx install certipy-ad',
  'certipy-ad': 'pipx install certipy-ad',
  crackmapexec: 'pipx install crackmapexec || sudo apt-get install -y crackmapexec',
  'enum4linux-ng': 'pipx install enum4linux-ng || sudo apt-get install -y enum4linux-ng',

  // go install
  kerbrute: 'go install github.com/ropnop/kerbrute@latest && sudo cp ~/go/bin/kerbrute /usr/local/bin/',

  // ProjectDiscovery (apt first, else go)
  subfinder: 'sudo apt-get install -y subfinder || go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
  httpx: 'sudo apt-get install -y httpx-toolkit || go install github.com/projectdiscovery/httpx/cmd/httpx@latest',
  nuclei: 'sudo apt-get install -y nuclei || go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
  naabu: 'go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest',
  katana: 'go install github.com/projectdiscovery/katana/cmd/katana@latest',
  dnsx: 'go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest',
  gau: 'go install github.com/lc/gau/v2/cmd/gau@latest',
  waybackurls: 'go install github.com/tomnomnom/waybackurls@latest',
  dalfox: 'go install github.com/hahwul/dalfox/v2@latest',
  ffuf: 'sudo apt-get install -y ffuf || go install github.com/ffuf/ffuf/v2@latest',

  // github releases (scripts)
  linpeas: 'curl -fsSL https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh -o /tmp/linpeas.sh && chmod +x /tmp/linpeas.sh',
  winpeas: 'curl -fsSL https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe -o /tmp/winPEAS.exe',
  dnscat2: 'git clone https://github.com/iagox86/dnscat2 /opt/dnscat2',
  jwt_tool: 'pipx install jwt-tool || git clone https://github.com/ticarpi/jwt_tool /opt/jwt_tool',

  // pip
  shodan: 'pipx install shodan',
  arjun: 'pipx install arjun || sudo apt-get install -y arjun',
  trufflehog: 'sudo apt-get install -y trufflehog || curl -fsSL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sudo sh -s -- -b /usr/local/bin',
};

// Returns the install command for a tool: a specific one, else apt-get by default
function installCommand(tool) {
  const name = (tool || '').trim().toLowerCase();
  return INSTALL[name] || `sudo apt-get install -y ${name}`;
}

// Common install failures → the fix command to run before retrying
const RECOVERY = [
  ['could not get lock|dpkg.*lock|lock.*held', 'sudo killall apt apt-get 2>/dev/null; sudo rm -f /var/lib/apt/lists/lock /var/cache/apt/archives/lock /var/lib/dpkg/lock*; sudo dpkg --configure -a'],
  ['unable to locate package|has no installation candidate', 'sudo apt-get update'],
  ['pipx: command not found|no module named pipx', 'sudo apt-get install -y pipx && pipx ensurepath && export PATH=$PATH:~/.local/bin'],
  ['go: command not found', 'sudo apt-get install -y golang-go && export PATH=$PATH:~/go/bin'],
  ['unmet dependencies|broken packages|held broken', 'sudo apt-get -f install -y && sudo dpkg --configure -a'],
  ['externally-managed-environment', 'use pipx instead of pip, or add --break-system-packages'],
  ['no space left on device', 'sudo apt-get clean && sudo rm -rf /tmp/* ~/.cache/*'],
  ['gpg error|not signed|no_pubkey|signatures couldn.t be verified', 'sudo apt-get update --allow-insecure-repositories; sudo apt-key update 2>/dev/null'],
  ['temporary failure resolving|could not resolve|network is unreachable', 'retry after checking connectivity: ping -c1 8.8.8.8'],
  ['permission denied', 'prefix the command with sudo'],
  ['404 +not found', 'sudo apt-get update && check the exact package name (apt-cache search <keyword>)'],
];

// Looks up a fix command for an install error string
function recoveryFor(errorText) {
  const t = (errorText || '').toLowerCase();
  for (const [pat, fix] of RECOVERY) {
    if (new RegExp(pat, 'i').test(t)) {
      return fix;
    }
  }
  return null;
}

// Injected into the agent prompt so it installs non-apt tools correctly AND recovers from install errors
function note() {
  const special = Object.keys(INSTALL).join(', ');
  const recov = RECOVERY.map(([pat, fix]) => `- if the error mentions "${pat.split('|')[0]}" → run: ${fix}`).join('\n');
  return 'TOOL INSTALL: if a command is "not found", install it then retry. Most tools: `sudo apt-get install -y <tool>`. '
    + `These need a different method (pipx / go install / github) — use it instead of apt: ${special}. `
    + 'netexec/certipy → pipx install; subfinder/nuclei/kerbrute → go install; linpeas/winpeas → curl the peass-ng release.\n'
    + 'IF AN INSTALL FAILS, read the error and auto-fix before retrying:\n' + recov + '\n'
    + 'After applying the fix, re-run the original install, then the original command. Do not give up on the first install error.';
}

module.exports = { INSTALL, installCommand, recoveryFor, note };
