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

// Injected into the agent prompt so it installs non-apt tools correctly
function note() {
  const special = Object.keys(INSTALL).join(', ');
  return 'TOOL INSTALL: if a command is "not found", install it then retry. Most tools: `sudo apt-get install -y <tool>`. '
    + `These need a different method (pipx / go install / github) — use it instead of apt: ${special}. `
    + 'Examples: netexec/certipy → pipx install; subfinder/nuclei/kerbrute → go install; linpeas/winpeas → curl the release from peass-ng.';
}

module.exports = { INSTALL, installCommand, note };
