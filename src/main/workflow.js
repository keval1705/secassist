// Reusable step templates + helpers for a sequential pentest workflow builder.

// Ordered, reusable step templates for a normal web-app assessment chain.
const STEP_TEMPLATES = [
  {
    id: 'whois',
    label: 'Whois',
    tool: 'whois',
    phase: 'recon',
    template: 'whois {target}',
    risk: 'low',
  },
  {
    id: 'dns',
    label: 'DNS records',
    tool: 'dnsrecon',
    phase: 'recon',
    template: 'dnsrecon -d {target}',
    risk: 'low',
  },
  {
    id: 'nmap-sv',
    label: 'Service scan',
    tool: 'nmap',
    phase: 'recon',
    template: 'nmap -sV -sC -Pn -T4 {target}',
    risk: 'medium',
  },
  {
    id: 'whatweb',
    label: 'Fingerprint web',
    tool: 'whatweb',
    phase: 'recon',
    template: 'whatweb {url}',
    risk: 'low',
  },
  {
    id: 'enum4linux',
    label: 'SMB enum',
    tool: 'enum4linux-ng',
    phase: 'recon',
    template: 'enum4linux-ng {target}',
    risk: 'medium',
  },
  {
    id: 'gobuster',
    label: 'Directory brute',
    tool: 'gobuster',
    phase: 'discovery',
    template: 'gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt -q',
    risk: 'medium',
  },
  {
    id: 'ffuf',
    label: 'Fuzz endpoints',
    tool: 'ffuf',
    phase: 'discovery',
    template: 'ffuf -u {url}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,403',
    risk: 'medium',
  },
  {
    id: 'nikto',
    label: 'Web vuln scan',
    tool: 'nikto',
    phase: 'scan',
    template: 'nikto -h {url}',
    risk: 'medium',
  },
  {
    id: 'nuclei',
    label: 'Nuclei templates',
    tool: 'nuclei',
    phase: 'scan',
    template: 'nuclei -u {url} -silent',
    risk: 'medium',
  },
  {
    id: 'wpscan',
    label: 'WordPress scan',
    tool: 'wpscan',
    phase: 'scan',
    template: 'wpscan --url {url} --no-banner',
    risk: 'medium',
  },
  {
    id: 'sqlmap-detect',
    label: 'SQLi detection',
    tool: 'sqlmap',
    phase: 'exploit',
    template: 'sqlmap -u "{url}" --batch --level 1 --risk 1',
    risk: 'high',
  },
  {
    id: 'report-md',
    label: 'Summarize findings',
    tool: 'tee',
    phase: 'report',
    template: 'echo "Assessment complete for {target}" | tee report-{target}.md',
    risk: 'low',
  },
];

// Build a runnable Kali command by substituting {url} and {target} in a template.
function buildCommand({ template, target } = {}) {
  // Missing inputs produce no command.
  if (!template || !target) return '';

  const hasScheme = /^https?:\/\//i.test(target);

  // {url} = full http(s) URL, trailing slashes stripped.
  const url = hasScheme
    ? target.replace(/\/+$/, '')
    : 'http://' + target.replace(/\/+$/, '');

  // {target} = bare host: drop scheme, then path, then :port.
  const host = target.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];

  return template.split('{url}').join(url).split('{target}').join(host);
}

module.exports = { STEP_TEMPLATES, buildCommand };
