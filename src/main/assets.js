'use strict';

// Pure attack-surface aggregation: turns executed tool-run jobs into an inventory.
// No fs / network / electron / project requires — only data transforms.

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const SUBDOMAIN_CAP = 300;

const IP_REGEX = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const HOSTNAME_REGEX = /[a-z0-9][a-z0-9.-]*\.[a-z]{2,}/gi;
const CVE_REGEX = /CVE-\d{4}-\d{4,7}/i;
const CVE_REGEX_GLOBAL = /CVE-\d{4}-\d{4,7}/gi;
// nmap port line e.g. `22/tcp open ssh OpenSSH 8.2` — only 'open' state captured
const NMAP_PORT_REGEX = /^(\d{1,5})\/(?:tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/i;
const URL_REGEX = /https?:\/\/[^\s)]+/i;
const SEVERITY_TAG_REGEX = /\[(critical|high|medium|low|info)\]/i;
// A CVSS score sitting near a CVE (decimal form, or a bare 10)
const CVSS_REGEX = /\b(10(?:\.0)?|[0-9]\.[0-9])\b/;
const WHATWEB_TECH_REGEX = /([A-Za-z][A-Za-z0-9._-]*)\[/g;
const BRACKET_TOKEN_REGEX = /\[([^\]]+)\]/g;

const SUBDOMAIN_TOOLS = ['whatweb', 'subfinder', 'osint', 'httpx', 'crt'];
const TECH_TOOLS = ['whatweb', 'httpx'];

// Strip scheme, path and port from a target/URL down to a bare lowercase host.
function cleanHost(value) {
  if (!value) return '';
  let host = String(value).trim().replace(/^[a-z]+:\/\//i, '');
  host = host.split('/')[0]?.split('?')[0] || '';
  const colonIdx = host.lastIndexOf(':');
  if (colonIdx > -1 && /^\d+$/.test(host.slice(colonIdx + 1))) {
    host = host.slice(0, colonIdx);
  }
  return host.toLowerCase();
}

function normalizeSeverity(value) {
  const sev = (value || '').toString().trim().toLowerCase();
  return SEVERITIES.includes(sev) ? sev : 'unknown';
}

// Derive severity from a CVSS score in the line; 'unknown' when none is present.
function cvssToSeverity(line) {
  const withoutCve = line.replace(CVE_REGEX_GLOBAL, '');
  const match = withoutCve.match(CVSS_REGEX);
  if (!match) return 'unknown';
  const score = Number(match[1]);
  if (Number.isNaN(score)) return 'unknown';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'unknown';
}

// Merge a discovered port into the host, deduping ports and sources.
function addPort({ hostMap, host, port, service, product, source, lastSeen }) {
  let entry = hostMap[host];
  if (!entry) {
    entry = { host, ports: [], sources: [], portKeys: new Set(), sourceKeys: new Set(), lastSeen: lastSeen || null };
    hostMap[host] = entry;
  }
  if (!entry.portKeys.has(port)) {
    entry.portKeys.add(port);
    entry.ports.push({ port, service: service || '', product: product || '' });
  }
  if (source && !entry.sourceKeys.has(source)) {
    entry.sourceKeys.add(source);
    entry.sources.push(source);
  }
  if (lastSeen) entry.lastSeen = lastSeen;
}

// Record a technology, deduped per host + technology + source.
function addTech({ techList, techSeen, host, technology, source }) {
  const tech = (technology || '').trim();
  if (!tech || !host) return;
  const key = `${host}|${tech}|${source || ''}`;
  if (techSeen.has(key)) return;
  techSeen.add(key);
  techList.push({ host, technology: tech, source: source || '' });
}

// Record a vuln finding, deduped per title + cve + asset + source.
function addVuln({ vulnList, vulnSeen, vuln }) {
  const key = `${vuln?.title || ''}|${vuln?.cve || ''}|${vuln?.asset || ''}|${vuln?.source || ''}`;
  if (vulnSeen.has(key)) return;
  vulnSeen.add(key);
  vulnList.push(vuln);
}

function aggregate(jobs) {
  const jobList = Array.isArray(jobs) ? jobs : [];

  const hostMap = {};
  const subdomainSet = new Set();
  const techList = [];
  const techSeen = new Set();
  const vulnList = [];
  const vulnSeen = new Set();

  jobList.forEach((job) => {
    const toolName = (job?.tool_name || '').toString();
    const toolLower = toolName.toLowerCase();
    const targetHost = cleanHost(job?.target);
    const startTime = job?.start_time || null;
    const stdout = (job?.stdout || '').toString();
    const isSubdomainTool = SUBDOMAIN_TOOLS.some((t) => toolLower.includes(t));
    const isTechTool = TECH_TOOLS.some((t) => toolLower.includes(t));
    const isNuclei = toolLower.includes('nuclei');

    stdout.split(/\r?\n/).forEach((rawLine) => {
      const line = rawLine.trim();
      if (!line) return;

      // nmap port line -> host + port (+ product string as a technology)
      const portMatch = line.match(NMAP_PORT_REGEX);
      if (portMatch) {
        const ipInLine = line.match(IP_REGEX);
        const host = targetHost || (ipInLine ? ipInLine[0] : '');
        if (host) {
          const port = Number(portMatch[1]);
          const service = portMatch[2] || '';
          const product = (portMatch[3] || '').trim();
          addPort({ hostMap, host, port, service, product, source: toolName, lastSeen: startTime });
          if (product) addTech({ techList, techSeen, host, technology: product, source: toolName });
        }
        return; // a port line is not a subdomain / vuln line
      }

      // nuclei finding: `[template-id] [severity] http://host/...`
      let handledAsNuclei = false;
      if (line.startsWith('[') && SEVERITY_TAG_REGEX.test(line)) {
        const tokens = Array.from(line.matchAll(BRACKET_TOKEN_REGEX), (x) => x[1]);
        const severityToken = tokens.find((t) => SEVERITIES.includes(t.toLowerCase()));
        const urlMatch = line.match(URL_REGEX);
        const cveMatch = line.match(CVE_REGEX);
        addVuln({
          vulnList,
          vulnSeen,
          vuln: {
            title: tokens[0] || line,
            severity: normalizeSeverity(severityToken),
            confidence: 'tool-reported',
            asset: (urlMatch ? urlMatch[0] : targetHost) || '',
            evidence: line.slice(0, 200),
            cve: cveMatch ? cveMatch[0].toUpperCase() : '',
            source: 'nuclei',
          },
        });
        handledAsNuclei = true;
      }

      // CVE mention in nmap vulners / script output
      if (!handledAsNuclei && !isNuclei && CVE_REGEX.test(line)) {
        const cves = Array.from(line.matchAll(CVE_REGEX_GLOBAL), (x) => x[0].toUpperCase());
        const uniqueCves = Array.from(new Set(cves));
        const severity = cvssToSeverity(line);
        uniqueCves.forEach((cve) => {
          addVuln({
            vulnList,
            vulnSeen,
            vuln: {
              title: cve,
              severity,
              confidence: 'tool-reported',
              asset: targetHost || '',
              evidence: line.slice(0, 200),
              cve,
              source: toolName,
            },
          });
        });
      }

      // subdomains / hostnames from recon tool output (skip bare IPs)
      if (isSubdomainTool) {
        const matches = line.match(HOSTNAME_REGEX) || [];
        matches.forEach((hostname) => {
          const lower = hostname.toLowerCase();
          if (IP_REGEX.test(lower)) return;
          if (subdomainSet.size >= SUBDOMAIN_CAP) return;
          subdomainSet.add(lower);
        });
      }

      // technologies from whatweb / httpx plugin tokens like `Apache[2.4.49]`
      if (isTechTool && targetHost) {
        const techTokens = Array.from(line.matchAll(WHATWEB_TECH_REGEX), (x) => x[1]);
        techTokens.forEach((name) => {
          if (/^\d+$/.test(name)) return;
          addTech({ techList, techSeen, host: targetHost, technology: name, source: toolName });
        });
      }
    });
  });

  const hosts = Object.keys(hostMap).map((key) => {
    const entry = hostMap[key];
    return {
      host: entry.host,
      ports: entry.ports,
      sources: entry.sources,
      lastSeen: entry.lastSeen || null,
    };
  });

  return {
    hosts,
    subdomains: Array.from(subdomainSet),
    tech: techList,
    vulns: vulnList,
  };
}

function summary(inv) {
  const hosts = inv?.hosts || [];
  const subdomains = inv?.subdomains || [];
  const vulns = inv?.vulns || [];

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  vulns.forEach((vuln) => {
    const sev = normalizeSeverity(vuln?.severity);
    bySeverity[sev] += 1;
  });

  const portCount = hosts.reduce((total, host) => total + (host?.ports?.length || 0), 0);

  return {
    hostCount: hosts.length,
    portCount,
    subdomainCount: subdomains.length,
    vulnCount: vulns.length,
    bySeverity,
  };
}

module.exports = { aggregate, summary };
