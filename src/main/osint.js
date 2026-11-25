// Passive OSINT: public sources only (certificate transparency, DNS-over-HTTPS,
// Shodan's free InternetDB, optional HIBP). No active scanning, no auth bypass.
// Everything here is read-only lookup of already-public data for a domain you own
// or are authorized to assess.

const OSINT_TIMEOUT_MS = 15000;
const CRTSH_TIMEOUT_MS = 30000;   // crt.sh is slow on cert-heavy domains
const MAX_SUBDOMAINS = 200;
const MAX_IPS_LOOKED_UP = 10;

// One fetch with a timeout; returns parsed JSON or null (never throws the whole run)
async function getJson(url, timeoutMs = OSINT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'SecAssist/0.1 (authorized security testing)' },
    });
    if (!res?.ok) {
      return null;
    }
    return await res.json();
  } catch (err) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Strips a URL/host down to a bare registrable-ish domain
function cleanDomain(raw) {
  let value = (raw || '').trim().toLowerCase();
  value = value.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  return value;
}

// Certificate Transparency logs (crt.sh) — every subdomain ever issued a cert
async function crtshSubdomains(domain) {
  const data = await getJson(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`, CRTSH_TIMEOUT_MS);
  if (!Array.isArray(data)) {
    return [];
  }
  const seen = new Set();
  data.forEach((row) => {
    const names = (row?.name_value || '').split('\n');
    names.forEach((name) => {
      const host = name?.trim().toLowerCase().replace(/^\*\./, '');
      if (host && host.endsWith(domain) && !host.includes(' ')) {
        seen.add(host);
      }
    });
  });
  return [...seen].sort().slice(0, MAX_SUBDOMAINS);
}

// DNS records over DoH (Google) — no local resolver needed
async function dnsRecords(domain) {
  const types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME'];
  const out = {};
  const ips = new Set();
  await Promise.all(types.map(async (type) => {
    const data = await getJson(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`);
    const answers = (data?.Answer || [])
      .map((a) => a?.data?.trim())
      .filter(Boolean);
    if (answers.length) {
      out[type] = [...new Set(answers)];
      if (type === 'A' || type === 'AAAA') {
        answers.forEach((ip) => ips.add(ip));
      }
    }
  }));
  return { records: out, ips: [...ips] };
}

// Shodan InternetDB — free, no API key: open ports, CPEs, tags, known CVEs for an IP
async function shodanInternetDb(ip) {
  const data = await getJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
  if (!data || data?.detail) {
    return null;
  }
  return {
    ip,
    ports: data?.ports || [],
    hostnames: data?.hostnames || [],
    cpes: data?.cpes || [],
    tags: data?.tags || [],
    vulns: data?.vulns || [],
  };
}

// Optional HaveIBeenPwned — breaches for one account (needs the user's own API key)
async function hibpBreaches(account, apiKey) {
  if (!account || !apiKey) {
    return null;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), OSINT_TIMEOUT_MS);
  try {
    const res = await fetch(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(account)}?truncateResponse=false`,
      {
        signal: controller.signal,
        headers: { 'hibp-api-key': apiKey, 'User-Agent': 'SecAssist/0.1' },
      },
    );
    if (res?.status === 404) {
      return { account, breaches: [] };
    }
    if (!res?.ok) {
      return { account, error: `HIBP HTTP ${res?.status}` };
    }
    const data = await res.json();
    const breaches = (data || []).map((b) => ({
      name: b?.Name,
      date: b?.BreachDate,
      dataClasses: b?.DataClasses || [],
    }));
    return { account, breaches };
  } catch (err) {
    return { account, error: 'HIBP lookup failed' };
  } finally {
    clearTimeout(timer);
  }
}

// Kali commands the user can run for deeper, still-passive OSINT
function kaliCommands(domain) {
  return [
    `subfinder -d ${domain} -silent`,
    `amass enum -passive -d ${domain}`,
    `theHarvester -d ${domain} -b bing,duckduckgo,crtsh`,
    `dnsx -silent -a -resp -d ${domain}`,
    `whois ${domain}`,
    `curl -s "https://crt.sh/?q=%25.${domain}&output=json" | jq -r '.[].name_value' | sort -u`,
    `spiderfoot -s ${domain} -m sfp_crt,sfp_dnsresolve,sfp_shodan`,
  ];
}

// Renders a compact, model-friendly report of everything gathered
function render({ domain, subdomains, dns, exposures, hibp }) {
  const lines = [`OSINT REPORT for ${domain} (passive, public sources)`, ''];

  lines.push(`SUBDOMAINS via certificate transparency (${subdomains.length}):`);
  lines.push(subdomains.length ? subdomains.join('\n') : '(none found or crt.sh unreachable)');
  lines.push('');

  const recordTypes = Object.keys(dns?.records || {});
  lines.push(`DNS RECORDS (${recordTypes.length} types):`);
  if (recordTypes.length) {
    recordTypes.forEach((type) => {
      lines.push(`${type}: ${dns.records[type].join(', ')}`);
    });
  } else {
    lines.push('(none resolved)');
  }
  lines.push('');

  lines.push(`EXPOSED SERVICES via Shodan InternetDB (${exposures.length} IPs):`);
  if (exposures.length) {
    exposures.forEach((e) => {
      lines.push(`${e.ip} — ports: ${e.ports.join(', ') || 'none'}`
        + (e.vulns.length ? ` | known CVEs: ${e.vulns.join(', ')}` : '')
        + (e.cpes.length ? ` | tech: ${e.cpes.slice(0, 6).join(', ')}` : '')
        + (e.tags.length ? ` | tags: ${e.tags.join(', ')}` : ''));
    });
  } else {
    lines.push('(no IPs had InternetDB data)');
  }
  lines.push('');

  if (hibp) {
    lines.push(`BREACH CHECK (HIBP) for ${hibp.account}:`);
    if (hibp.error) {
      lines.push(hibp.error);
    } else if (!hibp.breaches.length) {
      lines.push('No breaches found.');
    } else {
      hibp.breaches.forEach((b) => {
        lines.push(`${b.name} (${b.date}) — leaked: ${b.dataClasses.join(', ')}`);
      });
    }
    lines.push('');
  }

  lines.push('NEXT — deeper passive OSINT on Kali (each needs your approval):');
  lines.push(kaliCommands(domain).map((c) => `  ${c}`).join('\n'));

  return lines.join('\n');
}

// Orchestrates the whole passive sweep; each source is best-effort
async function runOsint({ target, hibpAccount, hibpKey }) {
  const domain = cleanDomain(target);
  if (!domain || !domain.includes('.')) {
    throw new Error('Give a domain like example.com');
  }

  const [subdomains, dns] = await Promise.all([
    crtshSubdomains(domain),
    dnsRecords(domain),
  ]);

  const ipsToCheck = dns.ips.slice(0, MAX_IPS_LOOKED_UP);
  const exposuresRaw = await Promise.all(ipsToCheck.map((ip) => shodanInternetDb(ip)));
  const exposures = exposuresRaw.filter(Boolean);

  const hibp = await hibpBreaches(hibpAccount, hibpKey);

  const report = render({ domain, subdomains, dns, exposures, hibp });
  return {
    domain,
    report,
    counts: {
      subdomains: subdomains.length,
      ips: dns.ips.length,
      exposures: exposures.length,
    },
  };
}

module.exports = { runOsint, cleanDomain, kaliCommands };
