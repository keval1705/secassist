// Threat-intel reputation lookup using the user's own API keys.
// Honesty rule: never fabricate a verdict. No key -> clear "needs key" status.

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const MD5_REGEX = /^[a-fA-F0-9]{32}$/;
const SHA1_REGEX = /^[a-fA-F0-9]{40}$/;
const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;
const DOMAIN_REGEX = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

const FETCH_TIMEOUT_MS = 12000;

// Offline indicator type detection.
function classify(indicator) {
  if (typeof indicator !== 'string') return 'unknown';
  const value = indicator?.trim();
  if (!value?.length) return 'unknown';
  if (IPV4_REGEX.test(value)) return 'ipv4';
  if (/^https?:\/\//i.test(value)) return 'url';
  if (MD5_REGEX.test(value)) return 'md5';
  if (SHA1_REGEX.test(value)) return 'sha1';
  if (SHA256_REGEX.test(value)) return 'sha256';
  if (DOMAIN_REGEX.test(value)) return 'domain';
  return 'unknown';
}

// Fetch with a hard abort timeout; caller handles errors.
async function fetchWithTimeout({ url, headers, method, body }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      method: method || 'GET',
      headers: headers || {},
      body: body || undefined,
      signal: controller.signal,
    });
    return response;
  } finally {
    clearTimeout(timer);
  }
}

// VT url-id: base64url of the raw url, no padding.
function toVtUrlId(rawUrl) {
  const base64 = Buffer.from(rawUrl, 'utf8').toString('base64');
  return base64?.replace(/\+/g, '-')?.replace(/\//g, '_')?.replace(/=+$/, '');
}

// AbuseIPDB reputation for an IPv4.
async function lookupAbuseIpdb({ indicator, abuseKey }) {
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`;
  const response = await fetchWithTimeout({
    url,
    headers: { Key: abuseKey, Accept: 'application/json' },
  });
  const body = await response?.json();
  const data = body?.data;
  const score = Number(data?.abuseConfidenceScore) || 0;
  const country = data?.countryCode || 'unknown';
  const totalReports = Number(data?.totalReports) || 0;
  const verdict = score >= 50 ? 'malicious' : score >= 10 ? 'suspicious' : 'clean';
  return {
    indicator,
    type: 'ipv4',
    status: 'ok',
    source: 'abuseipdb',
    verdict,
    malicious: score,
    total: 100,
    detail: `country ${country}, ${totalReports} reports`,
    url: `https://www.abuseipdb.com/check/${encodeURIComponent(indicator)}`,
  };
}

// Build the VT API endpoint + GUI link for a given type.
function buildVtTarget({ type, indicator }) {
  if (type === 'ipv4') {
    return {
      api: `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator)}`,
      gui: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(indicator)}`,
    };
  }
  if (type === 'domain') {
    return {
      api: `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`,
      gui: `https://www.virustotal.com/gui/domain/${encodeURIComponent(indicator)}`,
    };
  }
  if (type === 'url') {
    const id = toVtUrlId(indicator);
    return {
      api: `https://www.virustotal.com/api/v3/urls/${id}`,
      gui: `https://www.virustotal.com/gui/url/${id}`,
    };
  }
  // md5 / sha1 / sha256
  return {
    api: `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator)}`,
    gui: `https://www.virustotal.com/gui/file/${encodeURIComponent(indicator)}`,
  };
}

// VirusTotal v3 reputation for ip, domain, url or hash.
async function lookupVirusTotal({ indicator, type, vtKey }) {
  const target = buildVtTarget({ type, indicator });
  const response = await fetchWithTimeout({
    url: target?.api,
    headers: { 'x-apikey': vtKey, Accept: 'application/json' },
  });
  const body = await response?.json();
  const stats = body?.data?.attributes?.last_analysis_stats || {};
  const malicious = Number(stats?.malicious) || 0;
  let total = 0;
  for (const key in stats) {
    total += Number(stats?.[key]) || 0;
  }
  const verdict = malicious > 0 ? 'malicious' : 'clean';
  return {
    indicator,
    type,
    status: 'ok',
    source: 'virustotal',
    verdict,
    malicious,
    total,
    detail: `${malicious} malicious of ${total} engines`,
    url: target?.gui,
  };
}

// Main entry: classify, then query whichever source the keys allow.
async function lookup({ indicator, vtKey, abuseKey } = {}) {
  const type = classify(indicator);

  try {
    if (type === 'ipv4' && abuseKey) {
      return await lookupAbuseIpdb({ indicator, abuseKey });
    }
    if (vtKey && (type === 'ipv4' || type === 'domain' || type === 'url' || type === 'md5' || type === 'sha1' || type === 'sha256')) {
      return await lookupVirusTotal({ indicator, type, vtKey });
    }
    return {
      indicator,
      type,
      status: 'needs_key',
      verdict: 'unknown',
      detail: 'Configure a VirusTotal or AbuseIPDB API key in Settings to enable live reputation.',
    };
  } catch (err) {
    const short = err?.name === 'AbortError' ? 'lookup timed out' : (err?.message || 'lookup failed');
    return {
      indicator,
      type,
      status: 'error',
      verdict: 'unknown',
      detail: short,
    };
  }
}

module.exports = { classify, lookup };
