// Pure parser for Burp Suite and OWASP ZAP scan exports -> SecAssist findings/hosts shape.
// No fs/network/electron/requires: operates only on the string passed in.

// Decode a small set of HTML entities on reads.
function decodeEntities(raw) {
  return (raw || '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;/gi, "'")
    .replace(/&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
}

// Strip CDATA markers, tags and entities; collapse whitespace; trim.
function stripText(raw) {
  const noCdata = (raw || '').replace(/<!\[CDATA\[/gi, '').replace(/\]\]>/g, '');
  const noTags = noCdata.replace(/<[^>]*>/g, ' ');
  return decodeEntities(noTags).replace(/\s+/g, ' ').trim();
}

// Inner text of the first <tag ...>...</tag> inside block, or '' when missing.
function getTag({ block, tag }) {
  const re = new RegExp('<' + tag + '(?:\\s[^>]*)?>([\\s\\S]*?)<\\/' + tag + '>', 'i');
  const m = (block || '').match(re);
  return m?.[1] ?? '';
}

// First CVE id in text, uppercased, or ''.
function cveOf(text) {
  const m = (text || '').match(/CVE-\d{4}-\d{3,7}/i);
  return m?.[0]?.toUpperCase() ?? '';
}

// Hostname portion of a uri, falling back to the uri itself.
function hostnameOf(uri) {
  const m = (uri || '').match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/:?#]+)/);
  return m?.[1] ?? (uri || '');
}

// Normalize a severity word to the fixed set.
function normalizeSeverity(word) {
  const w = (word || '').toString().trim().toLowerCase();
  if (w.startsWith('crit')) return 'critical';
  if (w.startsWith('high')) return 'high';
  if (w.startsWith('med')) return 'medium';
  if (w.startsWith('low')) return 'low';
  if (w.startsWith('info')) return 'info';
  return 'unknown';
}

// ZAP riskcode -> severity ('' when unknown code).
function severityFromRiskcode(code) {
  const map = { '3': 'high', '2': 'medium', '1': 'low', '0': 'info' };
  return map[(code ?? '').toString().trim()] ?? '';
}

// Dedupe host strings into [{ host, ports: [] }].
function toHosts(list) {
  const seen = {};
  const hosts = [];
  (list || []).forEach((raw) => {
    const host = (raw || '').trim();
    if (host && !seen[host]) {
      seen[host] = true;
      hosts.push({ host, ports: [] });
    }
  });
  return hosts;
}

// Burp Scanner XML export.
function parseBurp(xml) {
  const findings = [];
  const hostValues = [];
  if (typeof xml !== 'string') {
    return { format: 'burp', findings, hosts: [] };
  }

  const blocks = xml.matchAll(/<issue(?:\s[^>]*)?>([\s\S]*?)<\/issue>/gi);
  for (const match of blocks) {
    const block = match?.[1] ?? '';

    const title = stripText(getTag({ block, tag: 'name' }));
    const host = stripText(getTag({ block, tag: 'host' }));
    const path = stripText(getTag({ block, tag: 'path' }));
    const location = stripText(getTag({ block, tag: 'location' }));
    const severity = normalizeSeverity(getTag({ block, tag: 'severity' }));
    const confidence = stripText(getTag({ block, tag: 'confidence' }));

    const detailRaw = getTag({ block, tag: 'issueDetail' }) || getTag({ block, tag: 'issueBackground' });
    const evidence = stripText(detailRaw).slice(0, 300);
    const asset = host + (path || location || '');

    if (host) {
      hostValues.push(host);
    }

    findings.push({
      title,
      severity,
      confidence,
      asset,
      evidence,
      cve: cveOf(block),
      source: 'burp',
    });
  }

  return { format: 'burp', findings, hosts: toHosts(hostValues) };
}

// One ZAP alertitem XML block -> finding + collected host uris.
function parseZapAlertItem(block) {
  const name = stripText(getTag({ block, tag: 'alert' }) || getTag({ block, tag: 'name' }));
  const riskdesc = stripText(getTag({ block, tag: 'riskdesc' }));
  const riskcode = stripText(getTag({ block, tag: 'riskcode' }));
  const uri = stripText(getTag({ block, tag: 'uri' }));
  const desc = stripText(getTag({ block, tag: 'desc' }));
  const solution = stripText(getTag({ block, tag: 'solution' }));
  const cweid = stripText(getTag({ block, tag: 'cweid' }));

  let severity = severityFromRiskcode(riskcode);
  if (!severity) {
    severity = normalizeSeverity(riskdesc);
  }

  const finding = {
    title: name,
    severity,
    confidence: '',
    asset: uri,
    evidence: desc.slice(0, 300),
    cve: cveOf(block),
    source: 'zap',
    remediation: solution,
    cwe: cweid,
  };

  return { finding, uri };
}

// Map a ZAP JSON alert object -> finding + collected host uris.
function parseZapJsonAlert(alert) {
  const instances = Array.isArray(alert?.instances) ? alert.instances : [];
  const uris = instances.map((inst) => (inst?.uri || '').toString()).filter((u) => u);
  const asset = uris[0] || (alert?.uri || '').toString();

  const riskdesc = (alert?.riskdesc || '').toString();
  let severity = severityFromRiskcode(alert?.riskcode);
  if (!severity) {
    severity = normalizeSeverity(riskdesc);
  }

  const descText = stripText((alert?.desc || '').toString());
  const solutionText = stripText((alert?.solution || '').toString());
  const cveText = cveOf(JSON.stringify(alert || {}));

  const finding = {
    title: (alert?.name || '').toString(),
    severity,
    confidence: '',
    asset,
    evidence: descText.slice(0, 300),
    cve: cveText,
    source: 'zap',
    remediation: solutionText,
    cwe: (alert?.cweid ?? '').toString(),
  };

  return { finding, uris };
}

// OWASP ZAP report: XML (<alertitem>) or JSON (site/alerts).
function parseZap(content) {
  const findings = [];
  const hostValues = [];
  if (typeof content !== 'string') {
    return { format: 'zap', findings, hosts: [] };
  }

  const trimmed = content.trim();
  const looksJson = trimmed.startsWith('{') && (trimmed.includes('"site"') || trimmed.includes('"alerts"'));

  if (looksJson) {
    let data = null;
    try {
      data = JSON.parse(trimmed);
    } catch (err) {
      data = null;
    }

    const sites = Array.isArray(data?.site) ? data.site : [];
    const alerts = [];
    sites.forEach((site) => {
      (Array.isArray(site?.alerts) ? site.alerts : []).forEach((a) => alerts.push(a));
    });
    (Array.isArray(data?.alerts) ? data.alerts : []).forEach((a) => alerts.push(a));

    alerts.forEach((alert) => {
      const parsed = parseZapJsonAlert(alert);
      findings.push(parsed.finding);
      parsed.uris.forEach((u) => hostValues.push(hostnameOf(u)));
    });

    return { format: 'zap', findings, hosts: toHosts(hostValues) };
  }

  const blocks = content.matchAll(/<alertitem(?:\s[^>]*)?>([\s\S]*?)<\/alertitem>/gi);
  for (const match of blocks) {
    const parsed = parseZapAlertItem(match?.[1] ?? '');
    findings.push(parsed.finding);
    if (parsed.uri) {
      hostValues.push(hostnameOf(parsed.uri));
    }
  }

  return { format: 'zap', findings, hosts: toHosts(hostValues) };
}

// Auto-detect the export kind and dispatch.
function detectAndParse(content) {
  if (typeof content !== 'string') {
    return { format: 'unknown', findings: [], hosts: [] };
  }

  if (content.includes('<issues') || content.includes('<burpVersion')) {
    return parseBurp(content);
  }

  const trimmed = content.trim();
  const looksJson = trimmed.startsWith('{') && (trimmed.includes('"site"') || trimmed.includes('"alerts"'));
  if (content.includes('<OWASPZAPReport') || content.includes('<alertitem') || looksJson) {
    return parseZap(content);
  }

  return { format: 'unknown', findings: [], hosts: [] };
}

module.exports = { parseBurp, parseZap, detectAndParse };
