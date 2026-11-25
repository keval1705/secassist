// Parses saved scan output (nmap XML, nuclei JSONL) into a compact summary for the model.

function attr(tag, name) {
  const m = tag.match(new RegExp(`${name}="([^"]*)"`));
  return m ? m[1] : '';
}

function parseNmapXml(xml) {
  const hosts = [];
  for (const hostBlock of xml.split(/<host\b/).slice(1)) {
    const addr = attr(hostBlock.match(/<address\b[^>]*>/)?.[0] || '', 'addr');
    const ports = [];
    for (const portTag of hostBlock.matchAll(/<port\b[^>]*>[\s\S]*?<\/port>/g)) {
      const block = portTag[0];
      const open = /<state[^>]*state="open"/.test(block);
      if (!open) {
        continue;
      }
      const head = block.match(/<port\b[^>]*>/)?.[0] || '';
      const svc = block.match(/<service\b[^>]*>/)?.[0] || '';
      ports.push({
        port: attr(head, 'portid'),
        proto: attr(head, 'protocol'),
        service: attr(svc, 'name'),
        product: attr(svc, 'product'),
        version: attr(svc, 'version'),
      });
    }
    if (addr) {
      hosts.push({ addr, ports });
    }
  }
  return hosts;
}

function parseNucleiJsonl(text) {
  const findings = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t.startsWith('{')) {
      continue;
    }
    try {
      const j = JSON.parse(t);
      findings.push({
        id: j['template-id'] || j.templateID || '',
        severity: j.info?.severity || '',
        name: j.info?.name || '',
        matched: j['matched-at'] || j.host || '',
      });
    } catch (err) {
      // skip malformed line
    }
  }
  return findings;
}

// Detects format and returns a model-ready summary
function summarize(content) {
  if (/<nmaprun\b/.test(content) || /<host\b/.test(content)) {
    const hosts = parseNmapXml(content);
    const lines = ['IMPORTED NMAP SCAN:'];
    for (const h of hosts) {
      lines.push(`Host ${h.addr}:`);
      for (const p of h.ports) {
        lines.push(`  ${p.port}/${p.proto} ${p.service} ${p.product} ${p.version}`.trimEnd());
      }
    }
    return { kind: 'nmap', hosts: hosts.length, text: lines.join('\n') };
  }
  if (/"template-id"|"templateID"/.test(content)) {
    const findings = parseNucleiJsonl(content);
    const lines = ['IMPORTED NUCLEI FINDINGS:'];
    for (const f of findings) {
      lines.push(`  [${f.severity}] ${f.id} — ${f.name} @ ${f.matched}`);
    }
    return { kind: 'nuclei', findings: findings.length, text: lines.join('\n') };
  }
  // Fallback: raw text (nikto, masscan, etc.)
  return { kind: 'raw', text: `IMPORTED SCAN OUTPUT:\n${content.slice(0, 12000)}` };
}

module.exports = { parseNmapXml, parseNucleiJsonl, summarize };
