// Scope guard: only let commands run against targets the user put in scope.

function ipToInt(ip) {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function isIpv4(value) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value) && value.split('.').every((o) => Number(o) <= 255);
}

function inCidr(ip, cidr) {
  const [net, bitsRaw] = cidr.split('/');
  if (!isIpv4(net)) {
    return false;
  }
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) {
    return false;
  }
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipToInt(ip) & mask) === (ipToInt(net) & mask);
}

function isLocal(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('127.');
}

// Hosts (IPs + URL hostnames) referenced by a command
function extractHosts(command) {
  const hosts = new Set();
  for (const m of command.matchAll(/https?:\/\/([^/\s:"']+)/gi)) {
    hosts.add(m[1].toLowerCase());
  }
  for (const m of command.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) {
    hosts.add(m[0]);
  }
  return [...hosts];
}

function hostInScope(host, scope) {
  if (isLocal(host)) {
    return true;
  }
  for (const entry of scope) {
    const e = entry.trim().toLowerCase();
    if (!e) {
      continue;
    }
    if (e.includes('/') && isIpv4(host) && inCidr(host, e)) {
      return true;    // CIDR
    }
    if (e === host) {
      return true;    // exact IP or hostname
    }
    if (!isIpv4(host) && (host === e || host.endsWith(`.${e}`))) {
      return true;    // domain or subdomain
    }
  }
  return false;
}

// { allowed, reason, outOfScope: [hosts] }
function checkScope(command, scopeList) {
  const scope = (scopeList || []).map((s) => s.trim()).filter(Boolean);
  const hosts = extractHosts(command || '');
  if (!scope.length) {
    return { allowed: true, reason: 'no scope set (unrestricted)', outOfScope: [] };
  }
  const outOfScope = hosts.filter((host) => !hostInScope(host, scope));
  if (outOfScope.length) {
    return {
      allowed: false,
      reason: `target(s) out of scope: ${outOfScope.join(', ')}`,
      outOfScope,
    };
  }
  return { allowed: true, reason: hosts.length ? 'in scope' : 'local command', outOfScope: [] };
}

module.exports = { checkScope, extractHosts, hostInScope, inCidr };
