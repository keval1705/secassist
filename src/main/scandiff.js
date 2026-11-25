// scandiff — diff two scans of the same environment for scheduled re-scan alerts

// Build a map of addr -> host for quick lookup
function indexByAddr(scan) {
  const map = {};
  (scan || []).forEach((host) => {
    if (host && host.addr) {
      map[host.addr] = host;
    }
  });
  return map;
}

// Build a map of "port/proto" -> port entry for one host
function indexPorts(host) {
  const map = {};
  ((host && host.ports) || []).forEach((p) => {
    if (p && p.port != null) {
      map[`${p.port}/${p.proto}`] = p;
    }
  });
  return map;
}

// Service+version signature used to detect changes
function serviceSig(port) {
  const service = (port && port.service) || '';
  const version = (port && port.version) || '';
  return `${service} ${version}`.trim();
}

function diffScans(oldScan, newScan) {
  const oldByAddr = indexByAddr(oldScan);
  const newByAddr = indexByAddr(newScan);

  const newHosts = [];
  const goneHosts = [];
  const newPorts = [];
  const closedPorts = [];
  const changedServices = [];

  // Hosts present now but not before
  Object.keys(newByAddr).forEach((addr) => {
    if (!oldByAddr[addr]) {
      newHosts.push(addr);
    }
  });

  // Hosts present before but not now
  Object.keys(oldByAddr).forEach((addr) => {
    if (!newByAddr[addr]) {
      goneHosts.push(addr);
    }
  });

  // Compare ports for hosts present in both scans
  Object.keys(newByAddr).forEach((addr) => {
    const oldHost = oldByAddr[addr];
    if (!oldHost) {
      return;
    }
    const oldPorts = indexPorts(oldHost);
    const newPortsMap = indexPorts(newByAddr[addr]);

    // Ports open now but not before
    Object.keys(newPortsMap).forEach((key) => {
      const current = newPortsMap[key];
      if (!oldPorts[key]) {
        newPorts.push({
          addr,
          port: current.port,
          proto: current.proto,
          service: current.service,
        });
      } else if (serviceSig(current) !== serviceSig(oldPorts[key])) {
        // Same addr+port, different service/version string
        changedServices.push({
          addr,
          port: current.port,
          old: serviceSig(oldPorts[key]),
          new: serviceSig(current),
        });
      }
    });

    // Ports open before but not now
    Object.keys(oldPorts).forEach((key) => {
      const previous = oldPorts[key];
      if (!newPortsMap[key]) {
        closedPorts.push({
          addr,
          port: previous.port,
          proto: previous.proto,
        });
      }
    });
  });

  return {
    newHosts,
    goneHosts,
    newPorts,
    closedPorts,
    changedServices,
  };
}

function summarize(diff) {
  const lines = [];

  (diff.newHosts || []).forEach((addr) => {
    lines.push(`  NEW HOST ${addr}`);
  });
  (diff.goneHosts || []).forEach((addr) => {
    lines.push(`  GONE HOST ${addr}`);
  });
  (diff.newPorts || []).forEach((p) => {
    lines.push(`  NEW PORT ${p.addr}:${p.port} ${p.service || ''}`.trimEnd());
  });
  (diff.closedPorts || []).forEach((p) => {
    lines.push(`  CLOSED PORT ${p.addr}:${p.port}`);
  });
  (diff.changedServices || []).forEach((c) => {
    lines.push(`  CHANGED ${c.addr}:${c.port} ${c.old} -> ${c.new}`);
  });

  if (!lines.length) {
    return 'SCAN DIFF: no changes';
  }
  return ['SCAN DIFF:'].concat(lines).join('\n');
}

module.exports = {
  diffScans,
  summarize,
};
