(function () {
// Network topology renderer — radial layout from real scan inventory.
// Vanilla DOM + inline SVG. No frameworks, no innerHTML with data.

const SVG_NS = "http://www.w3.org/2000/svg";

const CENTER_X = 400;
const CENTER_Y = 300;
const HOST_RADIUS = 220;
const CENTER_R = 26;
const NODE_R = 20;
const HOST_TRUNCATE = 20;

// Create an SVG element with optional attributes.
function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    Object.keys(attrs).forEach((key) => {
      el.setAttribute(key, String(attrs?.[key]));
    });
  }
  return el;
}

// Create an SVG <text> node with safe textContent.
function svgText(text, attrs) {
  const el = svgEl("text", attrs);
  el.textContent = text == null ? "" : String(text);
  return el;
}

// Build the header block.
function buildHeader() {
  const header = document.createElement("div");
  header.className = "dash-header";

  const h1 = document.createElement("h1");
  h1.textContent = "Network Topology";

  const sub = document.createElement("p");
  sub.className = "dash-sub";
  sub.textContent = "Built from your scan results — hosts and open-port counts only.";

  header.appendChild(h1);
  header.appendChild(sub);
  return header;
}

// Count open ports for a host object.
function portCount(hostObj) {
  const ports = hostObj?.ports;
  return Array.isArray(ports) ? ports.length : 0;
}

// True if any vuln's asset contains this host string.
function hostHasFindings(hostStr, vulns) {
  if (!hostStr || !Array.isArray(vulns)) {
    return false;
  }
  return vulns.some((vuln) => {
    const asset = vuln?.asset;
    return typeof asset === "string" && asset.indexOf(hostStr) !== -1;
  });
}

// Truncate a host label for display.
function truncateHost(hostStr) {
  const value = hostStr == null ? "" : String(hostStr);
  if (value.length <= HOST_TRUNCATE) {
    return value;
  }
  return value.slice(0, HOST_TRUNCATE);
}

// Build the center "Scanner" node.
function buildCenter(svg) {
  const circle = svgEl("circle", {
    class: "topo-center",
    cx: CENTER_X,
    cy: CENTER_Y,
    r: CENTER_R,
    fill: "#2563eb",
    stroke: "#1e3a8a",
    "stroke-width": 2,
  });
  svg.appendChild(circle);

  const label = svgText("Scanner", {
    x: CENTER_X,
    y: CENTER_Y + 4,
    "text-anchor": "middle",
    fill: "#ffffff",
    "font-size": 12,
  });
  svg.appendChild(label);
}

// Build a single host group (edge + node + labels) and append to svg.
function buildHost(svg, hostObj, index, total, vulns, onSelectHost) {
  const hostStr = hostObj?.host == null ? "" : String(hostObj?.host);
  const angle = (index / total) * 2 * Math.PI - Math.PI / 2;
  const x = CENTER_X + HOST_RADIUS * Math.cos(angle);
  const y = CENTER_Y + HOST_RADIUS * Math.sin(angle);

  // Edge from center to host.
  const edge = svgEl("line", {
    class: "topo-edge",
    x1: CENTER_X,
    y1: CENTER_Y,
    x2: x,
    y2: y,
    stroke: "#94a3b8",
    "stroke-width": 1.5,
  });
  svg.appendChild(edge);

  // Clickable group wrapping circle + labels.
  const group = svgEl("g", { class: "topo-hostgroup", style: "cursor:pointer" });

  const hasFindings = hostHasFindings(hostStr, vulns);
  const nodeClass = hasFindings ? "topo-node topo-node-vuln" : "topo-node";

  const node = svgEl("circle", {
    class: nodeClass,
    cx: x,
    cy: y,
    r: NODE_R,
    fill: hasFindings ? "#dc2626" : "#10b981",
    stroke: "#0f172a",
    "stroke-width": 1.5,
  });
  group.appendChild(node);

  const hostLabel = svgText(truncateHost(hostStr), {
    class: "topo-host",
    x: x,
    y: y + NODE_R + 16,
    "text-anchor": "middle",
    fill: "#e2e8f0",
    "font-size": 11,
  });
  group.appendChild(hostLabel);

  const count = portCount(hostObj);
  const portsLabel = svgText(count + " ports", {
    class: "topo-ports",
    x: x,
    y: y + NODE_R + 30,
    "text-anchor": "middle",
    fill: "#94a3b8",
    "font-size": 10,
  });
  group.appendChild(portsLabel);

  // Click target: the whole group.
  if (typeof onSelectHost === "function") {
    group.addEventListener("click", () => {
      onSelectHost(hostObj);
    });
  }

  svg.appendChild(group);
}

// Build the legend explaining node colors.
function buildLegend() {
  const legend = document.createElement("div");
  legend.className = "topo-legend";

  const normal = document.createElement("span");
  normal.textContent = "Green: host with no findings";

  const vuln = document.createElement("span");
  vuln.textContent = "Red: host with findings";

  legend.appendChild(normal);
  legend.appendChild(vuln);
  return legend;
}

// Render the topology into the container from real inventory.
function render({ container, inventory, onSelectHost }) {
  if (!container) {
    return;
  }

  container.replaceChildren();
  container.appendChild(buildHeader());

  const hosts = Array.isArray(inventory?.hosts) ? inventory?.hosts : [];
  const vulns = Array.isArray(inventory?.vulns) ? inventory?.vulns : [];

  // No hosts: show empty state and stop.
  if (!hosts.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No hosts discovered yet. Run nmap and hosts will map here.";
    container.appendChild(empty);
    return;
  }

  const svg = svgEl("svg", {
    class: "topo-svg",
    viewBox: "0 0 800 600",
    preserveAspectRatio: "xMidYMid meet",
  });

  buildCenter(svg);

  hosts.forEach((hostObj, index) => {
    buildHost(svg, hostObj, index, hosts.length, vulns, onSelectHost);
  });

  container.appendChild(svg);
  container.appendChild(buildLegend());
}

window.Topology = { render };

})();
