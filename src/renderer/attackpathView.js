(function () {
// Attack-path renderer — left-to-right chain from real scan inventory.
// Vanilla DOM + inline SVG. No frameworks, no innerHTML with data.

const SVG_NS = "http://www.w3.org/2000/svg";

const SCANNER_X = 80;
const HOST_X = 430;
const VULN_X = 780;
const SCANNER_R = 24;
const HOST_R = 18;
const VULN_R = 14;
const ROW_HEIGHT = 70;
const BASE_HEIGHT = 120;
const LABEL_TRUNCATE = 22;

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

// Truncate a label for display.
function truncate(value) {
  const str = value == null ? "" : String(value);
  if (str.length <= LABEL_TRUNCATE) {
    return str;
  }
  return str.slice(0, LABEL_TRUNCATE) + "…";
}

// Build the header block.
function buildHeader() {
  const header = document.createElement("div");
  header.className = "dash-header";

  const h1 = document.createElement("h1");
  h1.textContent = "Attack Path";

  const sub = document.createElement("p");
  sub.className = "dash-sub";
  sub.textContent = "Chained from your scan results — scanner → hosts → findings.";

  header.appendChild(h1);
  header.appendChild(sub);
  return header;
}

// Map a severity string to its class + fill color.
function severityStyle(severity) {
  const value = (severity == null ? "" : String(severity)).trim().toLowerCase();
  if (value === "critical" || value === "high") {
    return { cls: "ap-node-crit", fill: "#dc2626" };
  }
  if (value === "medium") {
    return { cls: "ap-node-med", fill: "#f59e0b" };
  }
  // low / info / unknown / anything else → muted
  return { cls: "ap-node-low", fill: "#64748b" };
}

// Label for a vuln node: prefer cve, else a short title slice.
function vulnLabel(vuln) {
  const cve = vuln?.cve;
  if (typeof cve === "string" && cve.trim().length) {
    return truncate(cve.trim());
  }
  return truncate(vuln?.title);
}

// Find the host-entry index whose label is contained in the vuln asset.
function hostIndexForVuln(vuln, hostEntries) {
  const asset = vuln?.asset;
  if (typeof asset === "string") {
    for (let i = 0; i < hostEntries.length; i++) {
      const label = hostEntries?.[i]?.label;
      if (label && !hostEntries?.[i]?.synthetic && asset.indexOf(label) !== -1) {
        return i;
      }
    }
  }
  // No match → attach to the scanner-most host (or the synthetic target at index 0).
  return 0;
}

// Evenly spaced y positions for a column of `count` nodes within `height`.
function columnY(count, height) {
  const ys = [];
  if (count <= 0) {
    return ys;
  }
  const top = 80;
  const bottom = height - 40;
  const span = bottom - top;
  for (let i = 0; i < count; i++) {
    const y = count === 1 ? height / 2 : top + (span * i) / (count - 1);
    ys.push(y);
  }
  return ys;
}

// Draw an edge line between two points.
function buildEdge(svg, x1, y1, x2, y2) {
  const edge = svgEl("line", {
    class: "ap-edge",
    x1: x1,
    y1: y1,
    x2: x2,
    y2: y2,
    stroke: "#94a3b8",
    "stroke-width": 1.5,
  });
  svg.appendChild(edge);
}

// Draw the single scanner node.
function buildScanner(svg, centerY) {
  const circle = svgEl("circle", {
    class: "ap-scanner",
    cx: SCANNER_X,
    cy: centerY,
    r: SCANNER_R,
    fill: "#2563eb",
    stroke: "#1e3a8a",
    "stroke-width": 2,
  });
  svg.appendChild(circle);

  const label = svgText("Scanner", {
    class: "ap-label",
    x: SCANNER_X,
    y: centerY + SCANNER_R + 16,
    "text-anchor": "middle",
    fill: "#e2e8f0",
    "font-size": 11,
  });
  svg.appendChild(label);
}

// Draw a host node with its label.
function buildHost(svg, entry, y) {
  const circle = svgEl("circle", {
    class: "ap-host",
    cx: HOST_X,
    cy: y,
    r: HOST_R,
    fill: "#10b981",
    stroke: "#0f172a",
    "stroke-width": 1.5,
  });
  svg.appendChild(circle);

  const label = svgText(truncate(entry?.label), {
    class: "ap-label",
    x: HOST_X,
    y: y + HOST_R + 15,
    "text-anchor": "middle",
    fill: "#e2e8f0",
    "font-size": 11,
  });
  svg.appendChild(label);
}

// Draw a vuln node (severity-colored) with its label.
function buildVuln(svg, vuln, y) {
  const style = severityStyle(vuln?.severity);

  const circle = svgEl("circle", {
    class: "ap-node " + style.cls,
    cx: VULN_X,
    cy: y,
    r: VULN_R,
    fill: style.fill,
    stroke: "#0f172a",
    "stroke-width": 1.5,
  });
  svg.appendChild(circle);

  const label = svgText(vulnLabel(vuln), {
    class: "ap-label",
    x: VULN_X,
    y: y + VULN_R + 15,
    "text-anchor": "middle",
    fill: "#e2e8f0",
    "font-size": 10,
  });
  svg.appendChild(label);
}

// Build the severity legend.
function buildLegend() {
  const legend = document.createElement("div");
  legend.className = "ap-legend";

  const crit = document.createElement("span");
  crit.textContent = "Red: critical / high";

  const med = document.createElement("span");
  med.textContent = "Amber: medium";

  const low = document.createElement("span");
  low.textContent = "Muted: low / info / unknown";

  legend.appendChild(crit);
  legend.appendChild(med);
  legend.appendChild(low);
  return legend;
}

// Render the attack path into the container from real inventory.
function render({ container, inventory }) {
  if (!container) {
    return;
  }

  container.replaceChildren();
  container.appendChild(buildHeader());

  const hosts = Array.isArray(inventory?.hosts) ? inventory?.hosts : [];
  const vulns = Array.isArray(inventory?.vulns) ? inventory?.vulns : [];

  // Nothing discovered yet.
  if (!hosts.length && !vulns.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No data yet. Run scans; discovered hosts and findings will chain here.";
    container.appendChild(empty);
    return;
  }

  // Host column entries from real hosts; a synthetic target when none exist.
  const hostEntries = hosts.map((hostObj) => ({ label: String(hostObj?.host ?? ""), synthetic: false }));
  if (!hostEntries.length) {
    hostEntries.push({ label: "target", synthetic: true });
  }

  // Assign each vuln to a host, keeping original order for a stable grouping.
  const assigned = vulns.map((vuln, index) => ({
    vuln: vuln,
    hostIndex: hostIndexForVuln(vuln, hostEntries),
    order: index,
  }));
  assigned.sort((a, b) => (a.hostIndex - b.hostIndex) || (a.order - b.order));

  const maxRows = Math.max(hostEntries.length, assigned.length);
  const height = BASE_HEIGHT + ROW_HEIGHT * maxRows;
  const centerY = height / 2;

  const svg = svgEl("svg", {
    class: "ap-svg",
    viewBox: "0 0 900 " + height,
    preserveAspectRatio: "xMidYMid meet",
  });

  const hostYs = columnY(hostEntries.length, height);
  const vulnYs = columnY(assigned.length, height);

  // Edges first so nodes draw on top.
  hostEntries.forEach((entry, index) => {
    buildEdge(svg, SCANNER_X, centerY, HOST_X, hostYs?.[index]);
  });
  assigned.forEach((item, index) => {
    const hostY = hostYs?.[item?.hostIndex];
    buildEdge(svg, HOST_X, hostY, VULN_X, vulnYs?.[index]);
  });

  // Nodes.
  buildScanner(svg, centerY);
  hostEntries.forEach((entry, index) => {
    buildHost(svg, entry, hostYs?.[index]);
  });
  assigned.forEach((item, index) => {
    buildVuln(svg, item?.vuln, vulnYs?.[index]);
  });

  container.appendChild(svg);
  container.appendChild(buildLegend());
}

window.AttackPath = { render };

})();
