// cve.js — best-effort CVE / exploit lead helpers for SecAssist.
// Pure Node CommonJS, no electron, no external deps.

// Matches a version-looking token, e.g. "2.4.29" or "7.6".
const versionPattern = /\d+\.\d[\w.]*/;

// Collapse internal whitespace and trim the ends.
function tidy(text) {
  return String(text || "").replace(/\s+/g, " ").trim();
}

// Parse an nmap-style service line into its parts (best-effort).
function parseServiceLine(line) {
  const result = { port: "", proto: "", service: "", product: "", version: "" };
  if (!line || typeof line !== "string") {
    return result;
  }

  const tokens = line.trim().split(/\s+/);
  if (tokens.length === 0 || tokens[0] === "") {
    return result;
  }

  // First token carries port/proto, e.g. "80/tcp".
  const portParts = tokens[0].split("/");
  result.port = portParts[0] || "";
  result.proto = portParts[1] || "";

  // Second token is the service name.
  const rest = tokens.slice(1);
  if (rest.length > 0) {
    result.service = rest[0];
  }

  // Words after the service are product, up to the first version-like token.
  const afterService = rest.slice(1);
  let versionIndex = -1;
  for (let i = 0; i < afterService.length; i++) {
    if (versionPattern.test(afterService[i])) {
      versionIndex = i;
      break;
    }
  }

  if (versionIndex === -1) {
    result.product = afterService.join(" ");
    result.version = "";
  } else {
    result.product = afterService.slice(0, versionIndex).join(" ");
    const match = afterService[versionIndex].match(versionPattern);
    result.version = match ? match[0] : "";
  }

  return result;
}

// Attach searchsploit + knowledge-base lookup strings to each service.
function enrich(services) {
  const list = Array.isArray(services) ? services : [];
  const enriched = [];

  for (let i = 0; i < list.length; i++) {
    const item = list[i] || {};
    const service = tidy(item.service);
    const product = tidy(item.product);
    const version = tidy(item.version);

    // Nothing to search for — skip.
    if (!product && !service) {
      continue;
    }

    const searchTarget = product || service;
    const searchsploit = tidy(`searchsploit ${searchTarget} ${version}`);
    const kbQuery = tidy(`${product} ${version} exploit cve`);

    enriched.push({ service, product, version, searchsploit, kbQuery });
  }

  return enriched;
}

// Build a human-readable summary of exploit leads.
function summarize(services) {
  const enriched = enrich(services);
  const lines = ["CVE / EXPLOIT LEADS:"];

  for (let i = 0; i < enriched.length; i++) {
    const item = enriched[i];
    const label = tidy(`${item.service} ${item.product} ${item.version}`);
    lines.push(`  ${label} → run: ${item.searchsploit} | kb: ${item.kbQuery}`);
  }

  return lines.join("\n");
}

module.exports = {
  parseServiceLine,
  enrich,
  summarize,
};
