// reportBuilder.js — pure string builders for pentest reports (Markdown, HTML, CSV).
// No fs/network/electron/requires. Never invents data; only renders what is passed.

"use strict";

// Severity ordering used across every section.
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"];

// Badge colors per severity for the HTML report.
const SEVERITY_COLOR = {
  critical: "#b4232a",
  high: "#d9534f",
  medium: "#e0a106",
  low: "#3a8dde",
  info: "#5a6472",
  unknown: "#6c757d",
};

// Normalize a severity value to a known bucket.
function normalizeSeverity(value) {
  const key = String(value ?? "unknown").trim().toLowerCase();
  return SEVERITY_ORDER.indexOf(key) === -1 ? "unknown" : key;
}

// Count findings per severity bucket.
function countBySeverity(findings) {
  const counts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    unknown: 0,
  };
  (findings ?? []).forEach((finding) => {
    const sev = normalizeSeverity(finding?.severity);
    counts[sev] += 1;
  });
  return counts;
}

// Group findings into ordered severity buckets.
function groupBySeverity(findings) {
  const groups = {
    critical: [],
    high: [],
    medium: [],
    low: [],
    info: [],
    unknown: [],
  };
  (findings ?? []).forEach((finding) => {
    const sev = normalizeSeverity(finding?.severity);
    groups[sev].push(finding);
  });
  return groups;
}

// Truncate evidence text to a safe length for embedding.
function truncate({ text, max }) {
  const value = String(text ?? "");
  if (value.length <= max) return value;
  return value.slice(0, max) + "… [truncated]";
}

// HTML-escape a value so tool output can't inject markup.
function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Build a 2-3 line executive overview from the counts.
function buildOverview({ counts, hostCount, vulnCount }) {
  const headline = counts.critical + counts.high;
  const lines = [];
  lines.push(
    `This assessment reviewed ${hostCount} host(s) and recorded ${vulnCount} finding(s).`
  );
  if (headline > 0) {
    lines.push(
      `${headline} finding(s) rated high or critical require prompt remediation (${counts.critical} critical, ${counts.high} high).`
    );
  } else {
    lines.push("No high or critical findings were recorded during this assessment.");
  }
  lines.push(
    `Remaining findings: ${counts.medium} medium, ${counts.low} low, ${counts.info} informational, ${counts.unknown} unclassified.`
  );
  return lines;
}

// Resolve summary counts, preferring passed summary but falling back to derived.
function resolveSummary({ data, counts }) {
  const hostCount = data?.summary?.hostCount ?? (data?.hosts ?? []).length;
  const vulnCount = data?.summary?.vulnCount ?? (data?.findings ?? []).length;
  const bySeverity = data?.summary?.bySeverity ?? counts;
  return { hostCount, vulnCount, bySeverity };
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

function buildMarkdown(data) {
  const findings = data?.findings ?? [];
  const hosts = data?.hosts ?? [];
  const counts = countBySeverity(findings);
  const groups = groupBySeverity(findings);
  const { hostCount, vulnCount, bySeverity } = resolveSummary({ data, counts });

  const out = [];

  // Title + metadata.
  out.push(`# ${data?.title ?? "Penetration Test Report"}`);
  out.push("");
  out.push(`- **Target:** ${data?.target ?? "N/A"}`);
  out.push(`- **Operator:** ${data?.operator ?? "N/A"}`);
  out.push(`- **Date:** ${data?.date ?? "N/A"}`);
  out.push("");

  // Executive summary.
  out.push("## Executive summary");
  out.push("");
  SEVERITY_ORDER.forEach((sev) => {
    out.push(`- **${sev.toUpperCase()}:** ${bySeverity?.[sev] ?? 0}`);
  });
  out.push("");
  buildOverview({ counts: bySeverity, hostCount, vulnCount }).forEach((line) => {
    out.push(line);
    out.push("");
  });

  // Scope.
  out.push("## Scope");
  out.push("");
  out.push(`- **Target:** ${data?.target ?? "N/A"}`);
  out.push(`- **Hosts in scope:** ${hostCount}`);
  out.push("");

  // Findings by severity.
  out.push("## Findings by severity");
  out.push("");
  if (findings.length === 0) {
    out.push("No findings.");
    out.push("");
  } else {
    SEVERITY_ORDER.forEach((sev) => {
      const bucket = groups?.[sev] ?? [];
      bucket.forEach((finding) => {
        out.push(`### [${sev.toUpperCase()}] ${finding?.title ?? "Untitled finding"}`);
        out.push("");
        out.push(`- **CVE:** ${finding?.cve ?? "N/A"}`);
        out.push(`- **Asset:** ${finding?.asset ?? "N/A"}`);
        out.push(`- **Confidence:** ${finding?.confidence ?? "N/A"}`);
        out.push(`- **Source:** ${finding?.source ?? "N/A"}`);
        out.push("");
        out.push("**Evidence:**");
        out.push("");
        out.push("```");
        out.push(truncate({ text: finding?.evidence ?? "No evidence provided", max: 500 }));
        out.push("```");
        out.push("");
        out.push(`**Remediation:** ${finding?.remediation ?? "No remediation provided"}`);
        out.push("");
      });
    });
  }

  // Hosts & services.
  out.push("## Hosts & services");
  out.push("");
  if (hosts.length === 0) {
    out.push("No hosts.");
    out.push("");
  } else {
    hosts.forEach((entry) => {
      out.push(`### ${entry?.host ?? "Unknown host"}`);
      out.push("");
      const ports = entry?.ports ?? [];
      if (ports.length === 0) {
        out.push("- No open ports recorded");
      } else {
        ports.forEach((p) => {
          const service = p?.service ?? "unknown";
          const product = p?.product ? ` (${p.product})` : "";
          out.push(`- **${p?.port ?? "?"}/${service}**${product}`);
        });
      }
      out.push("");
    });
  }

  // Assessment timeline.
  out.push("## Assessment timeline");
  out.push("");
  out.push(`- **${data?.date ?? "N/A"}** — Assessment performed by ${data?.operator ?? "N/A"}`);
  out.push("");

  // Appendix.
  out.push("## Appendix: raw counts");
  out.push("");
  out.push(`- **Hosts:** ${hostCount}`);
  out.push(`- **Findings:** ${vulnCount}`);
  SEVERITY_ORDER.forEach((sev) => {
    out.push(`- **${sev}:** ${bySeverity?.[sev] ?? 0}`);
  });
  out.push("");

  return out.join("\n");
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

// Render a colored severity badge.
function severityBadge(severity) {
  const sev = normalizeSeverity(severity);
  const color = SEVERITY_COLOR?.[sev] ?? SEVERITY_COLOR.unknown;
  return `<span class="badge" style="background:${color}">${esc(sev.toUpperCase())}</span>`;
}

// Inline stylesheet — dark, clean, printable.
function htmlStyle() {
  return [
    "body{margin:0;background:#0f1419;color:#d6dde6;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;line-height:1.5;}",
    ".wrap{max-width:960px;margin:0 auto;padding:32px 20px;}",
    "h1{font-size:28px;margin:0 0 8px;color:#f2f5f8;border-bottom:2px solid #2a3340;padding-bottom:12px;}",
    "h2{font-size:21px;margin:36px 0 12px;color:#eaf0f6;border-bottom:1px solid #2a3340;padding-bottom:6px;}",
    "h3{font-size:16px;margin:24px 0 8px;color:#f2f5f8;}",
    ".meta{color:#9aa7b4;font-size:14px;margin-bottom:4px;}",
    ".badge{display:inline-block;padding:2px 9px;border-radius:4px;color:#fff;font-size:12px;font-weight:600;letter-spacing:.4px;vertical-align:middle;margin-right:8px;}",
    "table{border-collapse:collapse;width:100%;margin:8px 0;font-size:14px;}",
    "th,td{text-align:left;padding:6px 10px;border:1px solid #2a3340;}",
    "th{background:#1a212b;color:#c7d1dc;width:160px;}",
    "pre{background:#0a0e12;border:1px solid #2a3340;border-radius:6px;padding:12px;overflow:auto;font-size:13px;color:#b8e0c4;white-space:pre-wrap;word-break:break-word;}",
    "ul{margin:6px 0;padding-left:22px;}",
    ".finding{background:#161c24;border:1px solid #2a3340;border-left:4px solid #3a8dde;border-radius:6px;padding:16px 18px;margin:16px 0;}",
    ".counts{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0;}",
    ".count{background:#161c24;border:1px solid #2a3340;border-radius:6px;padding:10px 16px;min-width:90px;}",
    ".count .n{font-size:22px;font-weight:700;color:#f2f5f8;}",
    ".count .l{font-size:12px;color:#9aa7b4;text-transform:uppercase;letter-spacing:.5px;}",
    ".empty{color:#9aa7b4;font-style:italic;}",
    "@media print{body{background:#fff;color:#000;}.wrap{max-width:none;}pre{background:#f4f4f4;color:#000;}}",
  ].join("");
}

// Build the executive summary counts block.
function htmlCounts(bySeverity) {
  const cards = SEVERITY_ORDER.map((sev) => {
    const color = SEVERITY_COLOR?.[sev] ?? SEVERITY_COLOR.unknown;
    return [
      '<div class="count" style="border-left:4px solid ' + color + '">',
      '<div class="n">' + esc(bySeverity?.[sev] ?? 0) + "</div>",
      '<div class="l">' + esc(sev) + "</div>",
      "</div>",
    ].join("");
  }).join("");
  return '<div class="counts">' + cards + "</div>";
}

// Render one finding card.
function htmlFinding(finding) {
  const parts = [];
  parts.push('<div class="finding">');
  parts.push(
    "<h3>" + severityBadge(finding?.severity) + esc(finding?.title ?? "Untitled finding") + "</h3>"
  );
  parts.push("<table>");
  parts.push("<tr><th>CVE</th><td>" + esc(finding?.cve ?? "N/A") + "</td></tr>");
  parts.push("<tr><th>Asset</th><td>" + esc(finding?.asset ?? "N/A") + "</td></tr>");
  parts.push("<tr><th>Confidence</th><td>" + esc(finding?.confidence ?? "N/A") + "</td></tr>");
  parts.push("<tr><th>Source</th><td>" + esc(finding?.source ?? "N/A") + "</td></tr>");
  parts.push("</table>");
  parts.push("<p><strong>Evidence</strong></p>");
  parts.push(
    "<pre>" + esc(truncate({ text: finding?.evidence ?? "No evidence provided", max: 500 })) + "</pre>"
  );
  parts.push(
    "<p><strong>Remediation:</strong> " + esc(finding?.remediation ?? "No remediation provided") + "</p>"
  );
  parts.push("</div>");
  return parts.join("");
}

// Render one host block.
function htmlHost(entry) {
  const parts = [];
  parts.push("<h3>" + esc(entry?.host ?? "Unknown host") + "</h3>");
  const ports = entry?.ports ?? [];
  if (ports.length === 0) {
    parts.push('<p class="empty">No open ports recorded</p>');
    return parts.join("");
  }
  const items = ports.map((p) => {
    const service = esc(p?.service ?? "unknown");
    const product = p?.product ? " (" + esc(p.product) + ")" : "";
    return "<li><strong>" + esc(p?.port ?? "?") + "/" + service + "</strong>" + product + "</li>";
  }).join("");
  parts.push("<ul>" + items + "</ul>");
  return parts.join("");
}

function buildHtml(data) {
  const findings = data?.findings ?? [];
  const hosts = data?.hosts ?? [];
  const counts = countBySeverity(findings);
  const groups = groupBySeverity(findings);
  const { hostCount, vulnCount, bySeverity } = resolveSummary({ data, counts });

  const body = [];

  // Title + metadata.
  body.push("<h1>" + esc(data?.title ?? "Penetration Test Report") + "</h1>");
  body.push('<div class="meta"><strong>Target:</strong> ' + esc(data?.target ?? "N/A") + "</div>");
  body.push('<div class="meta"><strong>Operator:</strong> ' + esc(data?.operator ?? "N/A") + "</div>");
  body.push('<div class="meta"><strong>Date:</strong> ' + esc(data?.date ?? "N/A") + "</div>");

  // Executive summary.
  body.push("<h2>Executive summary</h2>");
  body.push(htmlCounts(bySeverity));
  buildOverview({ counts: bySeverity, hostCount, vulnCount }).forEach((line) => {
    body.push("<p>" + esc(line) + "</p>");
  });

  // Scope.
  body.push("<h2>Scope</h2>");
  body.push("<table>");
  body.push("<tr><th>Target</th><td>" + esc(data?.target ?? "N/A") + "</td></tr>");
  body.push("<tr><th>Hosts in scope</th><td>" + esc(hostCount) + "</td></tr>");
  body.push("</table>");

  // Findings by severity.
  body.push("<h2>Findings by severity</h2>");
  if (findings.length === 0) {
    body.push('<p class="empty">No findings.</p>');
  } else {
    SEVERITY_ORDER.forEach((sev) => {
      (groups?.[sev] ?? []).forEach((finding) => {
        body.push(htmlFinding(finding));
      });
    });
  }

  // Hosts & services.
  body.push("<h2>Hosts &amp; services</h2>");
  if (hosts.length === 0) {
    body.push('<p class="empty">No hosts.</p>');
  } else {
    hosts.forEach((entry) => {
      body.push(htmlHost(entry));
    });
  }

  // Assessment timeline.
  body.push("<h2>Assessment timeline</h2>");
  body.push(
    "<ul><li><strong>" + esc(data?.date ?? "N/A") + "</strong> — Assessment performed by " +
      esc(data?.operator ?? "N/A") + "</li></ul>"
  );

  // Appendix.
  body.push("<h2>Appendix: raw counts</h2>");
  body.push("<table>");
  body.push("<tr><th>Hosts</th><td>" + esc(hostCount) + "</td></tr>");
  body.push("<tr><th>Findings</th><td>" + esc(vulnCount) + "</td></tr>");
  SEVERITY_ORDER.forEach((sev) => {
    body.push("<tr><th>" + esc(sev) + "</th><td>" + esc(bySeverity?.[sev] ?? 0) + "</td></tr>");
  });
  body.push("</table>");

  const doc = [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    "<title>" + esc(data?.title ?? "Penetration Test Report") + "</title>",
    "<style>" + htmlStyle() + "</style>",
    "</head>",
    "<body>",
    '<div class="wrap">',
    body.join("\n"),
    "</div>",
    "</body>",
    "</html>",
  ];

  return doc.join("\n");
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

// Quote one CSV field: strip newlines, double embedded quotes, wrap in quotes.
function csvField(value) {
  const cleaned = String(value ?? "").replace(/[\r\n]+/g, " ");
  return '"' + cleaned.replace(/"/g, '""') + '"';
}

function buildCsv(findings) {
  const header = "severity,title,cve,asset,confidence,source,remediation";
  const rows = [header];
  (findings ?? []).forEach((finding) => {
    const cells = [
      normalizeSeverity(finding?.severity),
      finding?.title ?? "",
      finding?.cve ?? "",
      finding?.asset ?? "",
      finding?.confidence ?? "",
      finding?.source ?? "",
      finding?.remediation ?? "",
    ].map(csvField);
    rows.push(cells.join(","));
  });
  return rows.join("\n");
}

module.exports = {
  buildMarkdown,
  buildHtml,
  buildCsv,
  esc,
};
