// SecAssist detection-rule generators (YARA + Sigma). Pure Node, no deps.

// Sanitize a YARA rule name to [A-Za-z0-9_].
function sanitizeName(name) {
  const cleaned = String(name || '').replace(/[^A-Za-z0-9_]/g, '');
  return cleaned || 'secassist_rule';
}

// Escape backslashes first, then double-quotes, for a YARA string literal.
function escapeYaraString(value) {
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"');
}

// Build a YARA rule string from name/strings/condition.
function yaraRule({ name, strings, condition } = {}) {
  const ruleName = sanitizeName(name);
  const date = new Date().toISOString().slice(0, 10);
  const items = Array.isArray(strings) ? strings : [];

  const stringLines = items.map((value, index) => {
    return `        $s${index} = "${escapeYaraString(value)}"`;
  });

  const cond = condition && String(condition).trim() ? String(condition).trim() : 'any of them';

  const lines = [];
  lines.push(`rule ${ruleName}`);
  lines.push('{');
  lines.push('    meta:');
  lines.push('        author = "SecAssist"');
  lines.push(`        date = "${date}"`);
  lines.push('    strings:');
  for (const line of stringLines) {
    lines.push(line);
  }
  lines.push('    condition:');
  lines.push(`        ${cond}`);
  lines.push('}');

  return lines.join('\n');
}

// Render a scalar value for YAML (quote strings that need it).
function yamlScalar(value) {
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  const text = String(value);
  // Quote when empty or when characters would confuse a bare scalar.
  if (text === '' || /[:#"'{}\[\],&*?|<>=!%@`]/.test(text)) {
    return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return text;
}

// Build a Sigma rule as YAML text.
function sigmaRule({ title, product, service, selection } = {}) {
  const fields = selection && typeof selection === 'object' ? selection : {};

  const lines = [];
  lines.push(`title: ${yamlScalar(title || 'SecAssist Rule')}`);
  lines.push('status: experimental');
  lines.push('logsource:');
  if (product !== undefined && product !== null && String(product) !== '') {
    lines.push(`    product: ${yamlScalar(product)}`);
  }
  if (service !== undefined && service !== null && String(service) !== '') {
    lines.push(`    service: ${yamlScalar(service)}`);
  }
  lines.push('detection:');
  lines.push('    selection:');
  for (const key of Object.keys(fields)) {
    lines.push(`        ${key}: ${yamlScalar(fields[key])}`);
  }
  lines.push('    condition: selection');
  lines.push('level: medium');

  return lines.join('\n');
}

module.exports = {
  yaraRule,
  sigmaRule,
};
