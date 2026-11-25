const fs = require('fs');
const path = require('path');
const { workDir } = require('./config');

function auditPath() {
  return path.join(workDir(), 'audit.log');
}

// Append-only JSONL record of every command attempt
function appendAudit(entry) {
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry });
  try {
    fs.appendFileSync(auditPath(), `${line}\n`);
  } catch (err) {
    // Auditing must never break a run
  }
}

function readAudit(limit = 200) {
  try {
    const lines = fs.readFileSync(auditPath(), 'utf8').trim().split('\n');
    return lines.slice(-limit).reverse().map((line) => {
      try {
        return JSON.parse(line);
      } catch (err) {
        return { raw: line };
      }
    });
  } catch (err) {
    return [];
  }
}

module.exports = { appendAudit, readAudit };
