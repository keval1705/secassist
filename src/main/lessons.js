const fs = require('fs');
const path = require('path');
const { workDir } = require('./config');

const MAX_LESSONS = 500;
const MAX_INJECT = 6;

function lessonsPath() {
  return path.join(workDir(), 'lessons.json');
}

function readAll() {
  try {
    return JSON.parse(fs.readFileSync(lessonsPath(), 'utf8'));
  } catch (err) {
    return [];
  }
}

function writeAll(list) {
  fs.writeFileSync(lessonsPath(), JSON.stringify(list.slice(-MAX_LESSONS), null, 2));
}

// Tags = tool/binary names, flags of interest, hosts and IPs seen in a command
function tagsFrom(text) {
  const tags = new Set();
  const lower = (text || '').toLowerCase();
  const tools = ['nmap', 'gobuster', 'ffuf', 'feroxbuster', 'dirb', 'dirsearch', 'nikto', 'whatweb',
    'wpscan', 'nuclei', 'sqlmap', 'hydra', 'medusa', 'john', 'hashcat', 'msfconsole', 'msfvenom',
    'searchsploit', 'enum4linux', 'smbclient', 'smbmap', 'crackmapexec', 'netexec', 'rpcclient',
    'aircrack-ng', 'wifite', 'reaver', 'ssh', 'ftp', 'rtsp', 'curl', 'wfuzz'];
  for (const tool of tools) {
    if (lower.includes(tool)) {
      tags.add(tool);
    }
  }
  for (const match of lower.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)) {
    tags.add(match[0]);
  }
  for (const match of lower.matchAll(/\b(apache|nginx|iis|wordpress|php|tomcat|mysql|mssql|smb|ssh|ftp|rdp|onvif)\b/g)) {
    tags.add(match[1]);
  }
  return [...tags];
}

function addLesson({ target, command, outcome, note }) {
  const list = readAll();
  list.push({
    id: Date.now(),
    ts: new Date().toISOString(),
    target: (target || '').slice(0, 120),
    command: (command || '').slice(0, 400),
    outcome,
    note: (note || '').slice(0, 400),
    tags: tagsFrom(`${command} ${target} ${note}`),
  });
  writeAll(list);
  return list.length;
}

// Lessons whose tags appear in the current context, newest first
function findLessons(contextText) {
  const ctx = (contextText || '').toLowerCase();
  const matched = readAll().filter((lesson) => lesson.tags.some((tag) => ctx.includes(tag)));
  return matched.slice(-MAX_INJECT).reverse();
}

function lessonsNote(contextText) {
  const matched = findLessons(contextText);
  if (!matched.length) {
    return '';
  }
  const lines = matched.map((lesson) => {
    const verdict = lesson.outcome === 'worked' ? 'WORKED' : 'FAILED';
    return `- [${verdict}] ${lesson.command}${lesson.note ? ` — ${lesson.note}` : ''}`;
  });
  return 'PAST LESSONS from your earlier authorized runs (prefer what worked, avoid repeating what failed):\n'
    + lines.join('\n');
}

module.exports = { addLesson, findLessons, lessonsNote, readAll };
