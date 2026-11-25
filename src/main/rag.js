const fs = require('fs');
const path = require('path');
const extractZip = require('extract-zip');
const { workDir } = require('./config');
const { downloadFile } = require('./download');

// Public corpora for the offline knowledge base
const SOURCES = [
  { name: 'files_exploits.csv', url: 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv' },
  { name: 'hacktricks.zip', url: 'https://github.com/HackTricks-wiki/hacktricks/archive/refs/heads/master.zip' },
];

const MAX_CHUNKS = 60000;      // cap so the index stays loadable
const CHUNK_CHARS = 1200;      // target size of one markdown chunk
const TOP_K = 5;               // chunks injected per query
const STOP = new Set(['the', 'a', 'an', 'and', 'or', 'of', 'to', 'in', 'is', 'for', 'on', 'with', 'this', 'that', 'it', 'as', 'be', 'by', 'are', 'from', 'can', 'you', 'your', 'if', 'at', 'we']);

let index = null;             // { docs:[{title,text,source}], df:{term:count}, postings:{term:[[docId,tf]]}, avgLen, lengths:[] }

function ragDir() {
  return path.join(workDir(), 'rag');
}

// Clears in-memory caches so a project switch reloads that project's index
function resetCaches() {
  index = null;
  vectors = null;
}

function indexPath() {
  return path.join(ragDir(), 'index.json');
}

function tokenize(text) {
  return (text.toLowerCase().match(/[a-z0-9_.+/-]{2,}/g) || []).filter((t) => !STOP.has(t));
}

// Split a markdown doc into heading-aware chunks
function chunkMarkdown(text, source) {
  const chunks = [];
  const sections = text.split(/\n(?=#{1,4}\s)/);
  for (const section of sections) {
    const heading = section.match(/^#{1,4}\s+(.*)/)?.[1]?.trim() || '';
    for (let i = 0; i < section.length; i += CHUNK_CHARS) {
      const body = section.slice(i, i + CHUNK_CHARS).trim();
      if (body.length > 40) {
        chunks.push({ title: `${source}${heading ? ` :: ${heading}` : ''}`, text: body, source });
      }
    }
  }
  return chunks;
}

// One searchable doc per exploit-db CSV row (description + metadata, like searchsploit)
function chunkExploitCsv(csv, source) {
  const lines = csv.split('\n');
  const header = lines[0].split(',');
  const col = (name) => header.indexOf(name);
  const idI = col('id');
  const fileI = col('file');
  const descI = col('description');
  const dateI = col('date_published') >= 0 ? col('date_published') : col('date');
  const authI = col('author');
  const typeI = col('type');
  const platI = col('platform');
  const chunks = [];
  for (let i = 1; i < lines.length; i++) {
    const row = parseCsvLine(lines[i]);
    if (!row[descI]) {
      continue;
    }
    const text = `EDB-${row[idI]} | ${row[descI]} | platform:${row[platI]} type:${row[typeI]} `
      + `date:${row[dateI]} author:${row[authI]} | path:${row[fileI]}`;
    chunks.push({ title: `exploit-db EDB-${row[idI]}`, text, source });
  }
  return chunks;
}

function parseCsvLine(line) {
  const out = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQ && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQ = !inQ;
      }
    } else if (ch === ',' && !inQ) {
      out.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out;
}

function buildIndex(docs) {
  const capped = docs.slice(0, MAX_CHUNKS);
  const df = {};
  const postings = {};
  const lengths = [];
  capped.forEach((doc, docId) => {
    const terms = tokenize(`${doc.title} ${doc.text}`);
    lengths[docId] = terms.length;
    const tf = {};
    for (const term of terms) {
      tf[term] = (tf[term] || 0) + 1;
    }
    for (const term of Object.keys(tf)) {
      df[term] = (df[term] || 0) + 1;
      (postings[term] = postings[term] || []).push([docId, tf[term]]);
    }
  });
  const avgLen = lengths.reduce((a, b) => a + b, 0) / (lengths.length || 1);
  return { docs: capped, df, postings, lengths, avgLen };
}

// BM25 scoring
function search(query, k = TOP_K) {
  if (!index || !index.docs.length) {
    return [];
  }
  const K1 = 1.5;
  const B = 0.75;
  const N = index.docs.length;
  const scores = {};
  for (const term of new Set(tokenize(query))) {
    const list = index.postings[term];
    if (!list) {
      continue;
    }
    const idf = Math.log(1 + (N - index.df[term] + 0.5) / (index.df[term] + 0.5));
    for (const [docId, tf] of list) {
      const norm = tf * (K1 + 1) / (tf + K1 * (1 - B + B * index.lengths[docId] / index.avgLen));
      scores[docId] = (scores[docId] || 0) + idf * norm;
    }
  }
  return Object.entries(scores)
    .sort((a, b) => b[1] - a[1])
    .slice(0, k)
    .map(([docId]) => index.docs[docId]);
}

function loadIndex() {
  if (index) {
    return index;
  }
  try {
    index = JSON.parse(fs.readFileSync(indexPath(), 'utf8'));
  } catch (err) {
    index = null;
  }
  return index;
}

function ingestFolder(dir) {
  const docs = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(md|markdown)$/i.test(entry.name)) {
        const rel = path.relative(dir, full).replace(/\\/g, '/');
        docs.push(...chunkMarkdown(fs.readFileSync(full, 'utf8'), rel));
      } else if (/files_exploits\.csv$/i.test(entry.name)) {
        docs.push(...chunkExploitCsv(fs.readFileSync(full, 'utf8'), 'exploit-db'));
      }
    }
  };
  walk(dir);
  index = buildIndex(docs);
  fs.mkdirSync(ragDir(), { recursive: true });
  fs.writeFileSync(indexPath(), JSON.stringify(index));
  return { chunks: index.docs.length };
}

function sourcesDir() {
  return path.join(ragDir(), 'sources');
}

function vectorsPath() {
  return path.join(ragDir(), 'vectors.json');
}

let vectors = null;

function loadVectors() {
  if (vectors) {
    return vectors;
  }
  try {
    vectors = JSON.parse(fs.readFileSync(vectorsPath(), 'utf8'));
  } catch (err) {
    vectors = null;
  }
  return vectors;
}

// Computes and stores one vector per indexed chunk, in batches
async function embedAndStore({ embedFn, batchSize = 32, onProgress } = {}) {
  loadIndex();
  if (!index?.docs?.length) {
    throw new Error('Build the text index first (ingest HackTricks/exploit-db)');
  }
  const out = [];
  for (let i = 0; i < index.docs.length; i += batchSize) {
    const batch = index.docs.slice(i, i + batchSize).map((doc) => `${doc.title}\n${doc.text}`);
    const vecs = await embedFn(batch);
    out.push(...vecs);
    onProgress?.({ done: Math.min(i + batchSize, index.docs.length), total: index.docs.length });
  }
  vectors = out;
  fs.mkdirSync(ragDir(), { recursive: true });
  fs.writeFileSync(vectorsPath(), JSON.stringify(out));
  return { vectors: out.length };
}

function cosine(a, b) {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  return dot / (Math.sqrt(na) * Math.sqrt(nb) || 1);
}

// Hybrid: normalized BM25 + cosine on the query vector
function hybridSearch(query, queryVec, k = TOP_K) {
  loadIndex();
  loadVectors();
  if (!index?.docs?.length) {
    return [];
  }
  const bm25 = {};
  search(query, index.docs.length).forEach((doc, rank, arr) => {
    bm25[index.docs.indexOf(doc)] = 1 - rank / arr.length;   // rank → 1..0
  });
  const scores = index.docs.map((doc, id) => {
    const lexical = bm25[id] || 0;
    const semantic = (vectors && queryVec) ? Math.max(0, cosine(queryVec, vectors[id])) : 0;
    return { doc, score: 0.5 * lexical + 0.5 * semantic };
  });
  return scores
    .filter((s) => s.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, k)
    .map((s) => s.doc);
}

// Downloads the public corpora, extracts any zip, then rebuilds the index
async function downloadSources({ sources, onProgress } = {}) {
  const list = sources || SOURCES;
  const dir = sourcesDir();
  fs.mkdirSync(dir, { recursive: true });
  for (const src of list) {
    const dest = path.join(dir, src.name);
    await downloadFile({
      url: src.url,
      dest,
      onProgress: (p) => onProgress?.({ name: src.name, ...p }),
    });
    if (src.name.endsWith('.zip')) {
      await extractZip(dest, { dir });
      fs.rmSync(dest, { force: true });
    }
  }
  return ingestFolder(dir);
}

function status() {
  loadIndex();
  return { ready: Boolean(index?.docs?.length), chunks: index?.docs?.length || 0 };
}

// Injected into the prompt: grounded reference snippets for the current context
function ragNote(contextText) {
  loadIndex();
  const hits = search(contextText);
  if (!hits.length) {
    return '';
  }
  const blocks = hits.map((hit) => `### ${hit.title}\n${hit.text}`);
  return 'REFERENCE (from your offline HackTricks / exploit-db index — use these facts, cite the source title, do not invent beyond them):\n'
    + blocks.join('\n\n');
}

module.exports = { ingestFolder, downloadSources, search, hybridSearch, embedAndStore, cosine, status, ragNote, loadIndex, loadVectors, resetCaches, SOURCES };
