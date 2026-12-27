'use strict';
/*
 * Memory-store readers (Node only, zero dependencies).
 *
 * Supported, each verified against a sample file in the test suite:
 * - Markdown / plain text (.md, .markdown, .mdx, .txt, .prompt): the whole
 *   file is one record.
 * - JSON (.json): string values of known text fields (content, text,
 *   memory, value, note, summary, prompt, instruction) anywhere in the
 *   structure, identified by JSON path. If no known field exists, string
 *   values of 20+ characters are used instead. This covers the common
 *   shapes: arrays of memory objects, { memories: [...] }, and chat
 *   message arrays.
 * - JSON Lines (.jsonl, .ndjson): one JSON value per line, same field
 *   rules per line. Corrupt lines are reported and skipped, never fatal.
 * - SQLite (.db, .sqlite, .sqlite3, or the SQLite file header): read-only.
 *   Uses node:sqlite when the runtime provides it (Node >= 22.5), else
 *   the sqlite3 command-line tool in read-only mode when present. If
 *   neither is available the result says so explicitly instead of
 *   silently passing. Text columns of user tables are read with row and
 *   length caps; blobs are skipped.
 *
 * Explicitly NOT supported: vector-database binary formats (FAISS,
 * Chroma, LanceDB, ...), encrypted stores, and remote memory APIs.
 * Those need their own export to one of the formats above first.
 *
 * Corrupt input never throws out of extractRecords/scanStore: problems
 * land in `errors` with the location, and the rest is still scanned.
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const TEXT_FIELDS = ['content', 'text', 'memory', 'value', 'note', 'summary', 'prompt', 'instruction'];
const STORE_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.prompt', '.json',
  '.jsonl', '.ndjson', '.db', '.sqlite', '.sqlite3']);
const MAX_ROWS_PER_TABLE = 10000;
const MAX_RECORD_CHARS = 512 * 1024;
const SQLITE_HEADER = 'SQLite format 3\0';

function detectFormat(file, buf) {
  if (buf && buf.length >= SQLITE_HEADER.length &&
      buf.subarray(0, SQLITE_HEADER.length).toString('latin1') === SQLITE_HEADER) return 'sqlite';
  const ext = path.extname(file).toLowerCase();
  if (ext === '.json') return 'json';
  if (ext === '.jsonl' || ext === '.ndjson') return 'jsonl';
  if (ext === '.db' || ext === '.sqlite' || ext === '.sqlite3') return 'sqlite';
  if (STORE_EXT.has(ext)) return 'text';
  return null;
}

function collectStrings(value, at, known, fallback) {
  if (typeof value === 'string') {
    if (value.length >= 20) fallback.push({ id: at, text: value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => collectStrings(v, `${at}[${i}]`, known, fallback));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const childAt = at ? `${at}.${k}` : k;
      if (TEXT_FIELDS.includes(k.toLowerCase()) && typeof v === 'string' && v.trim()) {
        known.push({ id: childAt, text: v });
      } else {
        collectStrings(v, childAt, known, fallback);
      }
    }
  }
}

function recordsFromValue(value, prefix) {
  const known = [], fallback = [];
  collectStrings(value, prefix || '', known, fallback);
  return known.length ? known : fallback;
}

function quoteIdent(name) {
  return '"' + String(name).replace(/"/g, '""') + '"';
}

function sqliteViaNode(file) {
  let DatabaseSync;
  try { ({ DatabaseSync } = require('node:sqlite')); } catch { return null; }
  if (!DatabaseSync) return null;
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    const tables = db.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).all().map(r => r.name);
    const records = [], errors = [];
    for (const table of tables) {
      const cols = db.prepare(`PRAGMA table_info(${quoteIdent(table)})`).all()
        .filter(c => !c.type || /char|text|clob/i.test(c.type))
        .map(c => c.name);
      if (!cols.length) continue;
      const sql = `SELECT rowid AS __rowid, ${cols.map(quoteIdent).join(', ')} ` +
        `FROM ${quoteIdent(table)} LIMIT ${MAX_ROWS_PER_TABLE}`;
      let rows;
      try { rows = db.prepare(sql).all(); }
      catch (e) { errors.push({ where: table, message: e.message }); continue; }
      for (const row of rows) {
        for (const col of cols) {
          const v = row[col];
          if (typeof v === 'string' && v.trim()) {
            records.push({ id: `${table}:${row.__rowid}:${col}`, text: v.slice(0, MAX_RECORD_CHARS) });
          }
        }
      }
    }
    return { records, errors, engine: 'node:sqlite' };
  } finally {
    try { db.close(); } catch { /* already closed */ }
  }
}

function sqliteViaCli(file) {
  const uri = 'file:' + encodeURI(path.resolve(file)).replace(/\?/g, '%3f') + '?mode=ro';
  const run = (sql) => JSON.parse(execFileSync('sqlite3',
    ['-readonly', '-json', uri, sql],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }) || '[]');
  let tables;
  try {
    tables = run("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .map(r => r.name);
  } catch (e) {
    if (e.code === 'ENOENT') return null; // sqlite3 CLI not installed
    throw e;
  }
  const records = [], errors = [];
  for (const table of tables) {
    let cols;
    try {
      cols = run(`PRAGMA table_info(${quoteIdent(table)})`)
        .filter(c => !c.type || /char|text|clob/i.test(c.type))
        .map(c => c.name);
    } catch (e) { errors.push({ where: table, message: e.message }); continue; }
    if (!cols.length) continue;
    let rows;
    try {
      rows = run(`SELECT rowid AS __rowid, ${cols.map(quoteIdent).join(', ')} ` +
        `FROM ${quoteIdent(table)} LIMIT ${MAX_ROWS_PER_TABLE}`);
    } catch (e) { errors.push({ where: table, message: e.message }); continue; }
    for (const row of rows) {
      for (const col of cols) {
        const v = row[col];
        if (typeof v === 'string' && v.trim()) {
          records.push({ id: `${table}:${row.__rowid}:${col}`, text: v.slice(0, MAX_RECORD_CHARS) });
        }
      }
    }
  }
  return { records, errors, engine: 'sqlite3 CLI (read-only)' };
}

function extractSqlite(file) {
  let lastError = null;
  for (const attempt of [sqliteViaNode, sqliteViaCli]) {
    try {
      const r = attempt(file);
      if (r) return r;
    } catch (e) { lastError = e; }
  }
  return {
    records: [], engine: null,
    errors: [{ where: file, message: lastError
      ? `SQLite store could not be read: ${lastError.message}`
      : 'SQLite reading needs node:sqlite (Node >= 22.5) or the sqlite3 CLI; neither is available, store NOT scanned' }],
  };
}

/*
 * extractRecords(file) -> { format, records: [{id, text}], errors, engine? }
 * Never throws for corrupt content; throws only for unreadable paths the
 * caller asked about directly (missing file), which the CLI reports.
 */
function extractRecords(file) {
  const buf = fs.readFileSync(file);
  const format = detectFormat(file, buf);
  if (!format) {
    return { format: null, records: [],
      errors: [{ where: file, message: 'unsupported store format (supported: Markdown/text, JSON, JSONL, SQLite)' }] };
  }
  if (format === 'sqlite') {
    const r = extractSqlite(file);
    return { format, records: r.records, errors: r.errors, engine: r.engine };
  }
  const text = buf.toString('utf8');
  if (format === 'text') {
    return { format, records: text.trim() ? [{ id: path.basename(file), text }] : [], errors: [] };
  }
  if (format === 'json') {
    try {
      return { format, records: recordsFromValue(JSON.parse(text), ''), errors: [] };
    } catch (e) {
      return { format, records: [], errors: [{ where: file, message: `invalid JSON: ${e.message}` }] };
    }
  }
  // jsonl
  const records = [], errors = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    try {
      for (const r of recordsFromValue(JSON.parse(line), `line${i + 1}`)) records.push(r);
    } catch (e) {
      errors.push({ where: `${file}:${i + 1}`, message: `invalid JSON line: ${e.message}` });
    }
  });
  return { format, records, errors };
}

function defaultCore() { return require('./core'); }

/*
 * Scan one store file. Findings carry `record` (the record id inside the
 * store) alongside the usual file/line fields.
 */
function scanStore(file, options) {
  const opts = options || {};
  const core = opts.core || defaultCore();
  const extracted = extractRecords(file);
  const findings = [], suppressed = [];
  for (const record of extracted.records) {
    const r = core.scanText(record.text, file);
    for (const f of r.findings) findings.push({ ...f, record: record.id });
    for (const f of r.suppressed) suppressed.push({ ...f, record: record.id });
  }
  const summary = core.summarise(findings, suppressed, extracted.records.length);
  return {
    file, format: extracted.format, engine: extracted.engine || null,
    recordsScanned: extracted.records.length, errors: extracted.errors,
    verdict: summary.verdict, score: summary.score,
    findings, suppressed, riskChains: summary.riskChains,
    bySeverity: summary.bySeverity, repairPlan: summary.repairPlan,
    rulesApplied: summary.rulesApplied,
  };
}

/* Scan a store file, or every recognized store file under a directory. */
function scanStorePath(target, options) {
  const opts = options || {};
  const st = fs.statSync(target);
  const files = [];
  if (st.isDirectory()) {
    const walk = (p) => {
      for (const e of fs.readdirSync(p).sort()) {
        const child = path.join(p, e);
        const cst = fs.lstatSync(child);
        if (cst.isSymbolicLink()) continue;
        if (cst.isDirectory()) {
          if (!['.git', 'node_modules'].includes(e)) walk(child);
        } else if (STORE_EXT.has(path.extname(child).toLowerCase())) files.push(child);
      }
    };
    walk(target);
  } else {
    files.push(target);
  }
  const stores = files.map(f => {
    try { return scanStore(f, opts); }
    catch (e) {
      return { file: f, format: null, engine: null, recordsScanned: 0,
        errors: [{ where: f, message: e.message }], verdict: 'REVIEW', score: 0,
        findings: [], suppressed: [], riskChains: [], bySeverity: {}, repairPlan: [], rulesApplied: 0 };
    }
  });
  const rank = { PASS: 0, REVIEW: 1, BLOCK: 2 };
  const verdict = stores.reduce((worst, s) =>
    rank[s.verdict] > rank[worst] ? s.verdict : worst, 'PASS');
  return {
    verdict,
    stores,
    recordsScanned: stores.reduce((n, s) => n + s.recordsScanned, 0),
    findings: stores.flatMap(s => s.findings),
    errors: stores.flatMap(s => s.errors),
  };
}

module.exports = { extractRecords, scanStore, scanStorePath, detectFormat, STORE_EXT };
