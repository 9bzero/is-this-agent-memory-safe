'use strict';
/*
 * Memory-store readers (Node only, zero dependencies, read-only).
 * Store content is never executed, imported, unpickled, or fetched.
 *
 * Text payloads are extracted where they are stored in readable form:
 * - Markdown / plain text (.md, .markdown, .mdx, .txt, .prompt, .yaml,
 *   .yml, .toml): the whole file is one record.
 * - JSON (.json): string values of known text fields (content, text,
 *   document, page_content, memory, value, note, summary, prompt,
 *   instruction) anywhere in the structure, identified by JSON path.
 *   If no known field exists, string values of 20+ characters are used.
 *   This covers memory objects, { memories: [...] }, chat arrays, and
 *   exported vector-DB points (e.g. Qdrant/Pinecone payload/metadata).
 * - JSON Lines (.jsonl, .ndjson): one JSON value per line, same field
 *   rules per line. Corrupt lines are reported and skipped, never fatal.
 * - CSV / TSV (.csv, .tsv): the usual vector-DB export shape. Known text
 *   columns (content, text, document, page_content, ...) are extracted
 *   by row:column; without such a header, fields of 20+ characters are.
 * - Plain SQL dumps (.sql): pgvector/SQLite text dumps. COPY data rows
 *   and SQL string literals are extracted; embedding vector literals
 *   are skipped. (pg_dump custom format, PGDMP, is binary: detected,
 *   not read — re-dump with --format=plain.)
 * - SQLite (.db, .sqlite, .sqlite3, or the SQLite file header): read-only
 *   via node:sqlite (Node >= 22.5) or the sqlite3 CLI in read-only mode;
 *   explicit error when neither is available. Text columns of user
 *   tables, row/length caps, blobs skipped.
 * - Chroma: a chroma.sqlite3 (collections + embeddings +
 *   embedding_metadata schema) is recognised and its document text
 *   (embedding_metadata key 'chroma:document') and other string metadata
 *   are extracted by embedding id; the FTS shadow tables are skipped to
 *   avoid duplicate records (used only as a fallback when no document
 *   metadata exists). The HNSW segment .bin files beside it hold vectors
 *   only and are reported as a notice, not scanned.
 *
 * Detected but NOT scannable (explicit REVIEW, never a silent PASS):
 * binary vector formats whose text payloads are not in readable form —
 * FAISS indexes, LanceDB/Lance data files, Qdrant and Weaviate storage
 * directories (payloads in binary/RocksDB/LSM segments), RocksDB/LevelDB
 * tables, Parquet, Arrow/Feather, NumPy arrays, and pickle/joblib files
 * (never unpickled). A directory scan still reads every readable sidecar
 * inside such layouts (JSON/JSONL/SQLite/CSV/SQL/text) and reports the
 * layout; export the text payloads to JSON/JSONL/CSV to scan them.
 * Parquet is not read: a correct zero-dependency reader would need the
 * full columnar encoding/compression stack, and a partial one would
 * silently miss payloads.
 *
 * Encrypted stores are detected and reported unscannable, never
 * decrypted: age, PGP/GPG (armoured or by extension), OpenSSL enc
 * (Salted__), generic .enc, and .db/.sqlite files without the SQLite
 * header (SQLCipher/encrypted, a non-SQLite segment file, or corrupt).
 * Remote memory APIs are not contacted (no network calls at all);
 * export from the provider to JSON/JSONL/CSV first.
 *
 * Corrupt input never throws out of extractRecords/scanStore: problems
 * land in `errors` with the location, the rest is still scanned, and a
 * store with errors or unscannable content is at least REVIEW.
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const TEXT_FIELDS = ['content', 'text', 'document', 'page_content', 'memory',
  'value', 'note', 'summary', 'prompt', 'instruction'];
const STORE_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.prompt',
  '.yaml', '.yml', '.toml', '.json', '.jsonl', '.ndjson', '.csv', '.tsv',
  '.sql', '.db', '.sqlite', '.sqlite3']);
const MAX_ROWS_PER_TABLE = 10000;
const MAX_RECORD_CHARS = 512 * 1024;
const SQLITE_HEADER = 'SQLite format 3\0';
const FAISS_MAGIC = new Set(['IxFI', 'IxF2', 'IxMp', 'IxPQ', 'IxSQ', 'IxLS',
  'IxPT', 'IvFl', 'IvF2', 'IvPQ', 'IvSQ', 'IHNf', 'IHN2', 'INxF']);
const HNSW_BIN = new Set(['header.bin', 'data_level0.bin', 'length.bin',
  'link_lists.bin', 'index_metadata.pickle']);
const UNSCANNABLE = {
  faiss: 'FAISS index: binary embeddings only, no text payload in this file. ' +
    'Scan the docstore sidecar (docstore.json) or export documents to JSON/JSONL; ' +
    'a pickle docstore is never unpickled here',
  'lancedb-file': 'LanceDB/Lance data file: text columns are stored in binary ' +
    'columnar form and are not readable zero-dependency. Export the table ' +
    '(e.g. to JSON/JSONL/CSV) and scan the export',
  parquet: 'Parquet file: binary columnar format, not readable zero-dependency ' +
    'without risking silently missed payloads. Export to JSON/JSONL/CSV and scan that',
  arrow: 'Arrow/Feather file: binary columnar format, not scanned. Export to JSON/JSONL/CSV',
  numpy: 'NumPy array: numeric embeddings only, no text payload to scan',
  pickle: 'pickle/joblib file: never unpickled or executed by this scanner. ' +
    'Export the documents to JSON/JSONL and scan the export',
  'pg-custom-dump': 'pg_dump custom-format archive (PGDMP): binary, not scanned. ' +
    'Re-dump with pg_dump --format=plain (.sql) and scan that',
  'hnsw-binary': 'HNSW segment binary: vectors/graph only, no text payload. ' +
    'Scan the companion SQLite/JSON store for the documents',
  rocksdb: 'RocksDB/LevelDB table: payloads are in binary LSM form and are not ' +
    'readable zero-dependency. Export the collection to JSON/JSONL and scan the export',
  'vector-binary': 'binary vector-store file: embeddings/payloads are not in ' +
    'readable form. Export text payloads to JSON/JSONL/CSV and scan the export',
};

function head(file, n) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(n || 8192);
    const read = fs.readSync(fd, buf, 0, buf.length, 0);
    return buf.subarray(0, read);
  } finally { fs.closeSync(fd); }
}

function encryptedKind(file, buf) {
  const text = buf ? buf.subarray(0, 128).toString('latin1') : '';
  if (text.startsWith('age-encryption.org/') ||
      text.startsWith('-----BEGIN AGE ENCRYPTED FILE-----')) return 'age-encrypted store';
  if (text.startsWith('-----BEGIN PGP MESSAGE-----')) return 'PGP/GPG-encrypted store';
  if (text.startsWith('Salted__')) return 'OpenSSL-enc encrypted store';
  const ext = path.extname(file).toLowerCase();
  if (ext === '.age') return 'age-encrypted store';
  if (ext === '.gpg' || ext === '.pgp') return 'PGP/GPG-encrypted store';
  if (ext === '.enc') return 'encrypted store (.enc)';
  return null;
}

function detectFormat(file, buf) {
  const ext = path.extname(file).toLowerCase();
  const base = path.basename(file).toLowerCase();
  const magic = buf && buf.length >= 4 ? buf.subarray(0, 4).toString('latin1') : '';
  if (buf && buf.length >= SQLITE_HEADER.length &&
      buf.subarray(0, SQLITE_HEADER.length).toString('latin1') === SQLITE_HEADER) return 'sqlite';
  if (encryptedKind(file, buf)) return 'encrypted';
  if (magic === 'PAR1') return 'parquet';
  if (buf && buf.subarray(0, 6).toString('latin1') === 'ARROW1') return 'arrow';
  if (buf && buf.length >= 6 && buf[0] === 0x93 &&
      buf.subarray(1, 6).toString('latin1') === 'NUMPY') return 'numpy';
  if (magic.startsWith('PGDMP') || (buf && buf.subarray(0, 5).toString('latin1') === 'PGDMP')) {
    return 'pg-custom-dump';
  }
  if (ext === '.pkl' || ext === '.pickle' || ext === '.joblib' ||
      base === 'index_metadata.pickle') return 'pickle';
  if (FAISS_MAGIC.has(magic) || ext === '.faiss' || ext === '.index') return 'faiss';
  if (ext === '.lance') return 'lancedb-file';
  if (ext === '.parquet' || ext === '.pq') return 'parquet';
  if (ext === '.arrow' || ext === '.feather') return 'arrow';
  if (ext === '.npy' || ext === '.npz') return 'numpy';
  if (ext === '.ldb' || ext === '.sst') return 'rocksdb';
  if (HNSW_BIN.has(base)) return 'hnsw-binary';
  if (ext === '.db' || ext === '.sqlite' || ext === '.sqlite3') {
    // Named like SQLite but no SQLite header: SQLCipher/encrypted, a
    // non-SQLite segment file (e.g. Weaviate LSM), or corrupt. With no
    // buffer to check (extension-only call) assume plain SQLite.
    return buf && buf.length ? 'encrypted-or-corrupt-sqlite' : 'sqlite';
  }
  if (ext === '.json') return 'json';
  if (ext === '.jsonl' || ext === '.ndjson') return 'jsonl';
  if (ext === '.csv') return 'csv';
  if (ext === '.tsv') return 'tsv';
  if (ext === '.sql') return 'sql-dump';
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

/* --- CSV / TSV exports ------------------------------------------------- */
function parseDelimited(text, delim) {
  const rows = [];
  let row = [], field = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === '') quoted = true;
    else if (c === delim) { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.length > 1 || row[0].trim()) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.length > 1 || row[0].trim()) rows.push(row);
  return rows;
}

function recordsFromDelimited(text, delim) {
  const rows = parseDelimited(text, delim).slice(0, MAX_ROWS_PER_TABLE + 1);
  if (!rows.length) return [];
  const header = rows[0].map(h => h.trim().toLowerCase());
  const textCols = header
    .map((h, i) => (TEXT_FIELDS.includes(h) || h === 'payload' || h === 'metadata' ? i : -1))
    .filter(i => i >= 0);
  const records = [];
  const start = textCols.length ? 1 : 0;
  for (let r = start; r < rows.length; r++) {
    const cols = textCols.length ? textCols : rows[r].map((_, i) => i);
    for (const c of cols) {
      const v = rows[r][c];
      if (typeof v !== 'string' || !v.trim()) continue;
      if (!textCols.length && v.trim().length < 20) continue;
      if (/^\[[\d\s.,eE+-]+\]$/.test(v.trim())) continue; // embedding vector
      records.push({ id: `row${r + 1}:${header[c] || 'col' + (c + 1)}`,
        text: v.slice(0, MAX_RECORD_CHARS) });
    }
  }
  return records;
}

/* --- Plain SQL dumps (pgvector / SQLite) ------------------------------- */
function recordsFromSqlDump(text) {
  const records = [];
  const lines = text.split(/\r?\n/);
  let inCopy = false;
  for (let i = 0; i < lines.length && records.length < MAX_ROWS_PER_TABLE; i++) {
    const line = lines[i];
    if (/^COPY\s+.+\s+FROM\s+stdin/i.test(line)) { inCopy = true; continue; }
    if (inCopy) {
      if (line === '\\.') { inCopy = false; continue; }
      line.split('\t').forEach((field, c) => {
        const v = field.replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\\\/g, '\\');
        if (v === '\\N' || v.trim().length < 20) return;
        if (/^\[[\d\s.,eE+-]+\]$/.test(v.trim())) return; // pgvector literal
        records.push({ id: `copy:line${i + 1}:field${c + 1}`,
          text: v.slice(0, MAX_RECORD_CHARS) });
      });
      continue;
    }
    // SQL string literals ('' is an escaped quote). DDL type names and
    // short literals are skipped by the length floor.
    const re = /'((?:[^']|'')*)'/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      const v = m[1].replace(/''/g, "'");
      if (v.trim().length < 20) continue;
      if (/^\[[\d\s.,eE+-]+\]$/.test(v.trim())) continue;
      records.push({ id: `sql:line${i + 1}`, text: v.slice(0, MAX_RECORD_CHARS) });
    }
  }
  if (!records.length && text.trim()) {
    return [{ id: 'sql-dump', text: text.slice(0, MAX_RECORD_CHARS) }];
  }
  return records;
}

/* --- SQLite (generic + Chroma schema) ---------------------------------- */
function quoteIdent(name) {
  return '"' + String(name).replace(/"/g, '""') + '"';
}

/* Run extract(query) against the store read-only; query(sql) -> row objects.
 * Tries node:sqlite, then the sqlite3 CLI. Returns null when neither
 * engine exists; throws the last engine error otherwise. */
function withSqlite(file, extract) {
  let lastError = null, anyEngine = false;
  try {
    const { DatabaseSync } = require('node:sqlite');
    if (DatabaseSync) {
      anyEngine = true;
      const db = new DatabaseSync(file, { readOnly: true });
      try {
        const r = extract(sql => db.prepare(sql).all());
        return { ...r, engine: 'node:sqlite' };
      } finally { try { db.close(); } catch { /* already closed */ } }
    }
  } catch (e) {
    if (e.code !== 'ERR_UNKNOWN_BUILTIN_MODULE' && !/Cannot find module/.test(e.message)) {
      lastError = e;
    }
  }
  const uri = 'file:' + encodeURI(path.resolve(file)).replace(/\?/g, '%3f') + '?mode=ro';
  const query = (sql) => JSON.parse(execFileSync('sqlite3',
    ['-readonly', '-json', uri, sql],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }) || '[]');
  try {
    const r = extract(query);
    return { ...r, engine: 'sqlite3 CLI (read-only)' };
  } catch (e) {
    if (e.code === 'ENOENT') {
      if (lastError) throw lastError;
      return null; // no engine at all
    }
    throw lastError || e;
  }
}

function tableColumns(query, table) {
  return query(`PRAGMA table_info(${quoteIdent(table)})`);
}

function extractChroma(query, tables, errors, notices) {
  const records = [];
  const metaCols = tableColumns(query, 'embedding_metadata').map(c => c.name);
  const embCols = tables.includes('embeddings')
    ? tableColumns(query, 'embeddings').map(c => c.name) : [];
  let documents = 0;
  if (metaCols.includes('string_value') && metaCols.includes('key')) {
    const hasEid = embCols.includes('embedding_id');
    const sql = `SELECT em.id AS _id, em.key AS _key, em.string_value AS _val` +
      (hasEid ? ', e.embedding_id AS _eid' : '') +
      ' FROM embedding_metadata em' +
      (hasEid ? ' LEFT JOIN embeddings e ON e.id = em.id' : '') +
      ` WHERE em.string_value IS NOT NULL AND em.string_value <> ''` +
      ` LIMIT ${MAX_ROWS_PER_TABLE}`;
    for (const row of query(sql)) {
      const who = row._eid || row._id;
      if (row._key === 'chroma:document') {
        documents++;
        records.push({ id: `chroma:document:${who}`,
          text: String(row._val).slice(0, MAX_RECORD_CHARS) });
      } else {
        records.push({ id: `chroma:metadata:${who}:${row._key}`,
          text: String(row._val).slice(0, MAX_RECORD_CHARS) });
      }
    }
  }
  if (tables.includes('collections')) {
    const cols = tableColumns(query, 'collections').map(c => c.name);
    const jsonCols = ['config_json_str', 'metadata', 'schema_str'].filter(c => cols.includes(c));
    if (jsonCols.length) {
      const nameCol = cols.includes('name') ? 'name' : null;
      const sql = `SELECT ${[...(nameCol ? [nameCol] : []), ...jsonCols].map(quoteIdent).join(', ')}` +
        ` FROM collections LIMIT ${MAX_ROWS_PER_TABLE}`;
      for (const row of query(sql)) {
        for (const col of jsonCols) {
          const v = row[col];
          if (typeof v !== 'string' || !v.trim()) continue;
          const prefix = `chroma:collection:${nameCol ? row[nameCol] : '?'}:${col}`;
          try { records.push(...recordsFromValue(JSON.parse(v), prefix)); }
          catch { if (v.trim().length >= 20) records.push({ id: prefix, text: v }); }
        }
      }
    }
  }
  const fts = tables.filter(t => /^embedding_fulltext_search(_content)?$/.test(t));
  if (!documents && fts.length) {
    // Older/partial Chroma layouts may hold document text only in the FTS
    // shadow table; read it as a fallback rather than reporting empty.
    for (const table of fts) {
      const cols = tableColumns(query, table)
        .filter(c => !c.type || /char|text|clob/i.test(c.type)).map(c => c.name);
      for (const col of cols) {
        let rows;
        try {
          rows = query(`SELECT ${quoteIdent(col)} AS _v FROM ${quoteIdent(table)} LIMIT ${MAX_ROWS_PER_TABLE}`);
        } catch (e) { errors.push({ where: table, message: e.message }); continue; }
        rows.forEach((row, i) => {
          if (typeof row._v === 'string' && row._v.trim()) {
            records.push({ id: `chroma:fulltext:${table}:${i + 1}:${col}`,
              text: row._v.slice(0, MAX_RECORD_CHARS) });
          }
        });
      }
    }
    if (records.length) {
      notices.push('Chroma layout: no chroma:document metadata found; ' +
        'document text was read from the full-text shadow table instead');
    }
  } else if (fts.length) {
    notices.push('Chroma layout: documents read from embedding_metadata; ' +
      'full-text shadow tables skipped to avoid duplicate records');
  }
  return records;
}

function extractSqlite(file) {
  try {
    const r = withSqlite(file, (query) => {
      const tables = query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
      ).map(row => row.name);
      const errors = [], notices = [];
      const isChroma = ['collections', 'embeddings', 'embedding_metadata']
        .every(t => tables.includes(t));
      if (isChroma) {
        return { records: extractChroma(query, tables, errors, notices),
          errors, notices, layout: 'chroma' };
      }
      const records = [];
      for (const table of tables) {
        const cols = tableColumns(query, table)
          .filter(c => !c.type || /char|text|clob/i.test(c.type))
          .map(c => c.name);
        if (!cols.length) continue;
        let rows;
        try {
          rows = query(`SELECT rowid AS __rowid, ${cols.map(quoteIdent).join(', ')} ` +
            `FROM ${quoteIdent(table)} LIMIT ${MAX_ROWS_PER_TABLE}`);
        } catch (e) { errors.push({ where: table, message: e.message }); continue; }
        for (const row of rows) {
          for (const col of cols) {
            const v = row[col];
            if (typeof v === 'string' && v.trim()) {
              records.push({ id: `${table}:${row.__rowid}:${col}`,
                text: v.slice(0, MAX_RECORD_CHARS) });
            }
          }
        }
      }
      return { records, errors, notices, layout: null };
    });
    if (r) return r;
    return { records: [], engine: null, notices: [], layout: null,
      errors: [{ where: file, message: 'SQLite reading needs node:sqlite (Node >= 22.5) ' +
        'or the sqlite3 CLI; neither is available, store NOT scanned' }] };
  } catch (e) {
    return { records: [], engine: null, notices: [], layout: null,
      errors: [{ where: file, message: `SQLite store could not be read: ${e.message}` }] };
  }
}

/*
 * extractRecords(file) -> { format, layout, unscannable, records, errors,
 * notices, engine? }. Never throws for corrupt content; throws only for
 * unreadable paths the caller asked about directly (missing file).
 */
function extractRecords(file) {
  const buf = head(file);
  const format = detectFormat(file, buf);
  const base = { format, layout: null, unscannable: false, records: [],
    errors: [], notices: [], engine: null };
  if (!format) {
    return { ...base, unscannable: true,
      errors: [{ where: file, message: 'unsupported store format: not scanned. ' +
        'Supported text payloads: Markdown/text, JSON, JSONL, CSV/TSV, plain SQL ' +
        'dumps, SQLite (incl. Chroma). Export vector/remote stores to one of those' }] };
  }
  if (format === 'encrypted') {
    return { ...base, unscannable: true,
      errors: [{ where: file, message: `${encryptedKind(file, buf)} detected: ` +
        'unscannable, decryption is never attempted. Decrypt/export it yourself ' +
        'to JSON/JSONL/text, then scan the export' }] };
  }
  if (format === 'encrypted-or-corrupt-sqlite') {
    return { ...base, unscannable: true,
      errors: [{ where: file, message: 'file is named like SQLite but has no SQLite ' +
        'header: SQLCipher/encrypted store, a non-SQLite segment file (e.g. Weaviate ' +
        'LSM), or corrupt. Unscannable; decryption is never attempted — export the ' +
        'text payloads to JSON/JSONL' }] };
  }
  if (UNSCANNABLE[format]) {
    return { ...base, unscannable: true,
      errors: [{ where: file, message: UNSCANNABLE[format] + '. NOT scanned' }] };
  }
  if (format === 'sqlite') {
    const r = extractSqlite(file);
    return { ...base, records: r.records, errors: r.errors,
      notices: r.notices || [], layout: r.layout || null, engine: r.engine,
      unscannable: !r.engine && r.errors.length > 0 };
  }
  const text = fs.readFileSync(file, 'utf8');
  if (format === 'text') {
    return { ...base, records: text.trim() ? [{ id: path.basename(file), text }] : [] };
  }
  if (format === 'csv' || format === 'tsv') {
    return { ...base, records: recordsFromDelimited(text, format === 'csv' ? ',' : '\t') };
  }
  if (format === 'sql-dump') {
    return { ...base, records: recordsFromSqlDump(text) };
  }
  if (format === 'json') {
    try {
      return { ...base, records: recordsFromValue(JSON.parse(text), '') };
    } catch (e) {
      return { ...base, errors: [{ where: file, message: `invalid JSON: ${e.message}` }] };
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
  return { ...base, records, errors };
}

function defaultCore() { return require('./core'); }

/*
 * Scan one store file. Findings carry `record` (the record id inside the
 * store). A store that could not be (fully) read is at least REVIEW:
 * unscannable or corrupt content never passes silently.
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
  let verdict = summary.verdict;
  if (verdict === 'PASS' && (extracted.unscannable || extracted.errors.length)) {
    verdict = 'REVIEW';
  }
  return {
    file, format: extracted.format, layout: extracted.layout || null,
    unscannable: !!extracted.unscannable, engine: extracted.engine || null,
    recordsScanned: extracted.records.length, errors: extracted.errors,
    notices: extracted.notices || [],
    verdict,
    score: extracted.records.length === 0 && extracted.errors.length ? 0 : summary.score,
    findings, suppressed, riskChains: summary.riskChains,
    bySeverity: summary.bySeverity, repairPlan: summary.repairPlan,
    rulesApplied: summary.rulesApplied,
  };
}

/* Recognise vector-store directory layouts from relative paths. */
function detectLayouts(relPaths) {
  const layouts = [];
  const has = (re) => relPaths.some(p => re.test(p));
  if (has(/(^|\/)chroma\.sqlite3$/) ||
      (has(/(^|\/)header\.bin$/) && has(/(^|\/)data_level0\.bin$/))) {
    layouts.push({ kind: 'chroma', unscannableBinary: false,
      detail: 'Chroma layout: document text is read from chroma.sqlite3 ' +
        '(embedding_metadata); HNSW .bin segments hold vectors only' });
  }
  if (has(/\.lance(\/|$)/) || has(/(^|\/)_versions\//) && has(/\.lance/)) {
    layouts.push({ kind: 'lancedb', unscannableBinary: true,
      detail: 'LanceDB layout: text columns live in binary Lance data files ' +
        'and are NOT scanned; readable sidecars were scanned, export the ' +
        'table to JSON/JSONL/CSV to scan its text' });
  }
  if (has(/(^|\/)collections\/[^/]+\/(segments|payload_index|wal)(\/|$)/) ||
      (has(/(^|\/)raft_state\.json$/) && has(/(^|\/)collections\//))) {
    layouts.push({ kind: 'qdrant', unscannableBinary: true,
      detail: 'Qdrant storage layout: payloads live in binary segment/' +
        'RocksDB files and are NOT scanned; readable sidecars were ' +
        'scanned, export points (payloads) to JSON/JSONL to scan the text' });
  }
  if (has(/(^|\/)segment-[^/]+\.(db|wal)$/) ||
      has(/(^|\/)[^/]*\.lsm(\/|$)/)) {
    layouts.push({ kind: 'weaviate', unscannableBinary: true,
      detail: 'Weaviate storage layout (LSM segments): object properties ' +
        'live in binary segment files and are NOT scanned; readable ' +
        'sidecars were scanned, export objects to JSON/JSONL to scan the text' });
  }
  if (has(/\.faiss$/) || has(/(^|\/)index\.faiss$/)) {
    layouts.push({ kind: 'faiss', unscannableBinary: true,
      detail: 'FAISS layout: the index holds embeddings only; documents ' +
        'live in the docstore sidecar (scanned when it is JSON/text, ' +
        'never unpickled when it is pickle)' });
  }
  if (has(/(^|\/)CURRENT$/) && has(/(^|\/)MANIFEST-[^/]+$/) ||
      has(/\.(ldb|sst)$/)) {
    layouts.push({ kind: 'rocksdb', unscannableBinary: true,
      detail: 'RocksDB/LevelDB layout: payloads are in binary LSM tables ' +
        'and are NOT scanned; export the collection to JSON/JSONL' });
  }
  return layouts;
}

const BINARY_CANDIDATE_EXT = new Set(['.faiss', '.index', '.lance', '.parquet',
  '.pq', '.arrow', '.feather', '.npy', '.npz', '.pkl', '.pickle', '.joblib',
  '.ldb', '.sst', '.age', '.gpg', '.pgp', '.enc', '.bin']);

/* Scan a store file, or every recognized store under a directory.
 * Directory scans also surface detected binary/encrypted stores and
 * vector-store layouts instead of silently ignoring them. */
function scanStorePath(target, options) {
  const opts = options || {};
  const st = fs.statSync(target);
  if (!st.isDirectory()) {
    const store = scanStore(target, opts);
    return { verdict: store.verdict, stores: [store], layouts: [],
      recordsScanned: store.recordsScanned, findings: store.findings,
      errors: store.errors };
  }
  const all = [];
  const walk = (p) => {
    for (const e of fs.readdirSync(p).sort()) {
      const child = path.join(p, e);
      const cst = fs.lstatSync(child);
      if (cst.isSymbolicLink()) continue;
      if (cst.isDirectory()) {
        if (!['.git', 'node_modules'].includes(e)) walk(child);
      } else all.push(child);
    }
  };
  walk(target);
  const rel = all.map(f => path.relative(target, f).split(path.sep).join('/'));
  const layouts = detectLayouts(rel);
  const kinds = new Set(layouts.map(l => l.kind));

  const files = all.filter((f, i) => {
    const ext = path.extname(f).toLowerCase();
    const base = path.basename(f).toLowerCase();
    if (STORE_EXT.has(ext)) {
      // Weaviate LSM segment .db files are covered by the layout entry,
      // not reported one by one as fake-SQLite.
      if (kinds.has('weaviate') && /^segment-[^/]+\.db$/.test(base)) return false;
      return true;
    }
    if (HNSW_BIN.has(base)) return !kinds.has('chroma'); // notice via layout
    if (ext === '.lance') return false; // covered by lancedb layout entry
    if (ext === '.ldb' || ext === '.sst') return false; // rocksdb layout entry
    if (base === 'current' || base.startsWith('manifest-')) return false;
    if (kinds.has('qdrant') && /(^|\/)collections\//.test(rel[i])) return false;
    if (BINARY_CANDIDATE_EXT.has(ext)) {
      if (ext === '.bin') return false; // unknown .bin: layout entries cover known ones
      return true;
    }
    return false;
  });

  const stores = files.map(f => {
    try { return scanStore(f, opts); }
    catch (e) {
      return { file: f, format: null, layout: null, unscannable: true,
        engine: null, recordsScanned: 0, notices: [],
        errors: [{ where: f, message: e.message }], verdict: 'REVIEW', score: 0,
        findings: [], suppressed: [], riskChains: [], bySeverity: {},
        repairPlan: [], rulesApplied: 0 };
    }
  });
  // One explicit unscannable entry per binary-payload layout, so a
  // vector-store directory can never report a silent PASS.
  for (const layout of layouts) {
    if (!layout.unscannableBinary || layout.kind === 'faiss') continue;
    stores.push({
      file: target, format: layout.kind + '-layout', layout: layout.kind,
      unscannable: true, engine: null, recordsScanned: 0, notices: [],
      errors: [{ where: target, message: layout.detail }],
      verdict: 'REVIEW', score: 0, findings: [], suppressed: [],
      riskChains: [], bySeverity: {}, repairPlan: [], rulesApplied: 0,
    });
  }
  const errors = stores.flatMap(s => s.errors);
  if (!stores.length) {
    errors.push({ where: target, message: 'no recognized memory store found ' +
      'under this directory: nothing was scanned. Supported text payloads: ' +
      'Markdown/text, JSON, JSONL, CSV/TSV, plain SQL dumps, SQLite (incl. ' +
      'Chroma); export vector/remote stores to one of those' });
  }
  const rank = { PASS: 0, REVIEW: 1, BLOCK: 2 };
  let verdict = stores.reduce((worst, s) =>
    rank[s.verdict] > rank[worst] ? s.verdict : worst, 'PASS');
  if (!stores.length) verdict = 'REVIEW';
  return {
    verdict, stores, layouts,
    recordsScanned: stores.reduce((n, s) => n + s.recordsScanned, 0),
    findings: stores.flatMap(s => s.findings),
    errors,
  };
}

module.exports = { extractRecords, scanStore, scanStorePath, detectFormat,
  detectLayouts, STORE_EXT };
