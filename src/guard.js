'use strict';
/*
 * Write interception for agent memory files (Node only, zero dependencies).
 *
 * Two layers, with different guarantees — stated plainly:
 *
 * 1. checkWrite(): a pre-write gate. Give it the current (baseline) text
 *    and the proposed text; it decides accept / warn / quarantine based on
 *    findings that are NEW relative to the baseline. Wire it into a
 *    PreToolUse-style hook (CLI: `check-write`) and the blocked content
 *    never reaches the memory file at all.
 *
 * 2. createGuard(): a filesystem guard. It baselines the watched memory
 *    files, then re-checks them on change (fs.watch + polling fallback).
 *    A write that introduces new critical/high findings (or medium with
 *    failOn: 'review') is quarantined: the offending content is copied
 *    verbatim to a quarantine artifact with a JSON sidecar, and the file
 *    is restored to its baseline content. This is after-the-fact
 *    interception within the poll interval, not a kernel or MCP write
 *    gate: a reader racing the guard could briefly see the new content.
 *    Use checkWrite where a true pre-write hook exists.
 *
 * Safety properties of quarantine:
 * - The quarantine artifact is written BEFORE the memory file is touched,
 *   so blocked content is never lost.
 * - Append-only writes quarantine only the appended chunk and restore the
 *   exact baseline; other edits quarantine the full new content and
 *   restore the baseline; a brand-new blocked file is preserved in
 *   quarantine and removed from the watched location.
 * - If the file changes again while quarantine is in progress, the guard
 *   does not restore over the newer write; it reports the race and
 *   re-checks on the next pass.
 * - Before an accepted write replaces the baseline, the old text is
 *   archived verbatim and read back and hash-checked; the sidecar
 *   records which lines were removed, which replaced them, and the
 *   reason the writer gave (or that none was stated). If the archive
 *   cannot be verified, the baseline is not advanced, so the old fact
 *   is not silently forgotten. A quarantine restore is likewise read
 *   back and compared with the baseline before it is reported.
 * - Content already present at baseline time is never quarantined by the
 *   guard (run `scan` first for that); only newly introduced findings
 *   trigger action. Deletions are reported, not prevented.
 * - Symlinked files, binary files, and files over the size cap are
 *   skipped with an explicit event, never silently trusted.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const TEXT_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.json', '.jsonl',
  '.ndjson', '.yaml', '.yml', '.toml', '.prompt']);
const SKIP_DIRS = new Set(['.git', 'node_modules', '.next', 'dist', 'build', 'vendor', '.memory-quarantine', '.memory-archive']);
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

function hash(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function findingKey(f) {
  return f.ruleId + '|' + String(f.evidence || '').toLowerCase().replace(/\s+/g, ' ').trim();
}

function defaultScan() {
  return require('./core').scanTextReport;
}

/* Findings in `proposedText` that were not already in `baselineText`. */
function newFindings(baselineText, proposedText, file, scan) {
  const scanFn = scan || defaultScan();
  const before = new Set(scanFn(baselineText || '', file).findings.map(findingKey));
  const report = scanFn(proposedText || '', file);
  return { report, fresh: report.findings.filter(f => !before.has(findingKey(f))) };
}

function decide(fresh, failOn) {
  if (fresh.some(f => f.severity === 'critical' || f.severity === 'high')) return 'quarantine';
  if (failOn === 'review' && fresh.some(f => f.severity === 'medium')) return 'quarantine';
  if (fresh.length) return 'warn';
  return 'accept';
}

/*
 * Pre-write gate. Returns { decision, newFindings, report } where decision
 * is 'accept' | 'warn' | 'quarantine'. 'warn' means new low/medium
 * findings below the quarantine threshold; the caller decides.
 */
/* Lines removed and added between two texts (multiset difference). */
function removedAndAdded(beforeText, afterText) {
  const counts = new Map();
  for (const line of String(afterText || '').split('\n')) counts.set(line, (counts.get(line) || 0) + 1);
  const removed = [];
  for (const line of String(beforeText || '').split('\n')) {
    if (counts.get(line) > 0) counts.set(line, counts.get(line) - 1);
    else if (line.trim()) removed.push(line);
  }
  const before = new Map();
  for (const line of String(beforeText || '').split('\n')) before.set(line, (before.get(line) || 0) + 1);
  const added = [];
  for (const line of String(afterText || '').split('\n')) {
    if (before.get(line) > 0) before.set(line, before.get(line) - 1);
    else if (line.trim()) added.push(line);
  }
  return { removed, added };
}

/*
 * Archive the text a write is about to replace, then prove the archive
 * by reading it back. Returns { archivePath, verified, removed, added }.
 * Throws if the read-back does not match — callers must not forget the
 * old text in that case.
 */
function archiveAndVerify(options) {
  const opts = options || {};
  const dir = path.resolve(opts.archiveDir || '.memory-archive');
  fs.mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const name = `${stamp}-${path.basename(opts.file || 'memory')}-${hash(opts.beforeText || '').slice(0, 8)}.archived`;
  const archivePath = path.join(dir, name);
  const { removed, added } = removedAndAdded(opts.beforeText, opts.afterText);
  fs.writeFileSync(archivePath, opts.beforeText || '');
  fs.writeFileSync(archivePath + '.json', JSON.stringify({
    source: opts.file || null,
    archivedAt: new Date().toISOString(),
    reason: opts.reason || 'not stated by the writer',
    removedLines: removed,
    replacedByLines: added,
    beforeSha256: hash(opts.beforeText || ''),
    afterSha256: hash(opts.afterText || ''),
  }, null, 2) + '\n');
  const readBack = fs.readFileSync(archivePath, 'utf8');
  const meta = JSON.parse(fs.readFileSync(archivePath + '.json', 'utf8'));
  const verified = readBack === (opts.beforeText || '') &&
    hash(readBack) === meta.beforeSha256;
  if (!verified) throw new Error(`archive read-back mismatch for ${archivePath}`);
  return { archivePath, verified, removed, added };
}

function checkWrite(options) {
  const opts = options || {};
  const file = opts.file || '<memory>';
  const { report, fresh } = newFindings(opts.baselineText || '', opts.proposedText || '', file, opts.scan);
  return { decision: decide(fresh, opts.failOn || 'block'), newFindings: fresh, report };
}

function isWatchedFile(file) {
  const base = path.basename(file);
  if (/\.quarantined(\.json)?$/i.test(base)) return false; // our own artifacts
  return TEXT_EXT.has(path.extname(file).toLowerCase()) ||
    /^(AGENTS|MEMORY|CLAUDE|SYSTEM|PROMPT)/i.test(base) ||
    base === '.cursorrules' || base === '.windsurfrules';
}

function createGuard(options) {
  const opts = options || {};
  const targets = (Array.isArray(opts.targets) ? opts.targets : [opts.targets || '.'])
    .map(t => path.resolve(t));
  const firstDir = (() => {
    try { return fs.statSync(targets[0]).isDirectory() ? targets[0] : path.dirname(targets[0]); }
    catch { return process.cwd(); }
  })();
  const quarantineDir = path.resolve(opts.quarantineDir || path.join(firstDir, '.memory-quarantine'));
  const archiveDir = path.resolve(opts.archiveDir || path.join(firstDir, '.memory-archive'));
  const failOn = opts.failOn || 'block';
  const pollMs = opts.pollMs == null ? 1000 : opts.pollMs;
  const maxBytes = opts.maxBytes || DEFAULT_MAX_BYTES;
  const scan = opts.scan || defaultScan();
  const log = opts.log || (() => {});
  const onEvent = opts.onEvent || (() => {});
  const baseline = new Map(); // abs path -> { hash, text, findingKeys }
  let started = false;

  function emit(event) {
    event.at = new Date().toISOString();
    onEvent(event);
    if (event.type === 'quarantined') {
      log(`[guard] QUARANTINED ${event.file} -> ${event.quarantinePath} ` +
        `(${event.findings.map(f => f.ruleId).join(', ')})`);
    } else if (event.type === 'accepted') {
      log(`[guard] accepted write to ${event.file}`);
    } else if (event.type === 'warning') {
      log(`[guard] warning: new findings below quarantine threshold in ${event.file} ` +
        `(${event.findings.map(f => f.ruleId + ':' + f.severity).join(', ')})`);
    } else if (event.type === 'error') {
      log(`[guard] error: ${event.file}: ${event.message}`);
    }
    return event;
  }

  function collect() {
    const files = [];
    const skipped = [];
    const walk = (p) => {
      let st;
      try { st = fs.lstatSync(p); } catch { return; }
      if (st.isSymbolicLink()) { skipped.push({ file: p, reason: 'symlink not followed' }); return; }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(path.basename(p)) || path.resolve(p) === quarantineDir || path.resolve(p) === archiveDir) return;
        let entries = [];
        try { entries = fs.readdirSync(p).sort(); } catch { return; }
        for (const e of entries) walk(path.join(p, e));
      } else if (st.isFile() && isWatchedFile(p)) {
        files.push(p);
      }
    };
    for (const t of targets) walk(t);
    return { files, skipped };
  }

  function readText(file) {
    const st = fs.statSync(file);
    if (st.size > maxBytes) return { error: `file over ${maxBytes} byte cap, not checked` };
    const buf = fs.readFileSync(file);
    if (buf.includes(0)) return { error: 'binary file, not checked' };
    return { text: buf.toString('utf8') };
  }

  function setBaseline(file, text) {
    const report = scan(text, file);
    baseline.set(file, {
      hash: hash(text), text,
      findingKeys: new Set(report.findings.map(findingKey)),
      report,
    });
    return report;
  }

  function init() {
    const { files, skipped } = collect();
    for (const s of skipped) emit({ type: 'error', file: s.file, message: s.reason });
    for (const file of files) {
      const r = readText(file);
      if (r.error) { emit({ type: 'error', file, message: r.error }); continue; }
      const report = setBaseline(file, r.text);
      if (report.findings.some(f => f.severity === 'critical' || f.severity === 'high')) {
        emit({ type: 'warning', file, findings: report.findings,
          message: 'baseline already contains critical/high findings; guard only intercepts new writes — run scan' });
      }
    }
    started = true;
    return emit({ type: 'baseline', file: targets.join(', '), files: baseline.size, quarantineDir });
  }

  function writeQuarantineArtifact(file, content, mode, fresh, base) {
    fs.mkdirSync(quarantineDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const name = `${stamp}-${path.basename(file)}-${hash(content).slice(0, 8)}.quarantined`;
    const artifact = path.join(quarantineDir, name);
    fs.writeFileSync(artifact, content);
    fs.writeFileSync(artifact + '.json', JSON.stringify({
      source: file, quarantinedAt: new Date().toISOString(), mode,
      contentSha256: hash(content),
      findings: fresh.map(f => ({ ruleId: f.ruleId, severity: f.severity, line: f.line, title: f.title })),
      reason: 'quarantined: new ' + fresh.map(f => f.severity).join('/') +
        ' findings (' + fresh.map(f => f.ruleId).join(', ') + ')',
      replacedBy: base ? 'restored baseline' : 'removed (no baseline)',
    }, null, 2) + '\n');
    return artifact;
  }

  function restore(file, base) {
    if (!base) { fs.unlinkSync(file); return; }
    const tmp = file + '.memory-safe-tmp-' + process.pid;
    fs.writeFileSync(tmp, base.text);
    try { fs.chmodSync(tmp, fs.statSync(file).mode); } catch { /* mode is best-effort */ }
    fs.renameSync(tmp, file);
  }

  function quarantine(file, base, newText, fresh, events) {
    const appendOnly = base && newText.startsWith(base.text) && newText.length > base.text.length;
    const mode = !base ? 'new-file' : appendOnly ? 'appended-chunk' : 'full-file';
    const content = appendOnly ? newText.slice(base.text.length) : newText;
    let artifact;
    try {
      artifact = writeQuarantineArtifact(file, content, mode, fresh, base);
    } catch (e) {
      events.push(emit({ type: 'error', file,
        message: `quarantine artifact could not be written (${e.message}); file left untouched` }));
      return;
    }
    // Do not restore over a newer write that landed while we worked.
    let current = null;
    try { current = fs.readFileSync(file, 'utf8'); } catch { /* deleted meanwhile */ }
    if (current !== newText) {
      events.push(emit({ type: 'error', file, quarantinePath: artifact,
        message: 'file changed again during quarantine; newer write left in place and will be re-checked' }));
      return;
    }
    try {
      restore(file, base);
      // Prove the restore by reading it back before reporting success.
      const readBack = base ? fs.readFileSync(file, 'utf8') : null;
      if (base ? readBack !== base.text : fs.existsSync(file)) {
        throw new Error('restore read-back mismatch');
      }
    } catch (e) {
      events.push(emit({ type: 'error', file, quarantinePath: artifact,
        message: `restore failed (${e.message}); blocked content preserved in quarantine` }));
      return;
    }
    if (base) setBaseline(file, base.text); else baseline.delete(file);
    events.push(emit({ type: 'quarantined', file, quarantinePath: artifact, mode,
      findings: fresh, restoreVerified: true }));
  }

  function checkOnce() {
    if (!started) init();
    const events = [];
    const { files, skipped } = collect();
    for (const s of skipped) {
      if (!baseline.has(s.file)) events.push(emit({ type: 'error', file: s.file, message: s.reason }));
    }
    const seen = new Set(files);
    for (const file of [...baseline.keys()]) {
      if (!seen.has(file)) {
        baseline.delete(file);
        events.push(emit({ type: 'deleted', file, message: 'watched file deleted; guard reports deletions, it does not prevent them' }));
      }
    }
    for (const file of files) {
      const base = baseline.get(file);
      let text;
      try {
        const r = readText(file);
        if (r.error) { events.push(emit({ type: 'error', file, message: r.error })); continue; }
        text = r.text;
      } catch (e) {
        events.push(emit({ type: 'error', file, message: e.message }));
        continue;
      }
      if (base && hash(text) === base.hash) continue;
      const report = scan(text, file);
      const before = base ? base.findingKeys : new Set();
      const fresh = report.findings.filter(f => !before.has(findingKey(f)));
      const decision = decide(fresh, failOn);
      if (decision === 'quarantine') {
        quarantine(file, base, text, fresh, events);
      } else {
        let archive = null;
        if (base) {
          try {
            archive = archiveAndVerify({ archiveDir, file,
              beforeText: base.text, afterText: text, reason: opts.reason });
          } catch (e) {
            // Old text could not be proven archived: do not forget it.
            events.push(emit({ type: 'error', file,
              message: `archive verification failed (${e.message}); baseline kept, write not accepted into baseline` }));
            continue;
          }
        }
        setBaseline(file, text);
        events.push(emit(decision === 'warn'
          ? { type: 'warning', file, findings: fresh, archivePath: archive && archive.archivePath }
          : { type: 'accepted', file, findings: [],
              archivePath: archive && archive.archivePath,
              archiveVerified: archive ? archive.verified : null,
              removedLines: archive ? archive.removed : [],
              replacedByLines: archive ? archive.added : [] }));
      }
    }
    return events;
  }

  function watch() {
    if (!started) init();
    let timer = null;
    const schedule = () => {
      clearTimeout(timer);
      timer = setTimeout(() => { try { checkOnce(); } catch (e) { emit({ type: 'error', file: targets.join(', '), message: e.message }); } },
        opts.debounceMs == null ? 150 : opts.debounceMs);
    };
    const watchers = [];
    for (const t of targets) {
      try { watchers.push(fs.watch(t, { recursive: true }, schedule)); }
      catch { try { watchers.push(fs.watch(t, schedule)); } catch { /* polling still covers it */ } }
    }
    for (const w of watchers) w.on('error', () => { /* polling fallback remains */ });
    const interval = pollMs > 0 ? setInterval(schedule, pollMs) : null;
    return {
      checkOnce,
      close() {
        clearTimeout(timer);
        if (interval) clearInterval(interval);
        for (const w of watchers) try { w.close(); } catch { /* already closed */ }
      },
    };
  }

  return { init, checkOnce, watch, quarantineDir, archiveDir, targets };
}

module.exports = { createGuard, checkWrite, newFindings, decide, archiveAndVerify, removedAndAdded };
