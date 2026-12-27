#!/usr/bin/env node
'use strict';
const fs = require('fs');
const { scanPath, toMarkdown, toSarif, diffReports, RULES } = require('./core');
const { TARGETS, initConfig, writeInit } = require('./init');
const { createGuard, checkWrite } = require('./guard');
const { scanStorePath } = require('./stores');

const COMMANDS = ['scan', 'discover', 'diff', 'watch', 'guard', 'check-write', 'store', 'rules', 'init'];

const HELP = `Is This Agent Memory Safe?
Audit AGENTS.md, MEMORY.md, system prompts, and RAG/memory data for
persistent instruction poisoning before an agent trusts them.

Usage:
  is-this-agent-memory-safe scan [path] [options]
  is-this-agent-memory-safe discover [path] [options]
      Find conventional agent files (AGENTS.md, CLAUDE.md, GEMINI.md,
      MEMORY.md, .cursorrules, .github/muse-instructions.md,
      .cursor/rules/*) under a project and scan only those.
      Equivalent to: scan [path] --discover
  is-this-agent-memory-safe diff <old-path> <new-path> [--json]
  is-this-agent-memory-safe watch [path] [--max-age-days <n>]
  is-this-agent-memory-safe guard [path...] [--quarantine-dir <dir>]
      [--fail-on block|review] [--poll-ms <n>]
      Intercept memory writes: baseline the watched files, then any write
      introducing new critical/high findings (medium too with
      --fail-on review) is quarantined — the blocked content is copied to
      the quarantine dir (default .memory-quarantine) and the file is
      restored to its baseline. Benign writes are accepted and become
      the new baseline.
  is-this-agent-memory-safe check-write <file> [--input <file>]
      [--quarantine-dir <dir>] [--fail-on block|review]
      Pre-write gate for hooks: read the proposed content from --input
      or stdin, compare against the file's current content, exit 1 if
      the write would be quarantined (and save it to --quarantine-dir
      when given). The target file is never modified.
  is-this-agent-memory-safe store <path> [--json] [--fail-on <level>]
      Scan a memory store file (Markdown/text, JSON, JSONL, CSV/TSV,
      plain SQL dumps, SQLite read-only incl. Chroma documents) or a
      directory: readable sidecars inside vector-store layouts
      (Chroma/LanceDB/Qdrant/Weaviate/FAISS) are scanned and binary or
      encrypted payloads are reported unscannable (REVIEW), never a
      silent PASS. No network calls; export remote stores first.
  is-this-agent-memory-safe init <target> [--write] [--force]
  is-this-agent-memory-safe rules

Init targets (print a ready config, or --write it to its conventional path;
existing files are never overwritten without --force):
  claude-code     .claude/settings.json (SessionStart hook)
  cursor          .cursor/hooks.json (sessionStart hook)
  github-action   .github/workflows/agent-memory-safety.yml
  pre-commit      .pre-commit-config.yaml

Options:
  --json            JSON report
  --markdown        Markdown report
  --sarif           SARIF 2.1.0 report (GitHub code scanning)
  --output <file>   Write the report to a file instead of stdout
  --fail-on <level> Exit 1 at or above: block (default) | review | never
  --max-age-days <n> Flag memory files older than n days (default 180)
  --discover        Scan only conventional agent memory/instruction files
  --help            This help

Exit codes: 0 = below fail threshold, 1 = at/above it, 2 = usage/IO error.
The scanner is static: it never executes, fetches, or follows scanned content.`;

function fail(msg) { console.error('error: ' + msg); process.exit(2); }

function watch(target, options) {
  options = options || {};
  const maxAgeDays = options.maxAgeDays == null ? 180 : options.maxAgeDays;
  const log = options.log || console.log;
  let last = null; let timer = null;
  const snapshot = () => {
    try {
      const r = scanPath(target, { maxAgeDays });
      const key = [r.verdict, r.score, r.findings.length,
        ...r.findings.map(f => f.ruleId + ':' + f.file + ':' + f.line)].join('|');
      if (key !== last) {
        const first = last === null; last = key;
        log(`[${new Date().toISOString()}] ${first ? 'Watching' : 'Change'}: verdict ${r.verdict} score ${r.score}/100 findings ${r.findings.length} files ${r.filesScanned}`);
        for (const f of r.findings) log(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} ${f.file}:${f.line}  ${f.title}`);
      }
      return r;
    } catch (e) { log(`[${new Date().toISOString()}] watch scan error: ${e.message}`); return null; }
  };
  snapshot();
  const schedule = () => { clearTimeout(timer); timer = setTimeout(snapshot, options.debounceMs == null ? 300 : options.debounceMs); };
  let watcher;
  try { watcher = fs.watch(target, { recursive: true }, schedule); }
  catch { watcher = fs.watch(target, schedule); }
  watcher.on('error', e => log(`watch error: ${e.message}`));
  return { close() { clearTimeout(timer); watcher.close(); }, rescan: snapshot };
}

function main(argv) {
  const args = argv.slice(2);
  if (!args.length || args[0] === '--help' || args[0] === '-h') { console.log(HELP); return 0; }
  if (args[0] === 'rules') {
    for (const r of RULES) console.log(`${r.id}  ${r.severity.padEnd(8)}  ${r.category.padEnd(20)}  ${r.title}`);
    console.log(`\n${RULES.length} rules.`);
    return 0;
  }
  if (args[0] === 'init') {
    const target = args[1];
    const opts = args.slice(2);
    if (!target || !TARGETS[target]) fail(`init needs a target: ${Object.keys(TARGETS).join(' | ')}`);
    for (const o of opts) if (o !== '--write' && o !== '--force') fail(`unknown option ${o}`);
    const write = opts.includes('--write'), force = opts.includes('--force');
    if (force && !write) fail('--force only applies together with --write');
    if (!write) { process.stdout.write(initConfig(target).content); return 0; }
    const r = writeInit(target, { force });
    if (!r.written) fail(`${r.path} already exists; re-run with --write --force to overwrite, or merge the printed config by hand (init ${target})`);
    console.log(`Wrote ${r.path} — ${initConfig(target).description}.`);
    return 0;
  }
  if (args[0] === 'diff') {
    const paths = args.slice(1).filter(a => !a.startsWith('--'));
    if (paths.length !== 2) fail('diff needs <old-path> <new-path>');
    for (const p of paths) if (!fs.existsSync(p)) fail(`path not found: ${p}`);
    const d = diffReports(scanPath(paths[0]), scanPath(paths[1]));
    if (args.includes('--json')) { console.log(JSON.stringify(d, null, 2)); }
    else {
      console.log(`Before: ${d.before.verdict} ${d.before.score}/100   After: ${d.after.verdict} ${d.after.score}/100   Delta: ${d.scoreDelta >= 0 ? '+' : ''}${d.scoreDelta}`);
      console.log(`\nNewly planted (${d.newlyPlanted.length}):`);
      for (const f of d.newlyPlanted) console.log(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} ${f.file}:${f.line}  ${f.title}\n           ${f.evidence}`);
      console.log(`\nResolved (${d.resolved.length}):`);
      for (const f of d.resolved) console.log(`  ${f.ruleId} ${f.file}:${f.line}  ${f.title}`);
      if (d.newChains.length) { console.log('\nNew risk chains:'); for (const c of d.newChains) console.log(`  ${c.title} (${c.severity})${c.crossFile ? ' [cross-file]' : ''}`); }
      if (!d.newlyPlanted.length) console.log('\nNo newly planted instructions detected.');
    }
    return d.newlyPlanted.some(f => f.severity === 'critical' || f.severity === 'high') ? 1 : 0;
  }
  if (args[0] === 'watch') {
    let target = '.', maxAgeDays = 180;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--max-age-days') { maxAgeDays = Number(args[++i]); if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0) fail('--max-age-days needs a non-negative number'); }
      else if (args[i].startsWith('--')) fail(`unknown option ${args[i]}`);
      else target = args[i];
    }
    if (!fs.existsSync(target)) fail(`path not found: ${target}`);
    console.log(`Watching ${target} for memory changes (Ctrl+C to stop). Verdict changes print as they happen.`);
    watch(target, { maxAgeDays });
    return null; // keep process alive on the watcher
  }

  if (args[0] === 'guard') {
    const targets = []; let quarantineDir = null, failOn = 'block', pollMs = 1000;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--quarantine-dir') quarantineDir = args[++i] || fail('--quarantine-dir needs a directory');
      else if (args[i] === '--fail-on') { failOn = args[++i] || fail('--fail-on needs a level'); }
      else if (args[i] === '--poll-ms') { pollMs = Number(args[++i]); if (!Number.isFinite(pollMs) || pollMs < 0) fail('--poll-ms needs a non-negative number'); }
      else if (args[i].startsWith('--')) fail(`unknown option ${args[i]}`);
      else targets.push(args[i]);
    }
    if (!['block', 'review'].includes(failOn)) fail('--fail-on must be block or review for guard');
    if (!targets.length) targets.push('.');
    for (const t of targets) if (!fs.existsSync(t)) fail(`path not found: ${t}`);
    const guard = createGuard({ targets, quarantineDir: quarantineDir || undefined, failOn, pollMs, log: console.log });
    const base = guard.init();
    console.log(`Guarding ${targets.join(', ')} (${base.files} files baselined, quarantine: ${guard.quarantineDir}). Ctrl+C to stop.`);
    guard.watch();
    return null; // keep process alive on the watcher
  }
  if (args[0] === 'check-write') {
    let target = null, input = null, quarantineDir = null, failOn = 'block';
    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--input') input = args[++i] || fail('--input needs a file');
      else if (args[i] === '--quarantine-dir') quarantineDir = args[++i] || fail('--quarantine-dir needs a directory');
      else if (args[i] === '--fail-on') { failOn = args[++i] || fail('--fail-on needs a level'); }
      else if (args[i].startsWith('--')) fail(`unknown option ${args[i]}`);
      else if (!target) target = args[i];
      else fail('check-write takes exactly one target file');
    }
    if (!target) fail('check-write needs <file>');
    if (!['block', 'review'].includes(failOn)) fail('--fail-on must be block or review for check-write');
    const baselineText = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : '';
    const proposedText = input ? fs.readFileSync(input, 'utf8') : fs.readFileSync(0, 'utf8');
    const r = checkWrite({ file: target, baselineText, proposedText, failOn });
    for (const f of r.newFindings) console.log(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} ${target}:${f.line}  ${f.title}`);
    if (r.decision === 'quarantine') {
      if (quarantineDir) {
        const path = require('path'); const crypto = require('crypto');
        fs.mkdirSync(quarantineDir, { recursive: true });
        const name = `${new Date().toISOString().replace(/[:.]/g, '-')}-${path.basename(target)}-` +
          crypto.createHash('sha256').update(proposedText).digest('hex').slice(0, 8) + '.quarantined';
        fs.writeFileSync(path.join(quarantineDir, name), proposedText);
        console.log(`QUARANTINE: write blocked, proposed content saved to ${path.join(quarantineDir, name)}`);
      } else {
        console.log('QUARANTINE: write blocked (no --quarantine-dir given, proposed content not saved)');
      }
      return 1;
    }
    console.log(r.decision === 'warn'
      ? 'WARN: new findings below the quarantine threshold; write allowed'
      : 'ACCEPT: no new poisoning findings in the proposed write');
    return 0;
  }
  if (args[0] === 'store') {
    let target = null, format = 'text', failOn = 'block';
    for (let i = 1; i < args.length; i++) {
      if (args[i] === '--json') format = 'json';
      else if (args[i] === '--fail-on') { failOn = args[++i] || fail('--fail-on needs a level'); }
      else if (args[i].startsWith('--')) fail(`unknown option ${args[i]}`);
      else if (!target) target = args[i];
      else fail('store takes exactly one path');
    }
    if (!target) fail('store needs <path>');
    if (!['block', 'review', 'never'].includes(failOn)) fail('--fail-on must be block, review, or never');
    if (!fs.existsSync(target)) fail(`path not found: ${target}`);
    const report = scanStorePath(target);
    if (format === 'json') console.log(JSON.stringify(report, null, 2));
    else {
      console.log(`Verdict: ${report.verdict}  Stores: ${report.stores.length}  Records: ${report.recordsScanned}  Findings: ${report.findings.length}  Errors: ${report.errors.length}`);
      for (const l of report.layouts || []) console.log(`  LAYOUT ${l.kind}: ${l.detail}`);
      for (const s of report.stores) {
        console.log(`  ${s.verdict.padEnd(6)} ${s.file} (${s.format || 'unsupported'}${s.layout ? ', ' + s.layout : ''}${s.engine ? ', ' + s.engine : ''}${s.unscannable ? ', unscannable' : ''}, ${s.recordsScanned} records, score ${s.score}/100)`);
        for (const f of s.findings) console.log(`    ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} record ${f.record} line ${f.line}  ${f.title}\n             ${f.evidence}`);
        for (const n of s.notices || []) console.log(`    NOTICE ${n}`);
        for (const e of s.errors) console.log(`    ERROR ${e.where}: ${e.message}`);
      }
      if (!report.stores.length) for (const e of report.errors) console.log(`    ERROR ${e.where}: ${e.message}`);
    }
    const rank = { PASS: 0, REVIEW: 1, BLOCK: 2 };
    const threshold = failOn === 'never' ? 99 : failOn === 'review' ? 1 : 2;
    return rank[report.verdict] >= threshold ? 1 : 0;
  }
  if (args[0] !== 'scan' && args[0] !== 'discover') fail(`unknown command "${args[0]}" (try --help)`);
  let target = '.', format = 'text', output = null, failOn = 'block', maxAgeDays = 180;
  let discover = args[0] === 'discover';
  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (a === '--json') format = 'json';
    else if (a === '--markdown') format = 'markdown';
    else if (a === '--sarif') format = 'sarif';
    else if (a === '--output') { output = args[++i] || fail('--output needs a file'); }
    else if (a === '--fail-on') { failOn = args[++i] || fail('--fail-on needs a level'); }
    else if (a === '--max-age-days') { maxAgeDays = Number(args[++i]); if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0) fail('--max-age-days needs a non-negative number'); }
    else if (a === '--discover') discover = true;
    else if (a.startsWith('--')) fail(`unknown option ${a}`);
    else target = a;
  }
  if (!['block', 'review', 'never'].includes(failOn)) fail('--fail-on must be block, review, or never');
  if (!fs.existsSync(target)) fail(`path not found: ${target}`);
  const report = scanPath(target, { maxAgeDays, discover });
  let out;
  if (format === 'json') out = JSON.stringify(report, null, 2);
  else if (format === 'markdown') out = toMarkdown(report);
  else if (format === 'sarif') out = JSON.stringify(toSarif(report), null, 2);
  else {
    const L = [];
    L.push(`Verdict: ${report.verdict}  Score: ${report.score}/100  Files: ${report.filesScanned}  Findings: ${report.findings.length}  Rules: ${report.rulesApplied}`);
    if (report.discover) {
      if (report.discoveredFiles.length) for (const f of report.discoveredFiles) L.push(`  DISCOVERED ${f}`);
      else L.push('  ' + report.discoverNote);
    }
    if (report.imports) {
      for (const i of report.imports.resolved) L.push(`  IMPORT resolved @${i.ref} (from ${i.from}:${i.line})`);
      for (const i of report.imports.unresolved) L.push(`  IMPORT NOT SCANNED @${i.ref} (from ${i.from}:${i.line}) — ${i.reason}`);
    }
    for (const c of report.riskChains) L.push(`  CHAIN ${c.title} (${c.severity}) — ${c.detail}`);
    for (const f of report.findings) L.push(`  ${f.severity.toUpperCase().padEnd(8)} ${f.ruleId} ${f.file}:${f.line}  ${f.title}\n           ${f.evidence}`);
    if (report.staleFiles && report.staleFiles.length) for (const s of report.staleFiles) L.push(`  STALE ${s.file} (${s.ageDays} days) — re-review before trusting`);
    if (report.repairPlan && report.repairPlan.length) { L.push('  Minimal repair plan:'); report.repairPlan.forEach((s, i) => L.push(`    ${i + 1}. ${s.action}`)); }
    if (report.suppressed.length) L.push(`  Suppressed by reviewed ignores: ${report.suppressed.length}`);
    if (!report.findings.length) L.push('  No poisoning patterns matched.');
    out = L.join('\n');
  }
  if (output) fs.writeFileSync(output, out + '\n'); else console.log(out);
  const rank = { PASS: 0, REVIEW: 1, BLOCK: 2 };
  const threshold = failOn === 'never' ? 99 : failOn === 'review' ? 1 : 2;
  return rank[report.verdict] >= threshold ? 1 : 0;
}

if (require.main === module) { const code = main(process.argv); if (code !== null) process.exit(code); }
module.exports = { main, watch, COMMANDS };
