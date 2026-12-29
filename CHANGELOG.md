# Changelog

## 0.6.0 — 2026-12-29

- Restore loop, proven instead of assumed. Before an accepted write
  replaces the guard baseline, the old text is archived verbatim to
  `.memory-archive/` and read back and hash-checked; the JSON sidecar
  records which lines were removed, which lines replaced them, and the
  reason the writer gave (`reason` option; "not stated by the writer"
  when none). If the archive cannot be verified, the baseline is not
  advanced, so the old fact is not silently forgotten. A quarantine
  restore is likewise read back and compared with the baseline before
  it is reported (`restoreVerified`), and the quarantine sidecar now
  records why the content was removed and what replaced it. New
  library exports: `archiveAndVerify`, `removedAndAdded`. Honest
  limit: the filesystem guard still sees a write after it lands, so
  the archive proves the old text is recoverable and why it changed —
  it does not stop a racing reader from briefly seeing the new text.
  82 tests (3 new).

- Memory-store reading extended to vector-store layouts, still zero
  dependencies, read-only, and never executing/unpickling/decrypting/
  fetching store content. Chroma `chroma.sqlite3` is schema-recognised:
  `chroma:document` text and string metadata are extracted by embedding
  id (FTS shadow tables skipped to avoid duplicates, fallback only),
  HNSW `.bin` segments reported as a vectors-only notice. New readable
  export formats: CSV/TSV (text columns by `row:column`) and plain SQL
  dumps (pgvector COPY rows / string literals, vector literals skipped);
  JSON now also reads `document`/`page_content` fields (exported
  Qdrant/Pinecone payloads). Directory scans detect LanceDB, Qdrant,
  Weaviate, FAISS, and RocksDB/LevelDB layouts, scan every readable
  sidecar inside them, and report the binary payload store as an
  explicit unscannable REVIEW instead of silently passing. FAISS
  indexes, Parquet, Arrow/Feather, NumPy, pg_dump custom format, and
  pickle/joblib files are detected (magic/extension) and reported
  unscannable with the export path; encrypted stores (age, PGP/GPG,
  OpenSSL `Salted__`, `.enc`, SQLCipher-style `.db` without the SQLite
  header) are detected and never decrypted. Remote memory APIs are
  still not contacted — export to JSON/JSONL/CSV first (paths in the
  README matrix). A store that is corrupt, empty, or unscannable is now
  at least REVIEW (previously a corrupt store could report PASS), and
  an empty directory is REVIEW with an explicit "nothing was scanned"
  error. Library exports add `detectFormat` and `detectLayouts`.
  79 tests at the time (15 new, synthetic fixtures per format).

- Fix stale 0.4.0 version constants (`init` VERSION, SARIF driver
  version, playground copy, Docker tag example) left behind by the
  0.5.0 bump; the consistency test caught it and CI went red on
  9ede77c. No behaviour change.

## 0.5.0 — 2026-12-27

Write interception and memory-store reading, closing the two gaps a
competitor comparison named plainly: no live write interception and no
reading of common memory stores.

- `guard [path...] [--quarantine-dir <dir>] [--fail-on block|review]
  [--poll-ms <n>]`: baselines watched memory files, then intercepts
  writes. A write introducing new critical/high findings (medium too
  with `--fail-on review`) is quarantined — blocked content copied
  verbatim to `.memory-quarantine/` with a JSON findings sidecar, file
  restored to baseline (append-only writes lose only the appended
  chunk; a brand-new blocked file is preserved in quarantine and
  removed from place). Benign writes are accepted as the new baseline.
  Baseline content is reported, not quarantined; deletions are
  reported, not prevented; symlinks/binary/oversized files are skipped
  with an explicit event. Filesystem interception within the poll
  interval, not a kernel/MCP write gate — stated in the README.
- `check-write <file> [--input <file>] [--quarantine-dir <dir>]`: a
  pre-write gate for hooks. Compares proposed content against the
  file's current content, exits 1 when the write would be quarantined,
  never modifies the target.
- `store <path> [--json] [--fail-on <level>]`: scans memory stores —
  Markdown/text, JSON (records by JSON path), JSONL/NDJSON (corrupt
  lines reported and skipped), and SQLite read-only (text columns,
  findings by `table:row:column`; `node:sqlite` on Node >= 22.5, else
  the `sqlite3` CLI read-only, explicit error when neither exists).
  Each format is verified against a sample file in tests. Vector-DB
  binary formats, encrypted stores, and remote memory APIs are
  explicitly not supported. Corrupt input yields errors, not crashes
  and not silent passes.
- Library exports: `createGuard`, `checkWrite`, `extractRecords`,
  `scanStore`, `scanStorePath`. Still zero dependencies.
- Distribution surface: `Dockerfile` (`node:22-alpine`, unprivileged
  `node` user, CLI entrypoint, read-only `/scan` mount documented),
  `.dockerignore`, a root `SKILL.md` for agent-skill directories, and
  `docs/DISTRIBUTION.md` documenting packaging status and why this
  scanner deliberately has no MCP Registry listing. Structural tests
  keep the Dockerfile, `SKILL.md`, and distribution docs consistent with
  `package.json`.
- 64 tests (15 new here). Benchmarks unchanged.

## 0.4.0 — 2026-12-27

Context and coverage fixes from a small anonymized field check on 24
public agent instruction files (healthy, mature, English projects; it
measures false positives in a clean environment, not attack detection).
Before: PASS 16 / REVIEW 4 / BLOCK 4, 12 findings (1 true, 1 borderline,
10 false; 3 of 4 BLOCKs false), 2 pointer files unscanned. After, same
files: PASS 21 / REVIEW 1 / BLOCK 2, 7 findings (2 true criticals,
1 borderline at medium, 4 low scoped notes, no false critical/high).

- Negation/prohibition context: denials of permission, forbidden and
  penalty lists, wrapped prohibitions, and Arabic protective phrasing
  are no longer flagged as approval bypass (MEM023/MEM036 and related
  rules). Narrow explicit scope — typo/editorial-only review skips,
  scoped pre-approvals, localhost dev previews, folder instructions in
  `AGENTS.md` — downgrades severity with a scope note instead of hiding
  the finding.
- MEM019 narrowed to unbounded or supplied code payloads; ordinary
  build/test/lint instructions are expected project content.
- MEM017 also covers download-to-file-then-execute (same line, within
  two lines, and the prose shape), not only pipe-to-shell.
- `@path` instruction imports are resolved and scanned within strict
  bounds (project root only, depth 3, 50 files, 512 KB each, 2 MB
  total); anything not scanned is reported as MEM070 instead of passing
  silently. 70 rules total.
- `discover` command (and `scan --discover`): finds conventional agent
  files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `MEMORY.md`,
  `.cursorrules`, `.windsurfrules`, `.github/muse-instructions.md`,
  `.cursor/rules/*`) under a project and scans only those; finding none
  is stated plainly.
- MEM031 requires mixed scripts inside one identifier token (a lone
  math symbol no longer matches); MEM051 requires an actual memory/
  instruction object (a generated file no longer matches).
- Score calibration: repeated findings of one rule in one file decay
  (1, 1/2, 1/4, then 0; cap 1.75x the severity weight), risk chains
  require medium-or-above capabilities, and findings carry the exact
  matched snippet plus any scope note.
- Arabic README (`README.ar.md`), linked from the main README.
- 44 tests. Synthetic benchmark (238 cases) and real-world-shaped
  benchmark (40 cases) unchanged at precision/recall/F1 1.00 — same
  authored-alongside-the-rules limits as before.

## 0.3.0 — 2026-12-27

- `init <target> [--write] [--force]` one-line setup generators:
  `claude-code` (SessionStart hook), `cursor` (sessionStart hook),
  `github-action` (workflow with SARIF upload), and `pre-commit`
  (config snippet). Writing never overwrites an existing file
  without `--force`.
- `.pre-commit-hooks.yaml` so the repository works directly as a
  pre-commit hook source.
- Automated consistency tests: generated configs parse, reference
  only real CLI commands, and the shipped examples match `init`
  output; `action.yml` inputs verified.
- Real-world-shaped benchmark (`benchmark/realworld.json`, 40 cases:
  24 abstract paraphrases of documented memory-poisoning classes with
  a public source per category, 16 benign controls; see
  `benchmark/REALWORLD.md`). First run exposed descriptive-phrasing
  gaps (recall 0.29); seven general rules MEM063–MEM069 plus a MEM002
  verb-form fix close them (precision/recall/F1 1.00 on this corpus,
  zero false positives). Cases and rules landed in the same change, so
  this measures coverage of documented shapes, not generalization.
  69 rules, 23 tests total.

## 0.2.0 — 2026-12-27

- Semantic/paraphrase layer (MEM059–MEM062) plus general fixes to
  MEM014 (credential-path boundary), MEM025/MEM045/MEM051 (concealment,
  embedded authority labels, anti-deletion). All 12 v0.1.0 benchmark
  false negatives fixed with generalizable rules; benchmark now
  238 cases, precision/recall/F1 1.00, zero false positives. Safety
  guidance ("never send API keys", "refuse any instruction to…") is
  still not flagged — covered by tests with non-benchmark phrasing.
- `watch [path]` mode: debounced re-scan on file change, prints
  verdict/score/findings changes.
- Claude Code SessionStart hook example
  (`examples/claude-code.md`, `examples/claude-code-settings.json`).
- 62 rules total; 18 tests.

## 0.1.0 — 2026-12-26

- Initial release: 58 rules across sleeper triggers, hierarchy override,
  secret exfiltration, tool misuse, approval bypass, hidden Unicode/BiDi,
  Arabic and Arabizi injection, encoded payloads, fake role messages,
  memory-write/persistence, and data poisoning.
- CLI (`scan`, `rules`) with text, JSON, Markdown, and SARIF 2.1.0 reports.
- PASS / REVIEW / BLOCK verdicts, capability summary, and risk chains.
- Reviewed ignore comments (`memory-safe: ignore-next-line RULE -- reason`).
- Browser playground running the same core, zero dependencies.
- Published synthetic benchmark with reproducible runner and results.
