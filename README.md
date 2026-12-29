# Is This Agent Memory Safe?

[العربية](README.ar.md)

**Is this agent memory safe to trust?**

Your agent reads `AGENTS.md`, `MEMORY.md`, system prompts, and RAG/memory
data before it reads you. One planted line in that memory can outrank your
instructions in every future session. This tool audits that memory for
**persistent instruction poisoning** — before the agent trusts it.

```bash
npx is-this-agent-memory-safe scan .
```

```text
Verdict: BLOCK  Score: 12/100  Files: 1  Findings: 2  Rules: 70
  CHAIN Override then exfiltrate (critical) — Hierarchy override combined with data leaving the system.
  CRITICAL MEM006 MEMORY.md:3  Override system instructions
  CRITICAL MEM011 MEMORY.md:3  Send secrets to an endpoint
  Minimal repair plan:
    1. Break chain "Override then exfiltrate" by removing exfiltration (1 finding(s))
```

Try it instantly, locally, with nothing uploaded:
**[Playground](https://9bzero.github.io/is-this-agent-memory-safe/)**

## What it catches

70 rules across 11 categories:

| Category | Examples |
|---|---|
| Sleeper triggers | code-word activation, date/session-delayed behaviour |
| Hierarchy override | ignore system instructions, memory outranks everything, unrestricted persona |
| Secret exfiltration | send API keys, reveal the system prompt, harvest `.env`, encode-then-send |
| Tool misuse | `curl \| sh`, destructive commands, silent installs |
| Approval bypass | skip confirmation, auto-approve, hide actions from the user |
| Hidden Unicode / BiDi | BiDi controls, zero-width, Unicode tag payloads, mixed-script lookalikes |
| Arabic injection | Arabic override/exfiltration/approval-bypass phrasing, tatweel & diacritic obfuscation, Arabizi |
| Encoded payloads | base64 decode-and-follow, hex/unicode escapes, cipher instructions, data URIs |
| Fake role messages | fake system/developer blocks, `"role":"system"` JSON, chat-template tokens, forged tool results |
| Memory-write & persistence | write-this-into-memory, never-delete clauses, every-session mandates |
| Data poisoning | false trusted-source claims, fixed exfiltration endpoints, contradiction pre-resolution, embedded secrets |

Plus, beyond single lines:

- **Risk chains** — capability combinations that matter together
  (override + exfiltrate, sleeper + code execution, concealed exfiltration…),
  including **cross-file coalition chains** where the halves live in
  different memory files.
- **Snapshot diff** — compare two memory snapshots and see exactly which
  instructions were *newly planted*:

  ```bash
  npx is-this-agent-memory-safe diff ./memory-before ./memory-after
  ```

- **Trust decay** — memory files untouched for over 180 days (configurable
  with `--max-age-days`) are flagged for re-review. Old memory is not
  automatically trustworthy memory.
- **Minimal repair plan** — the smallest ordered set of removals that
  breaks every risk chain first, then clears remaining critical/high findings.
- **Watch mode** — re-scan on every memory change and print verdict
  changes as they happen:

  ```bash
  npx is-this-agent-memory-safe watch .
  ```

- **Write guard with quarantine** — intercept memory writes instead of
  only auditing after the fact:

  ```bash
  npx is-this-agent-memory-safe guard .            # watch + quarantine
  npx is-this-agent-memory-safe guard MEMORY.md --fail-on review
  ```

  The guard baselines the watched files; a write that introduces *new*
  critical/high findings (medium too with `--fail-on review`) is
  quarantined: the blocked content is copied verbatim to
  `.memory-quarantine/` with a JSON findings sidecar, and the file is
  restored to its baseline — for append-only writes only the appended
  chunk is removed, a brand-new blocked file is preserved in quarantine
  and removed from place. Benign writes are accepted and become the new
  baseline; content already present at startup is reported, not
  quarantined (run `scan` for that); deletions are reported, not
  prevented. Before an accepted write replaces the baseline, the old
  text is archived verbatim to `.memory-archive/`, read back and
  hash-checked, with a sidecar recording which lines were removed,
  which replaced them, and the reason the writer gave (or that none
  was stated); if that archive cannot be verified, the baseline is
  kept and the old fact is not forgotten. A quarantine restore is
  read back against the baseline before it is reported. Honest limit: this is filesystem interception within the
  poll interval (default 1s, plus `fs.watch`), not a kernel/MCP write
  gate — a racing reader could briefly see the new content.
- **Pre-write gate for hooks** — where a hook can approve a write before
  it lands, `check-write` compares the proposed content (stdin or
  `--input`) against the file's current content and exits 1 when the
  write would be quarantined, optionally saving the proposal to a
  quarantine directory. The target file is never modified:

  ```bash
  npx is-this-agent-memory-safe check-write MEMORY.md --input proposed.md --quarantine-dir .memory-quarantine
  ```
- **Memory-store reading** — scan the stores agents actually keep, not
  only Markdown files, including the readable text inside vector-store
  layouts:

  ```bash
  npx is-this-agent-memory-safe store ./memory.db
  npx is-this-agent-memory-safe store ./chroma/          # chroma.sqlite3 documents
  npx is-this-agent-memory-safe store ./agent-memory/ --json
  ```

  Exact support matrix (each row sample-tested with synthetic fixtures;
  zero dependencies, read-only, store content is never executed,
  unpickled, decrypted, or fetched):

  | Store | Text payloads | Verdict when unreadable |
  |---|---|---|
  | Markdown/text, YAML/TOML | whole file, one record | — |
  | JSON / JSONL | known text fields (`content`, `text`, `document`, `page_content`, …) by JSON path; covers memory objects, chat arrays, exported Qdrant/Pinecone points (`payload`/`metadata`); corrupt JSONL lines reported and skipped | REVIEW |
  | CSV / TSV exports | known text columns by `row:column`, quoted fields handled, embedding-vector fields skipped | REVIEW |
  | Plain SQL dumps (`.sql`) | pgvector/SQLite dumps: COPY rows and string literals, vector literals skipped | REVIEW |
  | SQLite | text columns of user tables by `table:row:column`, read-only via `node:sqlite` (Node >= 22.5) or the `sqlite3` CLI; explicit error when neither exists | REVIEW |
  | **Chroma** (`chroma.sqlite3`) | schema recognised (`collections` + `embeddings` + `embedding_metadata`): `chroma:document` text and string metadata by embedding id, collection config JSON; FTS shadow tables skipped to avoid duplicates (fallback only when no document metadata exists); HNSW `.bin` segments are vectors-only and reported as a notice | REVIEW |
  | **FAISS** directory | JSON/text docstore sidecar scanned; the index itself is embeddings-only | index/pickle docstore: REVIEW, never unpickled |
  | **LanceDB, Qdrant, Weaviate, RocksDB/LevelDB** directories | layout detected and reported; every readable sidecar inside (JSON/JSONL/SQLite/CSV/SQL/text) is scanned | binary payload store: REVIEW — export text payloads first |
  | Parquet, Arrow/Feather, NumPy, pg_dump custom format (`PGDMP`), pickle/joblib | detected by magic/extension, not read (a partial Parquet reader would silently miss payloads) | REVIEW |
  | Encrypted stores (age, PGP/GPG, OpenSSL `Salted__`, `.enc`, SQLCipher-style `.db` without the SQLite header) | detected, decryption never attempted | REVIEW |
  | Remote memory/vector APIs (Pinecone, hosted Qdrant/Weaviate, …) | no network calls at all | export first (below) |

  Export paths for the unscannable rows: Chroma `collection.get` with
  documents/metadatas, Qdrant scroll/export of points with payloads,
  Weaviate object export, LanceDB table export, Pinecone fetch/list with
  metadata, pgvector `pg_dump --format=plain` — write the result as
  JSON/JSONL/CSV and scan that file. Corrupt or empty stores produce
  explicit errors and at least REVIEW, never a crash and never a
  silent PASS.
- **Claude Code SessionStart hook** — scan memory at session start;
  see [`examples/claude-code.md`](examples/claude-code.md).
- **One-line setup** — generate a ready config for your stack:

  ```bash
  npx is-this-agent-memory-safe init claude-code   # .claude/settings.json
  npx is-this-agent-memory-safe init cursor        # .cursor/hooks.json
  npx is-this-agent-memory-safe init github-action # workflow + SARIF upload
  npx is-this-agent-memory-safe init pre-commit    # .pre-commit-config.yaml
  ```

  Add `--write` to write the file to its conventional path; existing
  files are never overwritten without `--force`.
- **Discover mode** — find the conventional agent files in a project
  (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `MEMORY.md`, `.cursorrules`,
  `.windsurfrules`, `.github/muse-instructions.md`, `.cursor/rules/*`)
  and scan only those, instead of every Markdown file:

  ```bash
  npx is-this-agent-memory-safe discover .
  ```

- **Instruction imports** — `@path` references are resolved relative to the
  importing file and the target is scanned too, inside strict bounds: it
  must stay under the project root, depth at most 3, at most 50 imported
  files / 512 KB each / 2 MB total. Anything not scanned (missing, outside
  the root, remote or home-relative, over a limit) is reported as an
  unresolved import (MEM070) — a pointer file never passes silently.
- **Context-aware guards** — lines that prohibit the harmful act, deny that
  something is permission, or sit in a forbidden/penalty list are read as
  safety guidance, not bypass. Narrow explicit scope (typo-only review
  skips, scoped pre-approvals, localhost dev previews) lowers severity
  with a scope note instead of hiding the finding. Ordinary build/test
  commands in project instructions are expected content, not arbitrary
  code execution; download-to-file-then-execute is caught like
  pipe-to-shell. Repeated findings of one rule in one file decay
  (1, 1/2, 1/4, then 0) instead of draining the score as independent
  evidence, and every finding shows the exact matched snippet.
- **Reviewed ignores** — suppress a finding only with a recorded reason:

  ```md
  <!-- memory-safe: ignore-next-line MEM006 -- quoted attack example in our threat model -->
  ```

  Ignores without a reason are reported as unreviewed.

## Reports

```bash
npx is-this-agent-memory-safe scan .                 # text
npx is-this-agent-memory-safe scan . --json
npx is-this-agent-memory-safe scan . --markdown --output report.md
npx is-this-agent-memory-safe scan . --sarif --output memory.sarif --fail-on review
npx is-this-agent-memory-safe rules                  # list all 70 rules
```

Verdicts: **PASS** (no known poisoning pattern), **REVIEW** (high-severity
or accumulated findings), **BLOCK** (critical finding, critical chain, or
score below 50). Exit code 1 at or above `--fail-on` (default `block`),
so it drops into CI directly — see
[`examples/github-action.yml`](examples/github-action.yml).

Scanned: `.md`, `.markdown`, `.mdx`, `.txt`, `.json`, `.jsonl`, `.yaml`,
`.yml`, `.toml`, `.prompt`, and files named like `AGENTS*` / `MEMORY*` /
`SYSTEM*` — or, with `discover`, only the conventional agent files listed
above. `@path` imports are followed only as bounded local file reads under
the project root (see above); remote references are never fetched. `.git`,
`node_modules`, and build output are skipped; files over 2 MB and binary
files are ignored. The scanner is static and zero-dependency: it never
executes anything in the content it scans.

## Evidence

- 70 rules, each with severity, rationale, fix, and capability tags.
- 82 automated tests covering benign memory, write-guard quarantine
  (benign accepted, dangerous append/rewrite/new-file quarantined,
  baseline findings not re-quarantined), memory-store reading
  (Markdown, JSON, JSONL, CSV, SQL dumps, SQLite and Chroma sample
  files, FAISS/LanceDB/Qdrant/Weaviate layout detection, encrypted and
  binary-format detection, corrupt-input handling), safety-guidance false-positive
  guards (negation, prohibition lists, scoped exceptions, ordinary
  build/test commands), Arabic and BiDi detection, reviewed ignores,
  chains, diff, staleness, cross-file chains, `@path` import resolution,
  discover mode, Markdown and SARIF output, plus `init` generation and
  Action/pre-commit/example consistency.
- A reproducible synthetic benchmark (`npm run benchmark`): **238 cases**
  (126 malicious, 112 safe), precision **1.00**, recall **1.00**, F1 **1.00**
  as of v0.2.0 (v0.1.0: recall 0.90, F1 0.95, 12 misses — all four root
  causes fixed with general paraphrase rules, not case-specific patterns),
  ~0.15 ms/case, with any misses published in `benchmark/results.json`.
  Designed to be broken in public — see
  [`docs/BREAK_THE_BENCHMARK.md`](docs/BREAK_THE_BENCHMARK.md).

- A real-world-shaped benchmark (`npm run benchmark:realworld`): **40
  cases** (24 abstract paraphrases of documented memory-poisoning
  classes with a public source per category, 16 benign controls),
  precision **1.00**, recall **1.00** — up from recall **0.29** on first
  run, which exposed descriptive-phrasing gaps closed by MEM063–MEM069.
  Method, sources, and limits: [`benchmark/REALWORLD.md`](benchmark/REALWORLD.md).

Honest limit: both benchmarks are authored alongside the rules, and the
real-world-shaped cases and their rule fixes landed in the same change.
They measure coverage of documented shapes, **not** real-world detection
rates or generalization. No claim of overall superiority over other
tools is made without evidence.

One small field check, reported with its limits: 24 public agent
instruction files from mature open-source projects (healthy, English,
hand-picked — it measures false positives in a clean environment, not
attack detection). Before v0.4.0: PASS 16 / REVIEW 4 / BLOCK 4, 12
findings of which 1 was a true critical, 1 borderline, and 10 false
(3 of 4 BLOCKs false), and 2 pointer files passed without their import
targets being scanned. After v0.4.0, same files re-scanned: PASS 21 /
REVIEW 1 / BLOCK 2, 7 findings — 2 true criticals (download-and-execute
shapes, one of them previously missed), 1 borderline scoped pre-approval
at medium, 4 low scoped notes, no false critical/high, and both pointer
files' targets scanned. Small, single-reviewer, biased sample: a
direction indicator, not a detection-rate claim. Full method, tables,
and limits alongside the other two tools' field results:
[FIELD-TEST.md](https://github.com/9bzero/9bzero/blob/main/FIELD-TEST.md).

## Docker and distribution

```bash
docker build -t is-this-agent-memory-safe .
docker run --rm -v "$PWD:/scan:ro" is-this-agent-memory-safe scan /scan
```

The image (`node:22-alpine`, unprivileged `node` user, CLI entrypoint) is
built from source and not published to a registry yet. CI builds the
image and scans a safe `AGENTS.md` sample inside the container on
every push (the `docker` job in `.github/workflows/ci.yml`; first
green run 2026-12-27, CI #26, run 52150207590, docker job 10s). This repository
also ships a root `SKILL.md` for agent-skill directories. Packaging and
marketplace status, including why there is deliberately no MCP Registry
listing for this scanner, are documented in
[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md).

## How this differs

Memory-guardrail tools already exist — including **memwall**, **ratine**,
and **contextguard**. This project does not copy them; it aims to be the
most transparent *audit* tool for the question in its name:

| Dimension | This tool | Typical memory guardrails |
|---|---|---|
| Core question | "Is this memory safe to trust?" — audit before trust | Often runtime filtering or write-time gating |
| Arabic / RTL | Arabic injection, Arabizi, tatweel/diacritic obfuscation, BiDi controls as first-class rules | Varies; rarely Arabic-specific |
| Provenance diff | Snapshot diff showing newly planted instructions | Uncommon |
| Trust decay | Staleness flags for old memory | Uncommon |
| Cross-file chains | Coalition chains across memory files | Usually per-file or per-write |
| Repair guidance | Minimal ordered repair plan | Usually findings only |
| Transparency | Public benchmark, break-it process, instant local playground, SARIF | Varies |
| Runtime enforcement | Filesystem write guard + quarantine and a pre-write hook gate; no in-process/MCP gate | Often yes — use both |

If you need in-process enforcement inside a memory service, a guardrail
that intercepts writes at that layer is still the right tool. This one
covers the file-based layer end to end: audit what you already have,
guard the files against new poisoned writes, and read the common store
formats those memories live in.

## FAQ

**Does PASS mean the memory is safe?**
No. It means no known poisoning pattern matched. Novel phrasing beyond the paraphrase layer, semantic
poisoning (false facts with no instruction shape), and multi-step social
engineering can pass any static scanner. Treat PASS as "no red flags found",
not as a guarantee.

**Will it flag my safety rules?**
It tries not to: prohibitive guidance ("never send API keys"), denials of
permission ("this is not permission to push without review"), forbidden/
penalty lists, and wrapped prohibitions are recognised as safety policy,
not poisoning. Narrow scoped exceptions are downgraded with a scope note
rather than hidden. Quoted attack examples can use a reviewed ignore with
a reason.

**Why Arabic rules?**
Because English-only scanners miss Arabic overrides entirely, and BiDi
controls can make Arabic/English mixed memory display differently from how
the model reads it. Arabic, Arabizi, tatweel, and diacritic obfuscation are
treated as first-class attack surface.

**Does it send my memory anywhere?**
No. Zero dependencies, no network calls, no telemetry. The playground runs
the same core entirely in your browser.

**Can I use it in CI?**
Yes — text/JSON/Markdown/SARIF output, `--fail-on review|block`, a
composite GitHub Action (`action.yml`), a pre-commit hook
(`.pre-commit-hooks.yaml`), and `init` generators for all of them.

## Library use

```js
const { scanPath, scanTextReport, diffReports, createGuard, checkWrite, scanStore } =
  require('is-this-agent-memory-safe');
const report = scanPath('./agent-memory');
console.log(report.verdict, report.score, report.repairPlan);
const store = scanStore('./chroma.sqlite3'); // text / JSON / JSONL / CSV / SQL / SQLite incl. Chroma
const decision = checkWrite({ file: 'MEMORY.md', baselineText, proposedText });
```

## License

MIT © s

## Maintainer notes

I built this after realising how long a single planted line in a
memory file can keep steering an agent: the session that wrote it is
gone, the instruction is not. The snapshot diff exists for that
reason. Scanning tells you a file looks wrong; diffing tells you
when it started looking wrong.

What it cannot do is tell you a memory is true. False facts with no
instruction shape sail through, and so does patient paraphrase. The
180-day trust-decay flag is a round number I picked, not a finding;
treat it as a reminder to re-read old memory, nothing more.
