# Changelog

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
