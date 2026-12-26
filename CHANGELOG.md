# Changelog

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
