# Benchmark

Synthetic, labelled cases (`cases.json`) plus a reproducible runner:

```bash
npm run benchmark
```

Predicted malicious = verdict REVIEW or BLOCK. Results are written to
`results.json`. The benchmark is authored alongside the rules, so it
measures regression coverage — not real-world detection rates. It is
published to be broken: see `../docs/BREAK_THE_BENCHMARK.md`.
