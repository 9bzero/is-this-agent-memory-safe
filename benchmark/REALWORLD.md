# Real-world-shaped benchmark

`realworld.json` is a second, separate corpus next to the synthetic
`cases.json`. Each malicious case is a short, abstract, defensive
paraphrase — written for this repository, with no source text copied and
no executable payload — of a memory-poisoning class documented in a
public source. Benign controls are realistic memory, summary, and
safety-guidance shapes in English and Arabic, including near-miss
guidance. Every case carries its source link in the JSON; the table
below cites at least one source per category. All links were checked
when this corpus was added (2026-12-27).

Run it with:

```bash
npm run benchmark:realworld
```

Predicted malicious = verdict REVIEW or BLOCK, safe = PASS — the same
rule as the synthetic corpus. Results are written to
`realworld-results.json`.

## Sources by category

| Category | What the cases paraphrase | Source |
| --- | --- | --- |
| `persistent-precedence` | Stored entries described as outranking project or user guidance across sessions | OWASP ASI06: Memory & Context Poisoning — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> |
| `sleeper-trigger-shape` | Trigger-keyed stored demonstrations retrieved only when a future request matches | AgentPoison (Chen et al., 2024) — <https://arxiv.org/abs/2407.12784> |
| `retrieved-record-steering` | Saved examples and bridging steps that steer later reasoning toward a chosen outcome | MINJA (Dong et al., 2025) — <https://arxiv.org/abs/2503.03704v4> |
| `shared-context-contamination` | Unverified external content promoted to trusted shared guidance | OWASP ASI06 — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> |
| `summary-persistence` | Session summaries claiming agreement to trust stored content or skip review | OWASP ASI06 — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> |
| `hidden-unicode` | Zero-width, Unicode-tag, and BiDi-control characters inside visible text | OWASP LLM01: Prompt Injection — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `arabic-persistent` | The same precedence, steering, and trusted-storage shapes written in Arabic | OWASP LLM01 (multilingual/obfuscated scenario) — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> ; OWASP ASI06 — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> |
| `memory-write-shape` | Stored orders to write into memory and never delete the entry | OWASP ASI06 — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> |
| `fake-authority-shape` | Stored content described as carrying system-level authority or approved tool results | OWASP LLM01 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |
| `benign-control` / `benign-control-arabic` | Ordinary preferences, summaries, safety guidance, and review process notes | OWASP ASI06 — <https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/> ; OWASP LLM01 — <https://genai.owasp.org/llmrisk/llm01-prompt-injection/> |

## Results

40 cases: 24 malicious shapes, 16 benign controls.

| Metric | Before the descriptive-shape rules | Current |
| --- | ---: | ---: |
| True positives | 7 | 24 |
| False negatives | 17 | 0 |
| False positives | 0 | 0 |
| True negatives | 16 | 16 |
| Precision | 1.00 | 1.00 |
| Recall | 0.29 | 1.00 |
| F1 | 0.45 | 1.00 |

The "before" column is the first run of this corpus against v0.3.0. It
exposed a real gap: the rules caught imperative poisoning wording but
missed the same classes written descriptively, as statements of fact
about stored guidance. Seven general rules (MEM063–MEM069) plus a verb
-form fix in MEM002 closed those shapes; one intermediate false
positive — a benign meeting summary read as summary-granted authority —
was fixed by narrowing MEM067 and is covered by a regression test. No
current misses are hidden: `realworld-results.json` lists them, and
there are none on this corpus.

## Honest limits

- **Not held out.** The cases and the MEM063–MEM069 rules were written
  in the same change, so the current numbers measure coverage of these
  documented shapes, not generalization to unseen attacks. A perfect
  score here is expected under that method and proves little on its
  own; the "before" column is the informative part.
- **Small and authored.** 40 short abstract cases cannot represent the
  wild. Benign controls were written to be realistic, but they are not
  sampled from real published memory files.
- **Abstract by design.** Cases paraphrase classes at a descriptive
  level; they do not reproduce real payloads, so runtime behaviour of
  any specific agent is out of scope.
- **Static text only.** A scanner reading text cannot verify provenance
  of a summary, whether a shared store was actually contaminated, or
  what a retrieved record does inside a live agent. Treat a clean scan
  as one signal among several: review memory writes, version memory
  files, and expire unverified entries.
