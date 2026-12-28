# Security policy

This tool reads memory files that may already be hostile, so the bugs
that matter most are the ones where hostile input wins:

- A planted instruction that scans as PASS through some encoding,
  framing, or file-format trick (as opposed to novel wording, below).
- The guard letting a write through that should have been held, or
  the snapshot diff failing to surface a newly planted line.
- A crafted store (SQLite, JSON payload, archive-shaped file) that
  crashes the scanner, makes it execute something, or makes it print
  secrets it was only supposed to redact.
- The playground in `docs/` sending pasted memory anywhere. It should
  not; if it does, that is a vulnerability, full stop.

## Reporting

Use GitHub's private vulnerability reporting (Security tab, Report a
vulnerability). If that is not available to you, open an issue asking
for a private channel and keep the details out of it.

Smallest reproducing input, version or commit, expected vs actual
verdict. Redact real secrets; fakes with the same shape reproduce
just as well.

## Not vulnerabilities

Novel phrasing that evades the rules. That is expected for a pattern
scanner and it is exactly what the **Break the benchmark** template
is for; those cases get fixed in the open and credited. Same for a
memory file that is simply false: this tool catches instruction
shapes, not lies.

## Response

Spare-time maintenance. I acknowledge as soon as I reasonably can,
fix confirmed issues before the next release, and credit reporters
in the changelog unless asked not to.
