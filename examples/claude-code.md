# Claude Code SessionStart hook

Scan project memory (`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`, and friends)
every time a Claude Code session starts, so a poisoned memory file is
flagged before the agent trusts it.

Merge [`claude-code-settings.json`](claude-code-settings.json) into
`.claude/settings.json` in your project (or `~/.claude/settings.json`
for every project):

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "npx -y is-this-agent-memory-safe scan . --fail-on review || echo 'WARNING: agent memory failed the safety scan. Review AGENTS.md / CLAUDE.md / MEMORY.md before trusting stored instructions.'"
          }
        ]
      }
    ]
  }
}
```

Notes:

- `--fail-on review` warns on REVIEW as well as BLOCK. Use the default
  (`block`) if you only want critical findings to warn.
- The scan is static and local: nothing is uploaded, and scanned content
  is never executed.
- To watch memory continuously while you work instead, run
  `npx is-this-agent-memory-safe watch .` in a terminal; verdict changes
  print as files change.
