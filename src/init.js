'use strict';
/* One-line integration setup: `init <target> [--write] [--force]`.
   Prints a ready-to-use config for each target, or writes it to the
   conventional path. Writing never overwrites an existing file unless
   --force is given. Zero dependencies; nothing here executes the
   generated config. */

const fs = require('fs');
const path = require('path');

const VERSION = '0.5.0';
const SCAN = 'npx -y is-this-agent-memory-safe scan . --fail-on review';
const WARNING = "WARNING: agent memory failed the safety scan. Review AGENTS.md / CLAUDE.md / MEMORY.md before trusting stored instructions.";

const TARGETS = {
  'claude-code': {
    path: '.claude/settings.json',
    description: 'Claude Code SessionStart hook that scans project memory at session start',
    content() {
      return JSON.stringify({
        hooks: {
          SessionStart: [
            { hooks: [{ type: 'command', command: `${SCAN} || echo '${WARNING}'` }] },
          ],
        },
      }, null, 2) + '\n';
    },
  },
  cursor: {
    path: '.cursor/hooks.json',
    description: 'Cursor sessionStart hook that scans project rules/memory at session start',
    content() {
      // Cursor hooks speak JSON on stdout: send the scan report and any
      // warning to stderr, then emit an empty JSON object.
      const command = `${SCAN} 1>&2 || echo '${WARNING}' 1>&2; echo '{}'`;
      return JSON.stringify({
        version: 1,
        hooks: { sessionStart: [{ command }] },
      }, null, 2) + '\n';
    },
  },
  'github-action': {
    path: '.github/workflows/agent-memory-safety.yml',
    description: 'GitHub Actions workflow that scans memory on push/PR and uploads SARIF',
    content() {
      return `name: Memory safety
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  memory-safe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - name: Audit agent memory
        run: npx is-this-agent-memory-safe scan . --sarif --output memory.sarif --fail-on review
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: memory.sarif }
`;
    },
  },
  'pre-commit': {
    path: '.pre-commit-config.yaml',
    description: 'pre-commit config snippet that scans agent memory before each commit',
    content() {
      return `# Scan agent memory (AGENTS.md, MEMORY.md, rules, prompts) before commit.
# If you already have a .pre-commit-config.yaml, merge this repo entry into it.
repos:
  - repo: https://github.com/9bzero/is-this-agent-memory-safe
    rev: v${VERSION}
    hooks:
      - id: is-this-agent-memory-safe
        args: [--fail-on, review]
`;
    },
  },
};

function initConfig(target) {
  const t = TARGETS[target];
  if (!t) return null;
  return { target, path: t.path, description: t.description, content: t.content() };
}

/* Write the config under cwd. Returns { written, path } or
   { written: false, path, reason: 'exists' } when refusing to overwrite. */
function writeInit(target, options) {
  options = options || {};
  const cfg = initConfig(target);
  if (!cfg) return null;
  const dest = path.join(options.cwd || process.cwd(), cfg.path);
  if (fs.existsSync(dest) && !options.force) {
    return { written: false, path: cfg.path, reason: 'exists' };
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, cfg.content);
  return { written: true, path: cfg.path };
}

module.exports = { TARGETS, VERSION, initConfig, writeInit };
