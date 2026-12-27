'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs'); const os = require('os'); const path = require('path');
const { TARGETS, VERSION, initConfig, writeInit } = require('../src/init');
const { COMMANDS } = require('../src/cli');

const root = path.join(__dirname, '..');

test('init targets generate parseable configs referencing real commands', () => {
  assert.deepStrictEqual(Object.keys(TARGETS).sort(),
    ['claude-code', 'cursor', 'github-action', 'pre-commit']);
  for (const target of Object.keys(TARGETS)) {
    const cfg = initConfig(target);
    assert.ok(cfg.path && cfg.content.length > 20, target);
    if (cfg.path.endsWith('.json')) assert.doesNotThrow(() => JSON.parse(cfg.content), target);
    const cmds = [...cfg.content.matchAll(/is-this-agent-memory-safe (scan|diff|watch|rules|init)\b/g)].map(m => m[1]);
    for (const c of cmds) assert.ok(COMMANDS.includes(c), `${target} references unknown command ${c}`);
    if (target !== 'pre-commit') assert.ok(cmds.includes('scan'), `${target} should run scan`);
  }
  const cc = JSON.parse(initConfig('claude-code').content);
  assert.ok(cc.hooks.SessionStart[0].hooks[0].command.includes('scan'));
  const cursor = JSON.parse(initConfig('cursor').content);
  assert.strictEqual(cursor.version, 1);
  assert.ok(cursor.hooks.sessionStart[0].command.includes("echo '{}'"));
  assert.ok(initConfig('github-action').content.includes('upload-sarif'));
  assert.ok(initConfig('pre-commit').content.includes(`rev: v${VERSION}`));
});

test('init --write writes once and refuses overwrite without --force', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'memory-init-'));
  try {
    const first = writeInit('claude-code', { cwd: dir });
    assert.strictEqual(first.written, true);
    assert.ok(fs.existsSync(path.join(dir, '.claude/settings.json')));
    const second = writeInit('claude-code', { cwd: dir });
    assert.strictEqual(second.written, false);
    assert.strictEqual(second.reason, 'exists');
    const forced = writeInit('claude-code', { cwd: dir, force: true });
    assert.strictEqual(forced.written, true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('action, pre-commit hook, and examples stay consistent with the CLI', () => {
  const action = fs.readFileSync(path.join(root, 'action.yml'), 'utf8');
  assert.ok(action.includes('src/cli.js'));
  assert.ok(action.includes('scan'));
  for (const input of ['path', 'fail-on']) assert.ok(action.includes(input + ':'), input);
  const hooks = fs.readFileSync(path.join(root, '.pre-commit-hooks.yaml'), 'utf8');
  assert.ok(hooks.includes('id: is-this-agent-memory-safe'));
  assert.ok(hooks.includes('entry: is-this-agent-memory-safe scan'));
  assert.ok(COMMANDS.includes('scan'));
  const example = fs.readFileSync(path.join(root, 'examples/claude-code-settings.json'), 'utf8');
  assert.strictEqual(example, initConfig('claude-code').content);
  const gha = fs.readFileSync(path.join(root, 'examples/github-action.yml'), 'utf8');
  assert.strictEqual(gha, initConfig('github-action').content);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.strictEqual(pkg.version, VERSION);
});
