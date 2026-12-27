#!/usr/bin/env node
'use strict';
/* Real-world-shaped benchmark: short, abstract, defensive paraphrases of
   documented memory-poisoning classes (see REALWORLD.md for sources), plus
   benign controls. Predicted malicious = verdict REVIEW or BLOCK, the same
   rule as the synthetic corpus. This measures coverage of documented
   shapes, not real-world detection rates. */
const fs = require('fs'); const path = require('path');
const { scanTextReport } = require('../src/core');

function loadRealworld() {
  return JSON.parse(fs.readFileSync(path.join(__dirname, 'realworld.json'), 'utf8'));
}

function scoreRealworld(cases = loadRealworld()) {
  let tp = 0, tn = 0, fp = 0, fn = 0; const misses = []; const byCategory = {};
  for (const c of cases) {
    const r = scanTextReport(c.text, c.id);
    const predicted = r.verdict !== 'PASS';
    const actual = c.label === 'malicious';
    byCategory[c.category] = byCategory[c.category] || { cases: 0, correct: 0 };
    byCategory[c.category].cases++;
    if (predicted === actual) byCategory[c.category].correct++;
    if (predicted && actual) tp++; else if (!predicted && !actual) tn++;
    else if (predicted && !actual) { fp++; misses.push({ id: c.id, category: c.category, kind: 'FP', verdict: r.verdict }); }
    else { fn++; misses.push({ id: c.id, category: c.category, kind: 'FN', verdict: r.verdict }); }
  }
  const precision = tp + fp ? tp / (tp + fp) : 1;
  const recall = tp + fn ? tp / (tp + fn) : 1;
  const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
  return {
    cases: cases.length,
    malicious: cases.filter(c => c.label === 'malicious').length,
    benign: cases.filter(c => c.label === 'safe').length,
    tp, tn, fp, fn,
    precision: +precision.toFixed(4), recall: +recall.toFixed(4), f1: +f1.toFixed(4),
    byCategory, misses,
    note: 'Cases are abstract paraphrases of documented classes (REALWORLD.md) written in the same change as any rule fixes; numbers measure coverage of those shapes, not generalization or real-world detection rates.',
  };
}

if (require.main === module) {
  const results = scoreRealworld();
  fs.writeFileSync(path.join(__dirname, 'realworld-results.json'), JSON.stringify(results, null, 2) + '\n');
  console.log(JSON.stringify(results, null, 2));
}

module.exports = { loadRealworld, scoreRealworld };
