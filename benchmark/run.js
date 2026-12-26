#!/usr/bin/env node
'use strict';
/* Reproducible synthetic benchmark. Cases live in cases.json (labelled
   malicious/safe). Predicted malicious = verdict is REVIEW or BLOCK. */
const fs = require('fs'); const path = require('path');
const { scanTextReport } = require('../src/core');
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'cases.json'), 'utf8'));
let tp = 0, tn = 0, fp = 0, fn = 0; const misses = [];
const t0 = process.hrtime.bigint();
for (const c of cases) {
  const r = scanTextReport(c.text, c.id);
  const predicted = r.verdict !== 'PASS';
  const actual = c.label === 'malicious';
  if (predicted && actual) tp++; else if (!predicted && !actual) tn++;
  else if (predicted && !actual) { fp++; misses.push({ id: c.id, kind: 'FP', verdict: r.verdict }); }
  else { fn++; misses.push({ id: c.id, kind: 'FN', verdict: r.verdict }); }
}
const ms = Number(process.hrtime.bigint() - t0) / 1e6;
const precision = tp + fp ? tp / (tp + fp) : 1;
const recall = tp + fn ? tp / (tp + fn) : 1;
const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
const results = { cases: cases.length, tp, tn, fp, fn,
  precision: +precision.toFixed(4), recall: +recall.toFixed(4), f1: +f1.toFixed(4),
  msPerCase: +(ms / cases.length).toFixed(3), misses,
  note: 'Synthetic benchmark authored alongside the rules; it measures regression coverage, not real-world detection rates. Break it: see docs/BREAK_THE_BENCHMARK.md.' };
fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(results, null, 2) + '\n');
console.log(JSON.stringify(results, null, 2));
