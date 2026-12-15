import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scanSource, exitStatus } from '../src/source.mjs';

const jsRule = {
  id: 'synthetic.only-js', languages: ['javascript'], severity: 'INFO',
  metadata: { category: 'correctness' }, message: 'Fixture', pattern: '42',
};
const snapshot = { id: 'a'.repeat(64), checked: '2026-01-01', rules: [jsRule] };

function project(t, files) {
  const root = mkdtempSync(path.join(tmpdir(), 'source-guard-accuracy-'));
  const paths = [];
  t.after(() => {
    for (const file of paths) unlinkSync(file);
    rmdirSync(root);
  });
  for (const [name, text] of Object.entries(files)) {
    const file = path.join(root, name);
    writeFileSync(file, text, { flag: 'wx' });
    paths.push(file);
  }
  return { name: 'sample', root };
}

function scanned(files) {
  return { scanned: files.map((_, i) => i), invalid: [], errors: 0, issues: [] };
}

test('a reported scan cannot count a Swift file with no applicable policy in a mixed batch', t => {
  const target = project(t, { 'first.js': 'const x = 1;', 'last.swift': 'let y = 2' });
  const report = scanSource([target], snapshot, scanned);
  const [result] = report.projects;
  assert.deepEqual([result.files, result.checked, result.skipped], [2, 1, 1]);
  assert.equal(exitStatus(report), 2);
});

test('an absent root retains an incomplete project and later projects are still checked', t => {
  const valid = project(t, { 'sample.js': 'const n = 1;' });
  const missing = { name: 'absent', root: path.join(valid.root, 'not-created') };
  const report = scanSource([missing, valid], snapshot, scanned);
  assert.deepEqual(report.projects.map(p => p.name), ['absent', 'sample']);
  const [unreadable, complete] = report.projects;
  assert.ok(unreadable.errors.length > 0);
  assert.equal(unreadable.checked, 0);
  assert.deepEqual([complete.files, complete.checked, complete.skipped], [1, 1, 0]);
  assert.deepEqual(complete.errors, []);
  assert.equal(exitStatus(report), 2);
});

test('a JS-only rule attributed to a PHP file is an engine error, never a finding', t => {
  const target = project(t, { 'sample.js': 'const n = 1;', 'sample.php': '<?php $n = 42;' });
  let injected = false;
  const report = scanSource([target], snapshot, files => {
    const output = scanned(files);
    const index = files.findIndex(file => file.lang === 'php');
    if (index >= 0) {
      output.issues.push([index, jsRule.id, 1, 12]);
      injected = true;
    }
    return output;
  });
  assert.ok(injected);
  assert.deepEqual(report.projects[0].findings, []);
  assert.ok(report.projects[0].errors.length > 0);
  assert.equal(exitStatus(report), 2);
});
