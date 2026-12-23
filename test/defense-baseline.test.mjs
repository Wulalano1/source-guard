import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  findingKey,
  loadSuppressions,
  applyBaselineAndSuppressions,
  gateTriggered
} from '../src/defense-baseline.mjs';

test('findingKey is deterministic and distinguishes project, rule, and location', () => {
  const a = { project: 'app', source: 'Trivy', rule: 'CVE-2026-0001', location: 'package-lock.json' };
  const b = { ...a };
  const c = { ...a, location: 'yarn.lock' };
  assert.equal(findingKey(a), findingKey(b));
  assert.match(findingKey(a), /^[0-9a-f]{16}$/);
  assert.notEqual(findingKey(a), findingKey(c));
});

test('loadSuppressions validates entries and separates expired or invalid rules', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-sup-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'suppressions.local.json');
  fs.writeFileSync(file, JSON.stringify({
    suppressions: [
      { key: 'a'.repeat(16), reason: 'valid key', owner: 'alice', expires: '2027-01-01' },
      { project: 'app', rule: 'CVE-1', reason: 'expired', expires: '2026-01-01' },
      { project: 'app', rule: 'CVE-2', reason: 'bad date', expires: 'not-a-date' },
      { reason: 'missing target' }
    ]
  }));
  const res = loadSuppressions(file, '2026-12-19');
  assert.equal(res.entries.length, 1);
  assert.equal(res.expired, 1);
  assert.equal(res.invalid, 2);
});

test('applyBaselineAndSuppressions computes new, existing, fixed, and suppressed counts', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-diff-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const supFile = path.join(dir, 'suppressions.local.json');
  const existingRow = { project: 'app', source: 'Trivy', rank: 'high', rule: 'CVE-OLD', location: 'a.json' };
  const newRow = { project: 'app', source: '源码规则', rank: 'warning', rule: 'rule.new', location: 'src/a.js:10' };
  const fixedRow = { project: 'app', source: 'Trivy', rank: 'critical', rule: 'CVE-FIXED', location: 'b.json' };
  const supRow = { project: 'app', source: 'Trivy', rank: 'medium', rule: 'CVE-SUP', location: 'c.json' };

  fs.writeFileSync(supFile, JSON.stringify({
    suppressions: [
      { key: findingKey(supRow), reason: '已接受风险', owner: 'bob', expires: '2027-12-31' }
    ]
  }));

  const prev = {
    format: 'sg-active-v3',
    date: '2026-12-18',
    scan: {
      complete: true,
      rows: [
        { ...existingRow, key: findingKey(existingRow) },
        { ...fixedRow, key: findingKey(fixedRow) }
      ]
    }
  };

  const out = applyBaselineAndSuppressions([existingRow, newRow, supRow], {
    suppressionsFile: supFile,
    previousReport: prev,
    today: '2026-12-19'
  });

  assert.equal(out.activeRows.length, 2);
  assert.equal(out.suppressedRows.length, 1);
  assert.equal(out.diff.hasBaseline, true);
  assert.equal(out.diff.previousDate, '2026-12-18');
  assert.equal(out.diff.newCount, 1);
  assert.equal(out.diff.existingCount, 1);
  assert.equal(out.diff.fixedCount, 1);
  assert.equal(out.diff.suppressedCount, 1);
  assert.equal(out.activeRows.find((r) => r.rule === 'rule.new').isNew, true);
  assert.equal(out.activeRows.find((r) => r.rule === 'CVE-OLD').isNew, false);
});

test('gateTriggered honors never, error, warning, and any gates', () => {
  const low = [{ rank: 'low' }];
  const med = [{ rank: 'medium' }];
  const high = [{ rank: 'high' }];
  assert.equal(gateTriggered(high, 'never'), false);
  assert.equal(gateTriggered(low, 'any'), true);
  assert.equal(gateTriggered(low, 'warning'), false);
  assert.equal(gateTriggered(med, 'warning'), true);
  assert.equal(gateTriggered(med, 'error'), false);
  assert.equal(gateTriggered(high, 'error'), true);
});
