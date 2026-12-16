import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scanSource, exitStatus } from '../src/source.mjs';
import { coverage } from '../src/coverage.mjs';
import { supports } from '../src/catalog.mjs';
import { standards } from '../src/standards.mjs';
import { mobileRules } from '../src/mobile-standards.mjs';
import { sdkRules } from '../src/sdk.mjs';
import { qualityRules } from '../src/quality.mjs';

const snapshot = {
  id: 'a'.repeat(64), checked: '2026-01-01', engine: 'fixture',
  packs: [], kev: { version: 'fixture', items: [] },
  rules: ['security', 'correctness', 'best-practice'].map(category => ({
    id: 'mock.' + category, languages: ['typescript'], metadata: { category },
    severity: 'WARNING', message: 'Fixture', pattern: '42',
  })),
};
const onlySecurity = { securityOnly: true };
const localCount = standards.length + sdkRules.length;
const securityCount = localCount + 1;
const allCount = localCount + snapshot.rules.length + qualityRules.length;

function sample(t, text) {
  const root = mkdtempSync(path.join(tmpdir(), 'source-guard-mode-'));
  const file = path.join(root, 'sample.ts');
  writeFileSync(file, text, { flag: 'wx' });
  t.after(() => {
    unlinkSync(file);
    rmdirSync(root);
  });
  return [{ name: 'sample', root }];
}

function clean(files) {
  return { scanned: files.map((_, i) => i), issues: [], invalid: [], errors: 0 };
}

test('security-only filters public rules before execution and leaves the default snapshot intact', t => {
  const projects = sample(t, 'const n = 42;');
  const calls = [];
  function engine(files, rules) {
    const ids = rules.map(r => r.id).filter(id => id.startsWith('mock.')).sort();
    calls.push(ids);
    return { ...clean(files), issues: ids.map(id => [0, id, 1, 11]) };
  }
  const security = scanSource(projects, snapshot, engine, onlySecurity);
  const all = scanSource(projects, snapshot, engine);
  const expected = ['mock.best-practice', 'mock.correctness', 'mock.security'];
  assert.deepEqual(calls, [['mock.security'], expected]);
  assert.equal(security.ruleset.mode, 'security-only');
  assert.equal(security.ruleset.count, securityCount);
  assert.equal(all.ruleset.mode, 'all');
  assert.equal(all.ruleset.count, allCount);
  assert.deepEqual(security.projects[0].findings.map(f => f.ruleId), ['mock.security']);
  assert.deepEqual(all.projects[0].findings.map(f => f.ruleId).sort(), expected);
  assert.equal(exitStatus(security, 'warning'), 1);
});

const duplicateKey = 'const sample = { name: 1, name: 2 };';
test('quality-only warnings fail the default warning gate but are absent in security-only mode', t => {
  const projects = sample(t, duplicateKey);
  const all = scanSource(projects, snapshot, clean);
  assert.ok(all.projects[0].findings.some(f => f.ruleId === 'BUG-DUPLICATE-KEY'));
  assert.equal(exitStatus(all, 'warning'), 1);
  const security = scanSource(projects, snapshot, clean, onlySecurity);
  assert.deepEqual(security.projects[0].findings, []);
  assert.equal(exitStatus(security, 'warning'), 0);
});

test('security-only retains team SDK checks in a file containing a quality issue', t => {
  const projects = sample(t, [
    'const session = require("express-session");',
    'session({cookie:{httpOnly:false,secure:false}});',
    duplicateKey,
  ].join('\n'));
  const security = scanSource(projects, snapshot, clean, onlySecurity);
  assert.deepEqual(security.projects[0].findings.map(f => f.ruleId).sort(),
    ['team.SESSION-HTTPONLY', 'team.SESSION-SECURE']);
  assert.equal(exitStatus(security, 'warning'), 1);
});

test('coverage counts public, MobSF, team and quality rules separately in each mode', () => {
  const security = coverage(snapshot, onlySecurity);
  const all = coverage(snapshot);
  const tsTeamCount = standards.filter(r => supports(r, 'typescript')).length + sdkRules.length;
  assert.ok(security.includes(`共启用 ${securityCount} 条规则`));
  assert.ok(security.includes('公开源码规则 1 条'));
  const breakdown = `MobSF 规则 ${mobileRules.length} 条，团队安全规范 ${localCount-mobileRules.length} 条，JS/TS 质量规则 `;
  assert.ok(security.includes(breakdown + '0 条'));
  assert.ok(security.includes(`| typescript | ${tsTeamCount + 1} | 0 |`));
  assert.doesNotMatch(security, /BUG-/);
  assert.ok(all.includes(`共启用 ${allCount} 条规则`));
  assert.ok(all.includes(`公开源码规则 ${snapshot.rules.length} 条`));
  assert.ok(all.includes(breakdown + qualityRules.length + ' 条'));
  for (const report of [security, all]) {
    const mobileSection = report.split('## MobSF 规则\n')[1].split('## 团队安全规范\n')[0];
    const listed = text => [...text.matchAll(/^- (mobsf\.\S+)/gm)].map(m => m[1]);
    assert.deepEqual(listed(mobileSection), mobileRules.map(r => r.id));
    assert.deepEqual(listed(report), listed(mobileSection));
    assert.doesNotMatch(mobileSection, /team\./);
  }
  assert.ok(all.includes(`| typescript | ${tsTeamCount + snapshot.rules.length} | ${qualityRules.length} |`));
  for (const r of sdkRules) assert.ok(security.includes(r.ruleId), r.ruleId);
  for (const r of qualityRules) assert.ok(all.includes(r.ruleId), r.ruleId);
});
