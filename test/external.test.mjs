import { test } from 'node:test';
import assert from 'node:assert/strict';
import { renderExternal, summarizeExternal } from '../src/external.mjs';

const sentinel = 'PRIVATE_MARKER_不应输出';
const bytes = object => Buffer.from(JSON.stringify(object));
const psalm = { type: sentinel, severity: 'error', line_from: 1, file_name: sentinel,
  file_path: sentinel, snippet: sentinel, message: sentinel, taint_trace: [{ label: sentinel }] };
const message = { text: sentinel };
const phpcsMessage = { source: sentinel, message: sentinel, type: 'ERROR', line: 3, column: 4, fixable: true };
const totals = { errors: 1, warnings: 1, fixable: 1 };
const file = { errors: 1, warnings: 1, messages: [phpcsMessage, { ...phpcsMessage, type: 'WARNING', fixable: false }] };
const phpcs = { totals, files: { [sentinel]: file } };
const tool = { driver: { name: sentinel, rules: [{ id: sentinel, defaultConfiguration: { level: 'error' } }] } };
const result = { message, ruleId: sentinel, locations: [{ physicalLocation: { artifactLocation: { uri: sentinel } } }] };
const sarif = (...runs) => ({ version: '2.1.0', runs });
const success = [{ executionSuccessful: true }];
const invalid = fn => assert.throws(fn, error => error.message === 'INVALID_EXTERNAL_REPORT' && !error.cause);

function read(report) {
  const summary = summarizeExternal(bytes(report));
  const markdown = renderExternal(summary);
  assert.doesNotMatch(markdown + JSON.stringify(summary), new RegExp(sentinel));
  assert.match(markdown, /代码质量/);
  assert.match(markdown, /不与本工具的命中数相加/);
  assert.match(markdown, /不作为已确认漏洞/);
  return summary;
}

test('Psalm JSON accepts UTF-8 BOM, counts unique issue types and omits all original text', () => {
  const entries = [psalm, { ...psalm, severity: 'info' }, { ...psalm, type: 'ParseError' }];
  const summary = read(entries);
  assert.deepEqual(summarizeExternal(Buffer.concat([Buffer.from('\uFEFF'), bytes(entries)])), summary);
  assert.equal(summary.format, 'Psalm JSON');
  assert.equal(summary.distinctRules, 2);
  assert.equal(summary.findings, 3);
  assert.deepEqual(summary.levels, { error: 2, warning: 0, info: 1, unknown: 0 });
  assert.equal(summary.incomplete, true);
  assert.equal(summary.unverified, true);
});

test('empty report values never imply successful execution', () => {
  assert.match(renderExternal(read([])), /空数组.*无法确认/);
  const empty = read({ totals: { errors: 0, warnings: 0, fixable: 0 }, files: {} });
  assert.equal(empty.unverified, true);
  for (const report of [sarif(), { version: '2.1.0', runs: null }, sarif({ tool })]) {
    const summary = read(report);
    assert.equal(summary.incomplete, true);
    assert.equal(summary.findings, 0);
    assert.match(renderExternal(summary), /检查不完整/);
  }
  assert.equal(read(sarif({ tool })).metadataOnlyRuns, 1);
  assert.equal(read(sarif({ tool, results: [] })).unverified, true);
  assert.match(renderExternal(read(sarif({ tool, results: [], invocations: success }))), /零条告警不能证明/);
});

test('PHPCS JSON checks counts at both file and report level', () => {
  const summary = read(phpcs);
  assert.equal(summary.format, 'PHPCS JSON');
  assert.equal(summary.distinctRules, 1);
  assert.deepEqual(summary.levels, { error: 1, warning: 1, info: 0, unknown: 0 });
  for (const report of [
    { totals, files: [] }, { totals, files: { x: { ...file, errors: 0 } } },
    { ...phpcs, totals: { ...totals, warnings: 2 } }, { ...phpcs, totals: { ...totals, fixable: 0 } },
    { totals, files: { x: { ...file, messages: [phpcsMessage, { ...phpcsMessage, type: 'bad' }] } } },
  ]) invalid(() => summarizeExternal(bytes(report)));
});

test('SARIF counts results by level and per-tool ID, separating execution failures and non-findings', () => {
  const summary = read(sarif({
    tool, results: [{ ruleIndex: 0, message }, { ...result, level: 'note' }, { ...result, kind: 'pass' },
      { ...result, kind: 'notApplicable' }, { ...result, baselineState: 'absent' },
      { message, level: 'none' }, { ...result, level: 'warning', suppressions: [{ kind: 'external' }] }],
    invocations: [{ executionSuccessful: false, commandLine: sentinel,
      toolConfigurationNotifications: [{ level: 'warning', message }], toolExecutionNotifications: [{ level: 'error', message }] }],
  }, { tool: { driver: { name: 'another' } }, invocations: success, results: [result] }));
  assert.equal(summary.format, 'SARIF 2.1.0');
  assert.equal(summary.runs, 2);
  assert.equal(summary.failedInvocations, 1);
  assert.equal(summary.notifications, 2);
  assert.equal(summary.nonFindings, 3);
  assert.equal(summary.suppressionRecords, 1);
  assert.equal(summary.findings, 5);
  assert.equal(summary.distinctRules, 2);
  assert.equal(summary.unidentifiedRules, 1);
  assert.deepEqual(summary.levels, { error: 1, warning: 2, info: 1, unknown: 1 });
  assert.match(renderExternal(summary), /执行失败 1 次.*通知 2 条/);
  assert.equal(summary.incomplete, true);
});

test('SARIF can resolve local descriptors and flags error notifications on successful invocations', () => {
  const summary = read(sarif({
    tool: { ...tool, extensions: [{ name: 'extension', rules: [{ id: sentinel }] }] },
    results: [{ message: { id: sentinel }, rule: { index: 0, toolComponent: { index: 0 } } }, result],
    invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ message, level: 'error' }] }],
  }));
  assert.equal(summary.distinctRules, 2);
  assert.equal(summary.incomplete, true);
  assert.equal(summary.failedInvocations, 0);
});

test('rejects unrelated reports, invalid records, external references and malformed bytes with a constant error', () => {
  for (const bad of [null, {}, [null], [{ type: sentinel, severity: 'error' }], [psalm, {}],
    [{ ...psalm, severity: 'unknown' }], { version: '2.0.0', runs: [] }, sarif({ results: [] }),
    { ...phpcs, ...sarif() },
    sarif({ tool, results: null }), sarif({ tool, invocations: [{}] }),
    sarif({ tool, externalPropertyFileReferences: { results: [{ location: { uri: sentinel } }] } }),
    sarif({ tool, results: [{ ruleId: sentinel }] }), sarif({ tool, results: [{ message, ruleIndex: 7 }] }),
    sarif({ tool, results: [{ message, level: 'constructor' }] }),
    sarif({ tool, results: [{ message, ruleIndex: 0, ruleId: 'different' }] })]) {
    invalid(() => summarizeExternal(bytes(bad)));
  }
  for (const value of [undefined, sentinel, Buffer.from([0xff]), Buffer.from('[' + sentinel)]) {
    invalid(() => summarizeExternal(value));
  }
});

test('the renderer never interpolates unvalidated report strings', () => {
  const summary = read(phpcs);
  for (const bad of [null, { ...summary, levels: { ...summary.levels, error: sentinel } },
    { ...summary, findings: sentinel }, { ...summary, format: sentinel }, { ...summary, notifications: sentinel }]) {
    invalid(() => renderExternal(bad));
  }
});
