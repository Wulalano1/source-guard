import test from 'node:test';
import assert from 'node:assert/strict';
import {renderMarkdown, renderSarif} from '../src/report.mjs';

function sample() {
  return {
    date: '2026-12-15', scope: 'source', engine: '离线引擎',
    ruleset: { version: 'v5', updated: '2026-12-13', source: '本地规则', count: 7 },
    projects: [{
      name: '示例甲', files: 4, checked: 3, skipped: 1, errors: [],
      findings: [{
        ruleId: 'example-1', path: 'src/示例文件.ts', line: 9, column: 13, level: 'warning',
        category: '错误处理', title: '检查失败分支', fix: '补全失败分支', verify: '补充失败分支的单元测试',
        cwe: 'CWE-703', confidence: 'HIGH', kind: 'quality', fingerprint: 'a'.repeat(64),
      }],
    }, { name: '示例乙', files: 6, checked: 6, skipped: 0, errors: [], findings: [] }],
    review: [{ title: '业务权限', verify: '由业务负责人核对角色范围' }],
  };
}

test('Markdown 汇总项目、规则版本和处置建议，不改变输入', () => {
  const report = sample();
  const original = structuredClone(report);
  const md = renderMarkdown(report);
  for (const value of ['2026-12-15', '离线引擎', 'v5', '2026-12-13', '本地规则', '规则数 7',
    '2 个代码库', '1 条规则命中', 'src/示例文件.ts:9:13', 'example-1', 'CWE-703', '置信度高',
    '检查失败分支', '补全失败分支', '补充失败分支的单元测试', '由业务负责人核对角色范围']) {
    assert.ok(md.includes(value), value);
  }
  assert.match(md, /\| 示例甲 \| 4 \| 3 \| 1 \| 0 \| 0 \| 1 \| 0 \| 不完整 \|/);
  assert.match(md, /\| 示例乙 \| 6 \| 6 \| 0 \| 0 \| 0 \| 0 \| 0 \| 已完成 \|/);
  assert.deepEqual(report, original);
});

test('SARIF 分仓输出、去重规则并提供逐条定位', () => {
  const report = sample();
  const findings = report.projects[0].findings;
  findings.push({ ...findings[0], level: 'info', path: 'src\\a b#c%.js', line: 28, column: undefined });
  findings.push({ ruleId: 'example-2', level: 'error', kind: 'policy', path: 'test.php' });
  const sarif = renderSarif(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs.length, 2);
  const [first, second] = sarif.runs;
  assert.equal(first.invocations[0].executionSuccessful, false);
  assert.match(first.results[0].message.text,/代码质量/);
  assert.equal(first.tool.driver.rules.length, 2);
  assert.deepEqual(first.results.map(r => r.ruleIndex), [0, 0, 1]);
  assert.deepEqual(first.results.map(r => r.level), ['warning', 'note', 'error']);
  for (const result of first.results) {
    assert.equal(first.tool.driver.rules[result.ruleIndex].id, result.ruleId);
  }
  const locations = first.results.map(r => r.locations[0].physicalLocation);
  assert.deepEqual(locations[0].region, { startLine: 9, startColumn: 13 });
  assert.equal(locations[0].artifactLocation.uri, 'src/' + encodeURIComponent('示例文件.ts'));
  assert.equal(locations[1].artifactLocation.uri, 'src/a%20b%23c%25.js');
  assert.deepEqual(locations[1].region, { startLine: 28 });
  assert.equal(locations[2].region, undefined);
  assert.equal(first.results[0].partialFingerprints['sourceGuard/v1'], 'a'.repeat(64));
  assert.equal(first.properties.review[0].title, '业务权限');
  assert.equal(second.results.length, 0);
  assert.notEqual(first.automationDetails.id, second.automationDetails.id);
  assert.deepEqual(JSON.parse(JSON.stringify(sarif)), sarif);
});

test('无项目、无覆盖和缺失统计不可误报为通过', () => {
  for (const report of [undefined, { projects: [] }, { projects: [null] },
    { projects: [{ checked: 0, skipped: 3, files: 3, errors: [], findings: [] }] },
    { projects: [{ checked: 1, skipped: 0, files: 7, errors: [], findings: [] }] }]) {
    assert.match(renderMarkdown(report), /无法判断|不完整/);
    const invocation = renderSarif(report).runs[0].invocations[0];
    assert.equal(invocation.executionSuccessful, false);
    assert.ok(invocation.toolExecutionNotifications.length);
  }
});

test('规则数量为零时明确标记不完整，省略规则计数不改变执行状态', () => {
  const report = sample();
  report.ruleset.count = 0;
  assert.match(renderMarkdown(report), /未加载检查规则/);
  assert.ok(renderSarif(report).runs.every(run => !run.invocations[0].executionSuccessful));
  delete report.ruleset.count;
  assert.deepEqual(renderSarif(report).runs.map(run => run.invocations[0].executionSuccessful),[false,true]);
});

test('不输出原始异常、源码、额外字段及规则来源中的认证信息', () => {
  const report = sample();
  const marker = 'PRIVATE_SAMPLE';
  report.ruleset.source = `https://user:${marker}@example.invalid/sample?key=${marker}#${marker}`;
  report.ruleset.extra = marker;
  report.review[0].other = marker;
  report.projects[0].errors.push(marker);
  Object.assign(report.projects[0].findings[0], {
    source: marker, snippet: marker, raw: marker, command: marker, message: marker, lines: [marker],
    cwe: ['CWE-703', `CWE-703 ${marker}`, 'CWE-754'],
  });
  const md = renderMarkdown(report);
  const sarif = renderSarif(report);
  assert.match(md, /1 项检查异常/);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
  assert.deepEqual(sarif.runs[0].results[0].properties.cwe, ['CWE-703', 'CWE-754']);
  assert.equal(sarif.runs[0].properties.ruleset.source, 'https://example.invalid/sample');
  assert.ok(!md.includes(marker));
  assert.ok(!JSON.stringify(sarif).includes(marker));
});

test('项目名、路径和规则描述无法插入 Markdown、HTML、表格行或双向控制字符', () => {
  const report = sample();
  const p = report.projects[0];
  p.name = '业务\n# 额外标题\u202e';
  const f = p.findings[0];
  f.path = 'src/![图](fixture)|<img>&`x`.ts';
  f.fix = '第一行\r\n| 第二行 |';
  const md = renderMarkdown(report);
  assert.doesNotMatch(md, /!\[图\]|<img>|^# 额外标题|\u202e|^\| 第二行/m);
  assert.ok(md.includes('\\!\\[图\\](fixture)\\|&lt;img&gt;&amp;\\`x\\`.ts'));
  const uri = renderSarif(report).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
  assert.doesNotMatch(uri, /<|\||\[|`/);
});

test('SARIF 不输出越界、绝对或网络路径，异常字符不会中断报告生成', () => {
  for (const path of ['C:\\bad\\secret.ts', '\\\\share\\bad.ts', 'src/../bad.ts',
    '/tmp/bad.ts', 'https://example.invalid/a.js', 'foo\nbar.ts', '\ud800']) {
    const report = sample();
    report.projects[0].findings[0].path = path;
    assert.ok(renderMarkdown(report).includes('位置未提供'));
    assert.equal(renderSarif(report).runs[0].results[0].locations, undefined);
  }
});
