// Consume only embedded JSON values. No schema fetches, file references or tool invocations.
const formats = ['Psalm JSON', 'PHPCS JSON', 'SARIF 2.1.0'];
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const isText = value => typeof value === 'string' && value.trim().length > 0;
const isCount = value => Number.isSafeInteger(value) && value >= 0;
const invalid = () => new Error('INVALID_EXTERNAL_REPORT');
function check(condition) {
  if (!condition) throw invalid();
}

function psalm(rows, summary, add) {
  // Psalm JSON contains IssueData records, with no overall run status.
  summary.unverified = true;
  for (const row of rows) {
    check(isObject(row) && isText(row.type) && ['error', 'info'].includes(row.severity) &&
      typeof row.message === 'string' && (isText(row.file_name) || isText(row.file_path)) &&
      isCount(row.line_from));
    if (['ParseError', 'InternalError'].includes(row.type)) {
      summary.incomplete = true;
    }
    add(row.severity, row.type);
  }
}

function phpcs({ totals, files }, summary, add) {
  check(isObject(files) && isObject(totals) && isCount(totals.errors) && isCount(totals.warnings));
  summary.unverified = true;
  let fixable = 0;
  for (const [key, file] of Object.entries(files)) {
    check(isText(key) && isObject(file) && Array.isArray(file.messages) &&
      isCount(file.errors) && isCount(file.warnings));
    let errors = 0;
    for (const row of file.messages) {
      check(isObject(row) && isText(row.source) && typeof row.message === 'string' &&
        ['ERROR', 'WARNING'].includes(row.type) && isCount(row.line) && isCount(row.column) &&
        (row.fixable === undefined || typeof row.fixable === 'boolean'));
      if (row.type === 'ERROR') errors++;
      if (row.fixable) fixable++;
      if (row.source.startsWith('Internal.')) summary.incomplete = true;
      add(row.type === 'ERROR' ? 'error' : 'warning', row.source);
    }
    check(errors === file.errors && file.messages.length - errors === file.warnings);
  }
  check(summary.levels.error === totals.errors && summary.levels.warning === totals.warnings &&
    (totals.fixable === undefined || totals.fixable === fixable));
}

const validLevel = level => ['error', 'warning', 'note', 'none', undefined].includes(level);
const validMessage = msg => isObject(msg) && (typeof msg.text === 'string' || isText(msg.id));
function invocations(rows, summary) {
  check(Array.isArray(rows));
  if (!rows.length) summary.unverified = true;
  for (const row of rows) {
    check(isObject(row) && typeof row.executionSuccessful === 'boolean');
    if (!row.executionSuccessful) summary.failedInvocations++;
    for (const key of ['toolExecutionNotifications', 'toolConfigurationNotifications']) {
      if (row[key] === undefined) continue;
      check(Array.isArray(row[key]));
      for (const note of row[key]) {
        check(isObject(note) && validMessage(note.message) && validLevel(note.level));
        summary.notifications++;
        if (note.level === 'error' || note.exception !== undefined) summary.incomplete = true;
      }
    }
  }
}

function ruleLookup(component) {
  check(isObject(component) && isText(component.name) &&
    (component.rules === undefined || Array.isArray(component.rules)));
  const byId = new Map();
  for (const rule of component.rules ?? []) {
    check(isObject(rule) && isText(rule.id) && !byId.has(rule.id));
    if (rule.defaultConfiguration !== undefined) {
      check(isObject(rule.defaultConfiguration) && validLevel(rule.defaultConfiguration.level));
    }
    byId.set(rule.id, rule.defaultConfiguration?.level);
  }
  return { name: component.name, byId, rules: component.rules ?? [] };
}

function sarifResult(row, driver, extensions, summary, add) {
  check(isObject(row) && validMessage(row.message) && validLevel(row.level) &&
    [undefined, 'pass', 'notApplicable', 'fail', 'review', 'open', 'informational'].includes(row.kind) &&
    [undefined, 'new', 'unchanged', 'updated', 'absent'].includes(row.baselineState));
  if (row.rule !== undefined) check(isObject(row.rule));
  let component = driver;
  const ref = row.rule?.toolComponent;
  if (ref !== undefined) {
    check(isObject(ref) && isCount(ref.index) && ref.index < extensions.length);
    component = extensions[ref.index];
  }
  const ids = [row.ruleId, row.rule?.id].filter(value => value !== undefined);
  for (const index of [row.ruleIndex, row.rule?.index]) {
    if (index === undefined || index === -1) continue;
    check(isCount(index) && index < component.rules.length);
    ids.push(component.rules[index].id);
  }
  const id = ids[0];
  check(ids.every(value => isText(value) && value === id));
  if (['pass', 'notApplicable'].includes(row.kind) || row.baselineState === 'absent') {
    summary.nonFindings++;
    return;
  }
  if (row.suppressions !== undefined) {
    check(Array.isArray(row.suppressions));
    for (const item of row.suppressions) {
      check(isObject(item) && ['inSource', 'external'].includes(item.kind) &&
        [undefined, 'accepted', 'underReview', 'rejected'].includes(item.status));
    }
    if (row.suppressions.some(item => item.status !== 'rejected')) summary.suppressionRecords++;
  }
  const level = row.level ?? component.byId.get(id) ?? 'warning';
  add(level === 'note' ? 'info' : level === 'none' ? 'unknown' : level, driver.name, component.name, id);
}

function sarif(report, summary, add) {
  check(report.version === '2.1.0' && (report.runs === null || Array.isArray(report.runs)) &&
    report.inlineExternalProperties === undefined && report.totals === undefined && report.files === undefined);
  // Scope IDs by tool and component. Intern names to avoid copying a long driver
  // name or indexed rule ID into every finding when processing untrusted input.
  const names = new Map();
  function intern(name) {
    if (!names.has(name)) names.set(name, names.size);
    return names.get(name);
  }
  function addResult(level, driver, component, id) {
    add(level, id && [intern(driver), intern(component), intern(id)].join('/'));
  }
  const runs = report.runs ?? [];
  summary.runs = runs.length;
  if (!runs.length) summary.unverified = summary.incomplete = true;
  for (const run of runs) {
    check(isObject(run) && isObject(run.tool) && run.externalPropertyFileReferences === undefined);
    const driver = ruleLookup(run.tool.driver);
    const { extensions = [] } = run.tool;
    check(Array.isArray(extensions));
    const lookups = extensions.map(ruleLookup);
    invocations(run.invocations === undefined ? [] : run.invocations, summary);
    if (run.results === undefined) {
      summary.metadataOnlyRuns++;
      summary.incomplete = true;
      continue;
    }
    check(Array.isArray(run.results));
    for (const row of run.results) sarifResult(row, driver, lookups, summary, addResult);
  }
  if (summary.failedInvocations) summary.incomplete = true;
}

export function summarizeExternal(buffer) {
  try {
    check(buffer instanceof Uint8Array && buffer.byteLength <= 64 * 1024 * 1024);
    const report = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer));
    check(Array.isArray(report) || isObject(report));
    const format = Array.isArray(report) ? 'Psalm JSON' :
      Object.hasOwn(report, 'runs') || Object.hasOwn(report, 'version') ? 'SARIF 2.1.0' : 'PHPCS JSON';
    const summary = {
      format, findings: 0, levels: { error: 0, warning: 0, info: 0, unknown: 0 }, distinctRules: 0,
      unidentifiedRules: 0, unverified: false, incomplete: false, runs: 0, metadataOnlyRuns: 0,
      failedInvocations: 0, notifications: 0, nonFindings: 0, suppressionRecords: 0,
    };
    const ids = new Set();
    function add(level, id) {
      summary.findings++;
      summary.levels[level]++;
      if (id) ids.add(id);
      else summary.unidentifiedRules++;
    }
    if (format === 'Psalm JSON') psalm(report, summary, add);
    else if (format === 'PHPCS JSON') phpcs(report, summary, add);
    else sarif(report, summary, add);
    summary.distinctRules = ids.size;
    return summary;
  } catch {
    // Decoding and parse errors may include actual source text.
    throw invalid();
  }
}

export function renderExternal(summary) {
  check(isObject(summary) && formats.includes(summary.format) && isObject(summary.levels) &&
    typeof summary.incomplete === 'boolean' && typeof summary.unverified === 'boolean');
  const { error, warning, info, unknown } = summary.levels;
  const { format, findings, distinctRules, unidentifiedRules, runs, metadataOnlyRuns,
    failedInvocations, notifications, nonFindings, suppressionRecords } = summary;
  check([error, warning, info, unknown, findings, distinctRules, unidentifiedRules, runs, metadataOnlyRuns,
    failedInvocations, notifications, nonFindings, suppressionRecords].every(isCount) &&
    findings === error + warning + info + unknown && distinctRules + unidentifiedRules <= findings);
  const lines = [
    '# 外部报告汇总', '',
    `格式　${format}　　告警 ${findings} 条　　告警涉及 ${distinctRules} 个可识别的规则编号`, '',
    '| 错误 | 警告 | 提示 | 级别未知 |', '| ---: | ---: | ---: | ---: |',
    `| ${error} | ${warning} | ${info} | ${unknown} |`, '',
  ];
  if (format === 'SARIF 2.1.0') {
    lines.push(`共 ${runs} 组记录，缺少结果列表 ${metadataOnlyRuns} 组。执行失败 ${failedInvocations} 次，工具或配置通知 ${notifications} 条。`,
      `通过、不适用或已消失的记录共 ${nonFindings} 条，未计入告警。告警中有 ${suppressionRecords} 条带未被驳回的抑制标记，${unidentifiedRules} 条缺少规则编号。`, '');
  }
  if (format === 'Psalm JSON' && !findings) lines.push('输入为空数组，无法确认报告来源或是否执行过检查。', '');
  if (summary.incomplete) lines.push('**检查不完整。** 报告缺少检查结果或记录了执行异常，请核对原工具的运行状态。', '');
  if (summary.unverified) lines.push('执行状态未核实。报告未提供完整的执行状态信息。', '');
  lines.push('外部告警可能包含代码质量问题，也可能与 Source Guard 重复。请分开统计，不与本工具的命中数相加，不作为已确认漏洞。零条告警不能证明没有问题。');
  return lines.join('\n') + '\n';
}
