const kinds = { policy: '安全规范', quality: '代码质量', review: '需人工复核' };
const levels = { error: '错误', warning: '警告', info: '提示' };
const confidence = { high: '高', medium: '中', low: '低' };
const list = value => Array.isArray(value) ? value : [];
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
const label = (labels, key, fallback) =>
  typeof key === 'string' && Object.hasOwn(labels, key) ? labels[key] : fallback;

// 错误对象和原始匹配记录可能含源码。只提取报告约定的字段。
function text(value, fallback = '未提供') {
  if (typeof value !== 'string') return fallback;
  return value.toWellFormed().replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').trim() || fallback;
}

function date(value) {
  return text(value).match(/^\d{4}-\d{2}-\d{2}(?=$|T|\s)/)?.[0] ?? '未提供';
}

function source(value) {
  const name = text(value);
  if (!/^https?:\/\//i.test(name)) return name;
  try {
    const url = new URL(name);
    return url.origin + url.pathname;
  } catch {
    return '未提供';
  }
}

function relativePath(value) {
  if (typeof value !== 'string' || !value.isWellFormed() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}:]/u.test(value)) return null;
  const path = value.replaceAll('\\', '/').replace(/^\.\//, '');
  return path.split('/').some(part => !part || part === '.' || part === '..') ? null : path;
}

function finding(row) {
  const cwes = (Array.isArray(row?.cwe) ? row.cwe : [row?.cwe])
    .flatMap(value => typeof value === 'string' ? value.match(/\bCWE-\d+\b/gi) ?? [] : [])
    .map(id => id.toUpperCase());
  return {
    ruleId: text(row?.ruleId, 'unknown'),
    path: relativePath(row?.path),
    line: count(row?.line) || null,
    column: count(row?.column) || null,
    level: Object.hasOwn(levels, text(row?.level)) ? text(row.level) : 'info',
    category: text(row?.category, '未分类'),
    kind: label(kinds, row?.kind, kinds.review),
    title: text(row?.title, '未命名的检查项'),
    fix: text(row?.fix, '请结合上下文确认是否需要修改'),
    verify: text(row?.verify, '复查相关代码并运行回归测试'),
    cwe: [...new Set(cwes)],
    confidence: label(confidence, text(row?.confidence).toLowerCase(), '未标注'),
    fingerprint: text(row?.fingerprint, ''),
  };
}

function project(raw, activeRules) {
  const name = text(raw?.name, '未命名代码库');
  const files = count(raw?.files);
  const checked = count(raw?.checked);
  const skipped = count(raw?.skipped);
  const errors = Array.isArray(raw?.errors) ? raw.errors.length : null;
  const findings = list(raw?.findings).map(finding);
  const totals = { error: 0, warning: 0, info: 0 };
  for (const row of findings) totals[row.level] += 1;
  const issues = [];
  if (activeRules === 0) issues.push('未加载检查规则，无法判断检查结果');
  if (!checked) issues.push('没有已检查文件，不能判断是否存在问题');
  if (skipped) issues.push('有 '+skipped+' 个候选文件未完成全部检查，需确认解析和文件大小限制');
  if (errors) issues.push(`有 ${errors} 项检查异常，错误详情未写入报告`);
  if ([files, checked, skipped, errors].includes(null) || !Array.isArray(raw?.findings) ||
      checked + skipped !== files) {
    issues.push('统计信息缺失或不一致，请核对检查范围');
  }
  return { name, files, checked, skipped, errors, findings, totals, issues };
}

function normalize(report) {
  const ruleset = report?.ruleset;
  return {
    date: date(report?.date),
    engine: text(report?.engine),
    ruleset: {
      version: text(ruleset?.version),
      updated: date(ruleset?.updated),
      source: source(ruleset?.source),
      mode: ruleset?.mode === 'security-only' ? 'security-only' : 'all',
      count: count(ruleset?.count),
    },
    projects: list(report?.projects).map(raw => project(raw, ruleset?.count)),
    review: list(report?.review).map(item => ({
      title: text(item?.title, '人工复核'),
      verify: text(item?.verify, '由业务负责人复核'),
    })),
  };
}

// 转义不可信表格内容，避免文件名被解释为图片、链接、HTML 或额外表格行。
function md(value) {
  return value.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c])
    .replace(/[\\|`*_[\]!~$#]/g, '\\$&');
}

function details(row) {
  const where = row.path ? [row.path, row.line, row.line && row.column].filter(Boolean).join(':') : '位置未提供';
  const rule = [row.ruleId, ...row.cwe].join(' · ');
  const what = `${row.kind} · ${row.category} · ${row.title}（置信度${row.confidence}）`;
  return `| ${[levels[row.level], where, rule, what, row.fix, row.verify].map(md).join(' | ')} |`;
}

export function renderMarkdown(report) {
  const { date, engine, ruleset, projects, review } = normalize(report);
  const incomplete = projects.filter(p => p.issues.length).length;
  const hits = projects.reduce((n, p) => n + p.findings.length, 0);
  const lines = [
    '# 源码检查报告', '',
    `检查日期 ${date} · 引擎 ${md(engine)} · 规则版本 ${md(ruleset.version)} · ${ruleset.mode === 'security-only' ? '仅安全规则' : '全部规则'} · 规则数 ${ruleset.count ?? '未知'}`, '',
    `公开规则来源 ${md(ruleset.source)} · 快照同步或切换日期 ${ruleset.updated}`, '',
  ];
  if (projects.length === 0) {
    lines.push('未提供代码库检查结果，无法判断覆盖范围。', '');
  } else {
    lines.push(
      `本次涉及 ${projects.length} 个代码库，共记录 ${hits} 条规则命中。${incomplete ? `其中 ${incomplete} 个代码库检查不完整。` : ''}`,
      '', '规则命中需要结合上下文复核。级别反映规则优先级，置信度描述代码模式的匹配把握，均不能证明线上存在漏洞或已发生攻击。', '',
      '文件数只统计符合源码范围的候选文件，已排除依赖、构建产物、测试、隐藏文件和不支持的格式。未命中仅代表当前规则在已检查文件中未报告问题。', '',
      '| 代码库 | 候选文件 | 已检查 | 跳过 | 检查异常 | 错误级 | 警告级 | 提示级 | 状态 |',
      '|---|---:|---:|---:|---:|---:|---:|---:|---|',
    );
  }
  for (const p of projects) {
    const state = p.issues.length ? '不完整' : '已完成';
    const counts = [p.files, p.checked, p.skipped, p.errors, p.totals.error, p.totals.warning, p.totals.info];
    lines.push(`| ${md(p.name)} | ${counts.map(n => n ?? '未知').join(' | ')} | ${state} |`);
  }
  for (const p of projects) {
    if (!p.issues.length && !p.findings.length) continue;
    lines.push('', `## ${md(p.name)}`, '');
    for (const issue of p.issues) lines.push(`- ${issue}。`);
    if (p.findings.length) {
      if (p.issues.length) lines.push('');
      lines.push(
        '| 级别 | 文件、行、列 | 规则 | 检查项 | 处理建议 | 验证方式 |',
        '|---|---|---|---|---|---|',
      );
      for (const item of p.findings) lines.push(details(item));
    }
  }
  if (review.length) {
    lines.push('', '## 需人工确认的业务场景', '', '以下检查建议不计入规则命中数。', '');
    for (const item of review) lines.push(`- **${md(item.title)}**　${md(item.verify)}`);
  }
  return lines.join('\n').trimEnd() + '\n';
}

function location(row) {
  const uri = row.path.split('/').map(encodeURIComponent).join('/');
  const physicalLocation = { artifactLocation: { uri } };
  if (row.line) {
    physicalLocation.region = { startLine: row.line };
    if (row.column) physicalLocation.region.startColumn = row.column;
  }
  return { physicalLocation };
}

function sarifRun(p, report) {
  const rules = [];
  const indexes = new Map();
  const results = p.findings.map(row => {
    if (!indexes.has(row.ruleId)) {
      indexes.set(row.ruleId, rules.length);
      rules.push({
        id: row.ruleId,
        shortDescription: { text: row.title },
        help: { text: `处理建议　${row.fix}\n验证方式　${row.verify}` },
        properties: { tags: [row.kind, row.category, ...row.cwe] },
      });
    }
    const result = {
      ruleId: row.ruleId, ruleIndex: indexes.get(row.ruleId),
      level: row.level === 'info' ? 'note' : row.level,
      message: { text: `${row.kind} · ${row.title}\n处理建议　${row.fix}\n验证方式　${row.verify}` },
      properties: { category: row.category, kind: row.kind, confidence: row.confidence, cwe: row.cwe },
    };
    if (row.path) result.locations = [location(row)];
    if (row.fingerprint) result.partialFingerprints = { 'sourceGuard/v1': row.fingerprint };
    return result;
  });
  const invocation = { executionSuccessful: !p.issues.length };
  if (p.issues.length) {
    invocation.toolExecutionNotifications = p.issues.map(issue => ({ level: 'error', message: { text: issue } }));
  }
  return {
    tool: { driver: { name: 'source-guard', rules } },
    automationDetails: { id: `source/${encodeURIComponent(p.name)}/` },
    columnKind: 'utf16CodeUnits',
    invocations: [invocation],
    results,
    properties: {
      scope: 'source', project: p.name, date: report.date, engine: report.engine,
      ruleset: report.ruleset, review: report.review,
      files: p.files, checked: p.checked, skipped: p.skipped, errorCount: p.errors,
    },
  };
}

export function renderSarif(report) {
  const safe = normalize(report);
  const projects = safe.projects.length ? safe.projects : [project({ name: '无代码库结果' })];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: projects.map(p => sarifRun(p, safe)),
  };
}
