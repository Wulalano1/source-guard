import {errorLabels, exclusionLabels, safeMetrics, safeRevision} from './metrics.mjs';
import {renderPhpScope} from './php-scope.mjs';
import {safeChecklist,checklistStatuses} from './checklist.mjs';
import {extensions,languages as knownLanguages} from './catalog.mjs';
import {normalizeTrivy,trivyDetails,addTrivySarif} from './trivy-report.mjs';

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
  const trivy = Object.hasOwn(raw??{},'trivy') ? normalizeTrivy(raw.trivy,relativePath) : null;
  const totals = { error: 0, warning: 0, info: 0 };
  for (const row of findings) totals[row.level] += 1;
  const issues = [];
  if (activeRules === 0) issues.push('未加载检查规则，无法判断检查结果');
  if (!checked && !(files===0 && trivy?.files>0)) issues.push('没有已检查文件，不能判断是否存在问题');
  if (trivy && trivy.state!=='complete') issues.push('Trivy 仓库检查不完整，请核实本地引擎和数据状态');
  if (skipped) issues.push('有 '+skipped+' 个候选文件未完成全部检查，需确认解析和文件大小限制');
  if (errors) issues.push(`有 ${errors} 项检查异常，未保留原始诊断内容`);
  if ([files, checked, skipped, errors].includes(null) || !Array.isArray(raw?.findings) ||
      checked + skipped !== files) {
    issues.push('统计信息缺失或不一致，请核对检查范围');
  }
  return { name, files, checked, skipped, errors, findings, totals, issues, trivy,
    coverage:safeMetrics(raw?.coverage), revision:safeRevision(raw?.revision), checklist:safeChecklist(raw?.checklist) };
}

export function normalize(report) {
  const ruleset = report?.ruleset;
  const c=ruleset?.community;
  const community=typeof c?.commit==='string'&&/^[a-f0-9]{40}$/.test(c.commit)&&
    typeof c.sha256==='string'&&/^[a-f0-9]{64}$/.test(c.sha256)?{
      commit:c.commit,sha256:c.sha256,
      ...Object.fromEntries(['added','held','controls','sameId','conflict','sameContent','excluded'].map(k=>[k,count(c[k])])),
      byLang:Object.fromEntries([...knownLanguages].map(k=>[k,count(c.byLang?.[k])]))
    }:null;
  return {
    date: date(report?.date),
    engine: text(report?.engine),
    ruleset: {
      version: text(ruleset?.version),
      updated: date(ruleset?.updated),
      source: source(ruleset?.source),
      mode: ruleset?.mode === 'security-only' ? 'security-only' : 'all',
      count: count(ruleset?.count),
      registryDate:ruleset?.registryDate?date(ruleset.registryDate):null,community,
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

function scopeDetails(lines,p) {
  const {revision:r,coverage:m}=p;
  if(r){
    const branch=r.detached?'分离 HEAD':r.branch?md(r.branch):'分支未知';
    lines.push(r.state==='unversioned'?'项目根目录未发现 Git 元数据。':
      'Git 基准　'+branch+' · '+(r.commit?.slice(0,12)??'提交未知')+'。检查针对工作目录，未核实是否有未提交改动。','');
  }
  if(!m||(!p.files&&p.trivy?.files>0))return;
  const n=v=>v??'未知';
  const e=m.engine;
  lines.push('按候选文件的语言去重，共有 **'+n(m.applicable)+' 条适用规则**。同一条规则可能适用于多种语言，各行不宜相加。','',
    '### 文件与适用规则','',
    '| 语言 | 候选 | 已检查 | 未完成 | 适用规则 | 命中 | 文件类型（已检查 / 候选） |',
    '|---|---:|---:|---:|---:|---:|---|');
  for(const l of m.languages){
    const types=Object.entries(m.types).filter(([k])=>extensions[k]===l.language)
      .map(([k,t])=>'.'+k+' '+n(t.checked)+'/'+n(t.files)).join('、');
    lines.push('| '+[l.language,n(l.files),n(l.checked),l.files===null||l.checked===null?'未知':l.files-l.checked,
      n(l.applicable),n(l.findings),types||'—'].join(' | ')+' |');
  }
  if(!m.languages.length)lines.push('| 无候选文件 | 0 | 0 | 0 | 0 | 0 | — |');
  if(m.phpScope)lines.push('',renderPhpScope(m.phpScope));
  lines.push('','### 检查完整性','',
    '引擎返回 '+n(e.batches)+' 个批次，记录错误 '+n(e.errors)+' 次，可定位到 '+n(e.affectedFiles)+' 个文件，跳过规则 '+n(e.skippedRules)+' 次。跨批次重复的错误和跳过记录按次统计。','');
  for(const [code,total] of Object.entries(m.errors))lines.push('- '+errorLabels[code]+'　'+n(total)+' 次');
  if(Object.keys(m.errors).length)lines.push('');
  if(Object.keys(m.excluded).length){
    lines.push('| 未计入候选的原因 | 文件 | 目录 | 其他条目 |','|---|---:|---:|---:|');
    for(const [k,v] of Object.entries(m.excluded)){
      lines.push('| '+[exclusionLabels[k],n(v.files),n(v.directories),n(v.other)].join(' | ')+' |');
    }
    lines.push('','排除目录只统计入口，不遍历其中的文件。');
    if(Object.keys(m.unsupported).length)lines.push('','未支持类型　'+Object.entries(m.unsupported).sort((a,b)=>b[1]-a[1]).map(([k,v])=>k+' '+n(v)).join('、')+'。');
    lines.push('');
  }
  lines.push('### 分类覆盖','',
    '| 检查类别 | 全库启用 | 项目适用 | 命中 |','|---|---:|---:|---:|');
  for(const c of m.categories)lines.push('| '+[c.category,n(c.enabled),n(c.applicable),n(c.findings)].join(' | ')+' |');
  lines.push('','每条规则只计入一个主类别。适用数量按语言估算，无法证明每条规则执行成功，也不能换算为漏洞检出率。','');
}

export function renderChecklists(projects,standalone=false) {
  const lists=projects.filter(p=>p.checklist?.items.length);
  if(!lists.length)return '';
  const dynamic=lists.some(p=>p.checklist.version===2);
  const lines=[(standalone?'#':'##')+' 业务风险核对清单','',
    standalone?(dynamic?'仅在本地识别项目使用的技术和功能，未运行漏洞扫描。':'静态模板仅根据项目类型整理，未读取业务源码或运行扫描。'):
      '以下事项由开发人员结合业务核实，不计入扫描命中数或发布检查。',
    ...(dynamic?['适用性表示核对范围。请先确认“可能适用”的功能是否在用，确认适用不代表存在漏洞。']:[]),
    '请在工作副本中记录人工核对进度，可选“'+checklistStatuses.join('”、“')+'”。',''];
  for(const {name,checklist:c} of lists){
    const source=({config:'已指定',auto:'根据名称推断',fallback:'类型待确认'})[c.source];
    const v2=c.version===2;
    lines.push((standalone?'## ':'### ')+md(name),'',c.label+'（'+source+'），待核对 '+c.items.length+' 项。','');
    if(v2)lines.push(c.summary,c.notice,'');
    const columns=['编号','风险类型',...(v2?['适用性','判断依据']:[]),'核对内容','责任方','核对进度'];
    lines.push('| '+columns.join(' | ')+' |','|'+'---|'.repeat(columns.length));
    for(const r of c.items)lines.push('| '+[r.id,r.title,...(v2?[r.applicability,r.reason]:[]),r.verify,r.owner,r.status].map(md).join(' | ')+' |');
    if(c.excluded?.length)lines.push('','已明确不适用，未列入待办的编号为 '+c.excluded.map(r=>r.id).join('、')+'。');
    lines.push('');
  }
  return lines.join('\n');
}

export function renderMarkdown(report) {
  const { date, engine, ruleset, projects, review } = normalize(report);
  const incomplete = projects.filter(p => p.issues.length).length;
  const hits = projects.reduce((n, p) => n + p.findings.length, 0);
  const combined = projects.some(p=>p.trivy);
  const trivyHits = projects.reduce((n,p)=>n+(p.trivy?.findings.length??0),0);
  const lines = [
    combined?'# 代码仓库安全检查报告':'# 源码检查报告', '',
    `检查日期 ${date} · 引擎 ${md(engine)} · 规则版本 ${md(ruleset.version)} · ${ruleset.mode === 'security-only' ? '仅安全规则' : '全部规则'} · 规则数 ${ruleset.count ?? '未知'}`, '',
    `公开规则来源 ${md(ruleset.source)} · 快照同步或切换日期 ${ruleset.updated}`, '',
  ];
  if(ruleset.community){
    const c=ruleset.community;
    lines.push('Registry 记录日期 '+(ruleset.registryDate??'未知')+' · [GitHub 社区规则 '+c.commit.slice(0,12)+'](https://github.com/semgrep/semgrep-rules/tree/'+c.commit+') · 已包含补充规则 '+c.added+' 条，另隔离 '+c.held+' 条。','');
  }
  if (projects.length === 0) {
    lines.push('未提供代码库检查结果，无法判断覆盖范围。', '');
  } else {
    lines.push(
      `本次涉及 ${projects.length} 个代码库，`+
      (combined?`源码检查命中 ${hits} 条，Trivy 另报告 ${trivyHits} 条。`:`共记录 ${hits} 条规则命中。`)+
      (incomplete?`其中 ${incomplete} 个代码库检查不完整。`:''),
      '', '规则命中需要结合上下文复核。级别反映规则优先级，置信度描述代码模式的匹配把握，均不能证明线上存在漏洞或已发生攻击。', '',
      '源码候选文件已排除第三方依赖、构建产物、测试、隐藏文件和不支持的格式。未命中仅代表当前规则在已检查文件中未报告问题。', '',
      ...(combined?[
        '源码检查与 Trivy 分开计数。两者可能检查同一文件，不累加文件数。Trivy 的依赖、配置和疑似凭据记录不计入源码规则数。','',
        '| 代码库 | 源码已检查 / 候选 | 源码命中 | Trivy 输入文件 | Trivy 严重 / 高危 | Trivy 全部记录 | 整体状态 |',
        '|---|---:|---:|---:|---:|---:|---|',
      ]:[
        '| 代码库 | 候选文件 | 已检查 | 跳过 | 检查异常 | 错误级 | 警告级 | 提示级 | 状态 |',
        '|---|---:|---:|---:|---:|---:|---:|---:|---|',
      ]),
    );
  }
  for (const p of projects) {
    const state = p.issues.length ? '不完整' : '已完成';
    if(combined){
      const t=p.trivy;
      const checked=p.files===0?'无源码候选':(p.checked??'未知')+' / '+(p.files??'未知');
      const counts=t?[t.files??'未知',t.totals.CRITICAL+' / '+t.totals.HIGH,t.findings.length]:['—','—','—'];
      lines.push('| '+[md(p.name),checked,p.findings.length,...counts,state].join(' | ')+' |');
      continue;
    }
    const counts = [p.files, p.checked, p.skipped, p.errors, p.totals.error, p.totals.warning, p.totals.info];
    lines.push(`| ${md(p.name)} | ${counts.map(n => n ?? '未知').join(' | ')} | ${state} |`);
  }
  for (const p of projects) {
    if (!p.issues.length && !p.findings.length && !p.coverage && !p.revision && !p.trivy) continue;
    lines.push('', `## ${md(p.name)}`, '');
    for (const issue of p.issues) lines.push(`- ${issue}。`);
    if(p.issues.length)lines.push('');
    if(p.trivy)trivyDetails(lines,p.trivy,md);
    scopeDetails(lines,p);
    if (p.findings.length) {
      lines.push(p.trivy?'### 源码规则命中明细':'### 命中明细','');
      lines.push(
        '| 级别 | 文件、行、列 | 规则 | 检查项 | 处理建议 | 验证方式 |',
        '|---|---|---|---|---|---|',
      );
      for (const item of p.findings) lines.push(details(item));
    } else if(p.trivy) {
      if(p.checked)lines.push('已检查的源码文件中没有源码规则命中。','');
    } else if(p.coverage) {
      lines.push(p.issues.length?'没有记录命中，检查未完成。':'本次已检查的文件中没有规则命中。','');
    }
  }
  const checklist=renderChecklists(projects);
  if(checklist)lines.push('',checklist);
  else if (review.length) {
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
  let trivy;
  if(p.trivy){
    addTrivySarif(p.trivy,rules,indexes,results,location);
    const {findings,...summary}=p.trivy;
    trivy={...summary,count:findings.length};
  }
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
      ...(trivy?{trivy}:{}),
      ...(p.coverage?{coverage:p.coverage}:{}), ...(p.revision?{revision:p.revision}:{}),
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
