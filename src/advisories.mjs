// Only CVE identifiers, severity and catalog dates cross the report boundary.
const cve = /^CVE-\d{4}-\d{4,}$/;
const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const aliases = new Map([
  ['严重', 'CRITICAL'], ['高危', 'HIGH'], ['中危', 'MEDIUM'], ['低危', 'LOW'], ['未知', 'UNKNOWN'],
]);

function requireValid(condition, message = 'Trivy 报告格式无效') {
  if (!condition) throw new Error(message);
}

function decode(input) {
  let text;
  try {
    text = typeof input === 'string'
      ? input.replace(/^\uFEFF/, '')
      : new TextDecoder('utf-8', { fatal: true }).decode(input);
  } catch {
    throw new Error('输入必须为 UTF-8 文本');
  }
  requireValid(text.trim() && !text.includes('\0'), '输入为空或包含无效字符');
  return text;
}

function readJson(text) {
  // Do not propagate JSON.parse errors, which can contain input fragments.
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('JSON 格式无效');
  }
}

function validDate(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString().slice(0, 10) === value;
}

function indexCatalog(items, released) {
  requireValid(Array.isArray(items) && items.length > 0 && validDate(released), 'KEV 目录无效');
  const index = new Map();
  for (const item of items) {
    const { id, dateAdded, dueDate } = item ?? {};
    requireValid(
      typeof id === 'string' && cve.test(id) &&
      validDate(dateAdded) && dateAdded <= released && validDate(dueDate) && dateAdded <= dueDate,
      'KEV 条目的编号或日期无效',
    );
    requireValid(!index.has(id), 'KEV 目录含重复编号');
    index.set(id, { id, dateAdded, dueDate });
  }
  return index;
}

export function parseKev(buffer) {
  const raw = readJson(decode(buffer));
  const { catalogVersion: version, dateReleased, count, vulnerabilities } = raw ?? {};
  requireValid(typeof version === 'string' && /^v?\d+(?:\.\d+){0,3}$/.test(version) &&
    typeof dateReleased === 'string' &&
    /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/.test(dateReleased) &&
    Number.isFinite(Date.parse(dateReleased)), 'KEV 版本或发布日期无效');
  requireValid(Array.isArray(vulnerabilities) && count === vulnerabilities.length, 'KEV 条目计数不符');
  const date = dateReleased.slice(0, 10);
  const index = indexCatalog(vulnerabilities.map(v => ({
    id: v?.cveID, dateAdded: v?.dateAdded, dueDate: v?.dueDate,
  })), date);
  return { version, date, items: [...index.values()] };
}

// Handle doubled quotes and embedded CR/LF before selecting the two columns.
function* csvRows(text) {
  let row = [], start = 0, quoted = false;
  for (let i = 0; i <= text.length; i++) {
    const ch = text[i];
    if (quoted) {
      requireValid(ch !== undefined, 'CSV 引号未闭合');
      if (ch !== '"') continue;
      if (text[i + 1] === '"') {
        i++;
        continue;
      }
      quoted = false;
      requireValid(i + 1 === text.length || ',\r\n'.includes(text[i + 1]), 'CSV 引号后有多余字符');
      continue;
    }
    if (ch === '"') {
      requireValid(i === start, 'CSV 引号位置无效');
      quoted = true;
      continue;
    }
    if (ch !== undefined && ch !== ',' && ch !== '\r' && ch !== '\n') continue;
    const value = text.slice(start, i);
    row.push(value.startsWith('"') ? value.slice(1, -1).replaceAll('""', '"') : value);
    if (ch !== ',') {
      if (row.length > 1 || row[0].trim()) yield row;
      row = [];
      if (ch === '\r' && text[i + 1] === '\n') i++;
    }
    start = i + 1;
  }
}

function* reportEntries(text) {
  if (text.trimStart().startsWith('{')) {
    const report = readJson(text);
    requireValid(Array.isArray(report.Results));
    for (const result of report.Results) {
      requireValid(result && typeof result === 'object' && !Array.isArray(result));
      if (!Object.hasOwn(result, 'Vulnerabilities')) {
        // Trivy can omit empty lists or return a result for another scanner.
        requireValid((typeof result.Target === 'string' && result.Target.trim()) ||
          ['Secrets', 'Misconfigurations', 'Packages', 'Licenses'].some(key => Array.isArray(result[key])));
        continue;
      }
      requireValid(Array.isArray(result.Vulnerabilities));
      for (const item of result.Vulnerabilities) yield [item?.VulnerabilityID, item?.Severity];
    }
    return;
  }
  const rows = csvRows(text);
  const header = rows.next().value?.map(cell => cell.trim()) ?? [];
  const id = header.indexOf('公告或规则'), level = header.indexOf('级别');
  requireValid(id >= 0 && level >= 0 && header.lastIndexOf('公告或规则') === id &&
    header.lastIndexOf('级别') === level, 'CSV 必须各有一列公告或规则和级别');
  for (const row of rows) {
    requireValid(row.length === header.length, 'CSV 列数不一致');
    yield [row[id], row[level]];
  }
}

export function prioritize(inputBuffer, kev) {
  const catalog = indexCatalog(kev?.items, kev?.date);
  const highest = new Map();
  for (const [rawId, rawLevel] of reportEntries(decode(inputBuffer))) {
    requireValid(typeof rawId === 'string' && rawId.trim(), '报告缺少公告或规则编号');
    const id = rawId.trim().toUpperCase();
    if (!id.startsWith('CVE-')) continue; // Non-CVE advisories and other scanners are out of scope.
    requireValid(cve.test(id) && typeof rawLevel === 'string', 'CVE 编号或级别无效');
    const normalized = rawLevel.trim().toUpperCase();
    const rank = levels.indexOf(aliases.get(normalized) ?? normalized);
    requireValid(rank >= 0, 'CVE 级别无效');
    highest.set(id, Math.min(highest.get(id) ?? rank, rank));
  }
  const items = Array.from(highest, ([id, rank]) => {
    const entry = catalog.get(id);
    return {
      id, level: levels[rank], knownExploited: Boolean(entry),
      dateAdded: entry?.dateAdded ?? null, dueDate: entry?.dueDate ?? null,
    };
  });
  items.sort((a, b) => Number(b.knownExploited) - Number(a.knownExploited) ||
    levels.indexOf(a.level) - levels.indexOf(b.level) || a.id.localeCompare(b.id));
  return { total: items.length, matched: items.filter(item => item.knownExploited).length, items };
}
