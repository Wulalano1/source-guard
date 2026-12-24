import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Compute a stable, privacy-safe 16-hex-char fingerprint for a scan row
 * (works identically for Semgrep source rules and Trivy findings).
 */
export function findingKey(row) {
  const payload = JSON.stringify([
    String(row.project ?? ''),
    String(row.source ?? ''),
    String(row.rule ?? ''),
    String(row.location ?? '')
  ]);
  return createHash('sha256').update(payload).digest('hex').slice(0, 16);
}

/**
 * Load optional local suppressions from `suppressions.local.json` (or custom path).
 * Returns { entries, expired, invalid } without throwing when file does not exist.
 */
export function loadSuppressions(filePath, today = new Date().toLocaleDateString('sv-SE')) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { entries: [], expired: 0, invalid: 0 };
  }
  let raw;
  try {
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024) {
      return { entries: [], expired: 0, invalid: 1 };
    }
    raw = JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return { entries: [], expired: 0, invalid: 1 };
  }
  if (!Array.isArray(raw?.suppressions)) {
    return { entries: [], expired: 0, invalid: 1 };
  }
  const entries = [];
  let expired = 0;
  let invalid = 0;
  for (const item of raw.suppressions) {
    if (!item || typeof item !== 'object') {
      invalid++;
      continue;
    }
    const key = typeof item.key === 'string' && /^[0-9a-f]{16}$/i.test(item.key.trim())
      ? item.key.trim().toLowerCase()
      : null;
    const project = typeof item.project === 'string' && item.project.trim() ? item.project.trim() : null;
    const rule = typeof item.rule === 'string' && item.rule.trim() ? item.rule.trim() : null;
    const location = typeof item.location === 'string' && item.location.trim() ? item.location.trim() : null;
    if (!key && !(project && rule)) {
      invalid++;
      continue;
    }
    const expires = typeof item.expires === 'string' && DAY_RE.test(item.expires.trim())
      ? item.expires.trim()
      : null;
    if (item.expires !== undefined && !expires) {
      invalid++;
      continue;
    }
    if (expires && expires < today) {
      expired++;
      continue;
    }
    entries.push({
      key,
      project,
      rule,
      location,
      reason: typeof item.reason === 'string' ? item.reason.trim().slice(0, 200) : '',
      owner: typeof item.owner === 'string' ? item.owner.trim().slice(0, 60) : '',
      expires: expires ?? ''
    });
  }
  return { entries, expired, invalid };
}

function matchSuppression(row, key, entries) {
  for (const s of entries) {
    if (s.key && s.key === key) return s;
    if (s.project && s.rule && s.project === row.project && s.rule === row.rule) {
      if (!s.location || s.location === row.location) return s;
    }
  }
  return null;
}

/**
 * Find the most recent complete report, optionally restricting the comparison
 * to one project so omitted projects do not count as fixed.
 */
export function findPreviousActiveReport(reportsDir, projectName) {
  if (!reportsDir || !fs.existsSync(reportsDir)) return null;
  let dirs;
  try {
    dirs = fs.readdirSync(reportsDir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && !d.isSymbolicLink())
      .map((d) => {
        const file = path.join(reportsDir, d.name, 'defense.json');
        try {
          const st = fs.lstatSync(file);
          if (!st.isFile() || st.isSymbolicLink() || st.size > 32 * 1024 * 1024) return null;
          return { file, mtimeMs: st.mtimeMs };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtimeMs - a.mtimeMs);
  } catch {
    return null;
  }

  for (const { file } of dirs) {
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (data?.format === 'sg-active-v3' && data?.scan?.complete === true && Array.isArray(data.scan.rows)) {
        if (projectName !== undefined) {
          if (!data.scan.projects?.some(p => p.name === projectName)) continue;
          data.scan.rows = data.scan.rows.filter(row => row.project === projectName);
        }
        return data;
      }
    } catch {
      // Ignore unreadable or malformed historical reports.
    }
  }
  return null;
}

/**
 * Apply suppressions and compute diff against the previous complete active report.
 * Mutates nothing on inputs; returns { activeRows, suppressedRows, diff }.
 */
export function applyBaselineAndSuppressions(rows, { suppressionsFile, previousReport, today } = {}) {
  const { entries, expired, invalid } = loadSuppressions(suppressionsFile, today);
  const prevKeys = new Set();
  const hasPrev = Boolean(previousReport?.scan?.complete && Array.isArray(previousReport.scan.rows));
  if (hasPrev) {
    for (const r of previousReport.scan.rows) {
      prevKeys.add(r.key || findingKey(r));
    }
  }

  const activeRows = [];
  const suppressedRows = [];
  const currentActiveKeys = new Set();

  for (const row of rows) {
    const key = findingKey(row);
    const matched = matchSuppression(row, key, entries);
    if (matched) {
      suppressedRows.push({
        ...row,
        key,
        suppression: {
          reason: matched.reason || '已登记豁免',
          owner: matched.owner || '',
          expires: matched.expires || ''
        }
      });
    } else {
      const isNew = hasPrev ? !prevKeys.has(key) : false;
      currentActiveKeys.add(key);
      activeRows.push({ ...row, key, isNew });
    }
  }

  let fixedCount = 0;
  if (hasPrev) {
    for (const k of prevKeys) {
      if (!currentActiveKeys.has(k)) fixedCount++;
    }
  }

  const newCount = activeRows.filter((r) => r.isNew).length;
  const existingCount = hasPrev ? activeRows.length - newCount : activeRows.length;

  return {
    activeRows,
    suppressedRows,
    diff: {
      hasBaseline: hasPrev,
      previousDate: hasPrev ? String(previousReport.date ?? '') : null,
      newCount,
      existingCount,
      fixedCount,
      suppressedCount: suppressedRows.length,
      expiredSuppressions: expired,
      invalidSuppressions: invalid
    }
  };
}

/**
 * Evaluate exit code for active scan rows under --fail-on gate.
 * gate: 'any' (default legacy active behavior), 'never', 'warning', 'error'
 */
export function gateTriggered(rows, gate = 'any') {
  if (!rows.length || gate === 'never') return false;
  if (gate === 'any') return true;
  if (gate === 'error') {
    return rows.some((r) => ['critical', 'high', 'error'].includes(r.rank));
  }
  if (gate === 'warning') {
    return rows.some((r) => ['critical', 'high', 'medium', 'error', 'warning'].includes(r.rank));
  }
  return true;
}
