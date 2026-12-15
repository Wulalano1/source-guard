import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseKev, prioritize } from '../src/advisories.mjs';

const day = '2026-01-19';
const published = new Date(day).toISOString();
const fake = 'PRIVATE_FIXTURE_NEVER_ECHO';
const id = 'CVE-2025-123456';
const dates = { dateAdded: '2026-01-13', dueDate: '2026-02-10' };
const record = { cveID: id, ...dates, shortDescription: fake, product: fake };
const catalog = {
  catalogVersion: '2026.01.19', dateReleased: published,
  count: 1, vulnerabilities: [record], title: fake,
};
const json = object => Buffer.from(JSON.stringify(object));
const kev = parseKev(json(catalog));
const row = (VulnerabilityID, Severity) => ({ VulnerabilityID, Severity, PkgName: fake, Title: fake });
const report = (...Vulnerabilities) => json({ Results: [{ Vulnerabilities }] });

test('parseKev validates the catalog and retains only tracking fields', () => {
  assert.deepEqual(kev, { version: '2026.01.19', date: day, items: [{ id, ...dates }] });
  const withBom = Buffer.concat([Buffer.from('\uFEFF'), json(catalog)]);
  assert.deepEqual(parseKev(new Uint8Array(withBom)), kev);
  assert.deepEqual(parseKev(json({ ...catalog, dateReleased: day })), kev);
});

test('parseKev rejects malformed catalogs, duplicate records and impossible dates', () => {
  for (const override of [
    { count: 0, vulnerabilities: [] }, { count: '1' }, { count: 2 },
    { count: 2, vulnerabilities: [record, record] }, { vulnerabilities: [null] },
    { vulnerabilities: {} }, { catalogVersion: '' }, { catalogVersion: fake },
    { dateReleased: '2026-02-30' }, { dateReleased: 'yesterday' },
  ]) assert.throws(() => parseKev(json({ ...catalog, ...override })));
  for (const override of [
    { cveID: ['CVE-2026-1234'] }, { cveID: fake }, { cveID: 'CVE-2025-123' },
    { dateAdded: '2026-01-20' }, { dateAdded: '2025-02-29' }, { dueDate: '2026-01-12' },
    { dueDate: null }, { dueDate: '2026-13-09' },
  ]) assert.throws(() => parseKev(json({ ...catalog, vulnerabilities: [{ ...record, ...override }] })));
});

test('deduplicates JSON across targets by highest severity and orders KEV first', () => {
  const input = json({
    SchemaVersion: 2, ArtifactName: fake,
    Results: [
      { Target: fake, Vulnerabilities: [row(id, 'LOW'), row('CVE-2022-9001', 'CRITICAL')] },
      { Secrets: [{ Match: fake }], Misconfigurations: [{ ID: id }] },
      { Vulnerabilities: [row(id.toLowerCase(), 'medium'), row('GHSA-test', 'HIGH'),
        row('CVE-2022-9000', 'critical'), row(id, 'UNKNOWN')] },
    ],
  });
  const result = prioritize(input, kev);
  assert.deepEqual(result, {
    total: 3, matched: 1,
    items: [
      { id, level: 'MEDIUM', knownExploited: true, ...dates },
      ...['CVE-2022-9000', 'CVE-2022-9001'].map(other => ({
        id: other, level: 'CRITICAL', knownExploited: false, dateAdded: null, dueDate: null,
      })),
    ],
  });
  assert.ok(!JSON.stringify(result).includes(fake));
});

test('CSV recognizes BOM, reordered columns and CRLF inside quoted values', () => {
  const input = Buffer.from([
    '\uFEFF"问题说明","公告或规则","级别",其他',
    '"quoted, ""text""\r\nCVE-2024-8888, HIGH","' + id + '","高危",',
    fake + ',DS-0002,HIGH,' + fake,
    ',' + id + ',低危,',
    ',CVE-2026-0001,UNKNOWN,""',
    '',
  ].join('\r\n'));
  assert.deepEqual(prioritize(input, kev), prioritize(report(row(id, 'HIGH'), row('CVE-2026-0001', 'UNKNOWN')), kev));
  assert.deepEqual(prioritize('级别,公告或规则\nHIGH,' + id, kev), prioritize(report(row(id, 'HIGH')), kev));
});

test('a report with no CVE entries is a valid empty result', () => {
  const empty = { total: 0, matched: 0, items: [] };
  for (const input of [json({ Results: [] }), json({ Results: [{ Target: fake }] }),
    report(), report(row('GHSA-other', 'HIGH')),
    '级别,公告或规则\r\n', '级别,公告或规则\nLOW,DS-0002']) {
    assert.deepEqual(prioritize(input, kev), empty);
  }
});

test('malformed data fails without reflecting report values', () => {
  for (const data of [
    '', '{}', '[]', 'not a report', '{"Results":', Buffer.from([255, 254, 0]),
    json({ Results: [null] }), json({ Results: [{}] }), json({ Results: [{ Vulnerabilities: {} }] }),
    report(null), report({}), report(row('CVE-2026-123', 'HIGH')), report(row(id, fake)),
    report(row(id + fake, 'LOW')), '级别,公告或规则,级别', '级别,公告或规则\nHIGH,',
    '级别,公告或规则\nHIGH,' + id + ',extra', '级别,公告或规则\nHIGH,' + id + '"',
    '级别,公告或规则\nHIGH,"' + id, '级别,公告或规则\nHIGH,"' + id + '"extra',
    '{"Results":[' + fake + ']}',
  ]) assert.throws(() => prioritize(data, kev), error => !error.message.includes(fake));
  assert.throws(() => prioritize(report(), { ...kev, items: [kev.items[0], kev.items[0]] }));
  assert.throws(() => parseKev('{"catalogVersion":' + fake + '}'), error => !error.message.includes(fake));
});
