import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import baseline from '../src/baseline.json' with {type:'json'};
import {compareCatalog} from '../src/baseline.mjs';
import {languages} from '../src/catalog.mjs';

const digest = id => createHash('sha256').update(id).digest('hex').slice(0, 24);
const rule = (id, languages, category = 'security') => ({id, languages, metadata:{category}});
const groups = () => Object.fromEntries([...languages].map(lang => [lang, []]));

test('the offline index contains only provenance, counts and sorted ID digests', () => {
  assert.deepEqual(Object.keys(baseline).sort(),
    ['archiveSha256','byLanguage','commit','documents','mappedIds','securityIds','source']);
  assert.equal(baseline.source, 'https://github.com/semgrep/semgrep-rules');
  assert.equal(baseline.commit, 'bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3');
  assert.equal(baseline.archiveSha256, '4a4b3bb57c77a14303a6554559890fc51b80728c7cd59b4debbeba5fcd49d8d3');
  assert.equal(baseline.documents, 1038);
  assert.equal(baseline.securityIds, 927);
  assert.equal(baseline.mappedIds, 871);
  assert.deepEqual(new Set(Object.keys(baseline.byLanguage)), languages);
  assert.equal(new Set(Object.values(baseline.byLanguage).flat()).size, baseline.mappedIds);
  for (const ids of Object.values(baseline.byLanguage)) {
    assert.deepEqual(ids, [...new Set(ids)].sort());
    assert.ok(ids.every(id => /^[a-f0-9]{24}$/.test(id)));
  }
});

test('empty local selection still returns the fixed per-language denominators', () => {
  const report = compareCatalog({rules:[]});
  assert.equal(report.commit, baseline.commit);
  assert.equal(report.languages.length, 15);
  assert.deepEqual(report.languages.find(row => row.language === 'php'),
    {language:'php', upstream:63, overlap:0, unmatched:63});
  assert.ok(report.languages.every(row => row.upstream === row.unmatched && row.overlap === 0));
});

test('compares public security IDs per language without exposing IDs, local-only rules or duplicates', () => {
  const byLanguage = groups();
  byLanguage.javascript = ['shared', 'only-ts', 'quality', 'team.local', 'BUG-test'].map(digest);
  byLanguage.typescript = ['shared', 'only-ts', 'absent'].map(digest);
  const shared = rule('shared', ['js', 'typescript']);
  const rules = [shared, shared, rule('only-ts', ['ts']), rule('quality', ['javascript'], 'correctness'),
    rule('team.local', ['js']), rule('BUG-test', ['js']), rule('local-only', ['php'])];
  const result = compareCatalog({rules}, {commit:'a'.repeat(40), byLanguage});
  assert.deepEqual(result.languages.find(row => row.language === 'javascript'),
    {language:'javascript', upstream:5, overlap:1, unmatched:4});
  assert.deepEqual(result.languages.find(row => row.language === 'typescript'),
    {language:'typescript', upstream:3, overlap:2, unmatched:1});
  assert.deepEqual(result.languages.find(row => row.language === 'php'),
    {language:'php', upstream:0, overlap:0, unmatched:0});
  assert.doesNotMatch(JSON.stringify(result), /shared|only-ts|team\.local|local-only|absent/);
});
