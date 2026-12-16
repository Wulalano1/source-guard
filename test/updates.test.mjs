import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PACKS, active, download, refresh, rollback, selectPack, applyCachedCommunity } from '../src/updates.mjs';

// No project inputs, live services, installed engine or shared cache.
const registry = 'https://semgrep.dev/c/p/';
const feed = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const languages = ['js', 'ts', 'php', 'kt', 'java', 'python', 'go'];
const json = data => Buffer.from(JSON.stringify(data));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rule = n => ({
  id: 'fixture.constant.' + String(n).padStart(4, '0'), languages: [languages[n % languages.length]],
  metadata: { category: 'correctness' }, severity: 'INFO', message: 'Fixture', pattern: '42',
});

function tempHome(t) {
  const parent = realpathSync(tmpdir());
  const home = mkdtempSync(path.join(parent, 'source-guard-test-'));
  t.after(() => {
    const actual = realpathSync(home);
    assert.equal(path.dirname(actual), parent);
    assert.equal(path.basename(actual), path.basename(home));
    assert.ok(path.basename(actual).startsWith('source-guard-test-'));
    rmSync(actual, { recursive: true });
  });
  return home;
}

function fixture(home, { size = 500, offset = 0, count = 1000, day = '2001-01-02', omit } = {}) {
  const rules = Array.from({ length: size }, (_, i) => rule(i + offset));
  if (omit) for (const entry of rules) if (entry.languages[0] === omit) entry.languages = ['js'];
  const all = json({ rules: [...rules].reverse() });
  const duplicate = json({ rules: [rules[0]] });
  const kev = json({
    catalogVersion: day.replaceAll('-', '.'), dateReleased: day, count,
    vulnerabilities: Array.from({ length: count }, (_, i) => ({
      cveID: 'CVE-2000-' + (9000000000 + i), dateAdded: '2000-12-01', dueDate: '2001-01-01',
      shortDescription: 'DISCARD_FEED_DETAILS',
    })),
  });
  const get = async url => {
    if (url === feed) return kev;
    assert.ok(PACKS.some(name => url === registry + name));
    return url === registry + PACKS[0] ? all : duplicate;
  };
  return { home, get, verify: async selected => assert.deepEqual(selected, rules) };
}

const pointer = home => path.join(home, 'current.json');
const snapshot = (home, id) => path.join(home, 'snapshots', id + '.json');

test('cached additions persist on update, are idempotent, and roll back without the archive', async t=>{
  const home=tempHome(t);
  const input=fixture(home);
  const original=await refresh(input);
  const add={...rule(5000),metadata:{category:'security'},languages:['php']};
  const switches=[];
  const merge=(base,parse,{online})=>{
    switches.push(online);
    assert.equal(base.length,500);
    return {rules:[...base,add],community:{ids:[add.id],evidence:[{id:add.id,status:'pass'}]}};
  };
  const verify=async rules=>assert.equal(rules.filter(r=>r.id===add.id).length,1);
  const next=await applyCachedCommunity({home,merge,verify});
  assert.equal(next.previous,original.id);
  assert.equal(next.kevSha256,original.kevSha256);
  assert.equal(next.registryDate,original.registryDate);
  assert.deepEqual([next.added,next.changed,next.removed],[1,0,0]);
  assert.equal((await applyCachedCommunity({home,merge,verify})).id,next.id);
  assert.equal((await refresh({...input,merge,verify})).id,next.id);
  assert.deepEqual(switches,[false,false,true]);
  const before=readFileSync(pointer(home));
  await assert.rejects(refresh(input),/COMMUNITY_REQUIRED/);
  await assert.rejects(applyCachedCommunity({home,merge,verify:()=>{throw Error('REJECT_MOCK');}}),/REJECT_MOCK/);
  await assert.rejects(applyCachedCommunity({home,merge:rules=>({rules,community:{ids:[],evidence:[{id:add.id,status:'miss'}]}}),verify}),/COMMUNITY_REGRESSION/);
  assert.deepEqual(readFileSync(pointer(home)),before);
  assert.equal((await rollback(home,input.verify)).id,original.id);
  assert.equal((await rollback(home,verify)).id,next.id);
});

test('duplicate supplemental rules and failed archive checks leave the pointer intact', async t=>{
  const home=tempHome(t);
  const input=fixture(home);
  const old=await refresh(input);
  const a={...rule(7000),metadata:{category:'security'}};
  const b={...a,id:'fixture.alias'};
  const verify=()=>assert.fail('Duplicate rules must never reach verification');
  for(const [entries,expected] of [[[a,a],/DUPLICATE_ID/],[[a,b],/DUPLICATE_CONTENT/]]){
    const merge=base=>({rules:[...base,...entries],community:{ids:entries.map(r=>r.id)}});
    await assert.rejects(applyCachedCommunity({home,merge,verify}),expected);
  }
  await assert.rejects(applyCachedCommunity({home,merge:()=>{throw Error('UPDATE_COMMUNITY_ARCHIVE');},verify}),/ARCHIVE/);
  assert.equal(active(home).id,old.id);
  assert.equal(existsSync(path.join(home,'updating.lock')),false);
});

test('verified snapshots deduplicate and sort rules, pin hashes and retain the last distinct version', async t => {
  const home = tempHome(t);
  assert.throws(() => active(home), /MISSING_SNAPSHOT/);
  const input = fixture(home);
  const get = t.mock.fn(input.get);
  const verify = t.mock.fn(input.verify);
  const first = await refresh({ home, get, verify });
  assert.equal(verify.mock.callCount(), 1);
  assert.deepEqual(get.mock.calls.map(call => call.arguments[0]), [...PACKS.map(name => registry + name), feed]);
  assert.equal(first.previous, null);
  assert.equal(first.added, 500);
  assert.equal(first.removed, 0);
  assert.equal(first.rules.length, 500);
  assert.equal(first.kev.items.length, 1000);
  assert.equal(first.kevSha256, sha(await input.get(feed)));
  for (const p of first.packs) assert.equal(p.sha256, sha(await input.get(registry + p.name)));
  const stored = readFileSync(snapshot(home, first.id));
  assert.equal(sha(stored), first.id);
  assert.equal(stored.includes('DISCARD_FEED_DETAILS'), false);
  assert.equal((await refresh(input)).id, first.id);
  assert.equal(active(home).previous, null);
  const changed = fixture(home, { offset: 1 });
  const next = await refresh(changed);
  assert.notEqual(next.id, first.id);
  assert.equal(next.added, 1);
  assert.equal(next.removed, 1);
  assert.equal((await refresh(changed)).id, next.id);
  assert.equal(active(home).previous, first.id);
});

test('network, pack, validation and regression failures preserve the current pointer byte for byte', async t => {
  const home = tempHome(t);
  const original = await refresh(fixture(home, { size: 600, count: 1001 }));
  const before = readFileSync(pointer(home));
  const valid = fixture(home, { size: 600, count: 1001, offset: 1 });
  const bad = (url, data) => ({ ...valid, get: async key => key === url ? data : valid.get(key) });
  for (const [change, reason] of [
    [{ ...valid, get: async () => { throw Error('SIMULATED_DISCONNECT'); } }, /SIMULATED_DISCONNECT/],
    [bad(registry + PACKS.at(-1), json({ rules: [] })), /INVALID_RULE_PACK/],
    [bad(feed, json({})), /KEV/],
    [fixture(home, { size: 509, count: 1001 }), /POLICY_REGRESSION/],
    [fixture(home, { size: 600, count: 1001, omit: 'kt' }), /POLICY_LANGUAGE_GAP/],
    [fixture(home, { size: 600, count: 1000 }), /KEV_REGRESSION/],
    [fixture(home, { size: 600, count: 1001, day: '2001-01-01' }), /KEV_REGRESSION/],
    [{ ...valid, verify: async () => { throw Error('SIMULATED_CHECK_FAILURE'); } }, /SIMULATED_CHECK_FAILURE/],
  ]) {
    await assert.rejects(refresh(change), reason);
    assert.deepEqual(readFileSync(pointer(home)), before);
    assert.equal(active(home).id, original.id);
    assert.equal(existsSync(path.join(home, 'updating.lock')), false);
  }
});

test('two concurrent updates cannot publish over each other or read a staged version', async t => {
  const home = tempHome(t);
  const original = await refresh(fixture(home));
  const second = fixture(home, { offset: 1 });
  const contender = t.mock.fn(second.get);
  const published = await refresh({
    ...second,
    verify: async rules => {
      await second.verify(rules);
      assert.equal(active(home).id, original.id);
      await assert.rejects(refresh({ ...second, get: contender }), /UPDATE_LOCKED/);
      await assert.rejects(rollback(home, second.verify), /UPDATE_LOCKED/);
      assert.equal(contender.mock.callCount(), 0);
      assert.equal(active(home).id, original.id);
    },
  });
  assert.equal(active(home).id, published.id);
  assert.equal(published.previous, original.id);
});

test('rollback rejects a missing or corrupted previous snapshot before engine validation', async t => {
  const home = tempHome(t);
  const first = await refresh(fixture(home));
  const verify = t.mock.fn(() => assert.fail('Cannot validate unknown snapshots'));
  await assert.rejects(rollback(home, verify), /NO_PREVIOUS_SNAPSHOT/);
  const second = await refresh(fixture(home, { offset: 1 }));
  writeFileSync(snapshot(home, first.id), '{}');
  const before = readFileSync(pointer(home));
  await assert.rejects(rollback(home, verify), /DAMAGED_SNAPSHOT/);
  assert.equal(verify.mock.callCount(), 0);
  assert.deepEqual(readFileSync(pointer(home)), before);
  assert.equal(active(home).id, second.id);
  assert.equal(existsSync(path.join(home, 'updating.lock')), false);
});

test('rollback validates the old rules and keeps the latest snapshot if verification fails', async t => {
  const home = tempHome(t);
  const firstInput = fixture(home);
  const first = await refresh(firstInput);
  const second = await refresh(fixture(home, { offset: 1 }));
  const before = readFileSync(pointer(home));
  await assert.rejects(rollback(home, async () => { throw Error('MOCK_VALIDATION'); }), /MOCK_VALIDATION/);
  assert.deepEqual(readFileSync(pointer(home)), before);
  const verify = t.mock.fn(firstInput.verify);
  const restored = await rollback(home, verify);
  assert.equal(verify.mock.callCount(), 1);
  assert.equal(restored.id, first.id);
  assert.equal(restored.previous, second.id);
  assert.equal(active(home).id, first.id);
});

test('untrusted pointer properties cannot override content in the verified snapshot', async t => {
  const home = tempHome(t);
  await refresh(fixture(home));
  const verified = active(home);
  const p = JSON.parse(readFileSync(pointer(home)));
  writeFileSync(pointer(home), json({ ...p, rules: [], kev: {}, engine: 'other', extra: 'ignore' }));
  assert.deepEqual(active(home), verified);
});

test('a damaged active snapshot or invalid pointer stops processing before any fetch', async t => {
  const home = tempHome(t);
  const input = fixture(home);
  const data = await refresh(input);
  const get = t.mock.fn(input.get);
  writeFileSync(snapshot(home, data.id), '{}');
  assert.throws(() => active(home), /DAMAGED_SNAPSHOT/);
  await assert.rejects(refresh({ ...input, get }), /DAMAGED_SNAPSHOT/);
  assert.equal(get.mock.callCount(), 0);
  for (const p of [{ id: 'not-an-id' }, { id: data.id, previous: 'not-an-id' }]) {
    writeFileSync(pointer(home), json(p));
    assert.throws(() => active(home), /INVALID_SNAPSHOT/);
  }
});

test('source pack selection handles YAML and excludes unsupported categories, modes and directives', () => {
  const entry = rule(0);
  const list = [
    { ...entry, languages: ['generic'] }, { ...entry, metadata: { category: 'other' } },
    { ...entry, mode: 'other' }, { ...entry, validators: [] }, { ...entry, severity: 'OTHER' },
    { ...entry, metadata: { ...entry.metadata, nested: { postprocessors: [] } } },
  ];
  assert.deepEqual(selectPack(json({ rules: [entry, ...list] })), [entry]);
  assert.throws(() => selectPack(json({ rules: list })), /NO_SOURCE_RULES/);
  assert.throws(() => selectPack(json({ rules: [{ ...entry, id: 'bad id' }] })), /INVALID_RULE/);
  assert.deepEqual(selectPack(Buffer.from('rules:\n  - ' + JSON.stringify(entry) + '\n')), [entry]);
  assert.throws(() => selectPack(Buffer.from([0xff, 0xfe])));
});

test('download rejects unapproved sources before fetch and disallows redirects and credentials', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response('fixture'));
  for (const url of [
    'https://other.invalid/c/p/default', 'http://semgrep.dev/c/p/default',
    registry + 'default?x=1', registry + 'default#fragment', feed + '/extra', 'file:///synthetic',
  ]) await assert.rejects(download(url), /UNTRUSTED_SOURCE/);
  assert.equal(fetch.mock.callCount(), 0);
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    await assert.rejects(download(feed), /UNTRUSTED_SOURCE/);
    return;
  }
  assert.deepEqual(await download(registry + 'default'), Buffer.from('fixture'));
  const [, options] = fetch.mock.calls[0].arguments;
  assert.equal(options.redirect, 'error');
  assert.equal(options.credentials, 'omit');
  assert.equal(options.referrerPolicy, 'no-referrer');
  fetch.mock.mockImplementation(async () => new Response(null, { status: 503 }));
  await assert.rejects(download(feed), /UPDATE_HTTP/);
  fetch.mock.mockImplementation(async () =>
    new Response('fixture', { headers: { 'content-length': '20000000' } }));
  await assert.rejects(download(feed), /UPDATE_HTTP/);
  const block = new Uint8Array(1024 * 1024);
  fetch.mock.mockImplementation(async () => ({
    ok: true, headers: new Headers(), body: Array(17).fill(block),
  }));
  await assert.rejects(download(feed), /UPDATE_SIZE_LIMIT/);
});
