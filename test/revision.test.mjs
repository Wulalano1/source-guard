import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, realpathSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { readRevision } from '../src/revision.mjs';

function fixture(t) {
  const root = mkdtempSync(path.join(realpathSync.native(tmpdir()), 'guard-revision-'));
  t.after(() => rmSync(root, {recursive:true, force:true}));
  function put(name, content) {
    const file = path.join(root, name);
    mkdirSync(path.dirname(file), {recursive:true});
    writeFileSync(file, content);
  }
  return {root, put};
}

const sha = '9a'.repeat(20);
const unknown = {state:'unknown', branch:null, commit:null, dirty:null, detached:false};

test('reads the exact branch from packed refs and prefers a newer loose ref', t => {
  const {root, put} = fixture(t);
  put('.git/HEAD', 'ref: refs/heads/dev/修复\r\n');
  put('.git/packed-refs', '# refs\n' + 'b'.repeat(40) + ' refs/heads/dev/修复2\n' + sha + ' refs/heads/dev/修复\n');
  put('.git/config', 'sensitive remote URL not needed');
  assert.deepEqual(readRevision(root), {state:'available', branch:'dev/修复', commit:sha, dirty:null, detached:false});
  put('.git/refs/heads/dev/修复', 'c'.repeat(40) + '\n');
  assert.equal(readRevision(root).commit, 'c'.repeat(40));
});

test('identifies detached SHA-256 HEAD without reporting a branch or a clean status', t => {
  const {root, put} = fixture(t);
  put('.git/HEAD', 'f'.repeat(64) + '\n');
  assert.deepEqual(readRevision(root), {state:'available', branch:null, commit:'f'.repeat(64), dirty:null, detached:true});
});

test('linked worktree has its own HEAD and uses only reciprocal local metadata pointers', t => {
  const {root, put} = fixture(t);
  const admin = 'main/.git/worktrees/linked';
  const linked = path.join(root, 'linked');
  put('linked/.git', 'gitdir: ' + path.join(root, admin) + '\n');
  put(admin + '/HEAD', 'ref: refs/heads/work\n');
  put(admin + '/commondir', '../..\n');
  put(admin + '/gitdir', path.join(linked, '.git') + '\n');
  put('main/.git/HEAD', 'ref: refs/heads/main\n');
  put('main/.git/refs/heads/work', sha);
  assert.deepEqual(readRevision(linked), {state:'available', branch:'work', commit:sha, dirty:null, detached:false});
  put(admin + '/gitdir', path.join(root, 'other/.git'));
  assert.deepEqual(readRevision(linked), unknown);
});

test('never attributes a nested folder to a parent repository and handles unborn branches', t => {
  const {root, put} = fixture(t);
  put('.git/HEAD', 'ref: refs/heads/main\n');
  mkdirSync(path.join(root, 'child'));
  assert.deepEqual(readRevision(root), {...unknown, branch:'main'});
  assert.deepEqual(readRevision(path.join(root, 'child')), {...unknown, state:'unversioned'});
  assert.deepEqual(readRevision(path.join(root, 'absent')), unknown);
});

test('untrusted paths and metadata are rejected without reflecting their contents', t => {
  const {root, put} = fixture(t);
  for (const target of ['//host/share', '\\\\host\\share', 'https://example.invalid/', 'file:///tmp', 'x:stream']) {
    assert.deepEqual(readRevision(target), unknown);
    put('.git', 'gitdir: ' + target + '/.git/worktrees/linked');
    assert.deepEqual(readRevision(root), unknown);
  }
  const sub = path.join(root, 'sub');
  for (const head of ['../../outside', '/tmp/absolute', 'test//other', 'branch\nPRIVATE', 'x:stream', 'z'.repeat(5000)]) {
    put('sub/.git/HEAD', 'ref: refs/heads/' + head + '\n');
    assert.deepEqual(readRevision(sub), unknown);
  }
});

test('does not follow linked ref directories', t => {
  const {root, put} = fixture(t);
  put('.git/HEAD', 'ref: refs/heads/main\n');
  put('other/heads/main', sha);
  symlinkSync(path.join(root, 'other'), path.join(root, '.git/refs'), process.platform === 'win32' ? 'junction' : 'dir');
  assert.deepEqual(readRevision(root), unknown);
});
