import { lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';

// Read local refs only. Git status can run repository-defined filters or
// fsmonitor commands; a commit ID alone does not establish a clean checkout.
const oid = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const missing = state => ({state, branch:null, commit:null, dirty:null, detached:false});
const reject = () => {throw Error('UNSUPPORTED_GIT_METADATA');};

function local(base, value) {
  if (typeof value !== 'string' || !value || /^[\\/]{2}/.test(value) ||
      /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value) ||
      value.replace(/^[a-z]:[\\/]/i, '').includes(':')) reject();
  const full = path.resolve(base, value);
  if (/^[\\/]{2}/.test(full) || /(?:^|[\\/])(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|[\\/]|$)/i.test(full)) reject();
  return full;
}

// Check each directory before descending, including Windows junctions.
function directory(full) {
  let dir = path.parse(full).root;
  for (const part of full.slice(dir.length).split(path.sep)) {
    dir = path.join(dir, part);
    const stat = lstatSync(dir, {throwIfNoEntry:false});
    if (!stat) return false;
    if (!stat.isDirectory() || stat.isSymbolicLink()) reject();
  }
  return true;
}

function metadata(file, limit = 4096) {
  const stat = lstatSync(file, {throwIfNoEntry:false});
  if (!stat) return null;
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > limit) reject();
  return readFileSync(file, 'utf8').replace(/\r?\n$/, '');
}

function worktree(root, dotGit) {
  const pointer = metadata(dotGit);
  if (!pointer?.startsWith('gitdir: ')) reject();
  const admin = local(root, pointer.slice(8));
  const common = path.dirname(path.dirname(admin));
  if (path.basename(common) !== '.git' || path.basename(path.dirname(admin)) !== 'worktrees' ||
      !directory(admin)) reject();
  // Linked worktrees have a reciprocal pointer and share refs with the main repo.
  if (path.relative(dotGit, local(admin, metadata(path.join(admin, 'gitdir')))) ||
      path.relative(common, local(admin, metadata(path.join(admin, 'commondir'))))) reject();
  return {admin, common};
}

function resolveBranch(common, ref) {
  const file = local(common, ref);
  if (directory(path.dirname(file))) {
    const loose = metadata(file);
    if (loose !== null) return loose;
  }
  const packed = metadata(path.join(common, 'packed-refs'), 16 * 1024 * 1024);
  return packed?.split(/\r?\n/).find(line => line.slice(line.indexOf(' ') + 1) === ref)?.split(' ')[0];
}

export function readRevision(root) {
  try {
    const base = local(process.cwd(), root);
    if (!directory(base)) return missing('unknown');
    const dotGit = path.join(base, '.git');
    const stat = lstatSync(dotGit, {throwIfNoEntry:false});
    if (!stat) return missing('unversioned');
    if (stat.isSymbolicLink()) reject();
    const {admin, common} = stat.isDirectory() ? {admin:dotGit, common:dotGit} : worktree(base, dotGit);
    const head = metadata(path.join(admin, 'HEAD'));
    if (oid.test(head)) return {state:'available', branch:null, commit:head, dirty:null, detached:true};
    const branch = head?.match(/^ref: refs\/heads\/([\p{L}\p{N}._+/-]{1,255})$/u)?.[1];
    if (!branch || branch.includes('..') ||
        branch.split('/').some(s => !s || s.startsWith('.') || s.endsWith('.') || s.endsWith('.lock'))) reject();
    const commit = resolveBranch(common, 'refs/heads/' + branch);
    if (!oid.test(commit)) return {...missing('unknown'), branch};
    return {state:'available', branch, commit, dirty:null, detached:false};
  } catch {
    // Missing or unusual metadata must never abort an otherwise valid check.
    return missing('unknown');
  }
}
