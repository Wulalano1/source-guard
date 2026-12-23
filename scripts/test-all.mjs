#!/usr/bin/env node
// Unified regression runner: Node unit tests + defense integration tests + Python unit tests.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

function runStep(title, exe, args) {
  console.log(`\n=== ${title} ===`);
  const res = spawnSync(exe, args, { cwd: root, stdio: 'inherit', windowsHide: true });
  if (res.status !== 0) {
    console.error(`\n[FAIL] ${title} exited with code ${res.status ?? 1}`);
    process.exit(res.status ?? 1);
  }
}

function findPython() {
  const engineFile = path.join(root, '.local', 'engine.json');
  try {
    const cfg = JSON.parse(fs.readFileSync(engineFile, 'utf8'));
    if (cfg?.python && fs.existsSync(cfg.python)) return cfg.python;
  } catch {
    // Fall back to system python
  }
  return process.platform === 'win32' ? 'python.exe' : 'python3';
}

const unitFiles = fs.readdirSync(path.join(root, 'test'))
  .filter((f) => f.endsWith('.test.mjs'))
  .sort()
  .map((f) => path.join('test', f));

const defenseFiles = fs.readdirSync(path.join(root, 'test'))
  .filter((f) => f.startsWith('defense') && (f.endsWith('.test.mjs') || f.endsWith('.integration.mjs')))
  .sort()
  .map((f) => path.join('test', f));

runStep('1/3 Node 单元测试', process.execPath, ['--test', '--test-concurrency=2', ...unitFiles]);
runStep('2/3 防御与主动检查集成测试', process.execPath, ['--test', ...defenseFiles]);
runStep('3/3 Python 单元测试', findPython(), ['-I', '-B', '-m', 'unittest', 'discover', '-s', 'test', '-p', '*_test.py', '-v']);

console.log('\n[OK] 全部 Node、防御集成与 Python 测试均已通过。');
