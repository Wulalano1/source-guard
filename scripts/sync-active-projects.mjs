#!/usr/bin/env node
// Discover direct Git repositories under a local workspace root (default: ../audit)
// and write them into active.local.json for one-click active checks.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const home = fileURLToPath(new URL('../', import.meta.url));
const targetRoot = path.resolve(home, process.argv[2] ?? path.join('..', 'audit'));
const outFile = path.join(home, 'active.local.json');

function inferType(dir, name) {
  const lower = name.toLowerCase();
  if (lower.includes('mobile') || fs.existsSync(path.join(dir, 'react-native.config.js'))) return 'pda';
  if (lower.includes('frontend')) return 'pc';
  if (
    fs.existsSync(path.join(dir, 'composer.json')) ||
    fs.existsSync(path.join(dir, 'go.mod')) ||
    lower.endsWith('-api') ||
    lower.endsWith('-service') ||
    lower.includes('backend') ||
    lower.includes('webman') ||
    lower.includes('compass')
  ) {
    return 'backend';
  }
  return 'generic';
}

if (!fs.existsSync(targetRoot) || !fs.statSync(targetRoot).isDirectory()) {
  console.error(`目录不存在: ${targetRoot}`);
  process.exit(2);
}

const projects = fs
  .readdirSync(targetRoot, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
  .map((entry) => {
    const full = path.join(targetRoot, entry.name);
    const gitPath = path.join(full, '.git');
    if (!fs.existsSync(gitPath)) return null;
    return { name: entry.name, type: inferType(full, entry.name), root: full };
  })
  .filter(Boolean)
  .sort((a, b) => a.name.localeCompare(b.name));

if (!projects.length) {
  console.error(`在 ${targetRoot} 下未发现任何 Git 仓库。`);
  process.exit(2);
}

fs.writeFileSync(outFile, JSON.stringify({ projects }, null, 2) + '\n', 'utf8');
console.log(`已写入 ${projects.length} 个项目到 ${outFile}:`);
for (const p of projects) {
  console.log(`  - ${p.name} (${p.type}) -> ${p.root}`);
}
