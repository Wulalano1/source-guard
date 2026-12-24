import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {parse} from 'yaml';

const action = parse(readFileSync(new URL('../action.yml', import.meta.url), 'utf8'));
const steps = action.runs.steps;
const scan = steps.find(s => s.id === 'scan');

test('single-repository action accepts only policy inputs and pins its dependencies', () => {
  assert.equal(action.runs.using, 'composite');
  assert.deepEqual(Object.keys(action.inputs).sort(), ['fail-on', 'project-type']);
  assert.equal(action.inputs['fail-on'].default, 'never');
  for (const s of steps) {
    if (s.uses) assert.match(s.uses, /^actions\/[a-z-]+@[a-f0-9]{40}$/);
    if (s.run) {
      assert.equal(s.shell, 'pwsh');
      assert.doesNotMatch(s.run, /\$\{\{/);
    }
  }
  assert.match(scan.run, /scan --root "\$env:GITHUB_WORKSPACE" .*--security-only/);
  assert.equal(scan.run.match(/--root/g).length, 1);
  assert.doesNotMatch(scan.run, /--config|--active/);
  assert.match(scan.run, /\$p\.revision\.commit -ne \$env:GITHUB_SHA/);
  const upload = steps.find(s => s.uses?.startsWith('actions/upload-artifact@'));
  assert.equal(upload.with.path, '${{ steps.scan.outputs.report }}');
  assert.match(scan.run, /'report\.md'/);
  assert.ok(steps.indexOf(upload) > steps.indexOf(scan) && steps.indexOf(upload) < steps.length - 1);
});

const pwsh = process.platform === 'win32' ? 'pwsh.exe' : 'pwsh';
const available = spawnSync(pwsh, ['-NoProfile', '-Command', 'exit 0'], {windowsHide:true}).status === 0;
test('PowerShell steps parse and missing or incomplete results cannot pass', {skip: !available}, () => {
  const scripts = steps.filter(s => s.run).map(s => s.run);
  const run = (body, env) => spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(body, 'utf16le').toString('base64')], {encoding:'utf8', windowsHide:true, env:{...process.env,...env}});
  const parsed = run(`
    $ErrorActionPreference = 'Stop'
    foreach ($body in ($env:SG_SCRIPTS | ConvertFrom-Json)) {
      $null = [scriptblock]::Create($body)
    }
  `, {SG_SCRIPTS:JSON.stringify(scripts)});
  assert.equal(parsed.status, 0, parsed.stderr);
  for (const [value, expected] of [['0',0],['1',1],['2',2],['',2]]) {
    assert.equal(run(steps.at(-1).run, {SG_EXIT:value}).status, expected);
  }
});
