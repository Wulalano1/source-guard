import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {ROOT} from '../src/engine.mjs';

test('defense CLI only reads the selected snapshot and exports sanitized review data',t=>{
  const base=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'sg-def-'));
  t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
  const root=path.join(base,'infra'),out=path.join(base,'out'),guard=path.join(base,'offline.cjs');
  fs.mkdirSync(root);
  fs.writeFileSync(path.join(root,'Caddyfile'),'PRIVATE_MARKER');
  fs.writeFileSync(path.join(root,'package.json'),'{"scripts":{"test":"exit 77"}}');
  fs.writeFileSync(guard,[
    'const deny=()=>process.exit(77);globalThis.fetch=deny;',
    "require('node:net').Socket.prototype.connect=deny;require('node:dns').lookup=deny;",
    "const cp=require('node:child_process'),probe=cp.execFileSync;",
    "cp.execFileSync=(exe,args,opts)=>{if(!exe.endsWith('powershell.exe')||!args.at(-1).includes('DriveInfo'))deny();return probe(exe,args,opts)};",
    "cp.spawnSync=cp.spawn=cp.exec=cp.execSync=deny;require('node:module').syncBuiltinESMExports();"
  ].join('\n'));
  function run(code,...opts){
    const r=spawnSync(process.execPath,['--require',guard,'bin/guard.mjs','defense',...opts],
      {cwd:ROOT,windowsHide:true,encoding:'utf8',timeout:30000});
    assert.equal(r.status,code,r.stdout+' '+r.stderr);
    assert.doesNotMatch(r.stdout+r.stderr,/PRIVATE_MARKER/);
  }
  run(0,'--root',root,'--out',out);
  const dir=path.join(out,fs.readdirSync(out)[0]);
  const bl=path.join(dir,'candidate.json'),before=fs.readFileSync(bl);
  for(const n of fs.readdirSync(dir))assert.doesNotMatch(fs.readFileSync(path.join(dir,n),'utf8'),/PRIVATE_MARKER/);
  fs.writeFileSync(path.join(root,'Caddyfile'),'changed');
  run(1,'--root',root,'--baseline',bl,'--out',out);
  assert.ok(fs.readFileSync(bl).equals(before));
  run(2,'--root',root,'--out',path.join(root,'nested'));
  run(2,'--root','//example.invalid/share','--out',out);
  run(2,'--root',root,'--root',root,'--out',out);
  run(2,'--input','https://example.invalid/log.jsonl','--out',out);
  assert.equal(fs.readdirSync(out).length,2);
  assert.deepEqual(fs.readdirSync(root).sort(),['Caddyfile','package.json']);
  const reportOnly=path.join(base,'only');
  const project=path.join(root,'config');
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(project,'middleware.php'),"<?php return [''=>[\\app\\middleware\\Dispatch::class]];");
  fs.writeFileSync(path.join(project,'app.php'),"<?php return ['debug'=>true];");
  fs.writeFileSync(path.join(root,'compose.yaml'),'services:\n  PRIVATE_MARKER:\n    privileged: true\n');
  run(1,'--root',root,'--out',reportOnly,'--report-only');
  const folder=path.join(reportOnly,fs.readdirSync(reportOnly)[0]);
  assert.deepEqual(fs.readdirSync(folder).sort(),['defense.html','defense.json']);
  for(const name of fs.readdirSync(folder)){
    const data=fs.readFileSync(path.join(folder,name),'utf8');
    assert.match(data,/WM-01/);
    assert.match(data,/DC-01/);
    assert.doesNotMatch(data,/PRIVATE_MARKER/);
  }
});
