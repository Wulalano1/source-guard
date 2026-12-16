import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { ROOT } from '../src/engine.mjs';

test('the standalone checklist uses config metadata only, without network, source files or a scanner', t=>{
  const home=mkdtempSync(join(tmpdir(),'sg-checklist-'));
  t.after(()=>rmSync(home,{recursive:true,force:true}));
  const preload=join(home,'offline.cjs'),config=join(home,'projects.json'),out=join(home,'results');
  writeFileSync(preload,[
    'const deny=()=>process.exit(77);globalThis.fetch=deny;',
    "require('node:net').Socket.prototype.connect=deny;require('node:dns').lookup=deny;",
    "const child=require('node:child_process'),run=child.spawnSync;",
    "child.spawnSync=(exe,args,opts)=>{const data=JSON.parse(opts.input);",
    "return data.op==='paths'||data.checklistOnly===true?run(exe,args,opts):deny()};",
    "require('node:module').syncBuiltinESMExports();"
  ].join('\n'));
  const projects=[{name:'client',type:'pda',root:'not-present'},{name:'web',root:'not-present'},
    {name:'worker',root:'not-present'}];
  writeFileSync(config,JSON.stringify({projects}));
  function run(code,...args){
    const r=spawnSync(process.execPath,['--require',preload,'bin/guard.mjs',...args,'--out',out],
      {cwd:ROOT,windowsHide:true,encoding:'utf8',timeout:60000});
    assert.equal(r.status,code,r.stderr);
    assert.doesNotMatch(r.stdout+r.stderr,/not-present/);
  }
  run(0,'checklist','--config',config);
  const dest=join(out,readdirSync(out)[0]);
  const json=readFileSync(join(dest,'checklist.json'),'utf8');
  const md=readFileSync(join(dest,'checklist.md'),'utf8');
  assert.deepEqual(JSON.parse(json).projects.map(p=>p.checklist.type),['pda','pc','generic']);
  assert.doesNotMatch(json+md,/not-present|findings|\.sarif|实际操作记录/);
  assert.match(md,/未读取业务源码或运行扫描/);
  run(0,'checklist','--type','fullstack');
  run(2,'checklist','--type','incorrect');
  run(2,'checklist','--type','pc','--config',config);
  run(2,'checklist','--config','https://example.invalid/file');
  run(2,'business','--init');
  run(2,'business','--input',config);
  assert.equal(readdirSync(out).length,2);
});
