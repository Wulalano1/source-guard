import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { ROOT } from '../src/engine.mjs';

test('dynamic checklist uses only local data without network, project scripts or security engines', t=>{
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
  const projects=[{name:'client',type:'pda',root:'client'},{name:'web',root:'web'},
    {name:'worker',root:'worker',features:{oss:false}}];
  for(const p of projects)mkdirSync(join(home,p.root));
  writeFileSync(join(home,'client','app.tsx'),'import Store from "ali-oss"; new Store(); throw Error("PRIVATE_MARKER");');
  writeFileSync(join(home,'web','package.json'),JSON.stringify({dependencies:{'ali-oss':'PRIVATE_MARKER'}}));
  writeFileSync(join(home,'worker','app.js'),'// new OSS()\nconst ok=true;');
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
  const lists=JSON.parse(json).projects.map(p=>p.checklist);
  assert.deepEqual(lists.map(c=>c.type),['pda','pc','generic']);
  assert.deepEqual(lists.map(c=>c.items.find(r=>r.id==='OSS-001')?.applicability),['确认适用','可能适用',undefined]);
  assert.ok(lists[2].excluded.length&&lists[2].excluded.every(item=>item.applicability==='不适用'));
  assert.doesNotMatch(json+md,/PRIVATE_MARKER|not-present|findings|\.sarif|实际操作记录|app\.tsx/);
  assert.match(md,/本地识别项目使用的技术和功能，未运行漏洞扫描/);
  assert.match(md,/适用性 \| 判断依据 [\s\S]+确认适用[\s\S]+可能适用[\s\S]+已明确不适用/);
  run(0,'checklist','--root',join(home,'client'),'--type','pda');
  run(2,'checklist','--root',join(home,'not-present'));
  run(2,'checklist','--root','//example.invalid/project');
  run(0,'checklist','--type','fullstack');
  run(2,'checklist','--type','incorrect');
  run(2,'checklist','--type','pc','--config',config);
  run(2,'checklist','--config','https://example.invalid/file');
  run(2,'business','--init');
  run(2,'business','--input',config);
  const results=readdirSync(out).map(d=>JSON.parse(readFileSync(join(out,d,'checklist.json'),'utf8')));
  assert.equal(results.length,3);
  assert.equal(results.filter(r=>r.projects[0].checklist.version===1).length,1);
  assert.deepEqual(results.find(r=>r.projects.length===1&&r.projects[0].name==='client').projects[0].checklist,lists[0]);
});
