import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { scanSource, exitStatus, localPath, validateProjectList } from '../src/source.mjs';
import { scan, renderMarkdown, renderSarif, providers } from '../src/index.mjs';
import { ROOT } from '../src/engine.mjs';

const temp=t=>{
  const folder=mkdtempSync(path.join(tmpdir(),'guard-fixture-'));
  t.after(()=>rmSync(folder,{recursive:true,force:true}));
  return folder;
};
const snapshot={id:'c'.repeat(64),checked:'2026-01-01',rules:[
  {id:'mock.rule',languages:['typescript','javascript','php'],severity:'WARNING',metadata:{category:'security',cwe:['CWE-200']}}
]};
const clean=files=>({scanned:files.map((f,i)=>i),issues:[],invalid:[],errors:0});

test('source scope is bounded, paths are relative and the project never runs',t=>{
  const base=temp(t),root=path.join(base,'app');
  mkdirSync(root);
  const ignored=['vendor','node_modules','.git','test','dist','coverage','fixtures','generated'];
  for(const sub of ignored){
    mkdirSync(path.join(root,sub));writeFileSync(path.join(root,sub,'x.js'),'throw Error("omitted");');
  }
  for(const file of ['.env','long.min.js','private-key.ts','lex.test.ts','secrets.js','notes.txt','x.d.ts'])
    writeFileSync(path.join(root,file),'omitted');
  const outside=path.join(base,'unrelated');
  mkdirSync(outside);writeFileSync(path.join(outside,'x.ts'),'omitted');
  symlinkSync(outside,path.join(root,'linked'),process.platform==='win32'?'junction':'dir');
  writeFileSync(path.join(root,'业务.ts'),'throw new Error("NEVER_EXECUTED");');
  const capture=[];
  const result=scanSource([{name:'测试服务',root}],snapshot,(files,rules)=>{
    assert.deepEqual(files.map(f=>f.relative),['业务.ts']);
    assert.ok(rules.every(r=>r.languages.includes('typescript')));
    capture.push(...files);
    return {...clean(files),issues:[[0,'mock.rule',1,3]]};
  });
  assert.equal(capture.length,1);
  assert.equal(exitStatus(result),0);
  assert.equal(exitStatus(result,'warning'),1);
  assert.equal(exitStatus(result,'error'),0);
  const f=result.projects[0].findings[0];
  assert.equal(f.column,3);assert.equal(f.cwe,'CWE-200');assert.equal(f.path,'业务.ts');
  assert.match(f.fingerprint,/^[a-f0-9]{32}$/);
  for(const output of [JSON.stringify(result),renderMarkdown(result),JSON.stringify(renderSarif(result))]){
    assert.ok(!output.includes('NEVER_EXECUTED'));assert.ok(!output.includes(base));
  }
});

test('multi-project isolation, empty checks and bad input fail closed',t=>{
  const root=temp(t),second=temp(t);
  writeFileSync(path.join(root,'small.php'),'<?php $n=1;');
  writeFileSync(path.join(root,'a.ts'),Buffer.from([255,0,1]));
  writeFileSync(path.join(root,'oversize.js'),'a'.repeat(2*1024*1024+1));
  writeFileSync(path.join(root,'broken.ts'),'const = ;');
  const result=scanSource([{name:'p1',root},{name:'p2',root:second}],snapshot,clean);
  const [a,b]=result.projects;
  assert.deepEqual([a.files,a.checked,a.skipped,b.files],[4,1,3,0]);
  assert.equal(exitStatus(result),2);
  assert.equal(renderSarif(result).runs.length,2);
  assert.ok(renderSarif(result).runs.every(r=>!r.invocations[0].executionSuccessful));
  assert.throws(()=>scanSource([{name:'x',root},{name:'x',root}],snapshot,clean),/PROJECT_LIST/);
});

test('project names must remain distinct in reports, including at the batch limit',()=>{
  const batch=Array.from({length:100},(_,i)=>({name:'服务 '+i}));
  assert.doesNotThrow(()=>validateProjectList(batch));
  assert.throws(()=>validateProjectList([...batch,{name:'extra'}]),/PROJECT_LIST/);
  assert.throws(()=>validateProjectList([{name:'   '}]),/PROJECT_NAME/);
  assert.throws(()=>scanSource([{name:'api'},{name:' api '}],snapshot,clean),/PROJECT_LIST/);
});

test('missing engine coverage and malformed native output are not clean results',t=>{
  const root=temp(t);
  writeFileSync(path.join(root,'sample.js'),'const x=1;');
  for (const r of [
    {scanned:[],issues:[],invalid:[],errors:0},
    {scanned:[0],issues:[[0,'not-loaded',1,1]],invalid:[],errors:0},
    {scanned:[0],issues:[],invalid:[0],errors:1}
  ]) assert.equal(exitStatus(scanSource([{name:'sample',root}],snapshot,()=>r)),2);
});

test('server provider remains inert, remote inputs and accidental root scans refused',()=>{
  assert.equal(providers.server.enabled,false);
  assert.throws(()=>scan([],{scope:'server'}),/SCOPE_DISABLED/);
  for (const input of ['https://example.invalid/','//example.invalid/data','\\\\host\\share','file:///tmp',path.parse(process.cwd()).root])
    assert.throws(()=>localPath(input),/LOCAL_PATH/);
});
test('CLI rejects mixed online and offline arguments before performing any work',()=>{
  for (const args of [['update','--root','./demo'],['watch','--hours','0'],['scan','--scope','server'],
    ['scan','--root','https://example.invalid'],['update','--security-only'],['status','--security-only=false']]){
    const r=spawnSync(process.execPath,['bin/guard.mjs',...args],{cwd:ROOT,encoding:'utf8',windowsHide:true});
    assert.equal(r.status,2);assert.ok(!r.stderr.includes('example.invalid'));
  }
});
