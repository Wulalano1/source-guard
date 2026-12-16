import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {projectChecklist,safeChecklist} from '../src/checklist.mjs';
import {featureInventory,featureLabels} from '../src/features.mjs';
import {localChecklist,scanSource,validateProjectList,exitStatus} from '../src/source.mjs';
import {renderMarkdown,renderSarif} from '../src/report.mjs';

function inventory(files,type='backend',features){
  const inv=featureInventory();
  for(const [relative,content] of Object.entries(files))
    inv.observe({relative,content,ext:relative.split('.').at(-1)});
  return projectChecklist({type,features},inv.result());
}
const row=(list,id='OSS-001')=>list.items.find(r=>r.id===id);
const folder=t=>{
  const root=mkdtempSync(join(tmpdir(),'sg-tech-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  return root;
};

test('a role, comments, literals and development-only declarations do not imply usage',()=>{
  const c=inventory({'main.ts':'/* new OSS() */ const s="import client from \'ali-oss\'"; // ossClient',
    'package.json':JSON.stringify({description:'ali-oss',devDependencies:{'ali-oss':'1'}}),
    'docs/a.php':'new OssClient();','mock/u.ts':'new OSS()','a.py':'# import oss2\nx = 1'});
  assert.deepEqual(c.items.map(r=>r.id),['GEN-001','GEN-002','GEN-003']);
  assert.equal(c.excluded.length,0);
  assert.match(c.notice,/不能据此排除/);
});

test('declarations, lock files, aliases and wrapper hints have distinct evidence, independent of ordering',()=>{
  for(const [name,content,basis] of [
    ['package.json','{"dependencies":{"ali-oss":"*"}}','dependency'],
    ['composer.json','{"require":{"aliyuncs/oss-sdk-php":"*"}}','dependency'],
    ['composer.lock','{"packages":[{"name":"aliyuncs/oss-sdk-php"}]}','lock'],
    ['package-lock.json','{"packages":{"node_modules/ali-oss":{"version":"0"}}}','lock'],
    ['yarn.lock','"ali-oss@^0.0.0":','lock'],['pnpm-lock.yaml',"  '@aws-sdk/client-s3@1.0.0':",'lock'],
    ['app.ts','import Store from "ali-oss";','import'],['app.ts','this.ossService();','hint']
  ]){
    const c=inventory({[name]:content});
    assert.equal(row(c).basis,basis);
    assert.equal(row(c).applicability,'可能适用');
    assert.ok(!row(c,'OSS-003'));
    for(const files of [{[name]:content,'main.ts':'new OSS()'},{'main.ts':'new OSS()',[name]:content}])
      assert.equal(row(inventory(files)).applicability,'确认适用');
  }
  for(const text of ['import Client from "ali-oss"; new Client();','const C=require("ali-oss"); new C();',
    'new \\OSS\\OssClient();','oss2.Bucket();','boto3.client("s3");']){
    const list=inventory({'a.ts':text},'generic');
    assert.equal(row(list)?.basis,'code',text);
  }
});

test('only relevant features appear and tenant storage needs both signals',()=>{
  const pda=inventory({'screen.tsx':'<WebView />; AsyncStorage.getItem(key); codePush.sync(); PermissionsAndroid.request(camera);'},'pda');
  assert.deepEqual(pda.items.filter(r=>r.id.startsWith('PDA')).map(r=>r.id),['PDA-001','PDA-003','PDA-004','PDA-005']);
  assert.equal(row(pda),undefined);
  const web=inventory({'screen.vue':'<template><div/></template><script>fetch(url);const body=new FormData();</script>'},'pc');
  assert.ok(row(web,'PC-001')&&row(web,'URL-001')&&row(web,'API-002'));
  const tenant=inventory({'a.php':'<?php $id=$user->tenantId; session_start(); $a=$_FILES;'});
  assert.ok(row(tenant,'AUTH-005')&&row(tenant,'AUTH-006')&&row(tenant,'API-002'));
  assert.equal(row(tenant,'OSS-003'),undefined);
  const combined=inventory({'a.php':'<?php $id=$user->tenant_id; $store=new OssClient();'},'fullstack');
  assert.equal(row(combined,'OSS-003').applicability,'确认适用');
  assert.equal(row(combined).owner,'前端、后端');
  assert.equal(new Set(combined.items.map(r=>r.id)).size,combined.items.length);
});

test('exclusions require explicit confirmation and do not hide contradictory use',()=>{
  const c=inventory({'src.php':'<?php echo 1;'},'backend',{oss:false,webview:true});
  assert.equal(c.excluded.length,5);
  assert.ok(c.excluded.every(r=>r.applicability==='不适用'&&!r.status));
  assert.ok(!row(c)&&!row(c,'PDA-003'));
  assert.equal(row(inventory({},'backend',{oss:true})).basis,'enabled');
  const conflict=inventory({'file.ts':'new OSS()'},'pc',{oss:false});
  assert.equal(row(conflict).applicability,'可能适用');
  assert.match(row(conflict).reason,/冲突/);
  for(const features of [null,'',[],{oss:'false'},{oops:true},{toString:false}]){
    assert.throws(()=>validateProjectList([{name:'a',features}]),/PROJECT_FEATURES/);
  }
  const all=Object.fromEntries(Object.keys(featureLabels).map(k=>[k,true]));
  for(const type of ['pc','pda','backend','fullstack']){
    const list=inventory({},type,all);
    for(const r of projectChecklist({type}).items)assert.ok(row(list,r.id),r.id);
  }
});

test('both paths share exclusions and partial metadata without changing findings, counts, gates or SARIF',t=>{
  const root=folder(t),project={name:'server',root};
  const sample='new OSS(); throw Error("PRIVATE_MARKER");';
  for(const name of ['vendor','node_modules','tests','dist','examples','.git']){
    mkdirSync(join(root,name));writeFileSync(join(root,name,'package.json'),'{"dependencies":{"ali-oss":"1"}}');
  }
  for(const name of ['.env','demo.test.ts','bundle.min.js','README.md','secrets.js'])writeFileSync(join(root,name),sample);
  writeFileSync(join(root,'a.ts'),'const n=1;');
  writeFileSync(join(root,'package.json'),'{broken');
  writeFileSync(join(root,'oversized.vue'),'a'.repeat(2*1024*1024+1));
  writeFileSync(join(root,'index.vue'),'<script>fetch(url);</script>');
  const c=localChecklist(project);
  assert.ok(c.partial&&row(c,'URL-001')&&!row(c));
  assert.match(c.notice,/1 个文件超过读取上限。识别不完整，请人工补核/);
  const report=scanSource([project],{id:'a'.repeat(64),rules:[{id:'fake',languages:['typescript'],metadata:{}}]},
    files=>({scanned:files.map((_,i)=>i),issues:[],invalid:[],errors:0}));
  assert.deepEqual(report.projects[0].checklist,c);
  assert.equal(report.projects[0].files,1);
  assert.equal(exitStatus(report,'warning'),0);
  assert.doesNotMatch(JSON.stringify(renderSarif(report)),/URL-001|人工补核/);
  assert.doesNotMatch(JSON.stringify(c)+renderMarkdown(report),/PRIVATE_MARKER|broken|OSS-001/);
});

test('saved dynamic conclusions are reconstructed without trusting report text or reading the project again',()=>{
  const c=inventory({'a.js':'fetch(url);','package.json':'{"dependencies":{"ali-oss":"*"}}'},'backend',{tenant:false});
  assert.deepEqual(safeChecklist(c),c);
  const r=row(c);
  r.status='验证通过';
  r.reason=r.verify=r.applicability=c.summary=c.notice=c.excluded[0].title='PRIVATE_MARKER';
  c.items.push({id:'API-003',basis:'PRIVATE_MARKER',status:'PRIVATE_MARKER'});
  const checked=safeChecklist(c);
  assert.equal(row(checked).status,'验证通过');
  assert.equal(row(checked).applicability,'可能适用');
  assert.doesNotMatch(JSON.stringify(checked),/PRIVATE_MARKER/);
});
