import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {reviewModel} from '../src/review-model.mjs';
import {writeReviews} from '../src/review-files.mjs';

function report(){
  return {scope:'source',date:'2026-12-16',ruleset:{count:123,mode:'security-only'},
    projects:[{name:'本地服务',errors:[],files:3,checked:3,skipped:0,findings:[
      {ruleId:'demo.warning',level:'warning',path:'app.php',line:7,title:'复核日志',code:'DO_NOT_COPY'},
      {ruleId:'demo.error',level:'error',path:'lib.ts',line:8,title:'复核输入'}],
      trivy:{state:'complete',engine:'0.77.0',database:{schema:2,digest:'a'.repeat(64),updated:'2026-12-15',stale:false},
        checks:'embedded',errors:[],files:4,targets:3,findings:[
          {kind:'secret',id:'placeholder',severity:'MEDIUM',path:'test.ts',line:4,Match:'DO_NOT_COPY',pkg:'DO_NOT_COPY'},
          {kind:'vulnerability',id:'CVE-2025-1234',severity:'CRITICAL',path:'test.lock',pkg:'pkg',installed:'1.0',fixed:'1.1'},
          {kind:'misconfiguration',id:'DS-0002',severity:'HIGH',path:'Dockerfile',line:null}
        ]}}]};
}
test('the two views use stable IDs and independent scales without reordering the original JSON',()=>{
  const raw=report(),copy=structuredClone(raw);
  const m=reviewModel(raw);
  assert.deepEqual(m.rows.map(r=>r.label),['危急','高危','中危','错误','警告']);
  assert.deepEqual(m.rows.map(r=>r.idx),[1,2,3,4,5]);
  assert.equal(m.rows[0].fixed,'1.1');
  assert.equal(m.rows[4].location,'app.php:7');
  assert.doesNotMatch(JSON.stringify(m),/DO_NOT_COPY/);
  assert.equal(m.projects[0].complete,true);
  assert.deepEqual(raw,copy);
});
test('different services retain separate rows even for identical files, rules and packages',()=>{
  const raw=report();
  const names=['orders-api','billing-api','billing-worker','web','移动端','数据同步','定时任务','新服务'];
  raw.projects=names.map(name=>({...raw.projects[0],name}));
  const model=reviewModel(raw);
  assert.deepEqual(model.projects.map(p=>p.name),names);
  assert.equal(model.rows.length,names.length*5);
  for(const name of names)
    assert.deepEqual(model.rows.filter(r=>r.project===name).map(r=>r.rank),['critical','high','medium','error','warning']);
});
test('notice incomplete inputs, missing version and stale DB without treating source errors as critical',()=>{
  const raw=report(),p=raw.projects[0];
  p.trivy.database.stale=true;
  p.trivy.findings.push({kind:'secret',severity:'HIGH',id:'test',path:'../DO_NOT_COPY'});
  const m=reviewModel(raw);
  assert.equal(m.projects[0].complete,false);
  assert.equal(m.projects[0].stale,true);
  assert.equal(m.rows.length,5);
  delete p.trivy;
  const model=reviewModel(raw);
  assert.equal(model.projects[0].hasTrivy,false);
  assert.deepEqual(model.rows.map(r=>r.rank),['error','warning']);
});
test('Word and HTML share the same safe data, fallback without docx never overwrites a file',t=>{
  const dir=mkdtempSync(path.join(tmpdir(),'review-files-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const target=writeReviews(dir,report(),model=>{
    assert.equal(model.rows.length,5);
    assert.doesNotMatch(JSON.stringify(model),/DO_NOT_COPY/);
    return null;
  });
  assert.deepEqual(readdirSync(dir),['report.html']);
  assert.equal(target.docx,null);
  const html=readFileSync(target.html,'utf8');
  assert.doesNotMatch(html,/DO_NOT_COPY/);
  assert.equal(html.match(/class="entry"/g).length,5);
  assert.throws(()=>writeReviews(dir,report(),()=>null),/EEXIST/);
});
