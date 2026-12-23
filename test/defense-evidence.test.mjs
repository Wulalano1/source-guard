import test from 'node:test';
import assert from 'node:assert/strict';
import {currentScan} from '../src/defense-evidence.mjs';
import {activePage} from '../src/defense-report.mjs';

const day='2026-12-18';
function sampleResult(overrides={}){
  return {
    scope:'source',
    date:day,
    engine:'Semgrep CE 1.2.3 / Source Guard 0.13.0',
    ruleset:{version:'a'.repeat(16),mode:'security-only',count:10,updated:day},
    projects:[{
      name:'app',
      checked:2,
      files:2,
      skipped:0,
      errors:[],
      findings:[{level:'warning',path:'src/app.js',line:2,column:1,ruleId:'javascript.lang.security.audit.unsafe-formatstring',message:'PRIVATE_MARKER'}],
      trivy:{
        state:'complete',
        engine:'0.69.3',
        database:{schema:2,updated:day,digest:'1'.repeat(64),stale:false},
        checks:'embedded',
        files:3,
        targets:2,
        errors:[],
        findings:[
          {kind:'vulnerability',severity:'CRITICAL',id:'CVE-2026-0001',pkg:'demo-pkg',installed:'1.0.0',fixed:'1.0.1',path:'package-lock.json',kev:true},
          {kind:'secret',severity:'HIGH',id:'generic-api-key',path:'config.json',match:'PRIVATE_MARKER'},
          {kind:'misconfiguration',severity:'LOW',id:'DS002',path:'Dockerfile'}
        ]
      }
    }],
    ...overrides
  };
}

test('currentScan accepts in-memory dual-engine results and renders Chinese active report',async ()=>{
  const res=await currentScan([{name:'app',root:'D:\\mock\\app'}],()=>sampleResult());
  assert.equal(res.complete,true);
  assert.equal(res.rules,10);
  assert.equal(res.projects.length,1);
  assert.equal(res.projects[0].complete,true);
  assert.equal(res.rows.length,4);
  assert.equal(res.rows.filter(r=>r.source==='Trivy').length,3);
  assert.equal(res.rows.filter(r=>r.source==='源码规则').length,1);
  assert.equal(res.hasReviewHtml,true);
  assert.match(res.reviewHtml,/安全审查清单/);
  assert.ok(!Object.hasOwn(JSON.parse(JSON.stringify(res)),'reviewHtml'));
  const html=activePage({date:day,complete:true,scan:res,projects:[{scope:'app',applicable:false,checked:0}]});
  assert.match(html,/Semgrep CE 1\.2\.3/);
  assert.match(html,/Trivy 0\.69\.3/);
  assert.match(html,/CVE-2026-0001/);
  assert.match(html,/<span class="kev">KEV<\/span>/);
  assert.match(html,/review\.html/);
  assert.doesNotMatch(html+JSON.stringify(res),/PRIVATE_MARKER|<script|https?:/i);
});

test('currentScan marks incomplete when Trivy is missing or scan throws',async ()=>{
  const noTrivy=sampleResult();
  noTrivy.projects[0].trivy=undefined;
  const r1=await currentScan([{name:'app',root:'D:\\mock\\app'}],()=>noTrivy);
  assert.equal(r1.complete,false);
  assert.equal(r1.projects[0].complete,false);
  assert.ok(r1.projects[0].issues.some(s=>s.includes('Trivy')));

  const r2=await currentScan([{name:'app',root:'D:\\mock\\app'}],()=>{throw Error('SETUP_REQUIRED');});
  assert.equal(r2.complete,false);
  assert.match(r2.message,/离线引擎/);

  const r3=await currentScan([],()=>sampleResult());
  assert.equal(r3.complete,false);
  assert.match(r3.message,/没有可读取的项目/);

  const r4=await currentScan([{name:'app',root:'D:\\mock\\app'}],null);
  assert.equal(r4.complete,false);
  assert.match(r4.message,/Source Guard/);
});

test('currentScan rejects mismatched project list or non security-only mode',async ()=>{
  const wrongMode=sampleResult({ruleset:{version:'a'.repeat(16),mode:'all',count:10,updated:day}});
  const r1=await currentScan([{name:'app',root:'D:\\mock\\app'}],()=>wrongMode);
  assert.equal(r1.complete,false);
  assert.match(r1.message,/不完整/);

  const wrongProject=sampleResult();
  wrongProject.projects[0].name='other';
  const r2=await currentScan([{name:'app',root:'D:\\mock\\app'}],()=>wrongProject);
  assert.equal(r2.complete,false);
  assert.match(r2.message,/不完整/);
});
