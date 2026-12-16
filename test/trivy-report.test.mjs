import {test} from 'node:test';
import assert from 'node:assert/strict';
import {renderMarkdown,renderSarif} from '../src/report.mjs';
import {summarizeExternal} from '../src/external.mjs';

function sample(){
  const trivy={
    state:'complete',engine:'0.77.0',files:7,targets:3,errors:[],
    database:{schema:2,updated:'2026-12-15',digest:'a'.repeat(64),stale:false},
    checks:'cached',checksUpdated:'2026-12-14',checksDigest:'b'.repeat(64),
    findings:[
      {kind:'vulnerability',severity:'CRITICAL',id:'CVE-2026-0001',path:'service/composer.lock',
        pkg:'sample/library',installed:'1.0.0',fixed:'1.1.0, 2.0.1',kev:true,line:null},
      {kind:'misconfiguration',severity:'MEDIUM',id:'EXAMPLE-001',path:'Dockerfile',line:17},
      {kind:'secret',severity:'HIGH',id:'example-rule',path:'示例/a b#c.ts',line:4},
    ]
  };
  return {
    date:'2026-12-16',engine:'Source Guard',ruleset:{count:7,version:'abc'},
    projects:[{name:'合成样例',files:2,checked:2,skipped:0,errors:[],trivy,
      findings:[{ruleId:'local.example',path:'example.ts',line:2,column:2,level:'warning'}]}],
  };
}

test('合并报告分开统计，展示库与检查包摘要、建议与复查方式，保留 SARIF 位置和命中级别',()=>{
  const report=sample();
  const t=report.projects[0].trivy;
  t.database.stale=true;
  t.findings.push({...t.findings[0],path:'other/composer.lock',severity:'LOW',fixed:'',kev:false});
  const original=structuredClone(report);
  const md=renderMarkdown(report);
  for(const value of ['源码检查命中 1 条，Trivy 另报告 4 条','严重 1 条，高危 1 条，中危 1 条，低危 1 条',
    'Trivy 0.77.0','格式版本 2','2026-12-15','a'.repeat(64),'漏洞库已过期','2026-12-14','b'.repeat(64),
    'https://github.com/aquasecurity/trivy-db','https://github.com/aquasecurity/trivy-checks',
    'sample/library','CISA KEV 已收录','修复 1.1.0, 2.0.1','未给出修复版本','Dockerfile:17',
    '疑似凭据','复测正常授权','回归相关功能','源码规则命中明细'])
    assert.ok(md.includes(value),value);
  const out=renderSarif(report);
  const run=out.runs[0];
  assert.equal(run.invocations[0].executionSuccessful,true);
  assert.deepEqual(run.results.map(r=>r.level),['warning','error','warning','error','note']);
  assert.deepEqual(run.results.map(r=>r.ruleIndex),[0,1,2,3,1]);
  for(const row of run.results)assert.equal(run.tool.driver.rules[row.ruleIndex].id,row.ruleId);
  const meta=run.properties.trivy;
  assert.equal(meta.count,4);
  assert.equal(meta.database.stale,true);
  assert.equal(meta.checksDigest,t.checksDigest);
  assert.equal(run.results[1].properties.kev,true);
  assert.equal(run.results[1].locations[0].physicalLocation.region,undefined);
  const loc=run.results[3].locations[0].physicalLocation;
  assert.equal(loc.region.startLine,4);
  assert.equal(loc.artifactLocation.uri,encodeURIComponent('示例')+'/a%20b%23c.ts');
  const summary=summarizeExternal(Buffer.from(JSON.stringify(out)));
  assert.equal(summary.findings,5);
  assert.equal(summary.distinctRules,4);
  assert.equal(summary.incomplete,false);
  assert.deepEqual(report,original);
});

test('仅有仓库配置和依赖文件时不误报没有已检查文件，缺少执行证据时保持不完整',()=>{
  const report=sample();
  const p=report.projects[0];
  Object.assign(p,{files:0,checked:0,findings:[]});
  p.trivy.checks='embedded';
  p.trivy.findings=[];
  const md=renderMarkdown(report);
  assert.doesNotMatch(md,/没有已检查文件|检查不完整|没有规则命中/);
  assert.match(md,/内置规则/);
  assert.equal(renderSarif(report).runs[0].invocations[0].executionSuccessful,true);
  p.trivy.files=0;
  assert.equal(renderSarif(report).runs[0].invocations[0].executionSuccessful,false);
});

test('缺少数据库元数据或引擎报错时不能显示成功，异常一律使用固定提示',()=>{
  for(const patch of [{state:'incomplete',errors:['TRIVY_ISOLATION']},{database:null},{engine:null},
    {checksDigest:'PRIVATE_MARKER'},{checksUpdated:'PRIVATE_MARKER'},{errors:['PRIVATE_MARKER']},
    {errors:[{}]},{findings:null},{targets:-1},{state:'PRIVATE_MARKER'}]){
    const report=sample();
    Object.assign(report.projects[0].trivy,patch);
    const md=renderMarkdown(report);
    assert.match(md,/1 个代码库检查不完整/);
    const sarif=renderSarif(report);
    assert.equal(sarif.runs[0].invocations[0].executionSuccessful,false);
    assert.doesNotMatch(md+JSON.stringify(sarif),/PRIVATE_MARKER/);
  }
});

test('过滤 Trivy 原始文本、凭据匹配值和非法路径，转义表格内容',()=>{
  const report=sample();
  const t=report.projects[0].trivy;
  const marker='PRIVATE_MARKER';
  Object.assign(t,{raw:marker,stderr:marker,config:marker});
  Object.assign(t.database,{source:'https://example.invalid/?key='+marker});
  for(const f of t.findings)Object.assign(f,{Match:marker,Code:marker,Message:marker,snippet:marker,raw:marker});
  Object.assign(t.findings[2],{path:'demo/![图](x)|<b>.ts',pkg:marker,installed:marker,fixed:marker});
  for(const path of ['../','C:\\','//host/','https://','src/\n'])
    t.findings.push({...t.findings[2],path:path+marker});
  const md=renderMarkdown(report),sarif=renderSarif(report);
  assert.doesNotMatch(md+JSON.stringify(sarif),/PRIVATE_MARKER|<b>|!\[图\]/);
  assert.ok(md.includes('\\!\\[图\\](x)\\|&lt;b&gt;.ts'));
  assert.equal(sarif.runs[0].results.length,4);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful,false);
});
