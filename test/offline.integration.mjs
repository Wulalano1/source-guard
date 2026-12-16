// Run explicitly after installing the verified engine and a snapshot.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { ROOT } from '../src/engine.mjs';
import { active,selectPack,smoke } from '../src/updates.mjs';
import { selectRules } from '../src/ruleset.mjs';
import { communitySummary,matchDigest,officialEntries,readCommunity,verifyCommunity,checkControls } from '../src/community.mjs';

test('installed snapshot and bundled policies match only the expected synthetic examples offline',()=>{
  smoke(active().rules);
});

test('offline CLI checks three synthetic directories and emits only sanitized metadata',t=>{
  const home=mkdtempSync(join(tmpdir(),'sg-integration-'));
  t.after(()=>rmSync(home,{recursive:true,force:true}));
  const mark='synthetic_'+randomUUID().replaceAll('-','');
  const fixtures=[
    ['web','ui.tsx','function Item(value: string){return <div dangerouslySetInnerHTML={{__html:value}} />;}'],
    ['service','report.php','<?php use Slim\\Factory\\AppFactory; $app = AppFactory::create(); $app->addErrorMiddleware(true,true,true); error_log(json_encode($_POST));'],
    ['app','client.ts','function check(req: any){\r\n/* 中文🐈 */ console.log(req.headers); [1].forEach(async n => { await save(n) });}'+
      '\nimport Storage from "ali-oss";\nnew Storage({endpoint:"http://storage.invalid"});']
  ];
  for(const [folder,file,body] of fixtures){
    const root=join(home,folder);
    mkdirSync(root);
    writeFileSync(join(root,file),body+'\n// '+mark+'\n');
    writeFileSync(join(root,'.env'),mark);
  }
  const config=join(home,'inputs.json');
  const composer=join(home,'service','composer.lock');
  writeFileSync(join(home,'service','Dockerfile'),'FROM scratch\nCOPY sample.txt /sample.txt\n');
  writeFileSync(composer,JSON.stringify({packages:[
    {name:'slim/slim',version:'4.15.2',dist:{url:mark}},
    {name:'illuminate/database',version:'v11.51.0'},{name:'example/'+mark,version:'dev-main'}
  ]}));
  writeFileSync(config,JSON.stringify({projects:fixtures.map(([root],i)=>({name:root,root,type:['pc','backend','pda'][i]}))}));
  const out=join(home,'output');
  // Keep network access unavailable on the Node side too. The native process
  // separately runs inside the production zero-capability AppContainer.
  const noNetwork=join(home,'no-network.cjs');
  writeFileSync(noNetwork,`
    const deny=()=>{process.exit(77)};
    globalThis.fetch=deny;
    require('node:net').Socket.prototype.connect=deny;
    require('node:dgram').Socket.prototype.send=deny;
    require('node:dns').lookup=deny;
  `);
  function cli(...args) {
    const r=spawnSync(process.execPath,['--require',noNetwork,'bin/guard.mjs',...args],{cwd:ROOT,windowsHide:true,encoding:'utf8',timeout:240000});
    assert.equal((r.stdout+r.stderr).includes(mark),false);
    return r;
  }
  const result=cli('scan','--config',config,'--out',out,'--fail-on','warning');
  assert.ok(readdirSync(home).includes('output'),result.stderr);
  const dest=join(out,readdirSync(out)[0]);
  const data=JSON.parse(readFileSync(join(dest,'report.json'),'utf8'));
  assert.equal(result.status,1,JSON.stringify(data.projects.map(p=>({
    errors:p.errors, engine:p.coverage?.engine, trivy:p.trivy?.errors, state:p.trivy?.state, checked:p.checked
  }))));
  const reviewPage=readFileSync(join(dest,'report.html'),'utf8');
  assert.match(reviewPage,/安全审查清单/);
  assert.match(reviewPage,/业务风险核对清单/);
  assert.deepEqual(data.projects.map(p=>p.checklist.type),['pc','backend','pda']);
  assert.ok(data.projects.every(p=>p.checklist.items.every(item=>item.status==='待核实')));
  assert.match(reviewPage,/connect-src 'none'/);
  const contents=readdirSync(dest).map(k=>readFileSync(join(dest,k),'utf8')).join('\n');
  assert.ok(!contents.includes(mark)&&!contents.includes('req.headers')&&!contents.includes('$_POST')&&!contents.includes('storage.invalid'));
  assert.ok(data.projects.every(p=>p.trivy.state==='complete'&&p.trivy.files>0));
  assert.ok(data.projects[1].trivy.findings.some(r=>r.kind==='misconfiguration'&&r.path==='Dockerfile'));
  const combined=JSON.parse(readFileSync(join(dest,'report.sarif'),'utf8')).runs[1];
  assert.ok(combined.results.some(r=>r.properties?.engine==='Trivy'));
  assert.equal(combined.results.length,data.projects[1].trivy.findings.length+data.projects[1].findings.length);
  assert.doesNotMatch(JSON.stringify(combined),/OSS-001|AUTH-003|待核实/);
  assert.ok(combined.invocations[0].executionSuccessful);
  assert.equal(data.projects[1].trivy.database.digest,combined.properties.trivy.database.digest);
  assert.equal(data.projects.length,3);
  for (const p of data.projects) {
    assert.equal(p.files,1);assert.equal(p.checked,1);assert.equal(p.errors.length,0);
    assert.equal(p.coverage.languages.length,1);
    assert.equal(p.coverage.languages[0].checked,1);
    assert.equal(p.coverage.applicable,p.coverage.languages[0].applicable);
    assert.equal(p.coverage.excluded.hidden.files,1);
    assert.equal(p.coverage.engine.errors,0);
    assert.equal(p.coverage.engine.skippedRules,0);
    assert.equal(p.coverage.engine.batches,1);
    assert.equal(p.revision.state,'unversioned');
    assert.ok(p.findings.length);
  }
  assert.ok(data.projects[1].findings.some(r=>r.ruleId==='team.PHP-REQUEST-LOG'));
  assert.ok(data.projects[1].findings.some(r=>r.ruleId==='team.SLIM-ERROR-DETAILS'&&r.kind==='review'));
  assert.ok(data.projects[2].findings.some(r=>r.ruleId==='team.OSS-HTTP-ENDPOINT'&&r.line===4));
  const row=data.projects[2].findings.find(r=>r.ruleId==='team.HEADERS-LOG');
  assert.equal(row.line,2);
  assert.equal(row.column,'/* 中文🐈 */ '.length+1);
  assert.ok(data.projects[2].findings.some(r=>r.ruleId.startsWith('BUG-')));
  assert.equal(data.ruleset.mode,'all');
  const status=JSON.parse(cli('status','--security-only').stdout);
  assert.deepEqual(status.community,communitySummary(active()));
  assert.equal(status.mode,'security-only');
  assert.equal(status.localQualityRules,0);
  assert.equal(status.localPolicyBreakdown.mobsf,9);
  assert.equal(status.localPolicyRules,status.localPolicyBreakdown.team+status.localPolicyBreakdown.mobsf);
  assert.equal(status.count,status.sourceRules+status.localPolicyRules);
  assert.ok(status.count<data.ruleset.count);
  const filtered=join(home,'filtered');
  const selected=cli('scan','--root',join(home,'app'),'--type','pda','--out',filtered,'--security-only','--fail-on','warning');
  assert.equal(selected.status,1,selected.stderr);
  const selectedDir=join(filtered,readdirSync(filtered)[0]);
  const contentsOf=name=>readFileSync(join(selectedDir,name),'utf8');
  const security=JSON.parse(contentsOf('report.json'));
  assert.equal(security.ruleset.mode,status.mode);
  assert.equal(security.ruleset.count,status.count);
  assert.deepEqual(security.projects[0].findings,
    data.projects[2].findings.filter(f=>!f.ruleId.startsWith('BUG-')));
  assert.match(contentsOf('report.md'),/仅安全规则/);
  assert.deepEqual(security.projects[0].checklist,data.projects[2].checklist);
  assert.match(contentsOf('report.md'),/业务风险核对清单[\s\S]+OSS-001[\s\S]+URL-005[\s\S]+PDA-001/);
  assert.doesNotMatch(contentsOf('report.md'),/PC-001|API-001/);
  assert.ok(!contentsOf('report.md').includes('storage.invalid'));
  const sarif=JSON.parse(contentsOf('report.sarif'));
  const fromSarif=join(home,'summary');
  const aggregated=cli('summarize','--input',join(selectedDir,'report.sarif'),'--out',fromSarif);
  assert.equal(aggregated.status,0,aggregated.stderr);
  const totals=JSON.parse(readFileSync(join(fromSarif,readdirSync(fromSarif)[0],'summary.json'),'utf8'));
  assert.equal(totals.findings,security.projects[0].findings.length);
  assert.equal(totals.incomplete,false);
  assert.equal(sarif.runs[0].properties.ruleset.mode,status.mode);
  assert.equal(sarif.runs[0].properties.ruleset.count,status.count);
  assert.deepEqual(sarif.runs[0].properties.ruleset.community,status.community);
  assert.deepEqual(security.ruleset.community,status.community);
  assert.deepEqual(sarif.runs[0].properties.coverage,security.projects[0].coverage);
  assert.equal(security.projects[0].coverage.applicable,status.byLang.typescript);
  const checklist=join(home,'coverage');
  const cr=cli('coverage','--security-only','--composer',composer,'--out',checklist);
  assert.equal(cr.status,0,cr.stderr);
  const destCoverage=join(checklist,readdirSync(checklist)[0]);
  const scope=JSON.parse(readFileSync(join(destCoverage,'php-scope.json'),'utf8'));
  assert.deepEqual(scope.summary,data.projects[1].coverage.phpScope);
  assert.equal(scope.details.length,status.byLang.php);
  assert.equal(scope.summary.community.total,status.community.byLang.php);
  assert.ok(!data.projects[0].coverage.phpScope);
  assert.match(readFileSync(join(destCoverage,'php-scope.md'),'utf8'),/slim\/slim 4\.15\.2/);
  for(const n of readdirSync(destCoverage))assert.ok(!readFileSync(join(destCoverage,n),'utf8').includes(mark));
  writeFileSync(composer,mark);
  assert.equal(cli('coverage','--composer',composer,'--out',checklist).status,2);
  assert.equal(readdirSync(checklist).length,1);
  assert.match(readFileSync(join(destCoverage,'coverage.md'),'utf8'),/GitHub 社区规则目录/);
  assert.match(readFileSync(join(destCoverage,'review.md'),'utf8'),/369 项人工核对/);
  for(const n of readdirSync(selectedDir)){
    const text=contentsOf(n);
    assert.ok(!text.includes('BUG-') && !text.includes(mark));
  }
  const id=active().kev.items[0].id;
  const input=join(home,'input.csv'), triage=join(home,'results');
  writeFileSync(input,'公告或规则,级别,其他\n'+id+',HIGH,'+mark+'\n'+id+',LOW,'+mark);
  assert.equal(cli('prioritize','--input',input,'--out',triage).status,0);
  const text=readFileSync(join(triage,readdirSync(triage)[0],'priorities.json'),'utf8');
  assert.equal(text.includes(mark),false);assert.equal(JSON.parse(text).matched,1);
});

test('installed supplemental rules reproduce vendor annotations offline, without any checkout',()=>{
  const b=active();
  assert.ok(b.community,'Expected a verified community snapshot for this integration test');
  const {rules}=selectRules(b,{securityOnly:true});
  const installed=new Map(rules.map(r=>[r.id,r]));
  const ids=new Set(b.community.ids);
  const entries=officialEntries(readCommunity(false),selectPack).filter(e=>ids.has(e.rule.id));
  assert.equal(ids.size,entries.length);
  const bodies=new Set(rules.filter(r=>!ids.has(r.id)).map(matchDigest));
  for(const e of entries){
    const saved=installed.get(e.rule.id);
    assert.deepEqual(saved,e.rule);
    const key=matchDigest(saved);
    assert.ok(!bodies.has(key));
    bodies.add(key);
    e.rule=saved;
  }
  const rows=verifyCommunity(entries);
  assert.deepEqual(rows,b.community.evidence.filter(row=>row.status==='pass'));
  assert.equal(checkControls(entries.map(e=>e.rule)),b.community.controls);
  for(const held of b.community.evidence.filter(r=>r.status!=='pass'))
    assert.equal(installed.has(held.id),false);
});
