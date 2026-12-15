// Run explicitly after installing the verified engine and a snapshot.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { ROOT } from '../src/engine.mjs';
import { active } from '../src/updates.mjs';

test('offline CLI checks three synthetic directories and emits only sanitized metadata',t=>{
  const home=mkdtempSync(join(tmpdir(),'sg-integration-'));
  t.after(()=>rmSync(home,{recursive:true,force:true}));
  const mark='synthetic_'+randomUUID().replaceAll('-','');
  const fixtures=[
    ['web','ui.tsx','function Item(value: string){return <div dangerouslySetInnerHTML={{__html:value}} />;}'],
    ['service','report.php','<?php error_log(json_encode($_POST));'],
    ['app','client.ts','function check(req: any){\r\n/* 中文🐈 */ console.log(req.headers); [1].forEach(async n => { await save(n) });}']
  ];
  for(const [folder,file,body] of fixtures){
    const root=join(home,folder);
    mkdirSync(root);
    writeFileSync(join(root,file),body+'\n// '+mark+'\n');
    writeFileSync(join(root,'.env'),mark);
  }
  const config=join(home,'inputs.json');
  writeFileSync(config,JSON.stringify({projects:fixtures.map(([root])=>({name:root,root}))}));
  const out=join(home,'output');
  function cli(...args) {
    const r=spawnSync(process.execPath,['bin/guard.mjs',...args],{cwd:ROOT,windowsHide:true,encoding:'utf8',timeout:240000});
    assert.equal((r.stdout+r.stderr).includes(mark),false);
    return r;
  }
  const result=cli('scan','--config',config,'--out',out,'--fail-on','warning');
  assert.equal(result.status,1,result.stderr);
  const dest=join(out,readdirSync(out)[0]);
  const contents=readdirSync(dest).map(k=>readFileSync(join(dest,k),'utf8')).join('\n');
  assert.ok(!contents.includes(mark)&&!contents.includes('req.headers')&&!contents.includes('$_POST'));
  const data=JSON.parse(readFileSync(join(dest,'report.json'),'utf8'));
  assert.equal(data.projects.length,3);
  for (const p of data.projects) {
    assert.equal(p.files,1);assert.equal(p.checked,1);assert.equal(p.errors.length,0);
    assert.ok(p.findings.length);
  }
  assert.ok(data.projects[1].findings.some(r=>r.ruleId==='team.PHP-REQUEST-LOG'));
  const row=data.projects[2].findings.find(r=>r.ruleId==='team.HEADERS-LOG');
  assert.equal(row.line,2);
  assert.equal(row.column,'/* 中文🐈 */ '.length+1);
  assert.ok(data.projects[2].findings.some(r=>r.ruleId.startsWith('BUG-')));
  assert.equal(data.ruleset.mode,'all');
  const status=JSON.parse(cli('status','--security-only').stdout);
  assert.equal(status.mode,'security-only');
  assert.equal(status.localQualityRules,0);
  assert.equal(status.count,status.sourceRules+status.localPolicyRules);
  assert.ok(status.count<data.ruleset.count);
  const filtered=join(home,'filtered');
  const selected=cli('scan','--root',join(home,'app'),'--out',filtered,'--security-only','--fail-on','warning');
  assert.equal(selected.status,1,selected.stderr);
  const selectedDir=join(filtered,readdirSync(filtered)[0]);
  const contentsOf=name=>readFileSync(join(selectedDir,name),'utf8');
  const security=JSON.parse(contentsOf('report.json'));
  assert.equal(security.ruleset.mode,status.mode);
  assert.equal(security.ruleset.count,status.count);
  assert.deepEqual(security.projects[0].findings,
    data.projects[2].findings.filter(f=>!f.ruleId.startsWith('BUG-')));
  assert.match(contentsOf('report.md'),/仅安全规则/);
  const sarif=JSON.parse(contentsOf('report.sarif'));
  assert.equal(sarif.runs[0].properties.ruleset.mode,status.mode);
  assert.equal(sarif.runs[0].properties.ruleset.count,status.count);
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
