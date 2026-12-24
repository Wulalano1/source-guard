import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {ROOT} from '../src/engine.mjs';
import {defenseCLI} from '../src/defense-cli.mjs';

test('chain analysis requires explicit opt-in and multiple projects, independent of project type',async t=>{
  const home=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'sg-scope-'));
  t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
  for(const name of ['mobile-app-rn','backend']){
    fs.mkdirSync(path.join(home,name));
    fs.writeFileSync(path.join(home,name,'docker-compose.e2e.yml'),
      'services:\n  stub:\n    ports: ["18080:8080"]\n');
  }
  const out=path.join(home,'reports');
  const scan=projects=>({
    complete:true,
    projects:projects.map(({name})=>({name,complete:true,checked:1,files:1})),
    rows:projects.map(({name})=>({project:name,source:'Trivy',rank:'critical',rule:'CVE-TEST',
      label:'危急',kind:'依赖漏洞',title:'sample',location:'yarn.lock',fix:'upgrade',verify:'retest'}))
  });
  async function run(projects,...options){
    fs.writeFileSync(path.join(home,'active.local.json'),JSON.stringify({projects}));
    const before=new Set(fs.existsSync(out)?fs.readdirSync(out):[]);
    assert.equal(await defenseCLI(['--active',...options],home,scan),1);
    const dir=path.join(out,fs.readdirSync(out).find(n=>!before.has(n)));
    const html=fs.readFileSync(path.join(dir,'defense.html'),'utf8');
    const json=fs.readFileSync(path.join(dir,'defense.json'),'utf8');
    return {report:JSON.parse(json),html,json};
  }
  function localOnly({report,html,json}){
    assert.ok(!Object.hasOwn(report,'chain'));
    assert.doesNotMatch(html+json,/全链路|跨层|CHAIN-|Caddy|Dispatch|网关|PHP/i);
    assert.match(html,/18080/);
    assert.equal(report.projects[0].counts.manual,1);
    assert.equal(report.projects[0].findings[0].rule,'GW-05');
  }
  const pda={root:'mobile-app-rn',name:'handheld',type:'pda'};
  const projects=[pda,{root:'backend'}];
  const ordinary=await run(projects);
  localOnly(ordinary);
  assert.equal(ordinary.report.scan.rows.length,2);

  const mixed=await run(projects,'--full-chain');
  assert.match(mixed.html,/全链路防入侵视图/);
  assert.match(mixed.html,/跨层防入侵断链风险/);
  assert.deepEqual(mixed.report.chain.links.map(x=>x.id),['CHAIN-02','CHAIN-04']);
  const config=await run(projects,'--config-only','--full-chain');
  assert.deepEqual(config.report.chain.links.map(x=>x.id),['CHAIN-02']);

  const single=await run([pda]);
  localOnly(single);
  assert.match(single.html,/CVE-TEST/);
  assert.equal(single.report.scan.diff.hasBaseline,true);
  assert.equal(single.report.scan.diff.existingCount,1);
  assert.equal(single.report.scan.diff.fixedCount,0);
  for(const type of ['pc','backend','generic','fullstack',undefined]){
    const project={root:'backend',name:type??'app',type};
    const result=await run([project]);
    localOnly(result);
    assert.equal(result.report.scan.diff.hasBaseline,type==='backend');
    assert.equal(result.report.scan.diff.fixedCount,0);
  }
  localOnly(await run([{root:'mobile-app-rn'}],'--config-only'));
  localOnly(await run([{root:'mobile-app-rn',type:'backend'}],'--full-chain'));
});

test('active mode reads active.local.json, invokes live scan, handles failures and writes Chinese report',t=>{
  const base=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'sg-active-'));
  t.after(()=>fs.rmSync(base,{recursive:true,force:true}));
  const home=path.join(base,'工具'),audit=path.join(base,'audit');
  const a=path.join(audit,'docker-compose'),b=path.join(audit,'dispatch-on-webman'),c=path.join(audit,'plain-app');
  for(const dir of [home,a,path.join(b,'configLite'),c])fs.mkdirSync(dir,{recursive:true});
  fs.writeFileSync(path.join(a,'.env'),'PRIVATE_MARKER');
  fs.writeFileSync(path.join(a,'access.log'),'PRIVATE_MARKER');
  const writeCompose=flag=>fs.writeFileSync(path.join(a,'compose.yaml'),'services:\n  PRIVATE_MARKER:\n    privileged: '+flag+'\n');
  writeCompose('true');
  fs.writeFileSync(path.join(b,'configLite','middleware.php'),"<?php return [''=>[\\app\\middleware\\DispatchLite::class]];");
  fs.writeFileSync(path.join(b,'configLite','app.php'),"<?php return ['debug'=>false];");
  fs.writeFileSync(path.join(c,'index.js'),'console.log("ok");\n');

  const stub=path.join(base,'run.mjs');
  fs.writeFileSync(stub,[
    'import {defenseCLI} from '+JSON.stringify(new URL('../src/defense-cli.mjs',import.meta.url).href)+';',
    'import {currentScan} from '+JSON.stringify(new URL('../src/defense-evidence.mjs',import.meta.url).href)+';',
    "import {Socket} from 'node:net';import dns from 'node:dns';",
    "const deny=()=>process.exit(77);globalThis.fetch=deny;Socket.prototype.connect=deny;dns.lookup=deny;",
    'const mode=process.env.SG_MOCK_SCAN||"ok";',
    'const mockScan=(projects)=>{',
    '  if(mode==="fail")throw Error("SETUP_REQUIRED");',
    '  const day=new Date().toLocaleDateString("sv-SE");',
    '  return {scope:"source",date:day,engine:"Semgrep CE 1.0.0 / Source Guard 0.13.0",',
    '    ruleset:{mode:"security-only",version:"a".repeat(16),updated:day,count:5},',
    '    projects:projects.map(p=>({name:p.name,checked:1,files:1,skipped:0,errors:[],findings:[],',
    '      trivy:{state:"complete",engine:"0.69.3",database:{schema:2,digest:"a".repeat(64),updated:day,stale:false},',
    '        files:1,targets:1,checks:"embedded",errors:[],',
    '        findings:mode==="finding"&&p.name==="docker-compose"?[{kind:"secret",id:"TEST",path:"test.json",severity:"HIGH",match:"PRIVATE_MARKER"}]:[]}}))};',
    '};',
    'process.exitCode=await defenseCLI(process.argv.slice(3),process.argv[2],projects=>currentScan(projects,mockScan));'
  ].join('\n'));

  const manifest=path.join(home,'active.local.json');
  const setProjects=list=>fs.writeFileSync(manifest,JSON.stringify({projects:list}));
  const out=path.join(home,'reports');
  const folders=()=>fs.existsSync(out)?fs.readdirSync(out):[];

  function run(code,exported,env={},...args){
    const old=folders();
    const p=spawnSync(process.execPath,[stub,home,...args],{
      cwd:ROOT,encoding:'utf8',windowsHide:true,timeout:30000,env:{...process.env,...env}
    });
    assert.equal(p.status,code,p.stdout+p.stderr);
    assert.doesNotMatch(p.stdout+p.stderr,/PRIVATE_MARKER/);
    const added=folders().filter(n=>!old.includes(n));
    assert.equal(added.length,Number(exported));
    if(!exported)return null;
    const dest=path.join(out,added[0]);
    const files=fs.readdirSync(dest).sort();
    assert.ok(files.includes('defense.html')&&files.includes('defense.json'));
    const html=fs.readFileSync(path.join(dest,'defense.html'),'utf8');
    const json=fs.readFileSync(path.join(dest,'defense.json'),'utf8');
    assert.doesNotMatch(html+json,/PRIVATE_MARKER|BASE-00|LOG-06|<script|https?:/i);
    assert.ok(!html.includes(base)&&!json.includes(JSON.stringify(base).slice(1,-1)));
    assert.match(html,/本次安全检查/);
    if(files.includes('review.html')){
      const rhtml=fs.readFileSync(path.join(dest,'review.html'),'utf8');
      assert.match(rhtml,/安全审查清单/);
      assert.doesNotMatch(rhtml,/PRIVATE_MARKER/);
    }
    return {...JSON.parse(json),_files:files};
  }

  // Empty manifest rejected
  setProjects([]);
  run(2,false,{},'--active');

  // Valid 3 projects (including one without deployment configs)
  setProjects([{root:a},{root:b},{root:c}]);
  const first=run(1,true,{SG_MOCK_SCAN:'ok'},'--active');
  assert.equal(first.format,'sg-active-v3');
  assert.equal(first.complete,true);
  assert.equal(first.scan.complete,true);
  assert.equal(first.projects[0].counts.issue,1);
  assert.equal(first.projects[2].applicable,false);
  assert.ok(first._files.includes('review.html'));

  // Clean config + clean scan -> exit 0
  writeCompose('false');
  const clean=run(0,true,{SG_MOCK_SCAN:'ok'},'--active');
  assert.equal(clean.complete,true);
  assert.equal(clean.scan.rows.length,0);

  // Live scan finding -> exit 1 (and marked as new compared to previous clean run)
  const finding=run(1,true,{SG_MOCK_SCAN:'finding'},'--active');
  assert.equal(finding.complete,true);
  assert.equal(finding.scan.rows.length,1);
  assert.equal(finding.scan.diff.hasBaseline,true);
  assert.equal(finding.scan.diff.newCount,1);
  assert.equal(finding.scan.rows[0].isNew,true);

  // --fail-on never returns 0 even with findings; same finding is now existing (not new)
  const neverGate=run(0,true,{SG_MOCK_SCAN:'finding'},'--active','--fail-on','never');
  assert.equal(neverGate.scan.diff.newCount,0);
  assert.equal(neverGate.scan.diff.existingCount,1);

  // Suppressing the finding via suppressions.local.json yields exit 0 and records suppressed item
  const supPath=path.join(home,'suppressions.local.json');
  fs.writeFileSync(supPath,JSON.stringify({
    suppressions:[{key:finding.scan.rows[0].key,reason:'测试豁免',owner:'qa',expires:'2099-12-31'}]
  }));
  const suppressed=run(0,true,{SG_MOCK_SCAN:'finding'},'--active');
  assert.equal(suppressed.scan.rows.length,0);
  assert.equal(suppressed.scan.suppressed.length,1);
  assert.equal(suppressed.scan.diff.suppressedCount,1);
  fs.rmSync(supPath);

  // Engine failure -> exit 2, report clearly marks incomplete
  const engineFail=run(2,true,{SG_MOCK_SCAN:'fail'},'--active');
  assert.equal(engineFail.complete,false);
  assert.equal(engineFail.scan.complete,false);
  assert.ok(!engineFail._files.includes('review.html'));

  // Missing directory -> exit 2, available ones still scanned
  setProjects([{root:a},{root:path.join(audit,'missing')}]);
  const partial=run(2,true,{SG_MOCK_SCAN:'ok'},'--active','--full-chain');
  assert.equal(partial.complete,false);
  assert.ok(!Object.hasOwn(partial,'chain'));
  assert.equal(partial.projects[0].complete,true);
  assert.ok(partial.projects[1].message);

  // Invalid options / unsafe paths rejected
  setProjects([{root:a}]);
  run(2,false,{},'--active','--out',path.join(audit,'wrong'));
  run(2,false,{},'--active','--root',a);
  run(2,false,{},'--root',a,'--full-chain');
  run(2,false,{},'--active','--full-chain','--full-chain');
  setProjects([{root:'//example.invalid/share'}]);
  run(2,false,{},'--active');
  setProjects([{root:a},{root:a}]);
  run(2,false,{},'--active');
  assert.equal(fs.existsSync(path.join(audit,'wrong')),false);
});
