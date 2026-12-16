import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,mkdirSync,readFileSync,readdirSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {scanSource,exitStatus} from '../src/source.mjs';
import {renderMarkdown,renderSarif} from '../src/report.mjs';
import {ROOT} from '../src/engine.mjs';
import {supports} from '../src/catalog.mjs';
import {standards} from '../src/standards.mjs';
import {sdkRules} from '../src/sdk.mjs';

const snap={id:'a'.repeat(64),checked:'2026-12-16',rules:[
  {id:'sample.multi',languages:['js','ts','php'],metadata:{category:'security',cwe:['CWE-200']},severity:'WARNING'},
  {id:'sample.more',languages:['php'],metadata:{category:'security',cwe:['CWE-703']},severity:'INFO'},
  {id:'sample.other',languages:['swift'],metadata:{category:'security'},severity:'INFO'}
]};
function temp(t){
  const root=mkdtempSync(join(realpathSync.native(tmpdir()),'sg-metrics-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  return root;
}
const mock=files=>({scanned:files.map((_,i)=>i),errors:0,issues:[],invalid:[]});
const run=(root,engine=mock)=>scanSource([{root,name:'fixture'}],snap,engine,{securityOnly:true});
const sum=(rows,key)=>rows.reduce((n,row)=>n+row[key],0);

test('language and extension counts, filtered roots and revision match all three formats',t=>{
  const root=temp(t);
  for(const folder of ['vendor','build','tests','.git']){
    mkdirSync(join(root,folder));
    writeFileSync(join(root,folder,'not-counted.php'),'PRIVATE_MARKER');
  }
  writeFileSync(join(root,'.git','HEAD'),'ref: refs/heads/fix/fixture\n');
  writeFileSync(join(root,'.git','packed-refs'),'c'.repeat(40)+' refs/heads/fix/fixture\n');
  for(const file of ['notes.vue','file.PRIVATE_MARKER','secret.php','.env','unit.test.ts','index.PHP','a.ts','b.tsx','web.js'])
    writeFileSync(join(root,file),'');
  const result=run(root,files=>({...mock(files),issues:[[files.findIndex(f=>f.ext==='php'),'sample.multi',1,1]]}));
  const p=result.projects[0],m=p.coverage;
  assert.deepEqual([p.files,p.checked,p.skipped,p.errors.length],[4,4,0,0]);
  assert.equal(p.revision.branch,'fix/fixture');
  const applicable=standards.filter(r=>['php','javascript','typescript'].some(lang=>supports(r,lang)));
  assert.equal(m.applicable,2+applicable.length+sdkRules.length); // sample.multi and sample.more count once each
  assert.ok(sum(m.languages,'applicable')>m.applicable);
  assert.equal(sum(m.categories,'enabled'),result.ruleset.count);
  assert.equal(sum(m.categories,'applicable'),m.applicable);
  assert.equal(sum(m.categories,'findings'),1);
  assert.equal(m.languages.find(row=>row.language==='php').findings,1);
  assert.equal(m.languages.find(row=>row.language==='typescript').files,2);
  assert.equal(Object.keys(m.types).length,4);
  for(const reason of ['dependency','build','test','hidden'])assert.equal(m.excluded[reason].directories,1);
  assert.equal(m.excluded.sensitive.files,1);
  assert.equal(m.excluded.unsupported.files,2);
  assert.equal(m.excluded.generated.files,1);
  assert.deepEqual(m.unsupported,{'.vue':1,'其他':1});
  const md=renderMarkdown(result),sarif=renderSarif(result);
  assert.match(md,/fix\/fixture · c{12}/);
  assert.match(md,/\.tsx 1\/1/);
  assert.match(md,/按候选文件的语言去重/);
  assert.deepEqual(sarif.runs[0].properties.coverage,m);
  assert.deepEqual(sarif.runs[0].properties.revision,p.revision);
  assert.doesNotMatch(JSON.stringify([md,sarif,result]),/PRIVATE_MARKER|not-counted|secret\.php/);
});

test('file failures, rule skips, diagnostics and missing results are distinct and fail closed',t=>{
  const root=temp(t);
  writeFileSync(join(root,'a.php'),Buffer.from([0xff]));
  writeFileSync(join(root,'b.php'),Buffer.from([0]));
  writeFileSync(join(root,'c.php'),Buffer.alloc(2*1024*1024+1));
  writeFileSync(join(root,'d.php'),'');
  writeFileSync(join(root,'e.php'),'');
  writeFileSync(join(root,'f.ts'),'const = ;');
  const result=run(root,files=>{
    const php=files.findIndex(f=>f.ext==='php'),ts=files.findIndex(f=>f.ext==='ts');
    return {scanned:[php,ts],issues:[],invalid:[php],errors:8,engineErrors:5,skippedRules:3};
  });
  const p=result.projects[0],m=p.coverage;
  assert.equal(exitStatus(result),2);
  assert.equal(p.files,6);
  assert.equal(p.checked,0);
  assert.equal(p.skipped,6);
  assert.deepEqual(m.engine,{batches:1,errors:5,skippedRules:3,affectedFiles:1});
  for(const key of ['QUALITY_PARSE_ERROR','FILE_ENCODING','FILE_BINARY','FILE_TOO_LARGE','POLICY_ENGINE_PARTIAL','POLICY_NOT_CHECKED'])
    assert.equal(m.errors[key],1,key);
  assert.equal(sum(m.languages,'checked'),p.checked);
  assert.match(renderMarkdown(result),/跳过规则 3 次/);
  assert.equal(renderSarif(result).runs[0].invocations[0].executionSuccessful,false);
});

test('a zero-hit project still shows coverage and ignores injected metadata',t=>{
  const root=temp(t);
  writeFileSync(join(root,'a.php'),'');
  const result=run(root);
  const p=result.projects[0],m=p.coverage;
  const key='PRIVATE_MARKER';
  m.languages.push({language:key});m.categories.push({category:key});
  m.unsupported[key]=1;m.errors[key]=1;m.types[key]={};m.excluded[key]={};
  p.revision.branch='https://'+key;
  const md=renderMarkdown(result);
  assert.match(md,/本次已检查的文件中没有规则命中/);
  assert.match(md,/分类覆盖/);
  assert.doesNotMatch(md+JSON.stringify(renderSarif(result)),/PRIVATE_MARKER/);
});

test('CLI summarizes existing embedded diagnostics without exposing their contents',t=>{
  const root=temp(t),input=join(root,'report.json'),out=join(root,'output');
  const data={version:'2.1.0',runs:[{tool:{driver:{name:'PRIVATE_MARKER'}},
    invocations:[{executionSuccessful:false}],results:[{level:'warning',message:{text:'PRIVATE_MARKER'}}]}]};
  writeFileSync(input,JSON.stringify(data));
  const cli=spawnSync(process.execPath,['bin/guard.mjs','summarize','--input',input,'--out',out],{cwd:ROOT,windowsHide:true,encoding:'utf8'});
  assert.equal(cli.status,2);
  const dest=join(out,readdirSync(out)[0]);
  const json=readFileSync(join(dest,'summary.json'),'utf8');
  assert.equal(JSON.parse(json).failedInvocations,1);
  assert.equal(JSON.parse(json).levels.warning,1);
  assert.doesNotMatch(json+readFileSync(join(dest,'summary.md'),'utf8')+cli.stderr+cli.stdout,/PRIVATE_MARKER/);
});

test('an unreadable snapshot gives a failure record, never an empty success report',t=>{
  const root=temp(t),out=join(root,'output');
  // Inject a malformed pointer only in this child. Never replace the installed snapshot.
  const script=`
    import fs from 'node:fs';
    import path from 'node:path';
    import {syncBuiltinESMExports} from 'node:module';
    const original=fs.readFileSync;
    const pointer=path.resolve('.local/current.json');
    fs.readFileSync=(file,...args)=>file===pointer?'PRIVATE_MARKER':original(file,...args);
    syncBuiltinESMExports();
    await import('./bin/guard.mjs');
  `;
  const cli=spawnSync(process.execPath,['--input-type=module','-e',script,'guard','scan','--root',root,'--out',out],
    {cwd:ROOT,windowsHide:true,encoding:'utf8'});
  assert.equal(cli.status,2,cli.stderr);
  const dest=join(out,readdirSync(out)[0]);
  assert.deepEqual(readdirSync(dest).sort(),['failure.json','failure.md']);
  const json=readFileSync(join(dest,'failure.json'),'utf8');
  assert.equal(JSON.parse(json).complete,false);
  assert.match(json,/快照/);
  assert.doesNotMatch(json+cli.stdout+cli.stderr,/PRIVATE_MARKER/);
});
