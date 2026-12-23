import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectDefense,kind,COUNT,LIMIT} from '../src/defense.mjs';
import {reportPage,exitCode} from '../src/defense-report.mjs';

const b=s=>Buffer.from(typeof s==='string'?s:JSON.stringify(s));
const item=(path,s)=>({path,read:()=>b(s)});
const check=(files,baseline)=>inspectDefense({scope:'infra',files,baseline:baseline&&b(baseline)});
const compose=item('prod/docker-compose.yml','services:\n  otel:\n    volumes:\n      - ./agent-collector-config.yaml:/opt/active.yaml:ro\n');
const template=(pipe='logs',exp='otlp')=>item('prod/agent-collector-config.yaml',
  {receivers:{filelog:null},exporters:{otlp:{endpoint:'PRIVATE_MARKER'}},
    service:{pipelines:{[pipe]:{receivers:['filelog'],exporters:[exp]}}}});
const events=(code,n,total)=>b(Array.from({length:total},(_,i)=>JSON.stringify({status:i<n?code:200,uri:'PRIVATE_MARKER'})).join('\n'));
const has=(r,id)=>r.findings.some(f=>f.rule===id);

test('only approved file types, no hidden data or environment files',async()=>{
  for(const name of ['.env','a/.git/config','.github/secrets/a.yml','secrets/compose.yaml','Dockerfile.env','collector.env',
      'node_modules/a/yarn.lock','../compose.yaml','/compose.yaml','app.js','reports/compose.yml'])assert.equal(kind(name),undefined,name);
  for(const name of ['Caddyfile','nginx.conf','a/docker-compose.yml','.github/workflows/ci.yml',
      'config/middleware.php','configLite/route.php','go.sum','Dockerfile-base','package-lock.json','collector.sh','install.sh','service-health-probe.service','watch.timer','package.json'])assert.ok(kind(name),name);
  let read=false;
  const {review,candidate}=await check([{path:'.env',read(){read=true;}},item('Caddyfile','PRIVATE_MARKER')]);
  assert.equal(read,false);
  assert.equal(review.checked,1);
  assert.equal(candidate.files[0].sha256.length,64);
  assert.ok(has(review,'BASE-00'));
  assert.doesNotMatch(JSON.stringify({review,candidate})+reportPage(review),/PRIVATE_MARKER/);
});
test('initial inventory never implies trust; changes, additions and missing files stay separate',async()=>{
  const files=[item('Dockerfile','A'),item('composer.lock','B')];
  const {candidate}=await check(files);
  const same=await check(files.toReversed(),candidate);
  assert.deepEqual(same.candidate,candidate);
  assert.equal(same.review.compared,true);
  assert.equal(exitCode(same.review),0);
  const next=await check([item('Dockerfile','A\n'),item('nginx.conf','B')],candidate);
  for(const code of ['BASE-01','BASE-02','BASE-03'])assert.ok(has(next.review,code));
  assert.equal(next.review.counts.review,3);
  assert.equal(exitCode(next.review),1);
  assert.equal((await check([],candidate)).review.counts.review,2);
});
test('reject unrelated, corrupt or ambiguous references',async()=>{
  const {candidate}=await check([item('Dockerfile','A')]);
  for(const bad of [{...candidate,scope:'other'}, {...candidate,format:'v2'}, {...candidate,files:[]},
    {...candidate,files:candidate.files.concat(candidate.files)},{...candidate,files:[{path:'../Dockerfile',sha256:'a'.repeat(64)}]},'broken'])
    await assert.rejects(check([compose],bad),/BASELINE/);
});
test('no deletion claims or candidate from incomplete reads',async()=>{
  const {candidate}=await check([item('Dockerfile','A')]);
  for(const files of [[{path:'Dockerfile',read:()=>{throw Error('PRIVATE_MARKER');}}],
    [{path:'Caddyfile',read:()=>Buffer.alloc(LIMIT+1)}],[item('compose.yml','services: [PRIVATE_MARKER')]]){
    const r=await check(files,candidate);
    assert.equal(exitCode(r.review),2);
    assert.equal(r.candidate,null);
    assert.equal(r.review.compared,false);
    assert.ok(!has(r.review,'BASE-03'));
    assert.doesNotMatch(JSON.stringify(r),/PRIVATE_MARKER/);
  }
  await assert.rejects(check(Array(COUNT+1).fill(compose)),/LIMIT/);
  assert.equal(exitCode((await check([])).review),2);
});
test('mounts identify selected templates only, including long syntax and named pipelines',async()=>{
  const named=item('prod/compose.yaml',{services:{otel:{volumes:[{type:'bind',source:'./agent-collector-config.yaml',target:'/etc/config'}]}}});
  const {review}=await check([compose,named,template('logs/main'),item('prod/otel-collector-config.yaml','invalid: [')]);
  assert.equal(review.configs.length,1);
  assert.deepEqual(review.configs[0].pipelines,['logs']);
  assert.equal(review.counts.issue,0);
  assert.equal(review.complete,true);
  assert.doesNotMatch(JSON.stringify(review),/PRIVATE_MARKER/);
  const missing=await check([compose]);
  assert.ok(has(missing.review,'OBS-06'));
  assert.match(missing.review.findings.find(f=>f.rule==='OBS-06').location,/ L4$/);
  const external=await check([item('compose.yml','services:\n  agent:\n    volumes: ["../otel-collector-config.yaml:/a"]')]);
  assert.ok(has(external.review,'OBS-01'));
});
test('distinguish unresolved component references, variable expansion and metrics-only templates',async()=>{
  const bad=await check([compose,template('logs','PRIVATE_MARKER_UNDECLARED')]);
  assert.ok(has(bad.review,'OBS-04'));
  assert.equal(exitCode(bad.review),1);
  assert.doesNotMatch(JSON.stringify(bad),/PRIVATE_MARKER/);
  const variable=await check([compose,template('logs','$ENV')]);
  assert.equal(variable.review.counts.issue,0);
  assert.ok(has(variable.review,'OBS-03'));
  const metrics=await check([compose,template('metrics')]);
  assert.ok(has(metrics.review,'OBS-05'));
  assert.equal(exitCode(metrics.review),0);
});
test('aggregate valid status records only, respect sample size and inclusive thresholds',async()=>{
  for(const [code,n,rule] of [[401,20,'LOG-03'],[403,20,'LOG-03'],[429,5,'LOG-04'],[503,5,'LOG-05']]){
    const hit=(await inspectDefense({log:events(code,n,100)})).review;
    assert.ok(has(hit,rule));
    assert.equal(exitCode(hit),1);
    assert.equal((await inspectDefense({log:events(code,n-1,100)})).review.counts.signal,0);
    assert.equal((await inspectDefense({log:events(code,n,99)})).review.counts.signal,0);
    assert.doesNotMatch(reportPage(hit)+JSON.stringify(hit),/PRIVATE_MARKER/);
  }
  for(const log of [b(''),b('PRIVATE_MARKER'),b('{"status":"500"}'),Buffer.from([255,254])]){
    assert.equal(exitCode((await inspectDefense({log})).review),2);
  }
  const {review}=await inspectDefense({log:b('{"status":204}\nnot json\n{"status":600}')});
  assert.equal(review.stats.invalid,2);
  assert.equal(review.stats.valid,1);
  assert.equal(exitCode(review),2);
});
test('export is self-contained and escapes relative paths',async()=>{
  const {review}=await check([item('a&b/compose.yml','services: [')]);
  const page=reportPage(review);
  assert.match(page,/a&amp;b/);
  assert.doesNotMatch(page,/<script|https?:|src=/i);
  assert.match(page,/default-src 'none'/);
});
