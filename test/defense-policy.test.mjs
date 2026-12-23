import test from 'node:test';
import assert from 'node:assert/strict';
import {inspectDefense} from '../src/defense.mjs';
import {exitCode,reportPage} from '../src/defense-report.mjs';

const file=(path,data)=>({path,read:()=>Buffer.from(typeof data==='string'?data:JSON.stringify(data))});
const run=(files,baseline)=>inspectDefense({files,scope:'training',baseline:baseline&&Buffer.from(JSON.stringify(baseline))});
const codes=(r,state)=>r.findings.filter(f=>f.state===state).map(f=>f.rule).sort();
const item=(r,id)=>r.policy.rules.find(row=>row.rule===id);
const compose=s=>file('compose.yaml',{services:{example:s}});
const php=(name,body,dir='config')=>file(dir+'/'+name+'.php','<?php\nreturn ['+body+'];');
const main=file('config/middleware.php',String.raw`<?php
use app\middleware\Dispatch;
use app\middleware\LeakyBucket as Rate;
use app\middleware\Throttle;
return [
    '' => [
      \app\middleware\IpBan::class, Rate::class, Throttle::class,
      Dispatch::class,
    ]
];`);
const lite=php('middleware',String.raw`'' => [\app\middleware\DispatchLite::class]`,'configLite');
const app=php('app',"'debug'=>false");
const ip=php('ipBan', "'enabled'=>true,'other'=>['enabled'=>false]");
const rate=php('leakyBucket',"'rate_leaky_bucket'=>['enabled'=>true,'capacity'=>8,'rate'=>1.5]");
const login=php('loginSecurity',"'enable'=>true");

test('read declarations on the first and every unchanged run; do not expose raw settings',async()=>{
  const files=[file('demo/compose.yml','services:\n  PRIVATE_MARKER:\n    privileged: true\n    cap_add: [ALL]\n    security_opt: [seccomp=unconfined]\n    image: PRIVATE_MARKER:latest\n    user: 0\n    network_mode: host\n    logging: {driver: none}\n')];
  const first=await run(files);
  for(const {review:r} of [first,await run(files,first.candidate)]){
    assert.deepEqual(codes(r,'issue'),['DC-01','DC-02','DC-03']);
    assert.deepEqual(codes(r,'manual'),['DC-04','DC-05','DC-06','DC-07']);
    assert.equal(r.counts.review,0);
    assert.equal(exitCode(r),1);
    assert.equal(r.findings.find(f=>f.rule==='DC-01').location,'demo/compose.yml L3');
    assert.doesNotMatch(reportPage(r)+JSON.stringify(r),/PRIVATE_MARKER/);
  }
});
test('no penalty for missing flags, specific image versions, reduced permissions or comments',async()=>{
  const {review:r}=await run([compose({privileged:false,cap_add:['CHOWN'],user:'100:0',security_opt:['no-new-privileges:true'],
    logging:{driver:'local'},pid:'private',image:'registry:8000/demo:1.2.3'}),file('compose.dev.yml','services:\n  demo: {} # privileged: true')]);
  assert.equal(r.policy.services,2);
  assert.equal(r.policy.rules.length,7);
  assert.ok(r.policy.rules.every(x=>x.met===1));
  assert.equal(exitCode(r),0);
  assert.match(reportPage(r),/发布前配置核对/);
});
test('separate merges, variables and unknown settings from explicit exceptions',async()=>{
  const {review:r}=await run([compose({privileged:'$FLAG',cap_add:['$FLAG'],logging:{driver:'$LOG'},user:null,image:'$REF',
    extends:{file:'PRIVATE_MARKER'},security_opt:['$OPT'],pid:'$PID'})]);
  for(const rule of r.policy.rules)assert.equal(rule.gap,1);
  assert.equal(r.policy.rules.length,8);
  assert.equal(r.counts.issue+r.counts.manual,0);
  assert.doesNotMatch(reportPage(r),/PRIVATE_MARKER|\$FLAG/);
  const anchored=await run([file('compose.yml','x-svc: &base\n  privileged: true\nservices:\n  test:\n    <<: *base')]);
  assert.equal(item(anchored.review,'DC-08').gap,1);
  assert.equal(anchored.review.counts.issue,0);
});
test('Webman has separate main and lite lists and independent global switches',async()=>{
  const {review:r}=await run([main,app,ip,rate,login,lite,php('app',"'debug'=>false",'configLite'),
    php('leakyBucket',"'rate_leaky_bucket'=>['enabled'=>false]",'configLite')]);
  assert.equal(r.policy.profiles,2);
  assert.equal(item(r,'WM-02').met,2);
  assert.equal(item(r,'WM-03').met,1);
  assert.equal(item(r,'WM-05').met,1);
  assert.equal(r.policy.rules.length,7);
  assert.ok(r.policy.rules.every(x=>x.met>0));
  assert.equal(exitCode(r),0);
});
test('only evaluate direct, uncommented Webman declarations; environment overrides stay unknown',async()=>{
  const {review:r}=await run([main,php('app',"'debug'=>true"),php('ipBan',"'enabled'=>false,'nested'=>['enabled'=>true]"),
    php('loginSecurity',"'enable'=>false"),php('leakyBucket',"'rate_leaky_bucket'=>['enabled'=>false,'capacity'=>-1,'rate'=>env('PRIVATE_MARKER',20)]")]);
  assert.deepEqual(codes(r,'issue'),['WM-01','WM-04','WM-05']);
  assert.deepEqual(codes(r,'manual'),['WM-06','WM-07']);
  assert.doesNotMatch(JSON.stringify(r)+reportPage(r),/PRIVATE_MARKER/);
  const result=await run([main,php('app',"// 'debug'=>true,\n 'debug'=>env('DEBUG',false)"),
    php('ipBan',"/* 'enabled'=>true, */ 'enabled'=>env('IP',false)"),
    php('leakyBucket',"'rate_leaky_bucket'=>['enabled'=>getenv('SG'),'capacity'=>1,'rate'=>env('RATE',20)]")]);
  assert.equal(item(result.review,'WM-01').gap,1);
  assert.equal(item(result.review,'WM-04').manual,1);
  assert.equal(item(result.review,'WM-05').gap,1);
  assert.equal(item(result.review,'WM-06').gap,1);
  assert.deepEqual(codes(result.review,'issue'),[]);
  assert.equal(exitCode(result.review),1);
});
test('unsupported expressions, repeated assignments, or dynamic middleware require evidence',async()=>{
  for(const body of ["'debug'=>true,'debug'=>false","'debug'=>true && other()", "'debug'=>false, ...$settings", "'debug'=>true /*",
    "'debug'=> 'PRIVATE_MARKER'","'other'=>\"'debug'=>true\""]){
    const {review:r}=await run([main,ip,rate,php('app',body)]);
    assert.equal(item(r,'WM-01').gap,1);
    assert.equal(r.counts.issue,0);
    assert.doesNotMatch(JSON.stringify(r),/PRIVATE_MARKER/);
  }
  const {review:r}=await run([php('middleware',"''=>loadOther()"),app,ip,rate]);
  assert.equal(item(r,'WM-02').gap,1);
  assert.equal(item(r,'WM-03'),undefined);
  assert.equal(item(r,'WM-05'),undefined);
});
test('a global declaration does not prove runtime ordering or class identity',async()=>{
  const {review:r}=await run([php('middleware',String.raw`''=>[\app\middleware\Dispatch::class,\other\IpBan::class]`),ip,app]);
  assert.equal(item(r,'WM-03').manual,1);
  assert.equal(item(r,'WM-04'),undefined);
  assert.equal(exitCode(r),1);
});
test('unrelated PHP configuration and environment files are not read, old snapshots report expanded scope',async()=>{
  const skip=path=>({path,read(){throw Error('unexpected read');}});
  const {review:r}=await run([skip('config/app.php'),skip('config/loginSecurity.php'),skip('.env'),file('Dockerfile','')]);
  assert.equal(r.checked,1);
  assert.equal(r.complete,true);
  assert.equal(r.policy.profiles,0);
  const {candidate}=await run([main,ip,rate]);
  const old={...candidate};delete old.policy;
  const next=await run([main,ip,rate,app,login],old);
  assert.equal(next.review.compared,true);
  assert.equal(next.review.counts.review,0);
  assert.equal(codes(next.review,'gap').filter(c=>c==='BASE-04').length,2);
  const newer=await run([main,ip,rate,app,login],candidate);
  assert.equal(newer.review.counts.review,2);
});

test('base-image policy reads external stages, skips aliases and keeps expressions unresolved',async()=>{
  const {review:r}=await inspectDefense({scope:'image-demo',active:true,files:[
    file('Dockerfile','FROM --platform=$ARCH repo:8443/name:2 AS build\nFROM build AS alias\nFROM scratch\nFROM PRIVATE_MARKER:latest\nFROM $BASE'),
    file('docker/Dockerfile.test','FROM repo:8443/name\nFROM image@sha256:'+'d'.repeat(64))]});
  assert.equal(r.policy.dockerfiles,2);
  const row=item(r,'DF-01');
  assert.deepEqual([row.met,row.gap,row.manual,row.issue],[3,1,2,0]);
  assert.doesNotMatch(reportPage(r)+JSON.stringify(r),/PRIVATE_MARKER/);
  const {review:literal}=await run([file('Dockerfile','FROM base:1\nRUN <<EOF\nFROM not-a-real-stage\nEOF')]);
  assert.equal(item(literal,'DF-01').manual,0);
  assert.equal(item(literal,'DF-01').gap,1);
});
test('service declarations are reviewed independently without assuming runtime defaults',async()=>{
  const {review:r}=await inspectDefense({scope:'collector',active:true,files:[
    file('a.service','[Unit]\nUser=root\n[Service]\nUser=PRIVATE_MARKER\nNoNewPrivileges=yes'),
    file('b.service','[Service]\nDynamicUser=yes\nNoNewPrivileges=true'),
    file('c.service','[Service]\nUser=root\nNoNewPrivileges=false'),
    file('d.service','[Service]\nType=simple'),
    file('e.service','[Service]\nUser=%i\nNoNewPrivileges=no\nNoNewPrivileges=yes')]});
  assert.equal(r.policy.units,5);
  assert.equal(r.complete,true);
  for(const code of ['SD-01','SD-02']){
    const row=item(r,code);
    assert.deepEqual([row.met,row.gap,row.manual,row.issue],[2,2,1,0]);
  }
  assert.doesNotMatch(reportPage(r)+JSON.stringify(r),/PRIVATE_MARKER/);
  const {review:missing}=await inspectDefense({scope:'other',active:true,files:[file('package.json','{}')]});
  assert.equal(exitCode(missing),2);
  assert.ok(codes(missing,'error').includes('FILE-07'));
});
