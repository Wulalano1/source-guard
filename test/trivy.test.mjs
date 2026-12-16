import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readFileSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {hash,ROOT} from '../src/engine.mjs';
import {promote,rollbackTrivy,parseManifest,publicRedirect} from '../src/trivy-update.mjs';
import {trivyPointer,attachTrivy,metadata,verifyTrivy} from '../src/trivy.mjs';
import {exitStatus} from '../src/source.mjs';
import {watchStatus,watchUpdates,stopWatch} from '../src/update-watch.mjs';

const sample={db:'1'.repeat(64),checks:'2'.repeat(64),created:'2026-01-01'};
const current={...sample,updated:'2026-01-02'};
const temp=t=>{
  const dir=mkdtempSync(path.join(tmpdir(),'sg-refresh-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
};

test('relative public mirror redirects stay on the approved download endpoint',()=>{
  const url='https://mirror.gcr.io/v2/aquasec/trivy-db/blobs/sha256:'+sample.db;
  assert.equal(publicRedirect(url,'/artifacts-downloads/example').hostname,'mirror.gcr.io');
  for(const dest of [null,'http://storage.googleapis.com/a','//remote.invalid/','/unknown',
    'https://example@storage.googleapis.com/a','https://storage.googleapis.com:8443/a'])
    assert.throws(()=>publicRedirect(url,dest));
});

test('public manifests require a matching digest, schema, layer type and size',()=>{
  const manifest={schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',
    annotations:{'org.opencontainers.image.created':'2025-12-10T00:00:00Z'},
    layers:[{size:360,digest:'sha256:'+sample.db,mediaType:'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip'}]};
  const parse=(m,k='db')=>{const b=Buffer.from(JSON.stringify(m));return parseManifest(b,k,'sha256:'+hash(b));};
  assert.equal(parse(manifest).digest,sample.db);
  assert.throws(()=>parseManifest(Buffer.from(JSON.stringify(manifest)),'db','wrong'));
  assert.throws(()=>parse(manifest,'checks'));
  assert.throws(()=>parse({...manifest,schemaVersion:1}));
  assert.throws(()=>parse({...manifest,layers:manifest.layers.concat(manifest.layers)}));
  assert.throws(()=>parse({...manifest,layers:[{...manifest.layers[0],size:2**32}]}));
});

test('failed validation and older updates never replace working data, rollback verifies again',async t=>{
  const home=temp(t),file=path.join(home,'current.json');
  assert.throws(()=>trivyPointer(home),/TRIVY_DB_MISSING/);
  promote(home,sample,()=>current.updated);
  const previous=readFileSync(file,'utf8');
  const next={...sample,db:'3'.repeat(64)};
  assert.throws(()=>promote(home,next,()=>{throw Error('invalid');}));
  assert.throws(()=>promote(home,next,()=>'2026-01-01'),/REGRESSION/);
  assert.equal(readFileSync(file,'utf8'),previous);
  promote(home,next,()=>'2026-01-03');
  promote(home,next,()=>'2026-01-03');
  assert.equal(trivyPointer(home).previous.db,sample.db);
  await assert.rejects(rollbackTrivy(home,()=>{throw Error('invalid');}));
  assert.equal(trivyPointer(home).current.db,next.db);
  await rollbackTrivy(home,p=>assert.equal(p.db,sample.db));
  assert.equal(trivyPointer(home).current.db,sample.db);
  writeFileSync(file,'{"current":{"db":"../test"}}');
  assert.throws(()=>trivyPointer(home),/TRIVY_DB_INVALID/);
  assert.equal(metadata(current,Date.parse('2026-01-04')).database.stale,true);
  assert.throws(()=>verifyTrivy(current,()=>({error:'TRIVY_ENGINE'})),/TRIVY_VERIFY/);
});

test('a repository with only dependencies can complete, failures take precedence over gates',()=>{
  const input=[{root:'.'}],snapshot={kev:{items:[{id:'CVE-2026-0001'}]}};
  const raw={updated:current.updated,files:1,targets:1,findings:[{kind:'vulnerability',path:'composer.lock',
    id:'CVE-2026-0001',severity:'HIGH',pkg:'sample/lib',Description:'PRIVATE_MARKER',fixed:'1.2.0'}]};
  const report=(bridge,pointer=()=>({current}))=>attachTrivy({projects:[
    {name:'sample',files:0,checked:0,skipped:0,errors:[],findings:[]}
  ]},input,snapshot,{pointer,bridge});
  const result=report(()=>raw);
  assert.equal(result.projects[0].trivy.findings[0].kev,true);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE_MARKER/);
  assert.equal(exitStatus(result),0);
  assert.equal(exitStatus(result,'error'),1);
  raw.findings[0].severity='MEDIUM';
  assert.equal(exitStatus(report(()=>raw),'error'),0);
  assert.equal(exitStatus(report(()=>raw),'warning'),1);
  for(const invalid of [null,{}, {...raw,error:'TRIVY_ENGINE'},{...raw,updated:'2025-09-01'},
    {...raw,findings:[{...raw.findings[0],path:'../outside'}]}]){
    assert.equal(exitStatus(report(()=>invalid),'warning'),2);
  }
  let invoked=false;
  const none=report(()=>{invoked=true;},()=>{throw Error('TRIVY_DB_MISSING');});
  assert.equal(invoked,false);
  assert.equal(exitStatus(none),2);
});

test('watch starts now, retries six hours later, rejects duplicate watchers and stops on request',async t=>{
  const home=temp(t),starts=[];
  let clock=0;
  const options={home,trivyOnly:true,now:()=>clock,sleep:async ms=>{clock+=ms;}};
  await watchUpdates(async only=>{
    assert.equal(only,true);
    assert.equal(watchStatus(home).running,true);
    await assert.rejects(watchUpdates(()=>true,options),/WATCH_RUNNING/);
    starts.push(clock);
    clock+=15000;
    if(starts.length===2)stopWatch(home);
    return false;
  },options);
  assert.deepEqual(starts,[0,6*3600000]);
  assert.equal(watchStatus(home).running,false);
});

test('online commands cannot accept project inputs and repository scans cannot update',()=>{
  for(const args of [['update','--trivy-only','--root','.'],['watch','--trivy-only','--config','data.json'],
    ['scan','--root','.','--trivy-only'],['scan','--scope','image'],['scan','--scope','server']]){
    const r=spawnSync(process.execPath,['bin/guard.mjs',...args],{cwd:ROOT,windowsHide:true,encoding:'utf8',timeout:10000});
    assert.equal(r.status,2);
  }
});
