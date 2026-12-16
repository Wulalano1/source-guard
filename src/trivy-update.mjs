// Online side. Only constant public origins and validated content hashes form URLs.
// Never pass a project, local results, inherited auth or registry configuration.
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, createReadStream, openSync, closeSync, writeSync, unlinkSync, renameSync, readdirSync, lstatSync } from 'node:fs';
import path from 'node:path';
import { hash, atomicWrite, date } from './engine.mjs';
import { locked } from './updates.mjs';
import { TRIVY, VERSION, trivyPointer, trivyStatus, verifyTrivy, runTrivy } from './trivy.mjs';
import pin from './trivy-pin.json' with {type:'json'};

const origin='https://mirror.gcr.io/v2/aquasec/trivy-';
const release='https://github.com/aquasecurity/trivy/releases/download/v'+VERSION+'/trivy_'+VERSION+'_windows-64bit.zip';
const types={db:'application/vnd.aquasec.trivy.db.layer.v1.tar+gzip',
  checks:'application/vnd.cncf.openpolicyagent.layer.v1.tar+gzip'};
const media='application/vnd.oci.image.manifest.v1+json';
const limit={db:400*1024*1024,checks:8*1024*1024};
const fail=()=>{throw Error('TRIVY_DOWNLOAD');};
export function publicRedirect(url,location){
  if(!location)fail();
  const dest=new URL(location,url);
  const allowed=url===release ? dest.hostname==='release-assets.githubusercontent.com' :
    url.startsWith(origin)&&(dest.hostname==='storage.googleapis.com'||
      (dest.hostname==='mirror.gcr.io'&&dest.pathname.startsWith('/artifacts-downloads/')));
  if(!allowed||dest.protocol!=='https:'||dest.username||dest.password||dest.port)fail();
  return dest;
}
async function fetchPublic(url){
  if(process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0')fail();
  const options={credentials:'omit',redirect:'manual',referrerPolicy:'no-referrer',
    headers:{accept:url.includes('/manifests/')?media:'application/octet-stream'},signal:AbortSignal.timeout(240000)};
  let r=await fetch(url,options);
  if([301,302,303,307,308].includes(r.status)){
    await r.body?.cancel();
    const dest=publicRedirect(url,r.headers.get('location'));
    r=await fetch(dest,options);
  }
  if(r.status!==200||!r.body)fail();
  return r;
}
export function parseManifest(bytes,key,header){
  if(!Object.hasOwn(types,key)||bytes.length>65536||header!=='sha256:'+hash(bytes))fail();
  const m=JSON.parse(bytes),layer=m.layers?.[0];
  const created=m.annotations?.['org.opencontainers.image.created'];
  if(m.schemaVersion!==2||m.mediaType!==media||m.layers?.length!==1||layer?.mediaType!==types[key]||
     !/^sha256:[0-9a-f]{64}$/.test(layer.digest)||!Number.isSafeInteger(layer.size)||layer.size<1||
     layer.size>limit[key]||typeof created!=='string'||!/^\d{4}-\d\d-\d\dT/.test(created)||
     !Number.isFinite(Date.parse(created))||Date.parse(created)>Date.now()+43200000||
     (key==='checks'&&!/^2\./.test(m.annotations['org.opencontainers.image.version'])))fail();
  return {key,digest:layer.digest.slice(7),size:layer.size,created:created.slice(0,10)};
}
async function manifest(key){
  const r=await fetchPublic(origin+key+'/manifests/2');
  const chunks=[];
  let n=0;
  for await(const b of r.body){n+=b.length;if(n>65536)fail();chunks.push(b);}
  return parseManifest(Buffer.concat(chunks),key,r.headers.get('docker-content-digest'));
}
async function intact(file,expected){
  if(!existsSync(file))return false;
  const h=createHash('sha256');
  for await(const b of createReadStream(file))h.update(b);
  return h.digest('hex')===expected;
}
async function cacheFile(dest,digest,size,url){
  if(await intact(dest,digest))return;
  const tmp=path.join(TRIVY,'.tmp-'+randomUUID());
  try{
    const r=await fetchPublic(url);
    const fd=openSync(tmp,'wx',0o600),h=createHash('sha256');
    let n=0;
    try{
      for await(const b of r.body){
        n+=b.length;
        if(n>size||writeSync(fd,b)!==b.length)fail();
        h.update(b);
      }
    }finally{closeSync(fd);}
    if(n!==size||h.digest('hex')!==digest)fail();
    renameSync(tmp,dest);
  }finally{if(existsSync(tmp))unlinkSync(tmp);}
}
async function engine(){
  if(await intact(path.join(TRIVY,'trivy.exe'),pin.binary))return;
  await cacheFile(path.join(TRIVY,'trivy-'+VERSION+'.zip'),pin.archive,pin.size,release);
  if(runTrivy({op:'install'}).installed!==true)throw Error('TRIVY_SETUP');
}
function publish(home,current,previous){
  atomicWrite(path.join(home,'current.json'),JSON.stringify({current,previous}));
  // Keep the rollback pair and a grace period for scans already in progress.
  const keep=new Set([current.db,current.checks,previous?.db,previous?.checks]);
  for(const name of readdirSync(home)){
    if(!/^[a-f0-9]{64}\.tar\.gz$/.test(name)||keep.has(name.slice(0,64)))continue;
    const file=path.join(home,name);
    try{
      const stat=lstatSync(file);
      if(stat.isFile()&&Date.now()-stat.mtimeMs>86400000)unlinkSync(file);
    }catch{/* An in-use cache can be retried on the next refresh. */}
  }
  return trivyStatus(home);
}
export function promote(home,candidate,verify=verifyTrivy){
  const previous=existsSync(path.join(home,'current.json'))?trivyPointer(home):null;
  const old=previous?.current;
  const updated=verify(candidate);
  if(old&&(updated<old.updated||candidate.created<old.created))throw Error('TRIVY_REGRESSION');
  const same=old&&old.db===candidate.db&&old.checks===candidate.checks;
  return publish(home,{...candidate,version:VERSION,checked:date(),updated},same?previous.previous:old??null);
}
export async function refreshTrivy(){
  return locked(TRIVY,async()=>{
    try{
      const db=await manifest('db'),checks=await manifest('checks');
      await engine();
      for(const a of [db,checks]){
        await cacheFile(path.join(TRIVY,a.digest+'.tar.gz'),a.digest,a.size,origin+a.key+'/blobs/sha256:'+a.digest);
      }
      return promote(TRIVY,{db:db.digest,checks:checks.digest,created:checks.created});
    }catch(e){
      if(/^TRIVY_(?:DB_INVALID|REGRESSION|ISOLATION|SETUP|VERIFY)$/.test(e?.message))throw e;
      throw Error('TRIVY_DOWNLOAD');
    }
  });
}
export async function rollbackTrivy(home=TRIVY,verify=verifyTrivy){
  return locked(home,async()=>{
    const p=trivyPointer(home);
    if(!p.previous)throw Error('NO_PREVIOUS_SNAPSHOT');
    verify(p.previous);
    return publish(home,p.previous,p.current);
  });
}
