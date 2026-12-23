import path from 'node:path';
import { readFileSync, existsSync } from 'node:fs';
import { LOCAL, ROOT, runBridge } from './engine.mjs';
import pin from './trivy-pin.json' with {type:'json'};
import { normalizeTrivy } from './trivy-report.mjs';
import { localPath } from './source.mjs';

export const TRIVY=path.join(LOCAL,'trivy');
export const VERSION=pin.version;
export const runTrivy=job=>runBridge(path.join(ROOT,'src','trivy_bridge.py'),job,540000);
export function requireLocal(paths,mode='root'){
  const r=runTrivy({op:'paths',mode,paths:paths.map(localPath)});
  if(!r?.local)throw Error('TRIVY_INPUT');
}
const dayPattern=/^\d{4}-\d{2}-\d{2}$/;
const digest=/^[0-9a-f]{64}$/;
const validDay=d=>typeof d==='string'&&dayPattern.test(d)&&Number.isFinite(Date.parse(d))&&new Date(d).toISOString().slice(0,10)===d;
function validated(item){
  if(!item||!digest.test(item.db)||!digest.test(item.checks)||!validDay(item.updated)||!validDay(item.created)
    ||!validDay(item.checked)||item.version!==VERSION)throw Error('TRIVY_DB_INVALID');
  return {db:item.db,checks:item.checks,updated:item.updated,created:item.created,checked:item.checked,version:VERSION};
}
export function trivyPointer(home=TRIVY) {
  const file=path.join(home,'current.json');
  if(!existsSync(file))throw Error('TRIVY_DB_MISSING');
  try{
    const p=JSON.parse(readFileSync(file,'utf8'));
    return {current:validated(p.current),previous:p.previous?validated(p.previous):null};
  }catch{throw Error('TRIVY_DB_INVALID');}
}
export function metadata(p,now=Date.now()){
  return {engine:VERSION,database:{schema:2,updated:p.updated,digest:p.db,
      stale:now-Date.parse(p.updated)>=2*86400000},checks:'cached',checksDigest:p.checks,checksUpdated:p.created};
}
export function trivyStatus(home=TRIVY){
  try{
    const {current,previous}=trivyPointer(home);
    const ready=['trivy.exe',current.db+'.tar.gz',current.checks+'.tar.gz'].every(name=>existsSync(path.join(home,name)));
    return {ready,...metadata(current),checked:current.checked,rollback:!!previous};
  }catch(e){return {ready:false,engine:VERSION,error:e.message==='TRIVY_DB_MISSING'?e.message:'TRIVY_DB_INVALID'};}
}
export function verifyTrivy(p,bridge=runTrivy){
  const r=bridge({op:'verify',db:p.db,checks:p.checks,created:p.created});
  if(r?.error||!validDay(r?.updated)||!r.files||!r.targets||p.updated&&p.updated!==r.updated)
    throw Error(r?.error==='TRIVY_ISOLATION'?'TRIVY_ISOLATION':'TRIVY_VERIFY');
  return r.updated;
}
function relative(value){
  if(typeof value!=='string'||/[:\\\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value))return null;
  return value.split('/').some(s=>!s||s==='.'||s==='..')?null:value;
}
export function attachTrivy(report,projects,snapshot,{pointer=trivyPointer,bridge=runTrivy,onProgress}={}){
  let p,error;
  try{p=pointer().current;}
  catch(e){error=e.message==='TRIVY_DB_MISSING'?e.message:'TRIVY_DB_INVALID';}
  const kev=new Set(snapshot.kev.items.map(entry=>entry.id));
  const notify=typeof onProgress==='function'?onProgress:null;
  for(const [i,project] of report.projects.entries()){
    notify?.({stage:'trivy',phase:'start',index:i+1,total:report.projects.length,name:project.name});
    const t0=Date.now();
    let data;
    if(!error){
      try{data=bridge({op:'scan',root:path.resolve(projects[i].root),db:p.db,checks:p.checks,created:p.created});}
      catch{data={error:'TRIVY_ISOLATION'};}
    }
    const failure=error||data?.error||(data?.updated!==p.updated?'TRIVY_DB_INVALID':null);
    const safe=normalizeTrivy({...(p?metadata(p):{engine:VERSION}),state:failure?'incomplete':'complete',
      files:data?.files??0,targets:data?.targets??0,findings:data?.findings??[],errors:failure?[failure]:[]},relative);
    for(const f of safe.findings)if(f.kind==='vulnerability')f.kev=kev.has(f.id);
    project.trivy=safe;
    notify?.({stage:'trivy',phase:'done',index:i+1,total:report.projects.length,name:project.name,
      elapsedMs:Date.now()-t0,count:safe.findings.length,errors:safe.errors.length});
  }
  return report;
}
