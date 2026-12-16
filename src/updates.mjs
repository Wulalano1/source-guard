import path from 'node:path';
import { readFileSync, existsSync, mkdirSync, openSync, closeSync, unlinkSync } from 'node:fs';
import { parse as yaml } from 'yaml';
import { parseKev } from './advisories.mjs';
import { languages, normalizeLanguage, validId, extensions } from './catalog.mjs';
import { LOCAL, hash, atomicWrite, date, inspectPolicy, CORE_VERSION } from './engine.mjs';
import { examples, verifyExamples } from './fixture.mjs';
import { policies,standards,publicRules } from './standards.mjs';
import { standardFixtures } from './standard-fixtures.mjs';
import { inspectQuality } from './quality.mjs';
import { mergeCommunity, matchDigest } from './community.mjs';

export const PACKS=['default','security-audit','owasp-top-ten','php','javascript','typescript','react'];
const KEV='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const registry='https://semgrep.dev/c/p/';
const permitted=new Set([...PACKS.map(name=>registry+name), KEV]);
const maxBytes=16*1024*1024;
export async function download(url) {
  if(!permitted.has(url)||process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0') throw Error('UNTRUSTED_SOURCE');
  const response=await fetch(url,{redirect:'error',credentials:'omit',referrerPolicy:'no-referrer',
    headers:{accept:'application/json'},signal:AbortSignal.timeout(45000)});
  if(!response.ok || !response.body || Number(response.headers.get('content-length'))>maxBytes) throw Error('UPDATE_HTTP');
  let count=0;
  const chunks=[];
  for await(const chunk of response.body){
    count+=chunk.length;
    if(count>maxBytes)throw Error('UPDATE_SIZE_LIMIT');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function isPlain(value,depth=0) {
  if (depth>60)return false;
  if (value===null || typeof value!=='object')return true;
  if (Array.isArray(value))return value.every(item=>isPlain(item,depth+1));
  return Object.entries(value).every(([key,item])=>
    !['__proto__','constructor','prototype','pattern-where-python','validators','postprocessors','extract'].includes(key)
      && isPlain(item,depth+1));
}

export function selectPack(data) {
  const src=new TextDecoder('utf-8',{fatal:true}).decode(data);
  const pack=src.trimStart().startsWith('{') ? JSON.parse(src) : yaml(src,{schema:'core',maxAliasCount:0,strict:true});
  if(!Array.isArray(pack?.rules)||!pack.rules.length||pack.rules.length>10000)throw Error('INVALID_RULE_PACK');
  const selected=[];
  for(const rule of pack.rules){
    if(!validId(rule?.id)||!Array.isArray(rule.languages) || !rule.languages.every(k=>typeof k==='string'))throw Error('INVALID_RULE');
    if(/^(team|mobsf)\./.test(rule.id) || !rule.languages.some(x=>languages.has(normalizeLanguage(x))))continue;
    if(!['security','correctness','best-practice'].includes(rule.metadata?.category))continue;
    if(!['search','taint'].includes(rule.mode??'search')||!isPlain(rule))continue;
    if(!['ERROR','WARNING','INFO'].includes(rule.severity)|| typeof rule.message!=='string')continue;
    if (!['pattern','patterns','pattern-either','pattern-regex','pattern-sources','match','taint'].some(k=>Object.hasOwn(rule,k)))continue;
    selected.push(rule);
  }
  if(!selected.length) throw Error('NO_SOURCE_RULES');
  return selected;
}

export function smoke(rules) {
  const ids=new Set(standards.map(r=>r.id));
  const digests=new Set(standards.map(matchDigest));
  if(ids.size!==standards.length||digests.size!==standards.length||
    publicRules({rules}).some(r=>digests.has(matchDigest(r))))throw Error('POLICY_DUPLICATE_CONTENT');
  const files=Object.entries(examples).map(([relative,content])=>{
    const ext=relative.split('.').at(-1);
    return {relative,content,ext,lang:extensions[ext]};
  });
  const from=files.length;
  const actual=[];
  for(const f of files){
    if(!['javascript','typescript'].includes(f.lang))continue;
    const check=inspectQuality(f.content,f.relative,true);
    if(check.errors.length)throw Error('POLICY_SDK_TEST_FAILED');
    for(const row of check.findings)actual.push([f.relative,row.ruleId,row.line,row.column]);
  }
  for(const [,file,yes,no] of standardFixtures){
    const ext=file.split('.').at(-1);
    for(const content of [yes,no])files.push({relative:files.length+'-'+file,content,ext,lang:extensions[ext]});
  }
  const check=inspectPolicy(files,policies({rules}));
  if(check.errors || check.invalid.length || !files.every((_,i)=>check.scanned.includes(i)))
    throw Error('POLICY_MISSING_FILE');
  // Exactly one expected match on each positive and none on its control.
  // An unexpected upstream overlap must be reviewed before switching snapshots.
  const hits=check.issues.filter(([index])=>index>=from);
  if(hits.length!==standardFixtures.length||standardFixtures.some(([id],i)=>
    !ids.has(id)||!hits.some(([index,key])=>index===from+2*i&&key===id)))
    throw Error('POLICY_TEAM_TEST_FAILED');
  for(const [i,id,line,col] of check.issues)if(i<from)actual.push([files[i].relative,id,line,col]);
  verifyExamples(actual);
}

function snapshotName(id){
  if(!/^[a-f0-9]{64}$/.test(id))throw Error('INVALID_SNAPSHOT');
  return id+'.json';
}
function pointer(home){
  const name=path.join(home,'current.json');
  if(!existsSync(name))return null;
  const p=JSON.parse(readFileSync(name,'utf8'));
  snapshotName(p.id);
  if(p.previous!==null)snapshotName(p.previous);
  if(!/^\d{4}-\d\d-\d\d$/.test(p.checked))throw Error('INVALID_SNAPSHOT');
  return {id:p.id,previous:p.previous,checked:p.checked};
}
function readVersion(home,id) {
  const data=readFileSync(path.join(home,'snapshots',snapshotName(id)));
  if(hash(data)!==id)throw Error('DAMAGED_SNAPSHOT');
  const body=JSON.parse(data);
  if(body.engine!==CORE_VERSION || !body.rules.length || !body.kev.items.length)throw Error('INCOMPATIBLE_SNAPSHOT');
  return body;
}
export function active(home=LOCAL) {
  try {
    const p=pointer(home);
    if(!p)throw Error('MISSING_SNAPSHOT');
    return {...readVersion(home,p.id),...p};
  } catch(error) {
    if(error instanceof SyntaxError || error instanceof TypeError || error?.code==='ENOENT')throw Error('DAMAGED_SNAPSHOT');
    throw error;
  }
}
function save(home,body) {
  const blob=JSON.stringify(body), id=hash(blob), dest=path.join(home,'snapshots',snapshotName(id));
  if(!existsSync(dest)) atomicWrite(dest,blob);
  readVersion(home,id);
  const old=pointer(home);
  const previous=old?.id===id?old.previous:old?.id??null;
  const p={id,previous,checked:date()};
  atomicWrite(path.join(home,'current.json'),JSON.stringify(p));
  return {...body,...p};
}

export async function locked(home,fn) {
  mkdirSync(home,{recursive:true});
  const file=path.join(home,'updating.lock');
  let fd;
  try {fd=openSync(file,'wx');} catch(err) {throw Error(err.code==='EEXIST'?'UPDATE_LOCKED':'UPDATE_STORAGE');}
  try {return await fn();} finally {closeSync(fd);unlinkSync(file);}
}
function registryOnly(snapshot) {
  const supplements=new Set(snapshot?.community?.ids??[]);
  return (snapshot?.rules??[]).filter(r=>!supplements.has(r.id));
}
function effective(rules){
  return publicRules({rules}).filter(r=>r.metadata?.category==='security');
}
function keepCoverage(old,rules){
  if(!old)return;
  const before=effective(old.rules),after=effective(rules);
  if(after.length<before.length*0.85)throw Error('POLICY_REGRESSION');
  for(const lang of languages){
    const count=list=>list.filter(r=>r.languages.some(x=>normalizeLanguage(x)===lang)).length;
    if(count(after)<count(before)*0.85)throw Error('POLICY_LANGUAGE_GAP');
  }
}
async function publish(home,old,base,merge,online,verify){
  if(!merge&&old?.community)throw Error('POLICY_COMMUNITY_REQUIRED');
  const next=merge?await merge(base.rules,selectPack,{online}):{rules:base.rules};
  const rules=next.rules.slice().sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  if(new Set(rules.map(r=>r.id)).size!==rules.length)throw Error('POLICY_DUPLICATE_ID');
  const ids=new Set(next.community?.ids??[]);
  const existing=new Set(old?.community?.ids??[]);
  if(next.community?.evidence?.some(row=>row.status!=='pass'&&existing.has(row.id)))
    throw Error('POLICY_COMMUNITY_REGRESSION');
  if(ids.size){
    const unique=new Set(effective(rules.filter(r=>!ids.has(r.id))).map(matchDigest));
    const extra=effective(rules.filter(r=>ids.has(r.id)));
    if(extra.length!==ids.size)throw Error('POLICY_COMMUNITY_COUNT');
    for(const rule of extra){
      const key=matchDigest(rule);
      if(unique.has(key))throw Error('POLICY_DUPLICATE_CONTENT');
      unique.add(key);
    }
  }
  keepCoverage(old,rules);
  await verify(rules);
  const previous=new Map((old?.rules??[]).map(r=>[r.id,matchDigest(r)]));
  const current=new Set(rules.map(r=>r.id));
  const body={...base,rules,...(next.community?{community:next.community}:{})};
  return {...save(home,body),added:rules.filter(r=>!previous.has(r.id)).length,
    changed:rules.filter(r=>previous.has(r.id)&&previous.get(r.id)!==matchDigest(r)).length,
    removed:[...previous.keys()].filter(k=>!current.has(k)).length};
}

// Refresh an existing installation using its verified Registry and KEV data.
// Do not advance the date of the last Registry sync or accept arbitrary files.
export async function applyCachedCommunity({home=LOCAL,merge=mergeCommunity,verify=smoke}={}){
  return locked(home,async()=>{
    const old=active(home);
    const {engine,packs,kev,kevSha256}=old;
    return publish(home,old,{engine,packs,rules:registryOnly(old),kev,kevSha256,
      registryDate:old.registryDate??old.checked},merge,false,verify);
  });
}

export async function refresh({home=LOCAL,get=download,verify=smoke,merge=get===download?mergeCommunity:null}={}) {
  return locked(home,async()=>{
    const old=pointer(home)?active(home):null;
    const byId=new Map(),packs=[];
    for(const name of PACKS){
      const data=await get(registry+name);
      const rules=selectPack(data);
      packs.push({name,sha256:hash(data),count:rules.length});
      for(const rule of rules)if(!byId.has(rule.id))byId.set(rule.id,rule);
    }
    const kevData=await get(KEV);
    const kev=parseKev(kevData);
    const rules=[...byId.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
    if(kev.items.length<1000 || kev.date>date() || (old && (kev.date<old.kev.date||kev.items.length<old.kev.items.length)))throw Error('KEV_REGRESSION');
    if(rules.length<500 || (old&&rules.length<registryOnly(old).length*0.85))throw Error('POLICY_REGRESSION');
    for(const language of ['javascript','typescript','php','kotlin','java','python','go']){
      if(!rules.some(r=>r.languages.some(x=>normalizeLanguage(x)===language)))throw Error('POLICY_LANGUAGE_GAP');
    }
    const registryDate=old?.registryDate&&JSON.stringify(old.packs)===JSON.stringify(packs)
      ?old.registryDate:date();
    return publish(home,old,{engine:CORE_VERSION,packs,rules,kev,kevSha256:hash(kevData),registryDate},merge,true,verify);
  });
}
export async function rollback(home=LOCAL,verify=smoke) {
  return locked(home,async()=>{
    const p=pointer(home);
    if(!p?.previous)throw Error('NO_PREVIOUS_SNAPSHOT');
    const body=readVersion(home,p.previous);
    await verify(body.rules);
    return save(home,body);
  });
}
