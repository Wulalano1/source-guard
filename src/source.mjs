import path from 'node:path';
import fs from 'node:fs';
import { inspectPolicy, hash, date, CORE_VERSION } from './engine.mjs';
import { extensions, describe, supports } from './catalog.mjs';
import {projectChecklist,validateProjectType} from './checklist.mjs';
import {featureInventory,featureExtensions,featureManifests,validateFeatures} from './features.mjs';
import { inspectQuality } from './quality.mjs';
import { standardAdvice } from './standards.mjs';
import { selectRules } from './ruleset.mjs';
import { newMetrics, exclude, candidate, recordEngine, finishMetrics } from './metrics.mjs';
import { readRevision } from './revision.mjs';
import pkg from '../package.json' with {type:'json'};
import { communitySummary } from './community.mjs';
import { parseComposer, phpScope } from './php-scope.mjs';

const skipFolders=new Map(Object.entries({
  dependency:['node_modules','vendor','pods','venv','third_party'],
  build:['dist','build','target','coverage','out','deriveddata','__pycache__','generated','reports'],
  test:['fixtures','__fixtures__','test','tests','__tests__','__mocks__','e2e','androidtest','examples','__snapshots__']
}).flatMap(([reason,names])=>names.map(name=>[name,reason])));
const maxFile=2*1024*1024, maxBatch=12*1024*1024;
const badName=/[\p{Cc}\p{Cf}:\\]|(?:^|[._-])(?:credentials?|secrets?|private[-_]?key|passwords?|tokens?)(?:[._-]|$)/iu;
const generated=/(?:\.d\.[cm]?ts|\.(?:spec|test|generated|min|bundle)\.[^.]+|\.g\.cs|(?:^|[._-])(?:api[-_]?docs?|swagger|redoc)(?:[._-][^.]*)?\.html)$/i;
const extension=name=>path.extname(name).slice(1).toLowerCase();

export function localPath(name) {
  // Do not turn an accidental network or device path into a file read.
  if(typeof name!=='string'||!name||/^(?:[\\/]{2}|[a-z][a-z0-9+.-]+:)/i.test(name)||
    /[\u0000-\u001F]/.test(name) || (process.platform!=='win32'&&name.includes('\\')))throw Error('LOCAL_PATH_REQUIRED');
  const full=path.resolve(name);
  if(/^[\\/]{2}/.test(full)||full===path.parse(full).root)throw Error('LOCAL_PATH_REQUIRED');
  return full;
}

export function readLocal(name,limit=32*1024*1024){
  const p=localPath(name),stat=fs.lstatSync(p);
  if(!stat.isFile()||stat.size>limit)throw Error('INVALID_LOCAL_FILE');
  const data=fs.readFileSync(p);
  if(data.length>limit)throw Error('INVALID_LOCAL_FILE');
  return data;
}

export function readComposerLock(name) {
  try{
    const file=localPath(name);
    if(path.basename(file)!=='composer.lock')throw Error('INVALID_COMPOSER_LOCK');
    // Do not follow an intermediate junction to a different tree or a remote share.
    let dir=path.parse(file).root;
    const parts=file.slice(dir.length).split(path.sep);
    for(const part of parts.slice(0,-1)){
      if(part.includes(':'))throw Error('INVALID_COMPOSER_LOCK');
      dir=path.join(dir,part);
      const stat=fs.lstatSync(dir);
      if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('INVALID_COMPOSER_LOCK');
    }
    return parseComposer(readLocal(file,8*1024*1024));
  }catch{throw Error('INVALID_COMPOSER_LOCK');}
}

// Keep file names out of the coverage object. Do not merge unrelated applications.
function phpMetadata(){
  let lock,common,ambiguous=false;
  return {
    observe(base,rel,name,lang){
      if(name==='composer.lock'){
        if(lock)ambiguous=true;
        else lock={base,rel};
      }
      if(lang!=='php')return;
      if(common===undefined)common=rel;
      while(common&&common!==rel&&!rel.startsWith(common+path.sep)){
        const parent=path.dirname(common);
        common=parent==='.'?'':parent;
      }
    },
    manifest(){
      if(!lock)return {state:'missing'};
      if(ambiguous)return {state:'multiple'};
      if(lock.rel&&common!==lock.rel&&!common?.startsWith(lock.rel+path.sep))return {state:'unrelated'};
      try{return readComposerLock(path.join(lock.base,lock.rel,'composer.lock'));}
      catch{return {state:'invalid'};}
    }
  };
}

export function* sourceFiles(directory, stats, observe, inventory) {
  const base=localPath(directory);
  let canonical;
  try {
    const top=fs.lstatSync(base);
    if(!top.isDirectory()||top.isSymbolicLink())throw Error('PROJECT_DIRECTORY_REQUIRED');
    canonical=fs.realpathSync.native(base);
  } catch {stats.errors.push('PROJECT_DIRECTORY_UNAVAILABLE');return;}
  const pending=[''];
  while(pending.length){
    const rel=pending.pop();
    let entries;
    try {entries=fs.readdirSync(path.join(canonical,rel),{withFileTypes:true});}
    catch {stats.errors.push('DIRECTORY_UNREADABLE');continue;}
    for(const item of entries){
      const n=item.name, sub=path.join(rel,n);
      const blocked=item.isSymbolicLink()?'link':n.startsWith('.')?'hidden':badName.test(n)?'sensitive':null;
      if(blocked){exclude(stats,blocked,item);continue;}
      if(item.isDirectory()){
        const reason=skipFolders.get(n.toLowerCase());
        if(reason)exclude(stats,reason,item);
        else pending.push(sub);
        continue;
      }
      if(!item.isFile()||generated.test(n)){exclude(stats,item.isFile()?'generated':'special',item);continue;}
      const ext=extension(n);
      if(n==='composer.lock'||extensions[ext]==='php')observe?.(canonical,rel,n,extensions[ext]);
      const source=Object.hasOwn(extensions,ext);
      if(!source){
        exclude(stats,'unsupported',item,ext);
        if(!inventory||!(featureManifests.has(n)||featureExtensions.has(ext)))continue;
      }else{
        stats.files++;
        candidate(stats,ext);
      }
      const full=path.join(canonical,sub);
      try {
        const real=fs.realpathSync.native(full), relative=path.relative(canonical,real);
        if(path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep))throw Error('OUT_OF_SCOPE');
        const buf=readLocal(full,featureManifests.has(n)?8*1024*1024:maxFile);
        if(buf.includes(0)){if(source)stats.errors.push('FILE_BINARY');inventory?.skip();continue;}
        const content=new TextDecoder('utf-8',{fatal:true}).decode(buf);
        const lang=ext==='html'&&/<\?(?:php\b|=)/i.test(content)?'php':extensions[ext];
        const file={relative:sub.split(path.sep).join('/'),content,ext,lang};
        if(inventory){
          try{inventory.observe(file);}catch{inventory.skip();}
        }
        if(source)yield file;
      } catch (err) {
        inventory?.skip(err?.message==='INVALID_LOCAL_FILE');
        if(!source)continue;
        stats.errors.push(err?.message==='INVALID_LOCAL_FILE'?'FILE_TOO_LARGE':
          err?.code==='ERR_ENCODING_INVALID_ENCODED_DATA'?'FILE_ENCODING':'FILE_UNREADABLE_OR_TOO_LARGE');
      }
    }
  }
}

function collect(p,file,row){
  const collisionKey=[p.name,file.relative,row.ruleId,row.line,row.column];
  const fingerprint=hash(JSON.stringify(collisionKey)).slice(0,32);
  p.findings.push({...row,path:file.relative,fingerprint});
}

function checkBatch(batch,p,{rules,quality},engine){
  const requested=new Set(batch.map(f=>f.lang));
  const enabled=rules.filter(rule=>[...requested].some(l=>supports(rule,l)));
  const byId=new Map(enabled.map(rule=>[rule.id,rule]));
  const bad=new Set();
  const covered=new Set([...requested].filter(lang=>enabled.some(rule=>supports(rule,lang))));
  for (const [i,f] of batch.entries()){
    if(!covered.has(f.lang)){bad.add(i);p.errors.push('NO_APPLICABLE_POLICY');}
    if(['javascript','typescript'].includes(f.lang)){
      const result=inspectQuality(f.content,f.relative,true,quality.length>0);
      for(const row of result.findings)collect(p,f,row);
      if (result.errors.length){bad.add(i);p.errors.push(...result.errors);}
    }
  }
  if(!enabled.length)return;
  const result=engine(batch,enabled);
  recordEngine(p.coverage,result);
  const scanned=new Set(result.scanned);
  if(result.errors||result.engineErrors||result.skippedRules||result.invalid.length)p.errors.push('POLICY_ENGINE_PARTIAL');
  for(const i of result.invalid)bad.add(i);
  for(const [i,id,line,column] of result.issues) {
    if(!Number.isSafeInteger(i)||!batch[i]||!scanned.has(i)||!byId.has(id)||
      !supports(byId.get(id),batch[i].lang)||!Number.isSafeInteger(line)||line<1||
      !Number.isSafeInteger(column)||column<1) {
      bad.add(i);
      p.errors.push('INVALID_ENGINE_RECORD');continue;
    }
    collect(p,batch[i],{...describe(byId.get(id)),...standardAdvice.get(id),line,column});
  }
  for (let i=0;i<batch.length;i++){
    if(!scanned.has(i))p.errors.push('POLICY_NOT_CHECKED');
    else if(!bad.has(i)){
      p.checked++;
      p.coverage.types[batch[i].ext].checked++;
    }
  }
}

// Word groups and HTML filters by the displayed name, with outer whitespace removed.
function projectName(name) {
  if(typeof name!=='string'||!name.trim()||!/^[\p{L}\p{N}_. -]{1,80}$/u.test(name))throw Error('PROJECT_NAME');
  return name.trim();
}
export function validateProjectList(projects) {
  if(!Array.isArray(projects)||!projects.length||projects.length>100)throw Error('PROJECT_LIST');
  const names=new Set(projects.map(p=>projectName(p?.name)));
  if(names.size!==projects.length)throw Error('PROJECT_LIST');
  for(const p of projects){
    validateProjectType(p.type);
    validateFeatures(p.features);
  }
}
// The CLI validates all roots on local volumes before the first file read.
// No policy engine, application, dependency resolver or build script runs here.
export function localChecklist(project){
  const stats={files:0,errors:[]},inventory=featureInventory();
  for(const _ of sourceFiles(project.root,stats,undefined,inventory)){/* stream only */}
  if(stats.errors.includes('PROJECT_DIRECTORY_UNAVAILABLE'))throw Error('TRIVY_INPUT');
  if(stats.errors.length)inventory.skip();
  return projectChecklist(project,inventory.result());
}

export function checkProject({name,root,type,features},snapshot,engine=inspectPolicy,selection=selectRules(snapshot)) {
  name=projectName(name);
  const p={name,files:0,checked:0,skipped:0,errors:[],findings:[],revision:readRevision(root),coverage:newMetrics()};
  let batch=[],bytes=0;
  const flush=()=>{
    if(batch.length)checkBatch(batch,p,selection,engine);
    batch=[];bytes=0;
  };
  const metadata=phpMetadata(),inventory=featureInventory();
  for (const f of sourceFiles(root,p,metadata.observe,inventory)){
    const size=Buffer.byteLength(f.content);
    if(batch.length>=1200 || bytes+size>maxBatch)flush();
    batch.push(f);bytes+=size;
  }
  flush();
  if(p.errors.some(code=>code==='DIRECTORY_UNREADABLE'||code==='PROJECT_DIRECTORY_UNAVAILABLE'))inventory.skip();
  p.checklist=projectChecklist({name,type,features},inventory.result());
  p.skipped=p.files-p.checked;
  finishMetrics(p,selection);
  if(p.coverage.languages.some(row=>row.language==='php'))
    p.coverage.phpScope=phpScope(selection.rules,metadata.manifest(),snapshot.community?.ids).summary;
  p.findings.sort((a,b)=>a.path.localeCompare(b.path)||a.line-b.line||a.column-b.column||a.ruleId.localeCompare(b.ruleId));
  return p;
}
export function scanSource(projects,snapshot,engine=inspectPolicy,options={}) {
  validateProjectList(projects);
  const selection=selectRules(snapshot,options);
  const onProgress=typeof options.onProgress==='function'?options.onProgress:null;
  const results=[];
  for(const [index,project] of projects.entries()){
    onProgress?.({stage:'semgrep',phase:'start',index:index+1,total:projects.length,name:project.name});
    const t0=Date.now();
    const res=checkProject(project,snapshot,engine,selection);
    onProgress?.({stage:'semgrep',phase:'done',index:index+1,total:projects.length,name:project.name,
      elapsedMs:Date.now()-t0,count:res.findings.length,errors:res.errors.length});
    results.push(res);
  }
  return {date:date(),scope:'source',engine:'Semgrep CE '+CORE_VERSION+' / Source Guard '+pkg.version,
    ruleset:{version:snapshot.id.slice(0,16),updated:snapshot.checked,source:'https://semgrep.dev/registry',
      mode:selection.mode,count:selection.count,registryDate:snapshot.registryDate??null,community:communitySummary(snapshot)},
    projects:results};
}
export function exitStatus(report,gate='never') {
  if(!['never','warning','error'].includes(gate))throw Error('BAD_GATE');
  if(!report.projects.length||report.projects.some(p=>p.errors.length||p.skipped||
    (Object.hasOwn(p,'trivy')&&(p.trivy?.state!=='complete'||!p.trivy.files||p.trivy.errors?.length))||
    (!p.checked&&!(p.files===0&&p.trivy?.files>0))))return 2;
  if(gate==='never')return 0;
  return Number(report.projects.some(p=>p.findings.some(f=>f.level==='error'||(gate==='warning'&&f.level==='warning'))||
    p.trivy?.findings.some(f=>['CRITICAL','HIGH'].includes(f.severity)||(gate==='warning'&&f.severity==='MEDIUM'))));
}
