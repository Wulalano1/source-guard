// Fixed-version, internal-use Semgrep community data. No project input or plugin loading.
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import path from 'node:path';
import {parse} from 'yaml';
import baseline from './baseline.json' with {type:'json'};
import {extensions, languages, normalizeLanguage, supports, validId} from './catalog.mjs';
import {hash, inspectPolicy, ROOT, LOCAL, CORE_VERSION} from './engine.mjs';
import {publicRules} from './standards.mjs';

export function readCommunity(online=false) {
  const python=JSON.parse(readFileSync(path.join(LOCAL,'engine.json'),'utf8').replace(/^\uFEFF/,'')).python;
  if(!path.isAbsolute(python)||!/^python(?:3(?:\.\d+)?)?\.exe$/i.test(path.basename(python)))throw Error('SETUP_PATH');
  const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>/^(SystemRoot|WINDIR|SYSTEMDRIVE|TEMP|TMP)$/i.test(k)));
  const r=spawnSync(python,['-I','-B',path.join(ROOT,'scripts','community_data.py'),online?'--download':'--cached'],
    {encoding:'utf8',cwd:ROOT,windowsHide:true,env,timeout:90000,maxBuffer:16*1024*1024});
  if(r.status!==0)throw Error('UPDATE_COMMUNITY_ARCHIVE');
  const bundle=JSON.parse(r.stdout);
  if(bundle.commit!==baseline.commit||bundle.sha256!==baseline.archiveSha256||!bundle.notice||
      bundle.documents.length!==baseline.documents)throw Error('UPDATE_COMMUNITY_PIN');
  return bundle;
}

function ordered(value) {
  if(Array.isArray(value))return value.map(ordered);
  if(!value||typeof value!=='object')return value;
  return Object.fromEntries(Object.keys(value).sort().map(k=>[k,ordered(value[k])]));
}

// Exclude presentation and autofix fields from equality, retaining paths,
// options, language scope, versions and every actual matching constraint.
export function matchDigest(rule){
  const {id,message,metadata,severity,fix,'fix-regex':fixRegex,...body}=rule;
  body.languages=[...new Set(body.languages.map(normalizeLanguage))].sort();
  body.mode??='search';
  return hash(JSON.stringify(ordered(body)));
}

export function officialEntries(bundle,selectPack){
  const entries=[];
  for(const [prefix,yaml,examples] of bundle.documents){
    const doc=parse(yaml,{schema:'core',maxAliasCount:0,strict:true,logLevel:'error'});
    for(const original of doc.rules){
      if(original.metadata?.category!=='security'||!original.languages.some(l=>languages.has(normalizeLanguage(l))))continue;
      const id=prefix+'.'+original.id;
      if(!validId(id))throw Error('INVALID_COMMUNITY_RULE');
      // Keep the upstream notice. Only the identifier is namespaced; no
      // matching or path expression is rewritten to pass a test.
      const metadata={...original.metadata,license:original.metadata.license??bundle.notice,
        sourceGuardNotice:'Source Guard: namespaced upstream ID; original detection logic unchanged.'};
      const [rule]=selectPack(Buffer.from(JSON.stringify({rules:[{...original,id,metadata}]})));
      entries.push({rule,short:original.id,examples});
    }
  }
  if(entries.length!==baseline.mappedIds||new Set(entries.map(e=>e.rule.id)).size!==entries.length)
    throw Error('UPDATE_COMMUNITY_COUNT');
  return entries;
}

export function dedup(registry,entries){
  const ids=new Map(registry.map(rule=>[rule.id,matchDigest(rule)]));
  const hashes=new Set(ids.values());
  const stats={sameId:0,conflict:0,sameContent:0,excluded:0},pending=[];
  for(const entry of entries){
    const rule=entry.rule;
    if(!publicRules({rules:[rule]}).length){stats.excluded++;continue;}
    const digest=matchDigest(rule);
    if(ids.has(rule.id)){
      stats[ids.get(rule.id)===digest?'sameId':'conflict']++;
      continue;
    }
    if(hashes.has(digest)){stats.sameContent++;continue;}
    hashes.add(digest);
    ids.set(rule.id,digest);
    pending.push(entry);
  }
  return {pending,stats};
}

function annotations(content,short) {
  const pos=new Set(),neg=new Set();
  for(const [i,line] of content.split('\n').entries()){
    const m=line.replace(/-->\s*$/,'').match(/\b(ruleid|ok)\s*:\s*([\w., -]+)/i);
    if(!m||!m[2].split(/[\s,]+/).includes(short))continue;
    (m[1].toLowerCase()==='ok'?neg:pos).add(i+2);
  }
  return {pos,neg};
}
function samples({rule,short,examples}){
  const files=[];
  for (const [name,content] of examples){
    const ext=name.split('.').at(-1),lang=extensions[ext];
    if(!lang||!supports(rule,lang))continue;
    const labels=annotations(content,short);
    const base=name.split('/').at(-1);
    let relative=name;
    if(rule.paths?.include?.[0]==='*session.php')relative=base;
    if(rule.paths?.include?.[0]?.includes('wp-content/plugins/'))relative='wp-content/plugins/sample/'+base;
    files.push({content,ext,lang,relative,...labels});
    if(rule.paths&&lang==='php')
      files.push({content,ext,lang,relative:'unrelated/sample.php',control:true,pos:new Set(),neg:new Set()});
  }
  return files;
}

// Semgrep's fixture annotations refer to the next source line. Check the
// labelled examples against their own rule, never against project files.
export function verifyCommunity(pending,engine=inspectPolicy){
  const files=[],ranges=[];
  for(const entry of pending){
    const cases=samples(entry);
    ranges.push([files.length,cases.length]);
    files.push(...cases);
  }
  if(!pending.length)return [];
  if(!files.length)throw Error('POLICY_COMMUNITY_EMPTY');
  const result=engine(files.map(({relative,content,ext,lang})=>({relative,content,ext,lang})),pending.map(e=>e.rule));
  if(result.errors||result.skippedRules||result.engineErrors||result.invalid.length||
     !files.every((_,i)=>result.scanned.includes(i)))throw Error('POLICY_COMMUNITY_ENGINE');
  const checked=new Set(result.scanned),bad=new Set(result.invalid);
  const actual=files.map(()=>new Map());
  for(const [i,id,line] of result.issues){
    if(!actual[i].has(id))actual[i].set(id,new Set());
    actual[i].get(id).add(line);
  }
  return pending.map(({rule},index)=>{
    const [start,length]=ranges[index];
    const row={id:rule.id,languages:rule.languages.map(normalizeLanguage),confidence:rule.metadata.confidence,
      positive:0,negative:0,missed:0,falsePositive:0,unmarked:0,invalid:0,pathErrors:0};
    for(let i=start;i<start+length;i++){
      const f=files[i],hits=actual[i].get(rule.id)??new Set();
      if(!checked.has(i)||bad.has(i))row.invalid++;
      if(f.control){row.pathErrors+=hits.size;continue;}
      row.positive+=f.pos.size;
      row.negative+=f.neg.size;
      for(const line of f.pos)if(!hits.has(line))row.missed++;
      for(const line of hits)if(f.neg.has(line))row.falsePositive++;else if(!f.pos.has(line))row.unmarked++;
    }
    row.status=row.invalid?'incomplete':row.pathErrors?'scope':!row.positive?'no-example':row.missed?'miss':
      row.falsePositive?'false-positive':row.unmarked?'extra':'pass';
    return row;
  });
}

// Harmless parser controls for every supported language. Keep these separate
// from publisher-labelled negatives so a smoke test never inflates evidence.
const cleanText={
  php:'<?php $sample = 42;',javascript:'const sample = 42;',typescript:'const sample: number = 42;',
  c:'int sample = 42;',csharp:'class Sample { int value = 42; }',go:'package sample\nconst Value = 42\n',
  html:'<p>Sample</p>',java:'class Sample { int value = 42; }',python:'sample = 42\n',ruby:'sample = 42\n',
  rust:'const SAMPLE: i32 = 42;',scala:'object Sample { val value = 42 }',swift:'let sample = 42',
  kotlin:'val sample = 42',bash:'sample=42\n'
};
export function checkControls(rules,engine=inspectPolicy) {
  const cases=[...languages].filter(lang=>rules.some(r=>supports(r,lang))).map(lang=>{
    const ext=Object.keys(extensions).find(key=>extensions[key]===lang);
    if(!cleanText[lang]||!ext)throw Error('POLICY_CONTROL_MISSING');
    return {relative:'sample/clean.'+ext,ext,lang,content:cleanText[lang]};
  });
  if(cases.some(c=>c.lang==='php')){
    for(const relative of ['session.php','wp-content/plugins/sample/clean.php'])
      cases.push({relative,ext:'php',lang:'php',content:cleanText.php});
  }
  if(!cases.length)return 0;
  const checked=engine(cases,rules);
  if(checked.errors||checked.engineErrors||checked.skippedRules||checked.invalid.length||checked.issues.length||
     !cases.every((_,i)=>checked.scanned.includes(i)))throw Error('POLICY_CONTROL_FAILED');
  return cases.length;
}

export function mergeCommunity(registry,selectPack,{online=false,engine=inspectPolicy}={}){
  const bundle=readCommunity(online);
  const {pending,stats}=dedup(registry,officialEntries(bundle,selectPack));
  const evidence=verifyCommunity(pending,engine);
  const added=pending.filter((e,i)=>evidence[i].status==='pass').map(e=>e.rule);
  const controls=checkControls(added,engine);
  const community={commit:bundle.commit,sha256:bundle.sha256,notice:bundle.notice,engine:CORE_VERSION,
    stats,controls,evidence,ids:added.map(r=>r.id)};
  return {rules:[...registry,...added],community};
}

export function communitySummary(b){
  const c=b.community;
  if(!c)return null;
  const byLang=Object.fromEntries([...languages].map(lang=>[lang,c.evidence.filter(r=>r.status==='pass'&&r.languages.includes(lang)).length]));
  return {commit:c.commit,sha256:c.sha256,added:c.ids.length,held:c.evidence.length-c.ids.length,
    controls:c.controls,byLang,...c.stats};
}
