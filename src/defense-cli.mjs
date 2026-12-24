import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {parseArgs} from 'node:util';
import {COUNT,LIMIT,LOG_LIMIT,folderOK,inspectDefense,kind} from './defense.mjs';
import {exitCode,explain,messages,reportPage,summary,activePage} from './defense-report.mjs';
import {applyBaselineAndSuppressions,findPreviousActiveReport,gateTriggered} from './defense-baseline.mjs';
import {buildChainView} from './defense-chain.mjs';

const bad=()=>{throw Error('LOCAL');};
function paths(inputs){
  const resolved=inputs.map(s=>{
    if(typeof s!=='string'||!s||/^[\\/]{2}|^[a-z][a-z0-9+.-]+:|[\p{C}]/iu.test(s))bad();
    const full=path.resolve(s),root=path.parse(full).root;
    if(full===root||/^[\\/]{2}/.test(full)||full.slice(root.length).includes(':'))bad();
    return full;
  });
  // Reject mapped and remote volumes before accessing any selected path.
  if(process.platform==='win32'){
    const drives=[...new Set(resolved.map(s=>s.slice(0,1)))].join('');
    if(!/^[A-Za-z]+$/.test(drives))bad();
    try{
      execFileSync(path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe'),
        ['-NoLogo','-NonInteractive','-NoProfile','-Command',
        '$ErrorActionPreference="Stop";foreach($d in $env:SG_DRIVES.ToCharArray()){if([int]([IO.DriveInfo]::new([string]$d).DriveType) -notin 2,3){exit 1}}'],
        {env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.SystemRoot,SG_DRIVES:drives},
         windowsHide:true,stdio:'ignore',timeout:12000});
    }catch{bad();}
  }
  for(const full of resolved){
    let here=path.parse(full).root;
    for(const part of full.slice(here.length).split(path.sep)){
      if(process.platform==='win32'&&(/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(part)||/[. ]$/.test(part)))bad();
      here=path.join(here,part);
      if(fs.lstatSync(here,{throwIfNoEntry:false})?.isSymbolicLink())bad();
    }
  }
  return resolved;
}
function bytes(file,max){
  const stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.size>max)bad();
  return fs.readFileSync(file);
}
function directory(root){
  const files=[],pending=[''];
  let skipped=0,visited=0;
  while(pending.length){
    const sub=pending.pop(),dir=path.join(root,sub);
    if(++visited>10000)throw Error('LIMIT');
    let list;
    try{list=fs.readdirSync(dir,{withFileTypes:true});}
    catch{if(!sub)bad();skipped++;continue;}
    for(const entry of list){
      if(!folderOK(entry.name))continue;
      const rel=sub?sub+'/'+entry.name:entry.name;
      if(entry.isSymbolicLink()){skipped++;continue;}
      if(entry.isDirectory()){pending.push(rel);continue;}
      if(!kind(rel))continue;
      if(!entry.isFile()){skipped++;continue;}
      if(files.length>=COUNT)throw Error('LIMIT');
      files.push({path:rel,read:()=>bytes(path.join(root,rel),LIMIT)});
    }
  }
  return {scope:path.basename(root),files,skipped};
}
const inside=(p,base)=>{
  const rel=path.relative(base,p);
  return !rel||(!path.isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+path.sep));
};
function ensureOutput(root,out){
  if(inside(out,root))throw Error('OUT');
  for(let p=root;p!==path.dirname(p);p=path.dirname(p)){
    if(path.basename(p).toLowerCase()==='audit'&&inside(out,p))throw Error('OUT');
  }
}
function saveReview(out,review,page,candidate,extra){
  fs.mkdirSync(out,{recursive:true});
  const dest=fs.mkdtempSync(path.join(out,review.date+'-'));
  const save=(name,value)=>fs.writeFileSync(path.join(dest,name),typeof value==='string'?value:JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600});
  save('defense.html',page);
  save('defense.json',review);
  if(candidate)save('candidate.json',candidate);
  for(const [name,value] of Object.entries(extra??{}))if(value)save(name,value);
  console.log('报告目录 '+dest);
  return path.join(dest,'defense.html');
}

// The manifest is the only source of projects. Never guess from adjacent folders.
function activeProjects(home,config,out){
  const [file]=paths([config??path.join(home,'active.local.json')]);
  let data;
  try{
    if(!/\.json$/i.test(file))throw Error();
    data=JSON.parse(bytes(file,128*1024).toString('utf8').replace(/^\uFEFF/,''));
  }catch{throw Error('PROJECTS');}
  if(!Array.isArray(data?.projects)||Object.keys(data).length!==1||
    !data.projects.length||data.projects.length>100)throw Error('PROJECTS');
  const names=new Set(),roots=new Set();
  const projects=data.projects.map(p=>{
    const value=p?.root;
    if(typeof value!=='string'||!value.trim()||value!==value.trim()||
      /^[\\/]{2}|^[a-z][a-z0-9+.-]+:|^[a-z]:(?![\\/])|[\p{C}]/iu.test(value)||
      Object.keys(p).some(k=>!['root','name','type','features'].includes(k)))throw Error('PROJECTS');
    const root=path.resolve(path.dirname(file),value);
    const name=p.name===undefined?path.basename(root):p.name;
    if(typeof name!=='string'||!name.trim()||name!==name.trim()||!folderOK(name)||
       !/^[\p{L}\p{N}_. -]{1,80}$/u.test(name)||names.has(name.toLowerCase()))throw Error('PROJECTS');
    const key=process.platform==='win32'?root.toLowerCase():root;
    if(roots.has(key)||inside(home,root)||inside(root,out))throw Error('PROJECTS');
    ensureOutput(root,out);
    names.add(name.toLowerCase());
    roots.add(key);
    return {...p,name,root};
  });
  paths(projects.map(p=>p.root));
  return projects;
}
function showReport(file){
  if(process.platform==='win32'){
    try{
      execFileSync(path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe'),
        ['-NoLogo','-NoProfile','-NonInteractive','-Command',"$ErrorActionPreference='Stop'; Invoke-Item -LiteralPath $env:SG_REPORT"],
        {env:{...process.env,SG_REPORT:file},windowsHide:true,stdio:'ignore',timeout:15000});
    }catch{throw Error('OPEN');}
    return;
  }
  if(process.platform==='darwin'){
    try{
      execFileSync('/usr/bin/open',[file],{stdio:'ignore',timeout:15000});
    }catch{throw Error('OPEN');}
    return;
  }
  throw Error('OPEN');
}

async function activeReview(home,{config,out:target,open,'config-only':configOnly,'full-chain':fullChain,'fail-on':failOn,suppressions},runScan){
  const gate=failOn??'any';
  if(!['any','never','warning','error'].includes(gate))throw Error('USAGE');
  const [out]=paths([target??path.join(home,'reports')]);
  const suppressionsFile=suppressions?paths([suppressions])[0]:path.join(home,'suppressions.local.json');
  const selected=activeProjects(home,config,out);
  const singleProject=selected.length===1;
  const previousReport=configOnly?null:findPreviousActiveReport(out,singleProject?selected[0].name:undefined);
  const date=new Date().toLocaleDateString('sv-SE');
  const tStart=Date.now();
  const projects=[],available=[];
  for(const project of selected){
    const {name:scope,root}=project;
    try{
      const input=directory(root);
      available.push(project);
      const {review}=await inspectDefense({...input,scope,active:true});
      if(!configOnly&&review.findings.some(f=>f.rule==='FILE-07')){
        projects.push({scope,applicable:false,checked:review.checked});
        console.log(scope+'　无适用的专项配置');
      }else{
        projects.push(review);
        console.log(summary(review));
      }
    }catch(e){
      const message=e.message==='LOCAL'?'目录不存在或不可读，请核对本机项目清单。':explain(e);
      projects.push({scope,complete:false,message});
      console.error(scope+'　'+message);
    }
  }
  let code=Math.max(...projects.map(p=>p.applicable===false?0:exitCode(p)));
  const review={format:'sg-active-v3',date,configurationComplete:code!==2,projects};
  if(!configOnly){
    console.log('本次离线安全检查　'+available.length+' / '+projects.length+' 个项目');
    const onProgress=({stage,phase,index,total,name,elapsedMs,count,errors})=>{
      const tag=stage==='trivy'?'Trivy':'Semgrep';
      if(phase==='start')console.log(`  [${index}/${total}] ${tag} 正在检查 ${name} ...`);
      else if(phase==='done'){
        const sec=(elapsedMs/1000).toFixed(1)+'s';
        console.log(`  [${index}/${total}] ${tag} 完成 ${name} (${sec}, 命中 ${count} 项${errors?', 异常 '+errors+' 项':''})`);
      }
    };
    try{
      review.scan=await runScan(available,{onProgress});
    }catch{
      review.scan={complete:false,projects:[],rows:[],message:'无法加载离线检查模块，请确认已安装完整的 Source Guard 和本地依赖。'};
    }
    if(Array.isArray(review.scan.rows)){
      const {activeRows,suppressedRows,diff}=applyBaselineAndSuppressions(review.scan.rows,{
        suppressionsFile,previousReport,today:date
      });
      review.scan.rows=activeRows;
      review.scan.suppressed=suppressedRows;
      review.scan.diff=diff;
      const elapsed=((Date.now()-tStart)/1000).toFixed(1)+'s';
      const trend=diff.hasBaseline
        ?`新增 ${diff.newCount} / 存量 ${diff.existingCount} / 已修复 ${diff.fixedCount} / 已豁免 ${diff.suppressedCount}`
        :`有效命中 ${activeRows.length} 项 / 已豁免 ${diff.suppressedCount} 项`;
      console.log(`本次扫描总耗时 ${elapsed}　${trend}`);
      if(diff.expiredSuppressions)console.error(`注意：suppressions.local.json 中有 ${diff.expiredSuppressions} 条已过期豁免，已恢复告警检查。`);
      if(diff.invalidSuppressions)console.error(`注意：豁免清单中有 ${diff.invalidSuppressions} 条格式无效，已忽略。`);
    }
    if(!review.scan.complete||available.length!==projects.length)code=2;
    else if(gateTriggered(review.scan.rows,gate))code=Math.max(1,code);
    if(review.scan.message)console.error(review.scan.message);
  }
  review.complete=code!==2;
  if(fullChain){
    if(available.length>1)review.chain=buildChainView(review);
    else console.warn('可读取的项目不足两个，已跳过 --full-chain，仅报告各项目的检查结果。');
  }
  const extra=review.scan?.reviewHtml?{'review.html':review.scan.reviewHtml}:null;
  const file=saveReview(out,review,activePage(review),null,extra);
  if(open)showReport(file);
  return code;
}

export async function defenseCLI(args,home,runScan){
  if(args.length===1&&['help','--help'].includes(args[0])){console.log(messages.USAGE);return 0;}
  try{
    let options;
    try{
      const parsed=parseArgs({args,tokens:true,options:{...Object.fromEntries(['root','baseline','input','out','config','fail-on','suppressions'].map(k=>[k,{type:'string'}])),
        active:{type:'boolean'},'config-only':{type:'boolean'},'full-chain':{type:'boolean'},open:{type:'boolean'},'report-only':{type:'boolean'}}});
      if(parsed.tokens.length!==Object.keys(parsed.values).length)throw Error();
      options=parsed.values;
    }catch{throw Error('USAGE');}
    if(Object.values(options).some(v=>!v))throw Error('USAGE');
    if(!args.length||options.active){
      if(options.root||options.input||options.baseline||options['report-only'])throw Error('USAGE');
      return await activeReview(home,options,runScan);
    }
    if(options.open||options.config||options['config-only']||options['full-chain']||options['fail-on']||options.suppressions||(!options.root&&!options.input)||(options.baseline&&!options.root))throw Error('USAGE');
    const {'report-only':reportOnly,...pathsOnly}=options;
    const params={...pathsOnly,out:options.out??path.join(home,'reports')};
    const resolved=paths(Object.values(params));
    const {root,baseline,input,out}=Object.fromEntries(Object.keys(params).map((k,i)=>[k,resolved[i]]));
    if(root)ensureOutput(root,out);
    if((input&&!/\.(jsonl|ndjson|log)$/i.test(input))||(baseline&&!/\.json$/i.test(baseline)))throw Error('INPUT');
    const {review,candidate}=await inspectDefense({
      ...(root?directory(root):{}),baseline:baseline&&bytes(baseline,LIMIT),log:input&&bytes(input,LOG_LIMIT)
    });
    review.date=new Date().toLocaleDateString('sv-SE');
    console.log(summary(review));
    saveReview(out,review,reportPage(review),reportOnly?null:candidate);
    return exitCode(review);
  }catch(err){console.error(explain(err));return args.includes('--open')?3:2;}
}
