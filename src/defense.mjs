// Browser and CLI share a read-only audit. File content never enters the model.
import { parseDocument, LineCounter } from 'yaml';
import {composePolicy, dockerfilePolicy, servicePolicy, gatewayPolicy, policyAudit} from './defense-policy.mjs';
import {webmanPolicy} from './defense-webman.mjs';

const webConfig=/(?:^|\/)config(?:Lite)?\/(?:middleware|ipBan|leakyBucket|app|loginSecurity)\.php$/;
const extra=/(?:^|\/)config(?:Lite)?\/(?:app|loginSecurity)\.php$/;
const parent=path=>path.slice(0,path.lastIndexOf('/'));

export const LIMIT=8*1024*1024, LOG_LIMIT=32*1024*1024, COUNT=2000;
const compose=/^(?:docker-)?compose(?:[.-][\w-]+)*\.ya?ml$/i;
const dockerfile=/(?:^|\/)Dockerfile(?:[.-][\w-]+)*$/i;
const unit=/(?:^|\/)[\w.-]+\.service$/i;
const collector=/^(?:(?:agent|otel|otelcol|otel-collector|collector|opentelemetry)[\w.-]*|config-binary)\.ya?ml$/i;
const ignored=/^(?:node_modules|vendor|dist|build|reports|coverage|out|target|\.git)$/i;
const forbidden=/(?:^|[._-])(?:secrets?|credentials?|passwords?|tokens?|private[-_]?keys?|env)(?:[._-]|$)/i;
export const decode=buf=>new TextDecoder('utf-8',{fatal:true}).decode(buf);
export const folderOK=s=>!!s && !ignored.test(s) && (!s.startsWith('.')||s==='.github') &&
  !forbidden.test(s) && !/[\p{C}<>:"\\|?*/]/u.test(s);
export function kind(rel) {
  const parts=rel.split('/'), name=parts.pop();
  if(!parts.every(folderOK)||!folderOK(name))return;
  if(compose.test(name))return '编排';
  if(collector.test(name))return '采集';
  if(/^(?:Caddyfile(?:[.-][\w-]+)*|nginx\.conf)$/i.test(name))return '网关';
  if(/(?:^|\/)config(?:Lite)?\/(?:middleware|route|ipBan|throttle|leakyBucket|app|loginSecurity)\.php$/i.test(rel))return '分发';
  if(/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)||/^Dockerfile(?:[.-][\w-]+)*$/i.test(name))return '发布';
  if(/^(?:(?:collector|install|start-up|docker-entrypoint|deploy|ziptoctl)\.sh|[\w.-]+\.(?:service|timer))$/i.test(name))return '运行脚本';
  if(/^(?:package\.json|composer\.json|go\.mod|pyproject\.toml)$/i.test(name))return '依赖声明';
  if(/^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|composer\.lock|go\.sum|Podfile\.lock|Gemfile\.lock|poetry\.lock|Cargo\.lock|gradle\.lockfile)$/i.test(name))return '依赖锁';
}
const level={issue:'配置问题',manual:'人工复核',signal:'异常信号',review:'变更待审',gap:'证据不足',error:'未完成',optional:'可选对照'};
export const label=key=>level[key];
const object=x=>!!x&&typeof x==='object'&&!Array.isArray(x);
const id='sg-defense-v1';
const digest=async bytes=>Array.from(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256',bytes)),
  x=>x.toString(16).padStart(2,'0')).join('');
function reference(raw,scope) {
  if(!raw)return;
  if(raw.length>LIMIT)throw Error('BASELINE');
  let data;
  try{data=JSON.parse(decode(raw));}catch{throw Error('BASELINE');}
  if(!object(data)||data.format!==id||data.scope!==scope||!Array.isArray(data.files)||
    !data.files.length||data.files.length>COUNT)throw Error('BASELINE');
  const map=new Map();
  for(const f of data.files){
    if(!object(f)||typeof f.path!=='string'||!kind(f.path)||map.has(f.path)||
       typeof f.sha256!=='string'||!/^[a-f0-9]{64}$/.test(f.sha256))throw Error('BASELINE');
    map.set(f.path,f.sha256);
  }
  return {map,expanded:data.policy===1};
}

function yaml(bytes){
  const lc=new LineCounter();
  if(bytes.length>1024*1024)throw Error('YAML_SIZE');
  const doc=parseDocument(decode(bytes),{lineCounter:lc,logLevel:'silent',uniqueKeys:true});
  if(doc.errors.length||doc.warnings.length)throw Error('YAML');
  const data=doc.toJS({maxAliasCount:30});
  if(!object(data))throw Error('YAML');
  return {data,line(keys){
    const at=doc.getIn(keys,true)?.range?.[0];
    return at===undefined?'':' L'+lc.linePos(at).line;
  }};
}

// Only correlate statically named, same-directory bind mounts. No include,
// interpolation, dereferencing paths in YAML, or executing Compose.
function mounts({data,line},file,add){
  const found=[];
  if(!object(data.services))return found;
  for(const [name,s] of Object.entries(data.services)){
    if(!Array.isArray(s?.volumes))continue;
    for(const [i,v] of s.volumes.entries()){
      const src=typeof v==='string'?v.split(':')[0]:v?.type==='bind'?v.source:null;
      if(typeof src!=='string'||!collector.test(src.split('/').at(-1)))continue;
      const pos=file+line(['services',name,'volumes',i]);
      if(!src.startsWith('./')||src.slice(2).includes('/')||!kind(src.slice(2))){
        add('gap','OBS-01',pos,'无法静态对应采集模板','只支持同目录的相对路径挂载。请核对发布时采用的配置。');
        continue;
      }
      found.push([file.slice(0,file.lastIndexOf('/')+1)+src.slice(2),pos]);
    }
  }
  return found;
}
function pipelines(bytes,file,add){
  const {data,line}=yaml(bytes),pipes=data.service?.pipelines;
  const seen=new Set(),valid=new Set();
  if(!object(pipes)||!Object.keys(pipes).length){
    add('gap','OBS-02',file,'未识别到独立采集管道','确认是否使用合并配置或外部注入。');
    return [];
  }
  for(const [key,p] of Object.entries(pipes)){
    const type=key.split('/')[0],base=['service','pipelines',key];
    if(!['logs','metrics','traces'].includes(type))continue;
    seen.add(type);
    let ok=true;
    for(const part of ['receivers','processors','exporters']){
      const ids=p?.[part], optional=part==='processors';
      if(ids==null&&optional)continue;
      const loc=file+(line([...base,part])||line(base));
      if(!Array.isArray(ids)||(!optional&&!ids.length)||ids.some(x=>typeof x!=='string'||x.includes('$'))){
        ok=false;
        add('gap','OBS-03',loc,type+' 管道的 '+part+' 列表无法确认','核对配置合并或变量替换后的组件清单。');
        continue;
      }
      if(ids.some(x=>!object(data[part])||!Object.hasOwn(data[part],x))){
        ok=false;
        add('issue','OBS-04',loc,type+' 管道引用了本文件未声明的 '+part+' 组件',
          '对照引用与声明。若部署会合并多份配置，需以最终配置复核，不据此判定服务故障。');
      }
    }
    if(ok)valid.add(type);
  }
  if(!seen.has('logs'))add('gap','OBS-05',file,'当前模板未提供日志管道证据','若由其他采集器负责，核对一条脱敏样本的检索记录。');
  return [...valid].sort();
}

function access(bytes,add){
  const counts={valid:0,invalid:0,denied:0,limited:0,errors:0};
  let firstBad;
  const text=decode(bytes);
  let pos=0,number=0;
  while(pos<text.length){
    if(++number>500000)throw Error('LIMIT');
    const end=text.indexOf('\n',pos);
    const s=text.slice(pos,end===-1?text.length:end);
    pos=end===-1?text.length:end+1;
    if(!s.trim())continue;
    let row;
    try{row=JSON.parse(s);}catch{}
    const status=row?.status;
    if(!Number.isInteger(status)||status<100||status>599||
       (typeof row.logger==='string'&&row.logger.startsWith('http.')&&!row.logger.startsWith('http.log.access'))){
      firstBad??=number;counts.invalid++;continue;
    }
    counts.valid++;
    if(status===401||status===403)counts.denied++;
    if(status===429)counts.limited++;
    if(status>=500)counts.errors++;
  }
  if(counts.invalid)add('error','LOG-01','访问日志 L'+firstBad,'无法统计 '+counts.invalid+' 行','仅纳入每行一个对象、status 为 100–599 整数的访问记录。');
  if(!counts.valid)add('error','LOG-07','访问日志','没有有效记录','提供非空、已脱敏的 JSON Lines 访问记录。');
  else if(counts.valid<100)add('gap','LOG-02','访问日志','有效样本不足 100 条','仅展示计数，不判断响应占比。');
  else for(const [field,codes,pct,code,advice] of [
    ['denied','401/403',20,'LOG-03','对照正常认证失败基线、权限变更与共享出口影响。'],
    ['limited','429',5,'LOG-04','核对批量任务、重试量及现有限流策略。'],
    ['errors','5xx',5,'LOG-05','对照发布和上游健康记录，排除服务故障。']
  ]){
    const n=counts[field],total=counts.valid;
    if(n*100>=pct*total)add('signal',code,'访问日志',codes+' 响应 '+n+'/'+total+'，达到参考线 '+pct+'%',advice);
  }
  return counts;
}

export async function inspectDefense({scope,files=[],baseline,log,skipped=0,active=false}){
  if((active&&(baseline||log))||(!scope&&!log))throw Error('INPUT');
  if(scope&&!folderOK(scope))throw Error('INPUT');
  if(files.length>COUNT)throw Error('LIMIT');
  const baselineData=reference(baseline,scope),previous=baselineData?.map;
  const findings=[],configs=[],current=[],used=new Map(),templates=new Map();
  let partial=skipped>0,total=0;
  const add=(state,rule,location,reason,verify)=>{
    if(active&&state==='optional')return;
    if(state==='error')partial=true;
    if(findings.length>=3000)throw Error('LIMIT');
    findings.push({state,rule,location,reason,verify});
  };
  if(skipped)add('error','FILE-01','目录','有 '+skipped+' 个目录、链接或文件未读取','检查本地副本的访问权限，使用普通文件。');
  const audit=policyAudit(add),declarations=new Map(),dirs=new Set();
  // Read app/login settings only next to a middleware or dispatch configuration.
  for(const {path} of files)if(webConfig.test(path)&&!extra.test(path)&&kind(path))dirs.add(parent(path));
  const names=new Set();
  for(const {path,read} of [...files].sort((a,b)=>a.path.localeCompare(b.path))){
    const category=kind(path);
    const extraPolicy=dockerfile.test(path)?dockerfilePolicy:unit.test(path)?servicePolicy:category==='网关'?gatewayPolicy:null;
    if(active&&!extraPolicy&&category!=='编排'&&category!=='采集'&&!webConfig.test(path))continue;
    if(!category||(extra.test(path)&&!dirs.has(parent(path))))continue;
    if(names.has(path))throw Error('INPUT');
    names.add(path);
    let bytes;
    try{bytes=await read();if(bytes.length>LIMIT)throw Error();}
    catch{add('error','FILE-02',path,'文件未读取或超出上限','确认文件可读且不超过 8 MiB。');continue;}
    total+=bytes.length;
    if(total>128*1024*1024)throw Error('LIMIT');
    current.push(active?{path}:{path,sha256:await digest(bytes)});
    if(extraPolicy){
      let source;
      try{
        if(bytes.length>1024*1024)throw Error();
        source=decode(bytes);
      }catch{add('error','FILE-08',path,'构建或服务配置无法读取','核对 UTF-8 及 1 MiB 解析上限。');continue;}
      extraPolicy(source,path,audit);
    }
    if(category==='采集')templates.set(path,bytes);
    if(webConfig.test(path)){
      try{
        if(bytes.length>1024*1024)throw Error();
        declarations.set(path,decode(bytes));
      }catch{add('error','FILE-06',path,'分发配置无法读取','核对 UTF-8 及 1 MiB 解析上限。');}
    }
    if(category==='编排'){
      let doc;
      try{doc=yaml(bytes);}
      catch{add('error','FILE-03',path,'编排文件无法完整解析','核对 UTF-8、YAML 语法及 1 MiB 解析上限。');continue;}
      composePolicy(doc,path,audit);
      for(const [name,pos] of mounts(doc,path,add))if(!used.has(name))used.set(name,pos);
    }
  }
  for(const dir of [...dirs].sort())webmanPolicy(dir,declarations,audit);
  const policy=audit.result();
  for(const [file,pos] of used){
    if(!templates.has(file)){
      add('gap','OBS-06',pos,'未在所选材料中对应到挂载的采集文件','核对本地材料是否齐全，或由发布流程另行提供。');
      continue;
    }
    try{configs.push({path:file,pipelines:pipelines(templates.get(file),file,add)});}
    catch{add('error','FILE-04',file,'采集文件无法完整解析','核对 YAML 及 1 MiB 解析上限，或使用合并模板。');}
  }
  if(scope&&!used.size&&policy.compose)add('optional','OBS-07','目录','没有识别到采集配置挂载','本次只对照选中的编排模板，不推断现场的日志采集情况。');
  if(active&&!partial&&!policy.rules.length&&!configs.length){
    add('error','FILE-07','目录','没有可判断的配置项','请确认此目录含适用的 Compose、Webman、Dockerfile 或 systemd 服务声明。仅有其他类型文件不能判定已完成检查。');
  }
  if(!active&&scope&&!current.length&&!previous)add('error','FILE-05','目录','没有读到可核对的关键文件','请选包含网关、编排、发布或依赖锁文件的本地项目。');
  if(previous&&!partial){
    const verify='对照发布单、提交和审批记录。只在确认变更后另存新基准。';
    for(const f of current){
      if(!baselineData.expanded&&extra.test(f.path)&&!previous.has(f.path))add('gap','BASE-04',f.path,'旧基准没有记录此类配置','本次已纳入配置核对。先核实内容，再决定是否更新基准。');
      else if(!previous.has(f.path))add('review','BASE-01',f.path,'新增关键文件',verify);
      else if(previous.get(f.path)!==f.sha256)add('review','BASE-02',f.path,'文件内容变化',verify);
      previous.delete(f.path);
    }
    for(const path of previous.keys())add('review','BASE-03',path,'基准文件在本次目录中缺失','先确认目录完整、范围一致，再核对删除审批。');
  }else if(scope)add(previous?'gap':'optional','BASE-00','目录',previous?'读取不完整，已暂停变更对比':'没有指定可信基准',
    '使用独立保存的已批准基准。首次生成的清单需人工确认，不代表可信。');
  const compared=!!previous&&!partial;
  const candidate=!active&&!partial&&current.length?{format:id,scope,policy:1,files:current}:null;
  let stats=null;
  if(log){
    try{if(log.length>LOG_LIMIT)throw Error();stats=access(log,add);}
    catch{add('error','LOG-00','访问日志','日志超过上限或不是有效 UTF-8 文本','每份 JSON Lines 文件最多 32 MiB、50 万行。');}
  }else add('optional','LOG-06','访问日志','未提供访问日志','仅审查本地静态文件，无法判断运行期间的响应分布。');
  const counts=Object.fromEntries(Object.keys(level).map(k=>[k,findings.filter(f=>f.state===k).length]));
  const inventory={};
  for(const f of current){const k=kind(f.path);inventory[k]=(inventory[k]||0)+1;}
  const review={format:id,...(active?{active:true}:{}),inventory,scope:scope||'日志复核',complete:!partial,checked:current.length,compared,
    configs,policy,stats,counts,findings:findings.sort((a,b)=>Object.keys(level).indexOf(a.state)-Object.keys(level).indexOf(b.state))};
  return {review,candidate:partial?null:candidate};
}
