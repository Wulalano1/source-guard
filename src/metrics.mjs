import { describe, extensions, languages, riskCategories, supports } from './catalog.mjs';
import { sdkRules } from './sdk.mjs';
import { safePhpScope } from './php-scope.mjs';

// Count directories once at the boundary. Never descend into an excluded tree
// to estimate file counts. Never export arbitrary extensions or rejected names.
export const exclusionLabels = Object.freeze({
  hidden:'点号开头', link:'链接或联接', sensitive:'文件名策略',
  dependency:'第三方依赖', build:'构建、缓存或报告目录', test:'测试或示例目录',
  generated:'生成文件、声明或测试文件', unsupported:'未支持的文件类型', special:'其他条目',
});
export const errorLabels = Object.freeze({
  PROJECT_DIRECTORY_UNAVAILABLE:'项目目录不可用', DIRECTORY_UNREADABLE:'目录读取失败',
  FILE_UNREADABLE_OR_TOO_LARGE:'读取失败或超限', FILE_TOO_LARGE:'文件超过 2 MiB',
  FILE_BINARY:'文件含二进制数据', FILE_ENCODING:'文件并非有效 UTF-8',
  NO_APPLICABLE_POLICY:'该语言没有适用的引擎规则', QUALITY_PARSE_ERROR:'JS/TS 解析失败',
  QUALITY_ANALYSIS_ERROR:'JS/TS 本地检查异常', QUALITY_UNSUPPORTED_LANGUAGE:'本地解析器不支持',
  INVALID_ENGINE_RECORD:'引擎结果无效', POLICY_NOT_CHECKED:'引擎未返回文件检查记录',
  POLICY_ENGINE_PARTIAL:'引擎批次存在异常或跳过规则', OTHER:'其他异常',
});
const knownFormats = new Set('vue svelte twig erb css less scss sass json jsonc yaml yml xml lock md txt sql conf ini htm dart cshtml cpp h hpp m mm gradle toml jsp htmlx tf svg png webp gif jpg jpeg map'.split(' '));
export function newMetrics() {
  return { types:{}, excluded:{}, unsupported:{}, engine:{ batches:0, errors:0, skippedRules:0, affectedFiles:0 } };
}
export function exclude(stats, reason, item, ext) {
  const metrics=stats.coverage;
  if (!metrics) return;
  const row=metrics.excluded[reason]??={files:0,directories:0,other:0};
  row[item.isDirectory()?'directories':item.isFile()?'files':'other']++;
  if(reason==='unsupported'){
    const format=!ext?'无扩展名':knownFormats.has(ext)?'.'+ext:'其他';
    metrics.unsupported[format]=(metrics.unsupported[format]??0)+1;
  }
}
export function candidate(stats,ext) {
  if(!stats.coverage)return;
  const type=stats.coverage.types[ext]??={files:0,checked:0};
  type.files++;
}
export function recordEngine(metrics,result){
  const engine=metrics.engine;
  engine.batches++;
  engine.errors+=result.engineErrors??result.errors??0;
  engine.skippedRules+=result.skippedRules??0;
  engine.affectedFiles+=new Set(result.invalid).size;
}

const js = lang => lang==='javascript'||lang==='typescript';
export function finishMetrics(p,{rules,quality}){
  const m=p.coverage;
  const counts=new Map();
  for(const [ext, row] of Object.entries(m.types)){
    const lang=extensions[ext];
    if(!counts.has(lang))counts.set(lang,{language:lang,files:0,checked:0,applicable:0,findings:0});
    const entry=counts.get(lang);
    entry.files+=row.files;
    entry.checked+=row.checked;
  }
  const categories=new Map();
  m.applicable=0;
  function add(category, matches){
    if(!categories.has(category))categories.set(category,{category,enabled:0,applicable:0,findings:0});
    const row=categories.get(category);
    row.enabled++;
    let relevant=false;
    for(const [lang,entry] of counts)if(matches(lang)){entry.applicable++;relevant=true;}
    if(relevant){row.applicable++;m.applicable++;}
  }
  for(const category of riskCategories)categories.set(category,{category,enabled:0,applicable:0,findings:0});
  for(const rule of rules)add(describe(rule).category,lang=>supports(rule,lang));
  for(const rule of [...sdkRules,...quality])add(rule.category,js);
  for(const row of p.findings){
    const lang=extensions[row.path.split('.').at(-1).toLowerCase()];
    const entry=counts.get(lang);
    if(entry)entry.findings++;
    const group=categories.get(row.category);
    if(group)group.findings++;
  }
  m.languages=[...counts.values()].sort((a,b)=>b.files-a.files||a.language.localeCompare(b.language));
  m.categories=[...categories.values()].sort((a,b)=>b.findings-a.findings||b.applicable-a.applicable||b.enabled-a.enabled);
  m.errors={};
  for(const error of p.errors){
    const code=Object.hasOwn(errorLabels,error)?error:'OTHER';
    m.errors[code]=(m.errors[code]??0)+1;
  }
}

// Allow-list summaries as well as diagnostics. This also keeps older reports
// without these fields readable without inventing zeroes for missing telemetry.
const number = value => Number.isSafeInteger(value)&&value>=0 ? value : null;
const fields = (row,keys) => Object.fromEntries(keys.map(k=>[k,number(row?.[k])]));
const safeMap = (map,accept,value) => Object.fromEntries(Object.entries(map??{}).filter(([k])=>accept(k)).map(([k,v])=>[k,value(v)]));
const rows = values => Array.isArray(values)?values:[];
const categoryNames = new Set([...riskCategories, '代码规范','其他安全类别','代码缺陷',...sdkRules.map(r=>r.category)]);
export function safeMetrics(m){
  if(!m||!Array.isArray(m.languages)||!Array.isArray(m.categories))return null;
  const phpScope=safePhpScope(m.phpScope);
  return {
    ...(phpScope?{phpScope}:{}),
    applicable:number(m.applicable),
    engine:fields(m.engine,['batches','errors','skippedRules','affectedFiles']),
    types:safeMap(m.types,k=>Object.hasOwn(extensions,k),row=>fields(row,['files','checked'])),
    excluded:safeMap(m.excluded,k=>Object.hasOwn(exclusionLabels,k),row=>fields(row,['files','directories','other'])),
    unsupported:safeMap(m.unsupported,k=>k==='其他'||k==='无扩展名'||(k.startsWith('.')&&knownFormats.has(k.slice(1))),number),
    errors:safeMap(m.errors,k=>Object.hasOwn(errorLabels,k),number),
    languages:rows(m.languages).filter(r=>languages.has(r?.language)).map(r=>({language:r.language,...fields(r,['files','checked','applicable','findings'])})),
    categories:rows(m.categories).filter(r=>categoryNames.has(r?.category)).map(r=>({category:r.category,...fields(r,['enabled','applicable','findings'])})),
  };
}
export function safeRevision(r){
  if(!r)return null;
  const commit=typeof r.commit==='string'&&/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(r.commit)?r.commit:null;
  const branch=typeof r.branch==='string'&&/^[\p{L}\p{N}._+/-]{1,255}$/u.test(r.branch)?r.branch:null;
  return {state:commit?'available':r.state==='unversioned'?'unversioned':'unknown',
    branch,commit,dirty:null,detached:!!commit&&r.detached===true};
}
