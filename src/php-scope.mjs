import { supports, validId } from './catalog.mjs';

// Reporting only. A missing dependency signal must never disable a rule.
const known = new Set([
  'slim/slim','slim/psr7','php-di/php-di','php-di/slim-bridge','illuminate/database',
  'laravel/framework','symfony/framework-bundle','symfony/symfony','doctrine/orm',
  'doctrine/dbal','roots/wordpress','johnpbloch/wordpress','wordpress/wordpress','aliyuncs/oss-sdk-php'
]);
const families = ['PHP 通用','Slim','阿里云 OSS','Laravel','WordPress 插件','Symfony','Doctrine','其他'];
const labels = {
  generic:'通用', matched:'依赖匹配', conditional:'取决于写法', noEvidence:'未见对应依赖', unknown:'待确认'
};
const states = {
  available:'只核对 composer.lock 中的生产依赖。',
  missing:'未找到可用的 composer.lock，框架适用性待确认。',
  multiple:'项目内有多个 composer.lock，需按服务分别核对。',
  unrelated:'有 PHP 文件位于锁文件所在目录之外，需按服务分别核对。',
  invalid:'锁文件不可读、格式异常或超过 8 MiB，框架适用性待确认。'
};
const version = v => typeof v==='string' && /^v?\d{1,6}(?:\.\d{1,6}){1,3}$/.test(v) ? v.replace(/^v/,'') : null;
export function parseComposer(bytes) {
  const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  if(!Array.isArray(data?.packages))throw Error('INVALID_COMPOSER_LOCK');
  const packages=new Map();
  for(const item of data.packages){
    if(typeof item?.name!=='string'||!item.name||typeof item.version!=='string'||!item.version)
      throw Error('INVALID_COMPOSER_LOCK');
    if(!known.has(item.name))continue;
    if(packages.has(item.name))throw Error('INVALID_COMPOSER_LOCK');
    packages.set(item.name,version(item.version));
  }
  return {state:'available',components:[...known].filter(name=>packages.has(name))
    .map(name=>({name,version:packages.get(name)}))};
}

const genericIds = new Set(['team.PHP-REQUEST-LOG','generic.unicode.security.bidi.contains-bidirectional-characters']);
const eloquent = new Set([
  'php.laravel.security.laravel-dangerous-model-construction.laravel-dangerous-model-construction',
  'php.laravel.security.laravel-sql-injection.laravel-sql-injection'
]);
function classify(id,deps) {
  if(id.startsWith('php.lang.security.')||genericIds.has(id))return ['PHP 通用','generic'];
  const check=(family,...names)=>[family,!deps?'unknown':names.some(n=>deps.has(n))?'matched':'noEvidence'];
  if(id.startsWith('php.laravel.')){
    if(eloquent.has(id)&&deps?.has('illuminate/database')&&!deps.has('laravel/framework'))
      return ['Laravel','conditional'];
    return check('Laravel','laravel/framework');
  }
  if(id.startsWith('php.wordpress-plugins.'))return check('WordPress 插件','roots/wordpress','johnpbloch/wordpress','wordpress/wordpress');
  if(id.startsWith('php.symfony.'))return check('Symfony','symfony/framework-bundle','symfony/symfony');
  if(id.startsWith('php.doctrine.security.audit.doctrine-dbal-'))return check('Doctrine','doctrine/dbal');
  if(id.startsWith('php.doctrine.security.audit.doctrine-orm-'))return check('Doctrine','doctrine/orm');
  if(id.startsWith('php.slim.')||id==='team.SLIM-ERROR-DETAILS')return check('Slim','slim/slim');
  if(id==='team.SLIM-PSR7-CORS')return check('Slim','slim/psr7');
  if(id==='team.PHP-OSS-WRITE-ACL')return check('阿里云 OSS','aliyuncs/oss-sdk-php');
  return ['其他','unknown'];
}
function totals(rows) {
  const t={total:0,generic:0,matched:0,conditional:0,noEvidence:0,unknown:0};
  for(const r of rows){t[r.status]+=r.count;t.total+=r.count;}
  return t;
}
function summarize(state,components,rows) {
  return {state,components,rows,counts:totals(rows),community:totals(rows.map(r=>({...r,count:r.added})))};
}
export function phpScope(rules,manifest,communityIds=[]) {
  const {state,components=[]}=manifest;
  const deps=state==='available'?new Set(components.map(c=>c.name)):null;
  const community=new Set(communityIds),details=[],groups=new Map();
  for(const r of rules){
    if(r.metadata?.category!=='security'||!supports(r,'php'))continue;
    const [family,status]=classify(r.id,deps);
    const key=family+' '+status;
    if(!groups.has(key))groups.set(key,{family,status,count:0,added:0});
    const row=groups.get(key);
    const added=community.has(r.id);
    row.count++;
    if(added)row.added++;
    details.push({id:r.id,family,status,added});
  }
  const rows=[...groups.values()].sort((a,b)=>families.indexOf(a.family)-families.indexOf(b.family)||a.status.localeCompare(b.status));
  return {summary:summarize(state,components,rows),details};
}

// Reconstruct summaries from fixed labels and numeric fields when re-rendering a report.
export function safePhpScope(value) {
  if(typeof value?.state!=='string'||!Object.hasOwn(states,value.state)||
    !Array.isArray(value.rows)||!Array.isArray(value.components))return null;
  const rows=[];
  for(const r of value.rows){
    if(!families.includes(r?.family)||typeof r.status!=='string'||!Object.hasOwn(labels,r.status)||
      !Number.isSafeInteger(r.count)||r.count<1||!Number.isSafeInteger(r.added)||r.added<0||r.added>r.count)return null;
    rows.push({family:r.family,status:r.status,count:r.count,added:r.added});
  }
  const components=value.state==='available'?value.components.filter(c=>known.has(c?.name))
    .map(c=>({name:c.name,version:version(c.version)})):[];
  return summarize(value.state,components,rows);
}

export function renderPhpScope(scope,heading='###') {
  const {state,components,rows,counts,community}=scope;
  const lines=[heading+' PHP 安全规则与框架','',states[state]];
  if(components.length)lines.push('','相关依赖　'+components.map(c=>c.name+(c.version?' '+c.version:'')).join('、')+'。');
  const describe=t=>Object.keys(labels).filter(key=>t[key]).map(key=>labels[key]+' '+t[key]+' 条').join('，');
  if(counts.total)lines.push('','**PHP 共 '+counts.total+' 条**，'+describe(counts)+'。');
  if(community.total)lines.push('','其中 GitHub 补充 '+community.total+' 条，'+describe(community)+'。');
  if(components.some(c=>c.name==='slim/slim')&&!rows.some(r=>r.family==='Slim'))
    lines.push('','当前快照未识别到 Slim 专用规则。');
  lines.push('','| 规则组 | 适用条件 | 条数 | 其中 GitHub 补充 |','|---|---|---:|---:|');
  for(const r of rows)lines.push('| '+[r.family,labels[r.status],r.count,r.added].join(' | ')+' |');
  if(counts.conditional)lines.push('','独立使用 illuminate/database 时，还要核对 Eloquent 模型构造和 DB 静态调用的写法。');
  lines.push('','通用规则没有框架限制，仍取决于调用方式、扩展及文件路径。锁文件无法确认代码实际使用情况，手工安装的组件可能未列入。此表不改变选用的规则，也不代表执行次数或漏洞数量。');
  return lines.join('\n');
}

export function renderPhpDetails(scope,snapshot) {
  const lines=[renderPhpScope(scope.summary,'#'),'','## 逐条归类','','本地规则快照 '+snapshot.id.slice(0,16)+'。本表仅读取依赖及规则元数据，未检查业务源码。','',
    '| 规则编号 | 规则组 | 适用条件 | 来源 |','|---|---|---|---|'];
  for(const r of scope.details)lines.push('| '+[validId(r.id)?r.id:'未识别',r.family,labels[r.status],
    r.added?'GitHub 补充':r.id.startsWith('team.')?'团队':'Registry'].join(' | ')+' |');
  return lines.join('\n')+'\n';
}
