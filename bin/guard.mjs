#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFileSync,mkdirSync,mkdtempSync,rmSync,readFileSync } from 'node:fs';
import path from 'node:path';
import { watchUpdates, watchStatus, stopWatch, DEFAULT_HOURS } from '../src/update-watch.mjs';
import { ROOT, LOCAL, date, CORE_VERSION, installEngine } from '../src/engine.mjs';
import { scan, exitStatus, renderMarkdown, renderSarif, prioritize } from '../src/index.mjs';
import { refresh, rollback, active, smoke } from '../src/updates.mjs';
import { localPath, readLocal, readComposerLock, validateProjectList, localChecklist } from '../src/source.mjs';
import { languages,supports } from '../src/catalog.mjs';
import { selectRules } from '../src/ruleset.mjs';
import { sdkRules } from '../src/sdk.mjs';
import { mobileRules } from '../src/mobile-standards.mjs';
import pkg from '../package.json' with {type:'json'};
import { examples, verifyExamples } from '../src/fixture.mjs';
import { coverage } from '../src/coverage.mjs';
import { summarizeExternal, renderExternal } from '../src/external.mjs';
import { communitySummary } from '../src/community.mjs';
import { phpScope, renderPhpDetails } from '../src/php-scope.mjs';
import { trivyStatus, trivyPointer, verifyTrivy, requireLocal } from '../src/trivy.mjs';
import { refreshTrivy, rollbackTrivy } from '../src/trivy-update.mjs';
import { writeReviews,renderReviewWord } from '../src/review-files.mjs';
import { projectChecklist } from '../src/checklist.mjs';
import { renderChecklists } from '../src/report.mjs';

const help=[
 'Source Guard · 离线安全检查工具',
 '  defense [--active [--config-only] [--full-chain] [--config 本地项目清单.json] [--out 目录] [--open]]  默认逐项目检查',
 '  --full-chain  仅在主动检查中按需启用全链路分析，至少需要两个可读取的项目。',
 '  defense --root <本地目录> [--baseline 可信基准.json] [--input 访问日志.jsonl] [--out 目录] [--report-only]',
 '  defense --input <访问日志.jsonl> [--out 目录]  仅复核离线材料，不运行项目或更改基准',
 '  setup --python <python.exe> --engine <CE 目录>   固定本机引擎',
 '  update [--trivy-only]           更新 Trivy 漏洞库、配置规则、Registry 和 KEV',
 '  watch [--hours 6] [--trivy-only] 前台立即更新，此后默认每 6 小时再检查一次',
 '  watch-status | stop-watch       查看或停止当前安装目录的更新进程',
 '  status [--security-only]        查询版本和启用的规则数',
 '  doctor                          离线自检两个引擎和本地数据库',
 '  rollback [--trivy-only]         回退源码规则，指定选项时只回退 Trivy 数据',
 '  coverage [--security-only] [--composer <composer.lock>] [--out 目录]',
 '  --composer  仅利用本地生产依赖估算 PHP 安全规则适用范围，不检查项目源码。',
 '  demo [--security-only] [--out 目录]      只检查合成示例',
 '  scan [--security-only] --root <目录> [--root <目录> ...] [--type 类型] [--out 目录]',
 '  scan [--security-only] --config <项目清单> [--fail-on never|error|warning]',
 '  --security-only  仅启用安全规则，跳过 JS/TS 质量检查。默认启用全部规则。',
 '  checklist --config <项目清单> [--out 目录]  本地读取源码和依赖清单识别功能，不运行漏洞扫描',
 '  checklist --root <目录> [--type 类型] [--out 目录]  仅生成当前项目的动态核对清单',
 '  checklist --type pc|pda|backend|fullstack|generic [--out 目录]  只生成静态模板，不读取项目',
 '  prioritize --input <Trivy JSON 或中文 CSV> [--out 目录]',
 '  review --input <report.json> [--out 目录]  从本地报告生成 Word 审查表和离线网页',
 '  summarize --input <本地报告> [--out 目录]  只汇总 Psalm、PHPCS JSON 或 SARIF 2.1.0',
 '仅 update 和 watch 下载公开数据。scan 和 demo 在本地离线使用 Semgrep 与 Trivy，仅支持代码仓库。'
].join('\n');
const errors={
 WATCH_RUNNING:'已有更新进程或状态文件被占用，请使用 watch-status 核对。',
 TRIVY_INPUT:'仅支持可访问的本地目录，不允许网络路径、链接或目录联接。',
 TRIVY_DOWNLOAD:'Trivy 官方数据下载或摘要校验失败，未启用新数据。',
 TRIVY_REGRESSION:'Trivy 数据日期早于现有版本，保留原版本。',
 TRIVY_DB_INVALID:'Trivy 本地数据不匹配，无法使用。',
 TRIVY_DB_MISSING:'尚无本地 Trivy 数据，请单独运行 update --trivy-only。',
 TRIVY_VERIFY:'Trivy 离线自检失败，未启用新数据。',
 TRIVY_SETUP:'Trivy 安装包或引擎摘要不符。',
 TRIVY_ISOLATION:'Trivy 未能在无网络 AppContainer 内完成自检。',
 MISSING_SNAPSHOT:'尚无本地规则，请先运行 update。',
 DAMAGED_SNAPSHOT:'规则校验失败，检查已停止，请回退上一版。',
 SETUP_REQUIRED:'请先运行 setup 并指定本机 Python 和 Semgrep CE 目录。',
 SETUP_DIGEST:'引擎或依赖哈希与本版本不符，已停止安装。',
 SCOPE_DISABLED:'当前仅实现 source，服务器接口未启用。',
 NO_PREVIOUS_SNAPSHOT:'没有可回退的上一版。',
 UPDATE_LOCKED:'已有更新在进行。若先前异常退出，请确认进程已结束再检查 .local/updating.lock。',
 UPDATE_COMMUNITY_ARCHIVE:'GitHub 固定版规则包缺失、读取失败或摘要不匹配，已停止更新。',
 PROJECT_LIST:'每批请填写 1 至 100 个项目。去掉首尾空格后，项目名不能重复。同名目录可在清单中分别指定名称。',
 PROJECT_NAME:'项目名需包含 1 至 80 个字符，可使用中文、字母、数字、空格、下划线、点或短横线，不能全为空格。',
 OFFLINE_ONLY:'更新命令不能接收项目和报告参数。',
 INVALID_EXTERNAL_REPORT:'外部报告格式不受支持或统计不一致，需使用本地 UTF-8 JSON 或内嵌结果的 SARIF 2.1.0。',
 INVALID_COMPOSER_LOCK:'需要本地 composer.lock 文件，须包含有效的生产依赖列表且不超过 8 MiB。',
 INVALID_REVIEW:'请指定 Source Guard 生成的本地 JSON 报告。',
 PROJECT_TYPE:'项目类型需填写 pc、pda、backend、fullstack 或 generic。留空时请省略 type 字段。',
 PROJECT_FEATURES:'features 仅支持已定义的功能名和布尔值，请参考 README 中的项目配置。',
 USAGE:'命令或参数无效，请执行 help。',
 DEMO_FAILED:'示例检查未通过，未确认当前引擎可用。'
};
function message(error){
  const code=error?.message;
  if(['EACCES','EPERM','ENOENT','ENOSPC','EBUSY'].includes(error?.code))
    return '本地文件操作未完成，错误码 '+error.code+'。请核对目录权限、可用空间和引擎安装。';
  if (Object.hasOwn(errors,code))return errors[code];
  if (/^(ISOLAT(ED|ION)|POLICY|SETUP|INVALID|KEV|UPDATE|UNTRUSTED|NO_POLICY|LOCAL_PATH|PROJECT|INCOMPATIBLE)_[a-zA-Z_]+$/.test(code))
    return '检查未完成，错误码 '+code+'。请核对安装目录、网络或隔离环境。';
  return '操作未完成。请核对配置、文件格式、权限与更新源。';
}
function describeSnapshot(b,options){
  const {rules,mode,count,sourceRules,excludedRules,localPolicyRules,localQualityRules}=selectRules(b,options);
  const byLang=Object.fromEntries([...languages].map(l=>[l,rules.filter(r=>supports(r,l)).length+
    (['javascript','typescript'].includes(l)?sdkRules.length+localQualityRules:0)]));
  return {toolVersion:pkg.version,version:b.id,previous:b.previous,checked:b.checked,engine:CORE_VERSION,trivy:trivyStatus(),
    registryDate:b.registryDate??null,community:communitySummary(b),
    mode,count,sourceRules,excludedRules,localPolicyRules,localQualityRules,byLang,
    localPolicyBreakdown:{mobsf:mobileRules.length,team:localPolicyRules-mobileRules.length},
    kev:{version:b.kev.version,date:b.kev.date,entries:b.kev.items.length},packs:b.packs,
    ...(b.added!==undefined?{added:b.added,changed:b.changed,removed:b.removed}:{})};
}
function prepareOutput(out){
  const dir=out ? localPath(out):path.join(ROOT,'reports');
  mkdirSync(dir,{recursive:true});
  return mkdtempSync(path.join(dir,date()+'-'));
}
function checklist(opts){
  const template=opts.config===undefined&&!opts.root;
  if(template&&opts.type===undefined)throw Error('USAGE');
  const entries=template?[{name:'项目类型模板',type:opts.type}]:projects(opts);
  validateProjectList(entries);
  requireLocal([opts.out??path.join(ROOT,'reports')],'out');
  if(!template)requireLocal(entries.map(p=>p.root));
  const lists=entries.map(p=>({name:p.name.trim(),checklist:template?projectChecklist(p):localChecklist(p)}));
  const dir=prepareOutput(opts.out);
  const save=(file,data)=>writeFileSync(path.join(dir,file),data,{flag:'wx',mode:0o600});
  save('checklist.md',renderChecklists(lists,true));
  save('checklist.json',JSON.stringify({scope:'checklist',projects:lists},null,2)+'\n');
  const word=renderReviewWord({checklistOnly:true,projects:lists});
  if(word)save('checklist.docx',word);
  else console.warn('未生成 Word 文件，仍可使用 Markdown 和 JSON 清单。');
  for(const {name,checklist:c} of lists)console.log(name+'　'+c.label+'　'+(c.summary??('静态模板 '+c.items.length+' 项'))+
    (c.partial||c.sources===0?' 识别范围有限，请查看清单说明。':''));
  console.log('仅生成清单，未运行漏洞扫描。目录 '+dir);
}
function saveReviews(dir,result){
  const {html,docx}=writeReviews(dir,result);
  console.log('离线审查表 '+html);
  if(docx)console.log('Word 审查表 '+docx);
  else console.warn('未生成 Word 文件，请核对本地 Python 和 python-docx 环境。离线网页仍可使用。');
}
function saveReport(result,out){
  const dir=prepareOutput(out);
  for(const [name,data] of [
    ['report.md',renderMarkdown(result)],['report.sarif',JSON.stringify(renderSarif(result),null,2)],
    ['report.json',JSON.stringify(result,null,2)]
  ])writeFileSync(path.join(dir,name),data,{flag:'wx',mode:0o600});
  console.log('报告目录 '+dir);
  saveReviews(dir,result);
  for(const p of result.projects)console.log(p.name+' · 源码 '+p.checked+'/'+p.files+'，规则 '+p.coverage.applicable+'/'+result.ruleset.count+'，命中 '+p.findings.length+'，异常 '+p.errors.length+
    ' · Trivy '+(p.trivy.state==='complete'?'完成':'未完成')+'，输入 '+p.trivy.files+'，记录 '+p.trivy.findings.length+
    (p.trivy.database.stale?'，漏洞库已过期':'')+(p.trivy.errors.length?'，'+p.trivy.errors.join('、'):''));
}
// Failed preflight and isolation must never look like a zero-hit report.
function saveFailure(error,out){
  const code=String(error?.message);
  const stage=['MISSING_SNAPSHOT','DAMAGED_SNAPSHOT','INVALID_SNAPSHOT','INCOMPATIBLE_SNAPSHOT'].includes(code)
    ? '本地规则快照读取或校验失败'
    : /^(?:SETUP_|ISOLATION_|ISOLATED_|NO_POLICY_INPUT)/.test(code)?'隔离引擎未能完成检查':null;
  if(!stage)return;
  const dir=prepareOutput(out);
  const data={date:date(),complete:false,stage};
  writeFileSync(path.join(dir,'failure.json'),JSON.stringify(data,null,2),{flag:'wx',mode:0o600});
  writeFileSync(path.join(dir,'failure.md'),'# 检查中止\n\n'+stage+'。文件与规则统计不可用，无法判断命中数量。\n',{flag:'wx',mode:0o600});
  console.error('失败记录 '+dir);
}
function projects(options){
  if(Boolean(options.root?.length)===Boolean(options.config))throw Error('USAGE');
  if(options.root)return options.root.map(root=>({name:path.basename(localPath(root)),root,type:options.type}));
  if(options.type!==undefined)throw Error('USAGE');
  const configPath=localPath(options.config);
  requireLocal([configPath],'config');
  const data=JSON.parse(readLocal(configPath,128*1024).toString('utf8').replace(/^\uFEFF/,''));
  if(!Array.isArray(data.projects)||Object.keys(data).some(k=>k!=='projects'))throw Error('PROJECT_LIST');
  return data.projects.map(({name,root,type,features})=>{
    localPath(root);
    return {name,root:path.resolve(path.dirname(configPath),root),type,features};
  });
}
function demo(out,options){
  const dir=mkdtempSync(path.join(LOCAL,'examples-'));
  try{
    for(const [n,s] of Object.entries(examples))writeFileSync(path.join(dir,n),s);
    writeFileSync(path.join(dir,'Dockerfile'),'FROM scratch\nCOPY sample.txt /sample.txt\n');
    writeFileSync(path.join(dir,'package-lock.json'),JSON.stringify({name:'demo',lockfileVersion:3,
      packages:{'':{name:'demo'},'node_modules/sg-sample':{version:'1.0.0'}}}));
    const result=scan([{name:'合成对照样例',root:dir}],options);
    const p=result.projects[0];
    if(exitStatus(result)!==0||p.checked!==Object.keys(examples).length)throw Error('DEMO_FAILED');
    verifyExamples(p.findings.map(f=>[f.path,f.ruleId,f.line,f.column]),options);
    saveReport(result,out);
  } finally {rmSync(dir,{force:true,recursive:true});}
}
async function updateData(only){
  let trivy,source,failed=false;
  try{trivy=await refreshTrivy();}
  catch(err){failed=true;console.error('Trivy 更新未完成。'+message(err));}
  if(!only){
    try{source=await refresh();}
    catch(err){failed=true;console.error('源码规则更新未完成。'+message(err));}
  }
  if(source)console.log(JSON.stringify(describeSnapshot(source,{}),null,2));
  else if(trivy)console.log(JSON.stringify({trivy},null,2));
  return !failed;
}
async function main(){
  const [cmd='help',...args]=process.argv.slice(2);
  if(cmd==='--help'||cmd==='help'){console.log(help);return;}
  if(cmd==='defense'){
    const {defenseCLI}=await import('../src/defense-cli.mjs');
    const {currentScan}=await import('../src/defense-evidence.mjs');
    process.exitCode=await defenseCLI(args,ROOT,(projects,opts)=>currentScan(projects,scan,opts));return;
  }
  const allowed={setup:['python','engine'],update:['trivy-only'],watch:['hours','trivy-only'],'watch-status':[],'stop-watch':[],status:['security-only'],doctor:[],rollback:['trivy-only'],
    coverage:['out','security-only','composer'],scan:['scope','root','config','type','out','fail-on','security-only'],
    demo:['out','security-only'],prioritize:['input','out'],review:['input','out'],summarize:['input','out'],
    checklist:['config','root','type','out']};
  if(!Object.hasOwn(allowed,cmd))throw Error('USAGE');
  let opts;
  try{
    const options=Object.fromEntries(allowed[cmd].map(k=>[k,{type:['security-only','trivy-only'].includes(k)?'boolean':'string',multiple:k==='root'}]));
    opts=parseArgs({args,options,allowPositionals:false,strict:true}).values;
  }catch{throw Error(cmd==='update'||cmd==='watch'?'OFFLINE_ONLY':'USAGE');}
  const ruleOptions={securityOnly:opts['security-only']??false};
  switch(cmd){
    case 'checklist':return checklist(opts);
    case 'setup':
      if(!opts.python||!opts.engine)throw Error('USAGE');
      installEngine(opts.python,opts.engine);
      console.log('已校验并复制 CE '+CORE_VERSION+'。');return;
    case 'update':
      if(!await updateData(opts['trivy-only']))process.exitCode=2;
      return;
    case 'watch-status':console.log(JSON.stringify(watchStatus()));return;
    case 'stop-watch':console.log(stopWatch()?'已请求停止更新，正在进行的校验完成后退出。':'没有正在运行的更新进程。');return;
    case 'watch':return watchUpdates(updateData,{hours:Number(opts.hours??DEFAULT_HOURS),trivyOnly:opts['trivy-only']??false});
    case 'status':case 'doctor':case 'rollback':{
      if(opts['trivy-only']){console.log(JSON.stringify({trivy:await rollbackTrivy()},null,2));return;}
      const b=cmd==='rollback'?await rollback():active();
      if(cmd==='doctor'){smoke(b.rules);verifyTrivy(trivyPointer().current);}
      console.log(JSON.stringify(describeSnapshot(b,ruleOptions),null,2));return;
    }
    case 'demo':requireLocal([opts.out??path.join(ROOT,'reports')],'out');demo(opts.out,ruleOptions);return;
    case 'coverage':{
      const snapshot=active();
      let scope;
      if(opts.composer!==undefined){
        const manifest=readComposerLock(opts.composer);
        scope=phpScope(selectRules(snapshot,ruleOptions).rules,manifest,snapshot.community?.ids);
      }
      const body=coverage(snapshot,ruleOptions,scope?.summary);
      const review=readFileSync(path.join(ROOT,'docs','OWASP-核对清单.md'),'utf8');
      const dest=path.join(prepareOutput(opts.out),'coverage.md');
      if(scope){
        const dir=path.dirname(dest);
        writeFileSync(path.join(dir,'php-scope.md'),renderPhpDetails(scope,snapshot),{flag:'wx',mode:0o600});
        writeFileSync(path.join(dir,'php-scope.json'),JSON.stringify({snapshot:snapshot.id.slice(0,16),...scope},null,2),{flag:'wx',mode:0o600});
      }
      writeFileSync(path.join(path.dirname(dest),'review.md'),review,{flag:'wx',mode:0o600});
      writeFileSync(dest,body,{flag:'wx',mode:0o600});
      console.log('覆盖清单 '+dest);return;
    }
    case 'review':{
      if(!opts.input)throw Error('USAGE');
      requireLocal([opts.input],'config');
      requireLocal([opts.out??path.join(ROOT,'reports')],'out');
      let data;
      try{
        data=JSON.parse(readLocal(opts.input,64*1024*1024).toString('utf8').replace(/^\uFEFF/,''));
        if(data?.scope!=='source'||!data?.ruleset)throw Error();
      }catch{throw Error('INVALID_REVIEW');}
      validateProjectList(data.projects);
      if(data.projects.some(p=>!Array.isArray(p.findings)))throw Error('INVALID_REVIEW');
      saveReviews(prepareOutput(opts.out),data);
      return;
    }
    case 'summarize':{
      if(!opts.input)throw Error('USAGE');
      const summary=summarizeExternal(readLocal(opts.input,64*1024*1024));
      const dir=prepareOutput(opts.out);
      writeFileSync(path.join(dir,'summary.md'),renderExternal(summary),{flag:'wx',mode:0o600});
      writeFileSync(path.join(dir,'summary.json'),JSON.stringify(summary,null,2),{flag:'wx',mode:0o600});
      console.log('外部报告汇总 '+dir);
      if(summary.incomplete)process.exitCode=2;
      return;
    }
    case 'scan':{
      if(opts.scope&&opts.scope!=='source')throw Error('SCOPE_DISABLED');
      const gate=opts['fail-on']??'never';
      if(!['never','warning','error'].includes(gate))throw Error('USAGE');
      const inputs=projects(opts);
      requireLocal([opts.out??path.join(ROOT,'reports')],'out');
      let result;
      try{result=scan(inputs,ruleOptions);}
      catch(error){saveFailure(error,opts.out);throw error;}
      saveReport(result,opts.out);
      process.exitCode=exitStatus(result,gate);return;
    }
    case 'prioritize': {
      if(!opts.input)throw Error('USAGE');
      const {kev}=active();
      const result=prioritize(readLocal(opts.input,64*1024*1024),kev);
      const dir=prepareOutput(opts.out);
      writeFileSync(path.join(dir,'priorities.json'),JSON.stringify({catalog:kev.version,date:kev.date,...result},null,2),{mode:0o600});
      console.log('去重后 '+result.total+' 个编号，已有实际利用记录 '+result.matched+' 个。报告目录 '+dir);
    }
  }
}
main().catch(error=>{console.error(message(error));process.exitCode=2;});
