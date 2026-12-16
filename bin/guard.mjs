#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { writeFileSync,mkdirSync,mkdtempSync,rmSync,readFileSync } from 'node:fs';
import path from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { ROOT, LOCAL, date, CORE_VERSION, installEngine } from '../src/engine.mjs';
import { scan, exitStatus, renderMarkdown, renderSarif, prioritize } from '../src/index.mjs';
import { refresh, rollback, active, smoke } from '../src/updates.mjs';
import { localPath, readLocal, readComposerLock } from '../src/source.mjs';
import { languages,supports } from '../src/catalog.mjs';
import { selectRules } from '../src/ruleset.mjs';
import { sdkRules } from '../src/sdk.mjs';
import { examples, verifyExamples } from '../src/fixture.mjs';
import { coverage } from '../src/coverage.mjs';
import { summarizeExternal, renderExternal } from '../src/external.mjs';
import { communitySummary } from '../src/community.mjs';
import { phpScope, renderPhpDetails } from '../src/php-scope.mjs';

const help=[
 'Source Guard · 本地源码检查',
 '  setup --python <python.exe> --engine <CE 目录>   固定本机引擎',
 '  update                          更新 Registry 和 KEV，验证固定版 GitHub 补充包',
 '  watch [--hours 12]              前台定期更新，停止进程即停止更新',
 '  status [--security-only]        查询版本和启用的规则数',
 '  doctor | rollback               离线自检、回退上一版',
 '  coverage [--security-only] [--composer <composer.lock>] [--out 目录]',
 '  --composer  仅利用本地生产依赖估算 PHP 安全规则适用范围，不检查项目源码。',
 '  demo [--security-only] [--out 目录]      只检查合成示例',
 '  scan [--security-only] --root <目录> [--root <目录> ...] [--out 目录]',
 '  scan [--security-only] --config <项目清单> [--fail-on never|error|warning]',
 '  --security-only  仅启用安全规则，跳过 JS/TS 质量检查。默认启用全部规则。',
 '  prioritize --input <Trivy JSON 或中文 CSV> [--out 目录]',
 '  summarize --input <本地报告> [--out 目录]  只汇总 Psalm、PHPCS JSON 或 SARIF 2.1.0',
 '仅 update 和 watch 下载公开数据。仅支持 source 范围。'
].join('\n');
const errors={
 MISSING_SNAPSHOT:'尚无本地规则，请先运行 update。',
 DAMAGED_SNAPSHOT:'规则校验失败，检查已停止，请回退上一版。',
 SETUP_REQUIRED:'请先运行 setup 并指定本机 Python 和 Semgrep CE 目录。',
 SETUP_DIGEST:'引擎或依赖哈希与本版本不符，已停止安装。',
 SCOPE_DISABLED:'当前仅实现 source，服务器接口未启用。',
 NO_PREVIOUS_SNAPSHOT:'没有可回退的上一版。',
 UPDATE_LOCKED:'已有更新在进行。若先前异常退出，请确认进程已结束再检查 .local/updating.lock。',
 UPDATE_COMMUNITY_ARCHIVE:'GitHub 固定版规则包缺失、读取失败或摘要不匹配，已停止更新。',
 PROJECT_LIST:'项目清单为空、重名或超出数量上限。',
 OFFLINE_ONLY:'更新命令不能接收项目和报告参数。',
 INVALID_EXTERNAL_REPORT:'外部报告格式不受支持或统计不一致，需使用本地 UTF-8 JSON 或内嵌结果的 SARIF 2.1.0。',
 INVALID_COMPOSER_LOCK:'需要本地 composer.lock 文件，须包含有效的生产依赖列表且不超过 8 MiB。',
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
  return {version:b.id,previous:b.previous,checked:b.checked,engine:CORE_VERSION,
    registryDate:b.registryDate??null,community:communitySummary(b),
    mode,count,sourceRules,excludedRules,localPolicyRules,localQualityRules,byLang,
    kev:{version:b.kev.version,date:b.kev.date,entries:b.kev.items.length},packs:b.packs,
    ...(b.added!==undefined?{added:b.added,changed:b.changed,removed:b.removed}:{})};
}
function prepareOutput(out){
  const dir=out ? localPath(out):path.join(ROOT,'reports');
  mkdirSync(dir,{recursive:true});
  return mkdtempSync(path.join(dir,date()+'-'));
}
function saveReport(result,out){
  const dir=prepareOutput(out);
  for(const [name,data] of [
    ['report.md',renderMarkdown(result)],['report.sarif',JSON.stringify(renderSarif(result),null,2)],
    ['report.json',JSON.stringify(result,null,2)]
  ])writeFileSync(path.join(dir,name),data,{flag:'wx',mode:0o600});
  console.log('报告目录 '+dir);
  for(const p of result.projects)console.log(p.name+' · '+p.checked+'/'+p.files+' 个候选文件完成，按语言适用 '+p.coverage.applicable+'/'+result.ruleset.count+' 条规则，'+p.findings.length+' 条命中，'+p.errors.length+' 项检查异常');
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
  if(options.root)return options.root.map(root=>({name:path.basename(localPath(root)),root}));
  const configPath=localPath(options.config);
  const data=JSON.parse(readLocal(configPath,128*1024).toString('utf8').replace(/^\uFEFF/,''));
  if(!Array.isArray(data.projects)||Object.keys(data).some(k=>k!=='projects'))throw Error('PROJECT_LIST');
  return data.projects.map(({name,root})=>{
    localPath(root);
    return {name,root:path.resolve(path.dirname(configPath),root)};
  });
}
function demo(out,options){
  const dir=mkdtempSync(path.join(LOCAL,'examples-'));
  try{
    for(const [n,s] of Object.entries(examples))writeFileSync(path.join(dir,n),s);
    const result=scan([{name:'合成对照样例',root:dir}],options);
    const p=result.projects[0];
    if(exitStatus(result)!==0||p.checked!==Object.keys(examples).length)throw Error('DEMO_FAILED');
    verifyExamples(p.findings.map(f=>[f.path,f.ruleId,f.line,f.column]),options);
    saveReport(result,out);
  } finally {rmSync(dir,{force:true,recursive:true});}
}
async function main(){
  const [cmd='help',...args]=process.argv.slice(2);
  if(cmd==='--help'||cmd==='help'){console.log(help);return;}
  const allowed={setup:['python','engine'],update:[],watch:['hours'],status:['security-only'],doctor:[],rollback:[],
    coverage:['out','security-only','composer'],scan:['scope','root','config','out','fail-on','security-only'],
    demo:['out','security-only'],prioritize:['input','out'],summarize:['input','out']};
  if(!Object.hasOwn(allowed,cmd))throw Error('USAGE');
  let opts;
  try{
    const options=Object.fromEntries(allowed[cmd].map(k=>[k,{type:k==='security-only'?'boolean':'string',multiple:k==='root'}]));
    opts=parseArgs({args,options,allowPositionals:false,strict:true}).values;
  }catch{throw Error(cmd==='update'||cmd==='watch'?'OFFLINE_ONLY':'USAGE');}
  const ruleOptions={securityOnly:opts['security-only']??false};
  switch(cmd){
    case 'setup':
      if(!opts.python||!opts.engine)throw Error('USAGE');
      installEngine(opts.python,opts.engine);
      console.log('已校验并复制 CE '+CORE_VERSION+'。');return;
    case 'watch': {
      const h=Number(opts.hours??12);
      if(!Number.isInteger(h)||h<1||h>168)throw Error('USAGE');
      for(;;){
        try {const b=await refresh();console.log(date()+' 更新检查成功 '+b.id.slice(0,16));}
        catch(err){console.error(date()+' 更新未完成，保留原有快照。'+message(err));}
        await wait(h*3600000);
      }
    }
    case 'status':case 'doctor':case 'update':case 'rollback':{
      const b=cmd==='update'?await refresh():cmd==='rollback'?await rollback():active();
      if(cmd==='doctor') smoke(b.rules);
      console.log(JSON.stringify(describeSnapshot(b,ruleOptions),null,2));return;
    }
    case 'demo':demo(opts.out,ruleOptions);return;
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
