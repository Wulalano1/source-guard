// Render only the compact local schema. Never include raw Trivy messages,
// code context, snippets, environment, match text or diagnostic output.
const types = {
  vulnerability:'依赖漏洞', misconfiguration:'配置风险', secret:'疑似凭据',
};
const severities = {
  CRITICAL:'严重', HIGH:'高危', MEDIUM:'中危', LOW:'低危', UNKNOWN:'未知',
};
const failures = {
  TRIVY_SETUP:'本地 Trivy 未安装或版本校验失败',
  TRIVY_DB_MISSING:'本地漏洞库缺失，需单独运行更新',
  TRIVY_DB_INVALID:'本地漏洞库校验失败，需重新更新或回退',
  TRIVY_ISOLATION:'无法确认离线隔离，已停止检查',
  TRIVY_INPUT:'部分输入文件不可用或超限',
  TRIVY_ENGINE:'引擎执行失败',
  TRIVY_OUTPUT:'结果缺失或格式不完整',
  TRIVY_SKIPPED:'存在未完成检查的文件或目标',
};
const count = v => Number.isSafeInteger(v) && v>=0 ? v : null;
const valid = (v,re) => typeof v==='string' && re.test(v) ? v : null;
const version = v => valid(v,/^[0-9A-Za-z][0-9A-Za-z.~+_,: <>=!*^-]{0,239}$/);
function day(value){
  if(!valid(value,/^\d{4}-\d{2}-\d{2}$/))return null;
  const d=new Date(value);
  return Number.isFinite(d.getTime())&&d.toISOString().slice(0,10)===value?value:null;
}

function finding(raw,relativePath) {
  if(typeof raw?.kind!=='string'||!Object.hasOwn(types,raw.kind)||
    typeof raw.severity!=='string'||!Object.hasOwn(severities,raw.severity))return null;
  const id=valid(raw.id,/^(?!.*:\/\/)[A-Za-z0-9][A-Za-z0-9._:/+-]{0,159}$/);
  const path=relativePath(raw.path);
  const line=count(raw.line)||null;
  if(!id||!path||(raw.line!=null&&!line))return null;
  const row={kind:raw.kind,id,severity:raw.severity,path,line};
  if(raw.kind==='vulnerability'){
    row.pkg=typeof raw.pkg==='string'&&raw.pkg.length<=240?
      valid(raw.pkg,/^(?:@?[A-Za-z0-9._+-]+\/)*[A-Za-z0-9._+-]+$/):null;
    row.installed=version(raw.installed);
    row.fixed=version(raw.fixed);
    row.kev=raw.kev===true;
  }
  return row;
}

export function normalizeTrivy(raw,relativePath) {
  const engine=valid(raw?.engine,/^\d+\.\d+\.\d+$/);
  const db=raw?.database;
  const database={
    schema:count(db?.schema),updated:day(db?.updated),
    digest:valid(db?.digest,/^[a-f0-9]{64}$/),stale:typeof db?.stale==='boolean'?db.stale:null,
  };
  const files=count(raw?.files),targets=count(raw?.targets);
  const checks=['cached','embedded'].includes(raw?.checks)?raw.checks:null;
  const checksUpdated=day(raw?.checksUpdated);
  const checksDigest=valid(raw?.checksDigest,/^[a-f0-9]{64}$/);
  const errors=new Set();
  const findings=[];
  if(Array.isArray(raw?.errors)){
    for(const code of raw.errors)
      errors.add(typeof code==='string'&&Object.hasOwn(failures,code)?code:'TRIVY_ENGINE');
  }else errors.add('TRIVY_OUTPUT');
  if(Array.isArray(raw?.findings)){
    for(const item of raw.findings){
      const row=finding(item,relativePath);
      if(row)findings.push(row);
      else errors.add('TRIVY_OUTPUT');
    }
  }else errors.add('TRIVY_OUTPUT');
  if(raw?.state==='complete'&&(!engine||!checks||!database.schema||!database.updated||!database.digest||
    database.stale===null||!files||targets===null||(!targets&&findings.length>0)||
    (checks==='cached'&&(!checksUpdated||!checksDigest))))errors.add('TRIVY_OUTPUT');
  const state=raw?.state==='complete'&&!errors.size?'complete':'incomplete';
  const totals=Object.fromEntries(Object.keys(severities).map(key=>[key,0]));
  for(const row of findings)totals[row.severity]++;
  return {state,engine,database,checks,files,targets,errors:[...errors],totals,findings,
    ...(checks==='cached'?{checksDigest,checksUpdated}:{})};
}

export function advice(row) {
  if(row.kind==='misconfiguration'&&row.id==='DS-0002')return [
    '在最终构建阶段指定满足运行需求的非 root 用户，按需授予目录读写权限。',
    '确认服务可正常启动，日志及数据目录可用。使用相同配置规则复查 Dockerfile。',
  ];
  if(row.kind==='misconfiguration'&&row.id==='DS-0026')return [
    '为服务定义轻量健康检查。若编排平台已配置探针，请先核实已有覆盖。',
    '确认服务就绪后健康检查通过，服务不可用时能及时发现，再复查配置文件。',
  ];
  if(row.kind==='secret')return [
    '在本地核实。若是真实凭据，立即撤销或轮换，改用受控的密钥存储。',
    '确认旧凭据已失效，复查提交历史和日志，复测正常授权并离线复查。',
  ];
  if(row.kind==='misconfiguration')return [
    '按检查编号核对配置用途，收紧不必要的权限或暴露设置。',
    '核对修改后的生效配置，运行相关功能测试并重新检查。',
  ];
  return [
    row.fixed?'选择兼容的已修复版本，更新依赖与锁文件。':'未给出修复版本。核对上游公告，评估替代组件或临时缓解措施。',
    '确认锁文件中的实际版本，回归相关功能并用同一漏洞库复查。',
  ];
}

export function description(row) {
  if(row.kind==='misconfiguration'&&row.id==='DS-0013')return '使用 RUN cd 切换工作目录';
  if(row.kind==='misconfiguration'&&row.id==='DS-0005')return '需核对 ADD 是否可改用 COPY';
  if(row.kind==='misconfiguration'&&row.id==='DS-0002')return '未指定非 root 运行用户';
  if(row.kind==='misconfiguration'&&row.id==='DS-0026')return '未定义 HEALTHCHECK 健康检查';
  if(row.kind!=='vulnerability')return types[row.kind];
  return [types[row.kind],row.pkg,row.installed?'当前 '+row.installed:null,row.fixed?'修复 '+row.fixed:null,
    row.kev?'CISA KEV 已收录':null].filter(Boolean).join(' · ');
}

export function trivyDetails(lines,t,md) {
  const db=t.database;
  lines.push('','### Trivy 仓库检查','',
    'Trivy '+(t.engine??'版本未知')+' · '+(t.state==='complete'?'已完成':'检查不完整')+
    ' · 输入文件 '+(t.files??'未知')+' · 引擎返回目标 '+(t.targets??'未知')+'。','',
    '[Trivy 漏洞库](https://github.com/aquasecurity/trivy-db) · 格式版本 '+(db.schema??'未知')+
    ' · 数据更新日期 '+(db.updated??'未知')+' · SHA-256 '+(db.digest??'未知')+'。','');
  if(t.checks==='cached')lines.push('[配置检查包](https://github.com/aquasecurity/trivy-checks) · 更新日期 '+
    (t.checksUpdated??'未知')+' · SHA-256 '+(t.checksDigest??'未知')+'。','');
  if(t.checks==='embedded')lines.push('配置检查使用 Trivy 内置规则。','');
  if(db.stale)lines.push('**漏洞库已过期。** 请单独更新本地数据库后重新离线检查。','');
  for(const code of t.errors)lines.push('- '+failures[code]+'。');
  if(t.errors.length)lines.push('');
  if(!t.findings.length){
    lines.push(t.state==='complete'?'Trivy 在本次检查范围内未报告问题。':'Trivy 结果不完整，无法判断是否存在问题。','');
    return;
  }
  lines.push(Object.entries(severities).map(([key,name])=>name+' '+t.totals[key]+' 条').join('，')+'。','',
    '| 级别 | 文件及行号 | 检查编号 | 检查项与版本 | 处理建议 | 验证方式 |','|---|---|---|---|---|---|');
  for(const row of t.findings){
    const where=row.path+(row.line?':'+row.line:'');
    lines.push('| '+[severities[row.severity],where,row.id,description(row),...advice(row)].map(md).join(' | ')+' |');
  }
  lines.push('');
}

export function addTrivySarif(t,rules,indexes,results,location) {
  for(const row of t.findings){
    const ruleId='trivy.'+row.kind+'.'+row.id;
    const [fix,verify]=advice(row);
    const help='处理建议　'+fix+'\n验证方式　'+verify;
    if(!indexes.has(ruleId)){
      indexes.set(ruleId,rules.length);
      rules.push({id:ruleId,shortDescription:{text:types[row.kind]+' · '+row.id},
        properties:{tags:['Trivy',types[row.kind]]}});
    }
    const level=({CRITICAL:'error',HIGH:'error',MEDIUM:'warning'})[row.severity]??'note';
    results.push({ruleId,ruleIndex:indexes.get(ruleId),level,locations:[location(row)],
      message:{text:'Trivy · '+severities[row.severity]+' · '+row.id+' · '+description(row)+'\n'+help},
      properties:{engine:'Trivy',kind:row.kind,id:row.id,severity:row.severity,
        ...(row.kind==='vulnerability'?{pkg:row.pkg,installed:row.installed,fixed:row.fixed,kev:row.kev}:{})}});
  }
}
