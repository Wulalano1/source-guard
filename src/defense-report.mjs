import { label } from './defense.mjs';

export const messages={
 INPUT:'请选一个本地项目目录或一个访问日志文件，目录名称和文件不能重复。',
 BASELINE:'基准格式或项目名称不匹配，请选同一项目的原始基准 JSON。',
 LIMIT:'材料超出处理上限，请缩小到一个项目或分批审查。',
 LOCAL:'仅支持本机普通文件和目录，请检查路径、权限和大小，不使用网络盘或目录链接。',
 OUT:'报告必须保存在被审查目录以外。',
 PROJECTS:'请编辑 active.local.json 或检查指定清单。projects 需配置 1 至 100 个本地目录，每项填写 root，可另填 name。名称和目录不能重复。',
 OPEN:'报告已保存，无法自动打开。请在上方报告目录打开 defense.html。',
 USAGE:'defense [--active [--config-only] [--full-chain] [--config 本地清单.json] [--out 目录] [--open]]\n默认逐项目检查。主动检查时可用 --full-chain 对至少两个可读取的项目做全链路分析。\ndefense --root 本地目录 [--baseline 基准.json] [--input 访问日志.jsonl] [--out 输出目录] [--report-only]'
};
export function explain(err){
  return Object.hasOwn(messages,err?.message)?messages[err.message]:'读取或输出失败，请确认本地权限和文件大小。';
}
export const exitCode=r=>!r.complete?2:r.counts.issue+r.counts.manual+r.counts.signal+r.counts.review?1:0;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
const display=(r,k,n)=>!n&&((k==='signal'&&(!r.stats||r.stats.valid<100))||
  (k==='review'&&!r.compared)||((k==='issue'||k==='manual')&&!r.configs.length&&!r.policy?.rules.some(x=>x.met+x.issue+x.manual)))?'—':n;
const indicators=r=>Object.entries(r.counts).filter(([k])=>k!=='optional'&&(!r.active||!['review','signal'].includes(k)));
export const summary=r=>r.scope+'　已读 '+r.checked+' 个关键文件　'+
  indicators(r).map(([k,n])=>label(k)+' '+display(r,k,n)).join('　');
export const styles='*{box-sizing:border-box}body{background:#f3f6f7;color:#20353b;margin:0;font:15px/1.65 "Segoe UI","Microsoft YaHei",sans-serif}main{max-width:1100px;margin:0 auto;padding:30px 24px}h1,h2,p{margin:0 0 12px}h1{font-size:26px}h2{font-size:18px;margin-top:24px}small,.note{font-size:13px;color:#54676d}table{width:100%;border-collapse:collapse;font-size:14px;background:white;table-layout:fixed}td,th{border:1px solid #d9e2e4;padding:10px 13px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#e9eff0;color:#2c5057}td:first-child{font-weight:600}td.places{font-size:13px;font-weight:400;columns:2;background:#fafcfc}tr{break-inside:avoid}.issue,.error{color:#a12f22}.manual,.signal,.review{color:#964709}.gap{color:#43616f}.kev{display:inline-block;background:#a12f22;color:#fff;font-size:11px;line-height:1.4;padding:1px 5px;border-radius:4px;margin-left:6px;font-weight:600;vertical-align:middle}.new-tag{display:inline-block;background:#0b6bcb;color:#fff;font-size:11px;line-height:1.4;padding:1px 5px;border-radius:4px;margin-left:6px;font-weight:600;vertical-align:middle}.figures{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}.figures div{background:#fff;padding:12px 16px;flex:1;min-width:112px;border:1px solid #d9e2e4;border-radius:9px}.figures strong{font-size:26px;display:block}.table{overflow-x:auto}.notice{background:#e5f2ee;color:#18514b;padding:12px 16px;border-left:3px solid #247768}h2{break-after:avoid}@media(max-width:680px){main{padding:16px}table{min-width:620px}}@media print{body{background:white}main{padding:0}.noprint{display:none!important}.table{overflow:visible}table{font-size:10pt;min-width:0}td,th{padding:5px}h1{font-size:16pt}.figures{gap:4px}.figures div{min-width:0;padding:5px}.figures strong{font-size:16pt}}';
function table(head,rows,widths){
  return '<div class="table"><table><colgroup>'+widths.map(n=>'<col style="width:'+n+'%">').join('')+
    '</colgroup><thead><tr>'+head.map(s=>'<th>'+s+'</th>').join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table></div>';
}
function policyTable(p){
  if(!p?.compose&&!p?.profiles&&!p?.dockerfiles&&!p?.units&&!p?.gateways)return '';
  const coverage=[];
  if(p.compose)coverage.push(p.compose+' 份编排文件，共 '+p.services+' 条服务声明');
  if(p.gateways)coverage.push(p.gateways+' 份网关配置（Caddy / Nginx）');
  if(p.profiles)coverage.push(p.profiles+' 套分发配置');
  if(p.dockerfiles)coverage.push(p.dockerfiles+' 份 Dockerfile');
  if(p.units)coverage.push(p.units+' 份 systemd 服务配置');
  const heading='<h2>发布前配置核对</h2><p>'+coverage.join('。')+'。按当前文件内容逐项核对，无需历史基准。</p>';
  if(!p.rules.length)return heading+'<p class="note">未识别到可判断的策略字段，无法据此确认防护状态。</p>';
  const rows=p.rules.map(x=>'<tr><td>'+esc(x.rule)+'</td><td>'+esc(x.title)+'</td>'+
    ['issue','manual','gap','met'].map(k=>'<td class="'+(x[k]?k:'note')+'">'+x[k]+'</td>').join('')+'</tr>');
  return heading+table(['编号','核对标准','配置问题','人工复核','证据不足','符合本项'],rows,[13,39,12,12,12,12])+
    '<p class="note">只统计适用且识别到的配置项。相同模板在不同文件中会分别计数。未展开环境变量或跨文件合并配置。'+
    (p.profiles?'未执行 PHP。主分发与轻量分发分别核对，组件登记不能证明运行时生效。':'')+'</p>';
}
function findingRows(items){
  const groups=new Map();
  for(const f of items){
    const id=[f.state,f.rule,f.reason,f.verify].join('|');
    if(!groups.has(id))groups.set(id,{...f,places:[]});
    groups.get(id).places.push(f.location);
  }
  const rows=[];
  for(const f of groups.values()){
    if(f.places.length>6){
      rows.push('<tr><td class="'+f.state+'">'+label(f.state)+'<br><small>'+f.rule+'</small></td><td>共 '+f.places.length+' 处，位置见下方</td><td>'+esc(f.reason)+'</td><td>'+esc(f.verify)+'</td></tr>');
      for(let i=0;i<f.places.length;i+=8)rows.push('<tr><td colspan="4" class="places">'+f.places.slice(i,i+8).map(esc).join('<br>')+'</td></tr>');
    }else{
      rows.push('<tr><td class="'+f.state+'">'+label(f.state)+'<br><small>'+f.rule+'</small></td><td>'+
        f.places.map(esc).join('<br>')+'</td><td>'+esc(f.reason)+'</td><td>'+esc(f.verify)+'</td></tr>');
    }
  }
  return table(['分类 / 编号','证据位置','观察结果','如何复核'],rows,[15,26,26,33]);
}
export function results(r){
  const s=r.stats;
  let html='<h2>'+esc(r.scope)+'　'+esc(r.date||'')+'</h2>'+
    '<p>已读 '+r.checked+' 个关键文件。'+(r.configs.length?'其中 '+r.configs.length+' 份采集模板可解析。':'')+
    (r.active?'':r.compared?'已对照指定基准。':'未进行基准对比。')+(r.complete?'':'<b class="error">部分材料未完成检查。</b>')+'</p>'+
    '<div class="figures">'+indicators(r).map(([k,n])=>'<div class="'+k+'">'+label(k)+'<strong>'+display(r,k,n)+'</strong></div>').join('')+'</div>'+
    (r.checked?'<p class="note">文件范围　'+Object.entries(r.inventory).map(([k,n])=>esc(k)+' '+n).join('　')+'</p>':'')+
    '<p class="note">“—”表示没有足够材料或未执行该项。配置问题表示当前声明不符合检查标准。人工复核项可能有合理例外。报告不能证明线上已生效或已被入侵。</p>'+
    policyTable(r.policy);
  for(const [title,filter] of [
    ['未完成的检查',f=>f.state==='error'],
    ['配置问题',f=>f.state==='issue'],
    ['需要人工复核的配置',f=>f.state==='manual'],
    ['文件变更与日志信号',f=>f.state==='review'||f.state==='signal'],
    ['需要补充的证据',f=>f.state==='gap'],
    ['未执行的可选对照',f=>f.state==='optional']
  ]){
    const items=r.findings.filter(filter);
    if(items.length)html+='<h2>'+title+' · '+items.length+'</h2>'+findingRows(items);
  }
  if(r.configs.length)html+='<h2>采集模板核对</h2><p class="note">只列出同目录挂载且能解析的配置。管道名称表示本文件内组件引用可对应，实际启用及上报状态需另行确认。</p>'+
    table(['相对路径','管道类型'],r.configs.map(c=>'<tr><td>'+esc(c.path)+'</td><td>'+esc(c.pipelines.join(' / ')||'未确认')+'</td></tr>'),[62,38]);
  if(s)html+='<h2>单份访问日志</h2><p>有效 '+s.valid+' 行，未统计 '+s.invalid+' 行。401/403 共 '+s.denied+' 次，429 共 '+s.limited+' 次，5xx 共 '+s.errors+' 次。</p>'+
    '<p class="note">仅对所选文件整体计算。有效记录至少 100 条时，401/403、429、5xx 参考线依次为 20%、5%、5%。这是复核提示，未按用户或来源归因。</p>';
  return html;
}
const page=content=>'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><title>Source Guard 安全检查报告</title><style>'+styles+'</style><main>'+content+'</main></html>';

export const reportPage=r=>page('<h1>Source Guard 配置安全检查报告</h1>'+results(r));
function scanTable(rows){
  const body=rows.map(r=>{
    const versions=[r.installed&&'当前 '+r.installed,r.fixed&&'修复版本 '+r.fixed,r.key&&'指纹 '+r.key].filter(Boolean);
    const kevBadge=r.kev===true?'<span class="kev">KEV</span>':'';
    const newBadge=r.isNew===true?'<span class="new-tag">新增</span>':'';
    return '<tr><td class="'+(['critical','high','error'].includes(r.rank)?'error':'manual')+'">'+esc(r.label)+
      '<br><small>'+esc(r.kind)+'</small></td><td>'+esc(r.project)+'<br><small>'+esc(r.location)+'</small></td>'+
      '<td>'+esc(r.title)+kevBadge+newBadge+'<br><small>'+[r.rule,...versions].map(esc).join('<br>')+'</small></td>'+
      '<td>'+esc(r.fix)+'</td><td>'+esc(r.verify)+'</td></tr>';
  });
  return table(['等级 / 类型','项目 / 位置','检查项 / 编号','处理建议','如何验证'],body,[12,19,21,24,24]);
}
function diffBanner(diff){
  if(!diff)return '';
  const parts=[];
  if(diff.hasBaseline){
    parts.push('较上次完整检查（'+esc(diff.previousDate||'历史')+'）：<b class="'+(diff.newCount?'error':'')+'">本次新增 '+diff.newCount+' 项</b>　存量 '+diff.existingCount+' 项　已修复 '+diff.fixedCount+' 项');
  }
  if(diff.suppressedCount)parts.push('已登记豁免 '+diff.suppressedCount+' 项（未计入有效告警）');
  if(diff.expiredSuppressions)parts.push('<b class="manual">有 '+diff.expiredSuppressions+' 条豁免已过期，已恢复检查</b>');
  if(diff.invalidSuppressions)parts.push('<b class="manual">豁免清单有 '+diff.invalidSuppressions+' 条格式无效</b>');
  return parts.length?'<p class="notice">'+parts.join('　|　')+'</p>':'';
}
function suppressedSection(items){
  if(!items?.length)return '';
  const body=items.map(r=>'<tr><td>'+esc(r.project)+'<br><small>'+esc(r.location)+'</small></td><td>'+
    esc(r.rule)+'<br><small>指纹 '+esc(r.key||'')+'</small></td><td>'+esc(r.suppression?.reason||'已登记豁免')+
    '</td><td>'+esc(r.suppression?.owner||'—')+'</td><td>'+esc(r.suppression?.expires||'长期')+'</td></tr>');
  return '<h2>已登记豁免项 · '+items.length+' 项</h2><p class="note">以下命中项匹配本机 suppressions.local.json 中未过期的豁免记录，不计入本次门禁告警。</p>'+
    table(['项目 / 位置','规则 / 指纹','豁免说明','责任人','有效期'],body,[24,24,30,10,12]);
}
function scanFigures(scan){
  if(!scan?.rows)return '';
  const count=fn=>scan.rows.filter(fn).length;
  const cards=[
    ['Trivy 危急',count(r=>r.source==='Trivy'&&r.rank==='critical'),'error'],
    ['Trivy 高危',count(r=>r.source==='Trivy'&&r.rank==='high'),'error'],
    ['Trivy 中/低危',count(r=>r.source==='Trivy'&&['medium','low'].includes(r.rank)),'manual'],
    ['CISA KEV 已利用',count(r=>r.kev===true),'error'],
    ['源码错误',count(r=>r.source!=='Trivy'&&r.rank==='error'),'error'],
    ['源码警告/提示',count(r=>r.source!=='Trivy'&&r.rank!=='error'),'manual']
  ];
  return '<div class="figures">'+cards.map(([name,n,cls])=>'<div class="'+(n?cls:'note')+'">'+name+'<strong>'+n+'</strong></div>').join('')+'</div>';
}
function engineSection(scan){
  if(!scan)return '';
  let html=scan.message?'<p class="error">'+esc(scan.message)+'</p>':'';
  if(scan.engine)html+='<p class="note">'+esc(scan.engine)+'　安全规则 '+scan.rules+' 条　规则版本 '+esc(scan.version)+'</p>';
  const statuses=scan.projects.map(p=>{
    const db=p.dbDate?'漏洞库 '+esc(p.dbDate)+(p.stale?' <b class="manual">需更新</b>':''):'漏洞库日期未知';
    return '<tr><td>'+esc(p.name)+'</td><td>'+(p.files===0?'无适用源码':(p.checked??'—')+' / '+(p.files??'—'))+
      '</td><td>'+(p.engine?'Trivy '+esc(p.engine)+'<br>'+db:'缺少版本信息')+'</td><td>'+
      (p.complete?'已完成':'<span class="error">'+p.issues.map(esc).join('<br>')+'</span>')+'</td></tr>';
  });
  if(statuses.length)html+=table(['项目','源码已查 / 候选文件','本地 Trivy 数据','引擎检查状态'],statuses,[22,19,24,35]);
  const trivy=scan.rows.filter(r=>r.source==='Trivy'),source=scan.rows.filter(r=>r.source!=='Trivy');
  for(const [title,rows] of [['Trivy · 依赖、配置及疑似凭据',trivy],['Semgrep CE 与源码安全规则',source]]){
    if(rows.length)html+='<h2>'+title+' · '+rows.length+' 项</h2>'+scanTable(rows);
  }
  html+=suppressedSection(scan.suppressed);
  return html;
}
function chainSection(chain){
  if(!chain?.stages?.length)return '';
  const stageRows=chain.stages.map(s=>{
    const projs=s.projects.length?s.projects.map(esc).join('、'):'未纳入本次清单';
    return '<tr><td>'+esc(s.label)+'<br><small>'+esc(s.desc)+'</small></td><td>'+projs+'</td>'+
      '<td class="'+(s.critical||s.kev?'error':'note')+'">'+s.critical+(s.kev?' <span class="kev">KEV '+s.kev+'</span>':'')+'</td>'+
      '<td class="'+(s.high?'error':'note')+'">'+s.high+'</td>'+
      '<td class="'+(s.sourceError?'error':'note')+'">'+s.sourceError+'</td>'+
      '<td class="'+(s.configIssue?'issue':s.configManual?'manual':'note')+'">问题 '+s.configIssue+' / 复核 '+s.configManual+'</td></tr>';
  });
  let html='<h2>全链路防入侵视图 · dispatch → frontend → caddy → backend</h2>'+
    '<p class="note">按网络攻击面与请求转发链路归类全部项目，重点识别跨层绕过、伪造 IP 与高危入侵入口。</p>'+
    table(['链路层级','包含项目','危急/KEV','Trivy 高危','源码错误','网关/防入侵配置'],stageRows,[23,27,11,11,11,17]);
  if(chain.links?.length){
    const linkRows=chain.links.map(l=>'<tr><td class="'+l.severity+'">'+esc(l.id)+'<br><small>'+esc(l.path)+'</small></td>'+
      '<td><b>'+esc(l.title)+'</b><br><small>'+esc(l.detail)+'</small></td><td>'+esc(l.fix)+'</td></tr>');
    html+='<h2>跨层防入侵断链风险 · '+chain.links.length+' 项</h2>'+
      table(['编号 / 链路','风险说明','加固建议'],linkRows,[20,44,36]);
  }
  return html;
}
export function activePage({date,projects,complete,scan,chain}){
  const summaries=new Map(scan?.projects.map(p=>[p.name,p]));
  const totals=new Map();
  for(const r of scan?.rows??[]){
    if(!totals.has(r.project))totals.set(r.project,{source:0,trivy:0});
    const t=totals.get(r.project);
    if(r.source==='Trivy')t.trivy++;
    else t.source++;
  }
  const rows=projects.map((r,i)=>{
    const p=summaries.get(r.scope),t=totals.get(r.scope);
    const count=k=>t?.[k]||(p?.complete?0:'—');
    const config=r.applicable===false?'无适用项':!r.complete?'未完成':
      exitCode(r)===1?'待复核':r.counts.gap?'待补证':'已检查';
    const engine=!scan?'':'<td class="'+(p?.complete?'':'error')+'">'+(p?.complete?'已完成':'未完成')+
      '</td><td>'+(p?.files===0?'—':count('source'))+'</td><td>'+count('trivy')+'</td>';
    const metrics=['issue','manual','gap'].map(k=>'<td class="'+(r.counts?.[k]?k:'note')+'">'+
      (r.counts?display(r,k,r.counts[k]):'—')+'</td>').join('');
    return '<tr><td><a href="#p'+i+'">'+esc(r.scope)+'</a></td>'+engine+'<td>'+config+'</td>'+metrics+'</tr>';
  });
  const sum=k=>projects.reduce((n,p)=>n+(p.counts?.[k]??0),0);
  const reviewLink=scan?.hasReviewHtml?'<p class="notice noprint">已同步生成交互筛选版审查清单：<a href="review.html"><strong>打开 review.html</strong></a>（支持按项目筛选、关键词搜索、高危置顶与详情折叠）。</p>':'';
  const heading='<h1>Source Guard · 本次安全检查</h1><p>'+esc(date)+'　'+projects.length+' 个本地项目　'+
    (scan?'仅安全规则 · 双引擎完成 '+scan.projects.filter(p=>p.complete).length+' / '+projects.length:'仅核对配置')+'</p>'+
    (complete?'':'<p class="notice"><b class="error">本次检查未完成。</b> 缺少结果的项目不能判为通过。请查看下方说明。</p>')+
    diffBanner(scan?.diff)+reviewLink+scanFigures(scan)+chainSection(chain)+
    '<p>专项配置问题 '+sum('issue')+' 项　人工复核 '+sum('manual')+' 项　证据不足 '+sum('gap')+' 项</p>'+
    table(['项目',...(scan?['双引擎','源码项','Trivy 项']:[]),'专项配置','配置问题','人工复核','证据不足'],
      rows,scan?[19,12,10,10,13,12,12,12]:[28,18,18,18,18])+
    '<p class="note">“—”表示无适用项或缺少结果。点击项目名查看专项配置。'+
    (scan?'源码规则等级与 Trivy 严重性分开统计。配置项可能重复，命中项需结合实际使用情况确认。':'')+'</p>';
  return page(heading+engineSection(scan)+projects.map((r,i)=>'<section id="p'+i+'">'+
    (r.applicable===false?'<h2>'+esc(r.scope)+'</h2><p>未识别到适用的专项配置。</p>':
      r.message?'<h2>'+esc(r.scope)+'</h2><p class="error">'+esc(r.message)+'</p>':results(r))+'</section>').join(''));
}
