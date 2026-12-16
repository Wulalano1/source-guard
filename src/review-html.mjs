import {createHash} from 'node:crypto';

// The two scales carry different meanings. Never translate a source-rule
// diagnostic into an advisory severity, even if both use the same release gate.
const risks={critical:'危急',high:'高危',medium:'中危',low:'低危',unknown:'未定级'};
const checks={error:'错误',warning:'警告',info:'提示'};
const ranks={...risks,...checks};
const clean=v=>typeof v==='string'?v.toWellFormed().replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu,' ').trim():'';
const esc=v=>clean(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
const day=v=>clean(v).match(/^\d{4}-\d\d-\d\d(?=$|T|\s)/)?.[0]??'日期未知';
const sum=data=>createHash('sha256').update(data).digest('base64');
const rankOf=r=>typeof r.rank==='string'&&Object.hasOwn(ranks,r.rank)?r.rank:'unknown';
function file(value){
  const name=clean(value).replaceAll('\\','/').replace(/^\.\//,'');
  if(!name||/^(?:\/|[a-zA-Z]+:|~\/)/.test(name)||name.split('/').includes('..'))return '未提供位置';
  return esc(name);
}

function entry(r,i,multi,source){
  const n=Number.isSafeInteger(r.idx)&&r.idx>0?r.idx:i+1;
  const secret=['疑似凭据','secret'].includes(r.kind);
  const title=secret?'疑似凭据':esc(r.title)||esc(r.kind)||'待核对';
  const id=esc(r.rule);
  const kind=r.quality?'代码质量':esc(r.kind);
  const brief=source?id.split('.').at(-1):id;
  const advisory=!source&&!secret&&(r.kind==='依赖漏洞'||r.installed||r.fixed);
  const badge=r.kev===true&&advisory?'<span class="kev">KEV</span>':'';
  const version=advisory
    ? `<span class="mono">${esc(r.installed)||'未知'}</span> <span class="arrow">→</span> <strong class="mono">${esc(r.fixed)||'未列出'}</strong>`
    : '—';
  const type=kind&&kind!==title?kind:'';
  const text=[type,brief].filter(Boolean).join('　');
  const details=source?['源码规则',id].filter(Boolean).join('　'):['Trivy',id,badge?'CISA KEV 已收录':''].filter(Boolean).join('　');
  return `<tbody class="entry" data-project="${esc(r.project)}" data-idx="${n}">
<tr class="item">
  <td class="index">${String(n).padStart(3,'0')}</td>
  <td class="item-name"><b>${title}</b>${badge}<small>${text}</small></td>
  <td class="location">${multi?`<small>${esc(r.project)}</small>`:''}<span class="mono">${file(r.location)}</span></td>
  <td class="edition">${source?esc(r.confidence)||'未标注':version}</td>
  <td class="control"><button type="button" class="toggle" aria-label="查看第 ${n} 条详情" aria-expanded="false" aria-controls="detail-${i}">详情<span aria-hidden="true"></span></button></td>
</tr>
<tr class="detail" id="detail-${i}"><td colspan="5"><div class="detail-grid">
  <p><b>处理建议</b>${esc(r.fix)||'请结合实际使用情况核对。'}</p>
  <p><b>如何复验</b>${esc(r.verify)||'请在修改后运行回归测试。'}</p>
  <small>${details}</small>
</div></td></tr></tbody>`;
}

function table(rank,items,multi){
  const source=Object.hasOwn(checks,rank);
  return `<section class="group ${rank}" data-rank="${rank}">
<table aria-label="${source?'源码复核':'Trivy'}${ranks[rank]}">
<colgroup><col class="num"><col class="what"><col><col class="${source?'conf':'ver'}"><col class="more"></colgroup>
<thead><tr><th colspan="5" class="group-name"><span>${ranks[rank]}</span> <b>${items.length}</b> 条　${source?'源码复核':'Trivy'}</th></tr>
<tr><th scope="col">序号</th><th scope="col">检查项 / 编号</th><th scope="col">${multi?'项目及文件位置':'文件位置'}</th><th scope="col">${source?'置信度':'当前版本 → 修复版本'}</th><th scope="col" class="control"><span class="sr">查看详情</span></th></tr></thead>
${items.map(([row,i])=>entry(row,i,multi,source)).join('\n')}
</table></section>`;
}
function scale(name,key,labels,groups){
  const keys=Object.keys(labels);
  const count=keys.reduce((n,k)=>n+groups[k].length,0);
  return `<div class="scale ${key}">
  <button type="button" class="scale-title" data-filter="${key}">${name} <b>${count}</b></button>
  <div class="grades">${keys.map(k=>`<button type="button" class="${k}" data-filter="${k}"><span>${labels[k]}</span><b>${groups[k].length}</b></button>`).join('')}</div>
</div>`;
}
function projectNotes(projects){
  return projects.map(p=>{
    const flags=[...(p.complete===false?['检查不完整']:[]),...(p.stale===true?['漏洞库已过期']:[]),
      ...(Array.isArray(p.issues)?p.issues.map(esc):[])].filter(Boolean);
    return flags.length?`<p class="notice"><b>${esc(p.name)}</b>　${[...new Set(flags)].join('。')}</p>`:'';
  }).join('');
}
function projectInfo(model,projects){
  return `<details class="info"><summary>检查信息</summary><p>${[esc(model.engine),esc(model.mode),model.version?'规则版本 '+esc(model.version):''].filter(Boolean).join('　')}</p>
${projects.map(p=>`<p><b>${esc(p.name)}</b>　${[esc(p.branch),esc(p.commit).slice(0,12),p.engine?'Trivy '+esc(p.engine):'',p.dbDate?'漏洞库 '+day(p.dbDate):''].filter(Boolean).join('　')}</p>`).join('')}
</details>`;
}

function checklists(projects){
  const lists=projects.filter(p=>Array.isArray(p.checklist?.items)&&(p.checklist.items.length||p.checklist.version===2));
  if(!lists.length)return '';
  return `<section id="checklists" aria-labelledby="checklist-title">
<h2 id="checklist-title">业务风险核对清单</h2>
<p class="meta">请开发人员逐项核实。待核实项不代表已发现漏洞，不计入扫描命中数或风险分级。此处仅按项目筛选。</p>
${lists.map(p=>{
    const {version,label,source,items,summary,notice}=p.checklist;
    const dynamic=version===2;
    const origin=source==='auto'?'根据名称推断':source==='fallback'?'未识别项目类型':'';
    const counts=dynamic?esc(summary):items.length+' 项';
    return `<table data-project="${esc(p.name)}">
<caption><b>${esc(p.name)}</b>　${[esc(label),origin,counts].filter(Boolean).join('　')}${dynamic?`<small>${esc(notice)}</small>`:''}</caption>
<colgroup><col class="code"><col class="topic">${dynamic?'<col class="basis">':''}<col><col class="owner"><col class="state"></colgroup>
<thead><tr><th scope="col">编号</th><th scope="col">风险类型</th>${dynamic?'<th scope="col">适用性与依据</th>':''}<th scope="col">核对内容</th><th scope="col">责任方</th><th scope="col">${dynamic?'人工进度':'状态'}</th></tr></thead>
<tbody>${items.map(r=>`<tr><td class="mono">${esc(r.id)}</td><td><b>${esc(r.title)}</b></td>${dynamic?`<td><strong>${esc(r.applicability)}</strong><small>${esc(r.reason)}</small></td>`:''}<td>${esc(r.verify)}</td><td>${esc(r.owner)}</td><td>${esc(r.status)}</td></tr>`).join('\n')}</tbody>
</table>`;
  }).join('\n')}
</section>`;
}

// This function is serialized as a fixed script. All report data is printed
// as escaped HTML text; the client never parses or executes report strings.
function controls(){
  const byId=id=>document.getElementById(id);
  const search=byId('search'),repo=byId('project'),table=byId('tables');
  const manual=byId('checklists');
  const lists=Array.from(manual?.querySelectorAll('[data-project]')??[]);
  const filters=Array.from(document.querySelectorAll('[data-filter]'));
  const priority=k=>k==='critical'||k==='high';
  const sections=Array.from(table.querySelectorAll('section'),node=>{
    const rank=node.dataset.rank;
    const group=['error','warning','info'].includes(rank)?'source':'risk';
    const rows=Array.from(node.querySelectorAll('.entry'),el=>({
      el,project:el.dataset.project,words:(el.dataset.project+' '+el.textContent).toLowerCase()
    }));
    return {node,rank,group,rows};
  });
  const initial=sections.some(s=>priority(s.rank))?'priority':'all';
  let active=initial;
  function update(){
    if(manual){
      for(const list of lists)list.hidden=!!repo.value&&repo.value!==list.dataset.project;
      manual.hidden=byId('to-checklists').hidden=lists.every(list=>list.hidden);
    }
    const query=search.value.trim().toLowerCase().split(/\s+/);
    const exact=query.length===1&&/^#\d+$/.test(query[0])?Number(query[0].slice(1)):null;
    let visible=0;
    const counts={all:0,priority:0,risk:0,source:0};
    for(const s of sections){
      const selected=active==='all'||active===s.rank||active===s.group||(active==='priority'&&priority(s.rank));
      let hits=0;
      for(const row of s.rows){
        const match=(!repo.value||repo.value===row.project)&&
          (exact===null?query.every(word=>row.words.includes(word)):Number(row.el.dataset.idx)===exact);
        row.el.hidden=!match;
        if(match)hits++;
      }
      s.node.hidden=!selected||!hits;
      s.node.querySelector('.group-name b').textContent=hits;
      if(selected)visible+=hits;
      counts[s.rank]=hits;
      counts[s.group]+=hits;
      counts.all+=hits;
      if(priority(s.rank))counts.priority+=hits;
    }
    for(const button of filters){
      const key=button.dataset.filter;
      button.setAttribute('aria-pressed',String(active===key));
      button.querySelector('b').textContent=counts[key]||0;
    }
    const label=filters.find(b=>b.dataset.filter===active).firstChild.textContent.trim();
    byId('current').textContent=[repo.value,label,'显示 '+visible+' 条'].filter(Boolean).join('　');
    byId('empty').hidden=visible!==0;
    byId('reset').disabled=!repo.value&&!search.value&&active===initial;
  }
  for(const button of filters)button.addEventListener('click',()=>{active=button.dataset.filter;update();});
  search.addEventListener('input',()=>{
    if(/^#\d+$/.test(search.value.trim()))active='all';
    update();
  });
  repo.addEventListener('change',update);
  byId('reset').addEventListener('click',()=>{active=initial;repo.value='';search.value='';update();});
  byId('print').addEventListener('click',()=>window.print());
  table.addEventListener('click',event=>{
    const row=event.target.closest('.item');
    if(!row||(!event.target.closest('button')&&window.getSelection()?.toString()))return;
    const button=row.querySelector('.toggle');
    const open=button.getAttribute('aria-expanded')==='true';
    button.setAttribute('aria-expanded',String(!open));
    row.parentElement.classList.toggle('open',!open);
  });
  document.documentElement.classList.add('interactive');
  update();
}

const style=`
:root{font:14px/1.55 "Segoe UI","Microsoft YaHei","PingFang SC",sans-serif;color:#172b3f;background:#f5f7fa;--sub:#52657a;--line:#dce4ed;--accent:#006b62;font-variant-numeric:tabular-nums}
*{box-sizing:border-box}body,h1,p{margin:0}body{padding:0 28px 48px}main{max-width:1240px;margin:auto}
button,select,input{font:inherit;color:inherit;border:1px solid var(--line);border-radius:6px;background:white;min-height:36px;padding:6px 12px}
button,select,summary{cursor:pointer}button:hover:enabled,select:hover{background:#eef4f7}button:disabled{opacity:.55;cursor:default}:focus-visible{outline:3px solid #237ac9;outline-offset:2px}
[hidden],.control,.tools,#print,.toggle,.interactive .entry:not(.open) .detail{display:none}
.interactive .control{display:table-cell}.interactive #print,.interactive .toggle{display:inline-flex;align-items:center;gap:8px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
header,.brand,.intro,.interactive .tools,.sub,.grades{display:flex;align-items:center;gap:12px}
header,.intro,.sub{justify-content:space-between}header{padding:18px 0;border-bottom:1px solid var(--line)}
.brand{font-weight:700;letter-spacing:.3px;font-size:16px}.brand::before{content:"";width:15px;height:17px;background:var(--accent);clip-path:polygon(50% 0,100% 16%,100% 52%,84% 78%,50% 100%,16% 78%,0 52%,0 16%)}
.brand small{font-size:12px;color:var(--sub);font-weight:400;border-left:1px solid #c2ccda;padding-left:12px}
.intro{margin:28px 0 18px;align-items:start;flex-wrap:wrap}h1{font-size:26px;line-height:1.3;letter-spacing:.5px;font-weight:650;margin-bottom:8px}
.meta,details.info,.sub,small,footer{color:var(--sub);font-size:13px}.meta b{color:#253b52;font-size:15px}
details.info{max-width:100%;overflow-wrap:anywhere}details.info summary{text-align:right}details.info[open]{flex:1 0 100%;background:white;border:1px solid var(--line);border-radius:6px;padding:12px 18px}details.info[open] summary{text-align:left;font-weight:600}details.info p{margin-top:8px}
.notice{margin:10px 0;padding:10px 14px;border-left:3px solid #c37021;background:#fff0dd;color:#843e12;overflow-wrap:anywhere}
.board{display:grid;grid-template-columns:5fr 3fr;gap:16px;margin-bottom:22px}
.scale,.group{background:white;border:1px solid var(--line);border-radius:10px}
.scale{padding:12px 14px 14px}.scale-title,.grades button,.toggle,#reset{border:0;background:none;min-height:28px}
.scale-title{font-weight:600;padding:2px 7px;margin-bottom:8px}.scale-title b,.tools b{margin-left:5px;font-size:13px}
.grades{gap:5px}.grades button{flex:1;min-width:0;text-align:left;padding:8px 12px;border-bottom:2px solid var(--tone);border-radius:5px 5px 0 0;background:var(--pale)}
.grades span{display:block;font-size:13px;color:var(--tone);white-space:nowrap}.grades b{font:600 25px/1.25 "Segoe UI",sans-serif}
.critical{--tone:#af163a;--pale:#fff0f3}.high{--tone:#b44709;--pale:#fff3eb}.medium{--tone:#845809;--pale:#fff8e7}.low{--tone:#176658;--pale:#edf8f5}.unknown,.info{--tone:#536478;--pale:#f1f4f8}
.error{--tone:#5745a0;--pale:#f4f2ff}.warning{--tone:#345c97;--pale:#eff5ff}
.interactive .tools{flex-wrap:wrap;gap:8px}.tools select{max-width:220px}.tools input{width:clamp(230px,24vw,330px)}.grow{flex:1}
button[aria-pressed=true],button[aria-pressed=true]:hover:enabled{color:white;background:var(--tone,#1c3c53)}
.grades button[aria-pressed=true] span{color:white}#reset{color:var(--accent);padding:6px}
.sub{padding:13px 0;flex-wrap:wrap}.sub b{color:#2c4760}.group{margin-bottom:18px}
table{border-collapse:separate;border-spacing:0;width:100%;table-layout:fixed;overflow-wrap:anywhere}
.num{width:6%}.what{width:32%}.ver{width:23%}.conf{width:12%}.more{width:8%}
thead{position:sticky;top:0;z-index:1}th,td{padding:12px 15px;text-align:left;vertical-align:middle;border-bottom:1px solid #e6ecf2}
th{background:#f5f8fb;font-weight:500;color:var(--sub);font-size:13px;padding-block:9px}
.group-name{background:white;border-radius:10px 10px 0 0;padding-block:12px}.group-name span{border-left:4px solid var(--tone);padding-left:9px;color:var(--tone);font-size:16px;font-weight:700;margin-right:9px}
.item-name b{font-weight:600;font-size:14px}.location small,.item-name small{display:block;margin-top:3px;font-size:12px}.location small{margin:0 0 3px}.mono{font-family:Consolas,"Microsoft YaHei",monospace;font-size:13px}
.index{color:#60748a}.edition{color:var(--sub)}.edition strong{color:#006859}.arrow{color:#718397}.kev{background:#ffebd8;color:#87421e;font-size:11px;font-weight:700;padding:2px 5px;border-radius:4px;margin-left:7px}
.interactive .item{cursor:pointer}.interactive .item:hover,.open .item{background:#f3f8fb}.toggle{font-size:13px;white-space:nowrap;color:var(--accent);padding:4px}
.toggle span{width:7px;height:7px;border-right:1.5px solid;border-bottom:1.5px solid;transform:translateY(-2px) rotate(45deg)}.open .toggle span{transform:translateY(2px) rotate(225deg)}
.detail td{background:#f6f9fc;padding:17px 24px}.detail-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px 32px}.detail-grid b{display:block;color:#285369;font-size:13px;margin-bottom:4px}.detail-grid small{grid-column:1/-1;overflow-wrap:anywhere}
.empty{padding:38px 15px;text-align:center;color:var(--sub);background:white;border:1px dashed var(--line);border-radius:8px}
#to-checklists{color:var(--accent);font-weight:600}#checklists{margin-top:32px;padding-top:16px;border-top:1px solid var(--line)}
#checklists h2{margin:0 0 5px;font-size:20px}#checklists table{background:white;margin-top:18px}
#checklists caption{text-align:left;color:var(--sub);padding:10px 14px;border-radius:8px 8px 0 0;background:#e7eef3;break-after:avoid}
#checklists caption b{color:#233f54;font-size:16px}#checklists small{display:block;margin-top:3px}#checklists strong{color:#23506c;font-weight:600}
#checklists .code{width:12%}#checklists .topic{width:15%}#checklists .basis{width:22%}#checklists .owner,#checklists .state{width:11%}
footer{margin-top:14px;line-height:1.9}footer a{float:right;color:var(--accent)}
@media screen and (max-width:980px){.board{grid-template-columns:1fr;gap:10px}.scale{padding:8px}.grades button{padding:6px 10px}.grades b{font-size:20px}.tools .grow{display:none}th,td{padding:10px}.more{width:11%}.num{width:8%}}
@media screen and (max-width:710px){body{padding:0 14px 30px}.intro{margin:20px 0 12px}h1{font-size:22px}.grades button{padding:6px 4px;text-align:center}.tools input{flex:1 1 190px;min-width:0}.tools select{flex:1 1 110px}.board{margin-bottom:15px}.sub span,.brand small,colgroup,thead tr+tr{display:none}
table,thead,thead tr,thead th,.entry,.detail,.detail td,.detail-grid{display:block}.item{display:grid;grid-template-columns:34px 1fr 58px;padding:12px 10px;gap:4px 8px;border-bottom:1px solid var(--line)}.item td{border:0;display:block;padding:0}.index{font-size:12px;grid-row:1/4}.location,.edition{grid-column:2/-1}.item .control{grid-area:1/3}.edition{font-size:12px}.detail td{padding:14px}.detail-grid p{margin-bottom:10px}}
@media screen and (max-width:710px){
#checklists table:not([hidden]),#checklists caption,#checklists tbody{display:block}#checklists thead,#checklists table[hidden]{display:none}
#checklists tbody tr{display:grid;grid-template-columns:1fr auto;gap:5px 12px;border-bottom:1px solid var(--line);padding:12px}
#checklists td{padding:0;border:0}#checklists td:not(:first-child):not(:last-child){grid-column:1/-1}
#checklists td:last-child{grid-area:1/2}#checklists td:first-child,#checklists td:nth-last-child(2),#checklists td:last-child{font-size:13px;color:var(--sub)}
#checklists td:nth-last-child(2)::before{content:"责任方　"}#checklists td small{display:inline;margin-left:8px}}
@page{size:A4 landscape;margin:12mm}
@media print{#to-checklists{display:none}#checklists{break-before:page;border:0;margin:0;padding:0}#checklists tbody{break-inside:auto}}
@media print{body{padding:0;font-size:10pt;color:#000;background:white}.interactive .tools,.interactive #print,.interactive .control,details.info,.board,.sub span,footer a,header,.more{display:none}
main{max-width:none}.intro{margin:0 0 4pt}h1{font-size:16pt}.group{border:0;break-inside:auto}thead{display:table-header-group;position:static}tbody,tr{break-inside:avoid}th,td{padding:6pt;border-bottom:1px solid #bcc8d1}.mono,.item-name b{font-size:10pt}.group-name span{font-size:11pt}.sub,small,.item-name small{font-size:9pt}.location small{font-size:8pt}.detail td{padding:6pt}.detail-grid{display:block}.detail-grid b{display:inline-block;margin-right:8pt}}
`.trim();

export function renderReviewHtml(model){
  const {rows=[],projects=[]}=model;
  const groups=Object.fromEntries(Object.keys(ranks).map(k=>[k,[]]));
  rows.forEach((row,i)=>groups[rankOf(row)].push([row,i]));
  const priority=groups.critical.length+groups.high.length;
  const multi=projects.length>1;
  const title=multi?projects.length+' 个代码库':esc(projects[0]?.name)||'未提供代码库';
  const meta=[day(model.date),esc(model.mode),rows.length+' 条记录'].join('　');
  const script='('+controls.toString().replace(/\r\n?/g,'\n')+')();';
  const css=style.replace(/\r\n?/g,'\n');
  const policy=`default-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'; script-src 'sha256-${sum(script)}'; style-src 'sha256-${sum(css)}'`;
  const complete=projects.length>0&&projects.every(p=>p.complete===true);
  const manual=checklists(projects);
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${policy}">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title} 安全审查清单</title><style>${css}</style></head>
<body id="top"><main>
<header><div class="brand">Source Guard <small>本地报告</small></div><button type="button" id="print">打印当前列表</button></header>
<div class="intro"><div><h1>安全审查清单</h1><p class="meta"><b>${title}</b>　${meta}</p></div>${projectInfo(model,projects)}</div>
${projectNotes(projects)}
<div class="board">${scale('Trivy 风险','risk',risks,groups)}${scale('源码复核','source',checks,groups)}</div>
<nav aria-label="筛选审查记录" class="tools">
<button type="button" data-filter="priority">危急和高危 <b>${priority}</b></button>
<button type="button" data-filter="all">全部记录 <b>${rows.length}</b></button><div class="grow"></div>
<select id="project" aria-label="按项目筛选"${multi?'':' hidden'}><option value="">全部项目</option>${projects.map(p=>`<option value="${esc(p.name)}">${esc(p.name)}</option>`).join('')}</select>
<input type="search" id="search" placeholder="搜索组件、文件、规则或 #序号" aria-label="搜索审查记录" autocomplete="off" spellcheck="false">
<button type="button" id="reset">重置</button></nav>
<div class="sub"><b id="current" aria-live="polite">全部 ${rows.length} 条</b><span>点击记录查看处理建议和复验方式</span>${manual?'<a id="to-checklists" href="#checklists">查看业务风险核对清单 ↓</a>':''}</div>
<noscript>交互筛选未启用。下方列出全部记录和详情。</noscript>
<p class="empty" id="empty"${rows.length?' hidden':''}>${rows.length?'没有匹配的记录，请调整筛选条件。':complete?'本次检查未记录命中。':'检查未完成，暂无可供审查的记录。'}</p>
<div id="tables">${Object.entries(groups).filter(([,items])=>items.length).map(([key,items])=>table(key,items,multi)).join('\n')}</div>
${manual}
<footer><a href="#top">返回顶部 ↑</a>按检查记录计数。同一公告可能出现在多个位置。源码规则的错误、警告和提示需要人工复核，不计入 Trivy 风险等级。</footer>
</main><script>${script}</script></body></html>\n`;
}
