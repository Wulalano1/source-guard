import { normalize } from './report.mjs';
import { advice, description } from './trivy-report.mjs';

// Trivy severity is different from a source rule's message level.
// Keep the two scales and the raw JSON/SARIF data independent.
const labels={critical:'危急',high:'高危',medium:'中危',low:'低危',unknown:'未定级',
  error:'错误',warning:'警告',info:'提示'};
const ranks=Object.keys(labels);
const types={vulnerability:'依赖漏洞',misconfiguration:'配置风险',secret:'疑似凭据'};
const where=r=>r.path?[r.path,r.line,r.line&&r.column].filter(Boolean).join(':'):'位置未提供';
const order=new Intl.Collator('zh-CN',{numeric:true});
function compare(a,b){
  return ranks.indexOf(a.rank)-ranks.indexOf(b.rank)||Number(b.kev)-Number(a.kev)||
    order.compare(a.project,b.project)||order.compare(a.kind,b.kind)||order.compare(a.title,b.title)||
    order.compare(a.location,b.location)||order.compare(a.rule,b.rule);
}
export function reviewModel(input){
  const {date,engine,ruleset,projects}=normalize(input);
  const rows=[],headers=[];
  for(const p of projects){
    const t=p.trivy;
    headers.push({name:p.name,commit:p.revision?.commit?.slice(0,12)??'',branch:p.revision?.branch??'',
      complete:!p.issues.length,stale:!!t?.database.stale,issues:p.issues,engine:t?.engine??'',
      dbDate:t?.database.updated??'',checked:p.checked,files:p.files,hasTrivy:!!t,checklist:p.checklist});
    for(const r of t?.findings??[]){
      const rank=r.severity.toLowerCase();
      const [fix,verify]=advice(r);
      rows.push({project:p.name,rank,label:labels[rank],source:'Trivy',kind:types[r.kind],
        title:r.kind==='vulnerability'?(r.pkg||'未提供组件名'):description(r),
        rule:r.id,location:where(r),installed:r.installed??'',fixed:r.fixed??'',
        fix,verify,confidence:'',kev:!!r.kev,quality:false});
    }
    for(const r of p.findings){
      const quality=r.kind==='代码质量';
      rows.push({project:p.name,rank:r.level,label:labels[r.level],source:'源码规则',
        kind:quality?'代码质量':r.category,title:r.title,location:where(r),rule:r.ruleId,
        installed:'',fixed:'',fix:r.fix,verify:r.verify,confidence:r.confidence,kev:false,quality});
    }
  }
  rows.sort(compare).forEach((r,i)=>{r.idx=i+1;});
  return {date,projects:headers,rows,engine,mode:ruleset.mode==='security-only'?'仅安全规则':'全部规则',
    version:ruleset.version};
}
