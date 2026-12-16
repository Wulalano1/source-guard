import { languages, supports, describe, review } from './catalog.mjs';
import { standards } from './standards.mjs';
import { sdkRules } from './sdk.mjs';
import { selectRules } from './ruleset.mjs';
import { compareCatalog } from './baseline.mjs';

export function coverage(b,options) {
  const selection=selectRules(b,options);
  const {rules,quality,mode,count,sourceRules,excludedRules,localPolicyRules}=selection;
  const counts=new Map();
  for (const row of [...rules.map(describe),...sdkRules]){
    if(!counts.has(row.category))counts.set(row.category,{count:0,ids:new Set()});
    const g=counts.get(row.category);
    g.count++;
    if(row.cwe)g.ids.add(row.cwe);
  }
  const lines=[
    '# 本地源码规则覆盖范围','',
    '上次成功同步或切换日期 '+b.checked+'，快照 '+b.id.slice(0,16)+'，Semgrep CE '+b.engine+'。','',
    (mode==='security-only'?'仅安全规则':'全部规则')+' · 共启用 '+count+' 条规则。其中公开源码规则 '+sourceRules+' 条，团队安全规范 '+localPolicyRules+' 条，JS/TS 质量规则 '+quality.length+' 条。','',
    '快照保留了 '+excludedRules+' 条未启用的上游规则。对 Express 会话设置，省略字段不直接判定为关闭保护。','',
    '## 按代码检查项归类','',
    '每条规则按第一个可识别的风险类别统计一次。表中数量代表规则条目，无法据此计算漏洞检出率。','',
    '| 检查项 | 规则数 | 部分相关弱点编号 |',
    '|---|---:|---|'
  ];
  for(const [category,{count,ids}] of [...counts.entries()].sort((a,b)=>b[1].count-a[1].count)){
    const examples=[...ids].slice(0,4).join('、')||'—';
    lines.push('| '+category+' | '+count+' | '+examples+' |');
  }
  if(quality.length)lines.push('| JS/TS 代码缺陷 | '+quality.length+' | — |');
  lines.push('','## 按语言统计','',
    '下表按规则声明的语言统计。一条规则可以适用多种语言，合计会重复。同一语言下能否命中还取决于框架和代码结构。','',
    '| 语言 | 公开与团队规则 | 质量插件 |','|---|---:|---:|');
  for(const lang of languages){
    const js=['javascript','typescript'].includes(lang);
    lines.push('| '+lang+' | '+(rules.filter(r=>supports(r,lang)).length+(js?sdkRules.length:0))+' | '+(js?quality.length:0)+' |');
  }
  const baseline=compareCatalog(selection);
  lines.push('','## 与 GitHub 社区规则目录的差异','',
    '参考 [semgrep/semgrep-rules · '+baseline.commit.slice(0,12)+'](https://github.com/semgrep/semgrep-rules/tree/'+baseline.commit+')。只对比安全类的公开规则编号，排除团队规则和质量检查。','',
    '| 语言 | 上游编号 | 与本地重合 | 上游未匹配 |',
    '|---|---:|---:|---:|');
  for(const c of baseline.languages)lines.push('| '+[c.language,c.upstream,c.overlap,c.unmatched].join(' | ')+' |');
  lines.push('','上游未匹配包括更名、主动排除和未收录等情况，不计入已启用规则。编号一致也不保证规则内容一致。索引随工具版本固定，生成本报告无需联网。','',
    '## 人工核对','',
    '[OWASP 核对清单](./review.md) 收录 Web、服务端及移动应用的核对项。条款单独计数，不能作为自动检查结果。','',
    '## 已加载的公开规则包','','| 来源 | 筛选后条数，含包间重复 | SHA-256 前 12 位 |','|---|---:|---|');
  for (const pack of b.packs)lines.push('| [p/'+pack.name+'](https://semgrep.dev/p/'+pack.name+') | '+pack.count+' | '+pack.sha256.slice(0,12)+' |');
  lines.push('', '## 团队规则','');
  for (const r of standards)lines.push('- '+r.id+'　'+r.message);
  for (const r of [...sdkRules,...quality])lines.push('- '+r.ruleId+'　'+r.title);
  lines.push('','## 需另行验证的场景','');
  for(const r of review)lines.push('- **'+r.title+'**　'+r.verify);
  lines.push('','[CISA KEV](https://github.com/cisagov/kev-data) 版本 '+b.kev.version+'，共 '+b.kev.items.length+' 个漏洞编号，仅用于对已有 Trivy 报告排序。新的公告不会自动生成源码检查规则。','',
    '服务器接口未启用。当前范围不包含主机、端口、线上 API、镜像、安装包、真实帐号测试或运行时行为。');
  return lines.join('\n')+'\n';
}
