import { languages, supports, describe } from './catalog.mjs';
import { standards } from './standards.mjs';
import { sdkRules } from './sdk.mjs';
import { selectRules } from './ruleset.mjs';
import { compareCatalog } from './baseline.mjs';
import { communitySummary } from './community.mjs';
import { renderPhpScope } from './php-scope.mjs';
import pkg from '../package.json' with {type:'json'};

export function coverage(b,options,phpSummary) {
  const selection=selectRules(b,options);
  const {rules,quality,mode,count,sourceRules,excludedRules}=selection;
  const mobile=standards.filter(r=>r.id.startsWith('mobsf.'));
  const team=standards.filter(r=>r.id.startsWith('team.'));
  const counts=new Map();
  for (const row of [...rules.map(describe),...sdkRules]){
    if(!counts.has(row.category))counts.set(row.category,{count:0,ids:new Set()});
    const g=counts.get(row.category);
    g.count++;
    if(row.cwe)g.ids.add(row.cwe);
  }
  const lines=[
    '# 本地源码规则覆盖范围','',
    'Source Guard '+pkg.version+'，Semgrep CE '+b.engine+'。公开快照 '+b.id.slice(0,16)+'，上次成功同步或切换日期 '+b.checked+'。','',
    (mode==='security-only'?'仅安全规则':'全部规则')+' · 共启用 '+count+' 条规则。其中 Semgrep 公开源码规则 '+sourceRules+' 条，MobSF 规则 '+mobile.length+' 条，团队安全规范 '+(team.length+sdkRules.length)+' 条，JS/TS 质量规则 '+quality.length+' 条。','',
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
    '| 语言 | Semgrep、MobSF 与团队规则 | 质量插件 |','|---|---:|---:|');
  for(const lang of languages){
    const js=['javascript','typescript'].includes(lang);
    lines.push('| '+lang+' | '+(rules.filter(r=>supports(r,lang)).length+(js?sdkRules.length:0))+' | '+(js?quality.length:0)+' |');
  }
  if(phpSummary)lines.push('',renderPhpScope(phpSummary,'##'),'','[PHP 逐条归类](./php-scope.md)');
  const baseline=compareCatalog(selection);
  const supplement=communitySummary(b);
  if(supplement){
    const {added,held,sameId,conflict,sameContent,excluded,controls}=supplement;
    const results=b.community.evidence;
    const accepted=results.filter(r=>r.status==='pass');
    const total=key=>accepted.reduce((n,r)=>n+r[key],0);
    lines.push('','## 已接入的 GitHub 社区规则','',
      'Registry 记录日期 '+(b.registryDate??'未知')+'。固定版本 [semgrep/semgrep-rules · '+supplement.commit.slice(0,12)+'](https://github.com/semgrep/semgrep-rules/tree/'+supplement.commit+')。','',
      '新增并启用 **'+added+' 条**。相同编号和匹配条件 '+sameId+' 条，保留 Registry 版本的同名冲突 '+conflict+' 条，异名同条件 '+sameContent+' 条，延续停用 '+excluded+' 条，未通过样例 '+held+' 条。','',
      '已启用的补充规则通过 '+total('positive')+' 个正例标注、'+total('negative')+' 个反例标注。'+accepted.filter(r=>!r.negative).length+' 条缺少上游反例。另用 '+controls+' 份无害文本检查基础误报。','',
      '| 语言 | 社区补充 | 合计启用 |','|---|---:|---:|');
    for(const [lang,n] of Object.entries(supplement.byLang)){
      const local=['javascript','typescript'].includes(lang)?sdkRules.length+quality.length:0;
      lines.push('| '+[lang,n,rules.filter(r=>supports(r,lang)).length+local].join(' | ')+' |');
    }
    lines.push('','### PHP 补充规则逐项核验','',
      '按上游测试文件的行标注核对。路径限定仍生效，框架专用规则不能视为每个 PHP 文件都会执行。','',
      '| 上游短编号 | 范围 | 正例通过 / 标注 | 反例通过 / 标注 | 置信度 | 状态 |','|---|---|---:|---:|---|---|');
    for(const r of results.filter(r=>r.languages.includes('php'))){
      const group=({'lang':'通用','laravel':'Laravel','wordpress-plugins':'WordPress'})[r.id.split('.')[1]]??'其他';
      const conf=({LOW:'低',MEDIUM:'中',HIGH:'高'})[r.confidence]??'未标注';
      lines.push('| '+[r.id.split('.').at(-1),group,(r.positive-r.missed)+'/'+r.positive,
        r.negative?(r.negative-r.falsePositive)+'/'+r.negative:'无上游反例',conf,r.status==='pass'?'已启用':'隔离'].join(' | ')+' |');
    }
    lines.push('','[Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license/) · 仅内部使用。补充包按上游目录补全编号，保留原匹配条件及路径约束。');
  }
  lines.push('','## 与 GitHub 社区规则目录的差异','',
    '参考 [semgrep/semgrep-rules · '+baseline.commit.slice(0,12)+'](https://github.com/semgrep/semgrep-rules/tree/'+baseline.commit+')。只对比 Semgrep 公开安全规则编号，排除 MobSF、团队规则和质量检查。','',
    '| 语言 | 上游编号 | 与本地重合 | 上游未匹配 |',
    '|---|---:|---:|---:|');
  for(const c of baseline.languages)lines.push('| '+[c.language,c.upstream,c.overlap,c.unmatched].join(' | ')+' |');
  lines.push('','上游未匹配包括更名、主动排除和未收录等情况，不计入已启用规则。编号一致也不保证规则内容一致。索引随工具版本固定，生成本报告无需联网。','',
    '## 人工核对','',
    '[OWASP 核对清单](./review.md) 收录 Web、服务端及移动应用的核对项。条款单独计数，不能作为自动检查结果。','',
    '## 已加载的公开规则包','','| 来源 | 筛选后条数，含包间重复 | SHA-256 前 12 位 |','|---|---:|---|');
  for (const pack of b.packs)lines.push('| [p/'+pack.name+'](https://semgrep.dev/p/'+pack.name+') | '+pack.count+' | '+pack.sha256.slice(0,12)+' |');
  lines.push('', '## MobSF 规则','',
    '选自 [MobSF/mobsfscan 1.2.0](https://github.com/MobSF/mobsfscan/tree/1.2.0/mobsfscan/rules/semgrep)，随工具离线分发。','');
  for (const r of mobile)lines.push('- '+r.id+'　'+r.message);
  lines.push('', '## 团队安全规范','');
  for (const r of team)lines.push('- '+r.id+'　'+r.message);
  for (const r of sdkRules)lines.push('- '+r.ruleId+'　'+r.title);
  if(quality.length)lines.push('','## JS/TS 质量规则','');
  for (const r of quality)lines.push('- '+r.ruleId+'　'+r.title);
  lines.push('','## 业务风险核对清单','',
    '根据本地源码、依赖和项目配置生成，供开发人员核实。使用 `checklist --config projects.local.json` 可单独识别技术与功能，不运行漏洞扫描，不计入规则数量。');
  lines.push('','[CISA KEV](https://github.com/cisagov/kev-data) 版本 '+b.kev.version+'，共 '+b.kev.items.length+' 个漏洞编号，仅用于对已有 Trivy 报告排序。新的公告不会自动生成源码检查规则。','',
    '服务器接口未启用。当前范围不包含主机、端口、线上 API、镜像、安装包、真实帐号测试或运行时行为。');
  return lines.join('\n')+'\n';
}
