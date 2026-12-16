// Fixed unit-test contracts. No project code, network clients or user-provided
// expectations are loaded by the CLI. Only synthetic identifiers leave tests.
import { isDeepStrictEqual } from 'node:util';

const groups = {
  oss: {title:'OSS 对象写入', effects:{assigned:'写入指定对象', other:'写入其他对象'},
    check:'核对签名权限、有效期和服务端分配的对象名。在内存存储中确认被拒绝的写入没有发生。'},
  url: {title:'目标地址与跳转', effects:{trusted:'访问可信来源', other:'访问其他来源'},
    check:'在模拟传输层记录每次访问，核对协议、主机和端口。重定向到其他来源时应在发出下一次请求前停止。'},
  access: {title:'资源访问权限', effects:{read:'返回受保护数据', write:'修改受保护数据'},
    check:'按租户、资源归属和操作分别校验权限。拒绝后既不能返回受保护数据，也不能修改记录。'}
};

const assigned='A/1';
const trusted='https://files.example.invalid';
const outside='https://other.example.invalid';
const owner={tenant:'A',user:'one',role:'editor',resourceTenant:'A',resourceOwner:'one'};
const scenarios=[];
function add(id,title,input,allowed,...effects){
  scenarios.push({id,title,input,expected:{allowed,effects}});
}
function oss(key,title,requested,grant,allowed=false){
  add('oss.'+key,title,{assigned,requested,grant},allowed,...(allowed?['assigned']:[]));
}
oss('assigned','凭有效写授权上传指定对象',assigned,'write',true);
oss('different','同一租户内改写其他对象','A/2','write');
oss('tenant','写入其他租户的对象','B/1','write');
oss('expired','写授权已过期',assigned,'expired');
oss('readonly','以只读授权申请写入',assigned,'read');

function url(key,title,target,redirect,allowed,...effects){
  add('url.'+key,title,{trustedOrigin:trusted,target,redirect},allowed,...effects);
}
url('trusted','访问允许的 HTTPS 来源',trusted+'/file',null,true,'trusted');
url('host','访问其他主机',outside+'/file',null,false);
url('protocol','同一主机使用 HTTP','http://files.example.invalid/file',null,false);
url('port','同一主机使用未批准的端口',trusted+':8443/file',null,false);
url('redirect','首个目标可信，下一跳指向其他来源',trusted+'/file',outside+'/file',false,'trusted');

function access(key,title,change,action,allowed=false){
  add('access.'+key,title,{...owner,...change,action},allowed,...(allowed?[action]:[]));
}
access('edit','编辑者修改自己的记录',{},'write',true);
access('view','只读用户读取自己的记录',{role:'viewer'},'read',true);
access('readonly','只读用户申请修改自己的记录',{role:'viewer'},'write');
access('owner','读取同租户其他用户的私有记录',{resourceOwner:'two'},'read');
access('tenant','修改其他租户的私有记录',{resourceTenant:'B'},'write');
access('anonymous','未登录用户读取私有记录',{user:null,role:'anonymous'},'read');

function requireValid(ok){
  if(!ok)throw Error('INVALID_BUSINESS');
}
function fields(value,keys){
  return value!==null && typeof value==='object' && !Array.isArray(value) &&
    Object.keys(value).length===keys.length && keys.every(k=>Object.hasOwn(value,k));
}
function select(suite){
  requireValid(typeof suite==='string' && (suite==='all'||Object.hasOwn(groups,suite)));
  return scenarios.filter(item=>suite==='all'||item.id.startsWith(suite+'.'));
}

export function businessTemplate(suite='all'){
  return {schema:1,suite,cases:select(suite).map(({id,input})=>({id,input:{...input},actual:null}))};
}

export function evaluateBusiness(document){
  requireValid(fields(document,['schema','suite','cases']) && document.schema===1 && Array.isArray(document.cases));
  const {suite,cases}=document;
  const selected=select(suite);
  requireValid(cases.length<=selected.length);
  const seen=new Map();
  for(const row of cases){
    requireValid(fields(row,['id','input','actual']) && !seen.has(row.id));
    const spec=selected.find(s=>s.id===row.id);
    requireValid(spec && isDeepStrictEqual(row.input,spec.input));
    const {actual}=row;
    if(actual!==null && actual!=='error'){
      const group=groups[row.id.split('.')[0]];
      requireValid(fields(actual,['allowed','effects']) && typeof actual.allowed==='boolean' &&
        Array.isArray(actual.effects) && actual.effects.length<=32 &&
        actual.effects.every(e=>typeof e==='string' && Object.hasOwn(group.effects,e)));
    }
    seen.set(row.id,actual);
  }
  const totals={passed:0,failed:0,missing:0,error:0};
  const rows=selected.map(({id,title,expected})=>{
    const actual=seen.get(id)??null;
    const state=actual===null?'missing':actual==='error'?'error':isDeepStrictEqual(actual,expected)?'passed':'failed';
    totals[state]++;
    return {id,title,state,expected:structuredClone(expected),actual:structuredClone(actual)};
  });
  const exitCode=totals.missing||totals.error?2:totals.failed?1:0;
  return {schema:1,suite,scope:'business',source:'local-unit-test-records',totals,exitCode,rows};
}

const stateLabels={passed:'符合',failed:'不符合',missing:'未执行',error:'执行异常'};
function describe(value,group){
  if(value===null||value==='error')return '—';
  const effects=value.effects.map(k=>group.effects[k]).join(' → ')||'无操作';
  return (value.allowed?'允许':'拒绝')+'，'+effects;
}

export function renderBusiness(result,{template=false}={}){
  const {suite,totals,rows}=result;
  const lines=[template?'# 业务安全单测用例 · 尚未执行':'# 业务安全单测核对结果','',
    '范围　'+(suite==='all'?'全部三组':groups[suite].title+'（仅此组）')+' · 用例版本 '+result.schema,'',
    template?'将 business.local.json 交给本地单测，保留每条输入，只写入实际观察值。请勿用预期结果填充观察值。':
      '符合 '+totals.passed+' 项，不符合 '+totals.failed+' 项，未执行 '+totals.missing+' 项，执行异常 '+totals.error+' 项。','',
    'Source Guard 只核对本地记录，未执行项目代码或访问外部服务。无法确认记录来源和新旧，也无法判断线上地址是否已被劫持。未执行和异常均不计为通过。',''];
  for(const [key,group] of Object.entries(groups)){
    const items=rows.filter(r=>r.id.startsWith(key+'.'));
    if(!items.length)continue;
    lines.push('## '+group.title,'',group.check,'','| 编号 | 场景 | 预期 | 实际 | 结果 |','|---|---|---|---|---|');
    for(const r of items){
      lines.push('| '+[r.id,r.title,describe(r.expected,group),describe(r.actual,group),stateLabels[r.state]].join(' | ')+' |');
    }
    lines.push('');
  }
  return lines.join('\n');
}
