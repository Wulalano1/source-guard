import test from 'node:test';
import assert from 'node:assert/strict';
import {businessTemplate,evaluateBusiness} from '../src/index.mjs';
import {renderBusiness} from '../src/business.mjs';

// Synthetic collaborators only. No request, SDK, application import or storage.
function store({assigned,requested,grant}){
  const writes=[];
  const allowed=grant==='write' && assigned===requested;
  if(allowed)writes.push(requested);
  return {allowed,effects:writes.map(key=>key===assigned?'assigned':'other')};
}
function navigate({trustedOrigin,target,redirect}){
  const effects=[];
  for(const address of [target,redirect]){
    if(address===null)break;
    const origin=new URL(address).origin;
    if(origin!==trustedOrigin)return {allowed:false,effects};
    effects.push('trusted');
  }
  return {allowed:true,effects};
}
function authorize({user,tenant,role,resourceOwner,resourceTenant,action}){
  const allowed=user!==null && user===resourceOwner && tenant===resourceTenant &&
    (role==='editor'||(role==='viewer' && action==='read'));
  return {allowed,effects:allowed?[action]:[]};
}
function observed(suite){
  const data=businessTemplate(suite);
  const doubles={oss:store,url:navigate,access:authorize};
  for(const row of data.cases)row.actual=doubles[row.id.split('.')[0]](row.input);
  return data;
}

test('three synthetic in-memory policies meet all 16 contracts, including normal operations',()=>{
  const report=evaluateBusiness(observed());
  assert.deepEqual(report.totals,{passed:16,missing:0,failed:0,error:0});
  assert.equal(report.exitCode,0);
  assert.equal(report.rows.filter(r=>r.expected.allowed).length,4);
  for(const [suite,count] of [['oss',5],['url',5],['access',6]]){
    const selected=evaluateBusiness(observed(suite));
    assert.equal(selected.totals.passed,count);
    assert.equal(selected.exitCode,0);
    assert.match(renderBusiness(selected),/仅此组/);
  }
});

test('a denial cannot hide a write, a second untrusted hop or an unauthorized data return',()=>{
  const data=observed();
  for(const [id,effect] of [['oss.tenant','other'],['url.redirect','other'],['access.owner','read']]){
    const {actual}=data.cases.find(c=>c.id===id);
    assert.equal(actual.allowed,false);
    actual.effects.push(effect);
  }
  const result=evaluateBusiness(data);
  assert.equal(result.exitCode,1);
  assert.equal(result.totals.failed,3);
  assert.match(renderBusiness(result),/访问可信来源 → 访问其他来源/);
  assert.match(renderBusiness(result),/拒绝，修改|拒绝，写入其他对象/);
  assert.match(renderBusiness(result),/拒绝，返回受保护数据/);
});

test('blocking everything, wrong successful target and repeated writes fail',()=>{
  for(const suite of ['oss','url','access']){
    const data=businessTemplate(suite);
    for(const row of data.cases)row.actual={allowed:false,effects:[]};
    assert.equal(evaluateBusiness(data).exitCode,1);
  }
  for(const effects of [[],['other'],['assigned','assigned']]){
    const data=observed('oss');
    data.cases[0].actual.effects=effects;
    assert.equal(evaluateBusiness(data).totals.failed,1);
  }
});

test('empty, missing and errored observations are incomplete, even alongside failures',()=>{
  const blank=businessTemplate();
  assert.equal(evaluateBusiness(blank).totals.missing,16);
  blank.cases=[];
  assert.equal(evaluateBusiness(blank).exitCode,2);
  const data=observed('access');
  data.cases.pop();
  data.cases[0].actual='error';
  data.cases[1].actual=null;
  data.cases[2].actual.allowed=true;
  const report=evaluateBusiness(data);
  assert.deepEqual(report.totals,{passed:2,missing:2,error:1,failed:1});
  assert.equal(report.exitCode,2);
  assert.match(renderBusiness(report),/未执行 2 项，执行异常 1 项/);
});

test('a submitted record cannot change the test definition or insert free-form text',()=>{
  for(const invalid of [null,'toString','__proto__','',[],false,'unlisted'])
    assert.throws(()=>businessTemplate(invalid),/INVALID_BUSINESS/);
  for(const mutate of [
    data=>data.schema++,data=>data.suite='url',data=>data.extra='marker',
    (_,r)=>r.input.requested='other',(_,r)=>r.id='unknown',(_,r)=>r.expected=r.actual,
    (data,r)=>data.cases[1]=r,(_,r)=>r.actual.allowed='false',(_,r)=>r.actual='pass',
    (_,r)=>r.actual.effects=['trusted'],(_,r)=>r.actual.effects=['__proto__'],
    (_,r)=>r.actual.effects=Array(33).fill('assigned'),(_,r)=>r.actual.comment='marker'
  ]){
    const data=observed('oss');
    mutate(data,data.cases[0]);
    assert.throws(()=>evaluateBusiness(data),{message:'INVALID_BUSINESS'});
  }
  const original=observed();
  const report=evaluateBusiness(original);
  report.rows[0].expected.allowed=false;
  original.cases[0].actual.effects.push('other');
  assert.equal(evaluateBusiness(observed()).exitCode,0);
  assert.doesNotMatch(JSON.stringify(report),/\.invalid|resourceOwner|trustedOrigin/);
});
