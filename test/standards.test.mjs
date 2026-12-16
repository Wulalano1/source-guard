import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hash } from '../src/engine.mjs';
import { describe, extensions, supports } from '../src/catalog.mjs';
import { standards, standardAdvice } from '../src/standards.mjs';
import { standardFixtures } from '../src/standard-fixtures.mjs';
import { mobileRules } from '../src/mobile-standards.mjs';
import { sdkRules } from '../src/sdk.mjs';
import { selectPack, smoke } from '../src/updates.mjs';

test('bundled policy IDs are distinct and each CE language has a labelled pair and Chinese guidance',()=>{
  const ids=[...standards.map(r=>r.id),...sdkRules.map(r=>r.ruleId)];
  assert.equal(new Set(ids).size,ids.length);
  const fixtures=new Set();
  for(const [id,file,yes,no] of standardFixtures){
    const lang=extensions[file.split('.').at(-1)];
    assert.notEqual(yes,no);
    assert.ok(standards.some(r=>r.id===id&&supports(r,lang)),id);
    fixtures.add(id+' '+lang);
  }
  for(const rule of standards){
    assert.equal(rule.metadata.category,'security');
    assert.notEqual(describe(rule).category,'其他安全类别',rule.id);
    if(rule.id.endsWith('-OSS-WRITE-ACL'))assert.equal(describe(rule).category,'对象存储');
    const advice=standardAdvice.get(rule.id);
    for(const key of ['title','fix','verify'])assert.match(advice[key],/\p{Script=Han}/u);
    for(const lang of rule.languages)assert.ok(fixtures.has(rule.id+' '+lang),rule.id);
  }
});

test('pinned MobSF subset matches the reviewed artifact and reserves its namespace',()=>{
  const raw=readFileSync(new URL('../vendor/mobsfscan/rules.json',import.meta.url));
  assert.equal(hash(raw),'97056ef73d85ca1e3467b43ec6d4f1f2154e9e772d144cc1f50f5f093d1cb520');
  assert.equal(mobileRules.length,9);
  const sample=mobileRules[0];
  const other={...sample,id:'other.label',message:'Different wording'};
  const rules=selectPack(Buffer.from(JSON.stringify({rules:[sample,other]})));
  assert.deepEqual(rules,[other]);
  assert.throws(()=>smoke(rules),/POLICY_DUPLICATE_CONTENT/);
});
