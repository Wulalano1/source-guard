import test from 'node:test';
import assert from 'node:assert/strict';
import {projectChecklist,projectTypes,renderMarkdown,renderSarif,exitStatus} from '../src/index.mjs';
import {reviewModel} from '../src/review-model.mjs';
import {validateProjectList} from '../src/source.mjs';

const ids=type=>projectChecklist({type}).items.map(r=>r.id);
test('the 16 previous scenarios are manual questions; combined scopes use unique IDs',()=>{
  const expected=[['OSS',5],['URL',5],['AUTH',6]].flatMap(([prefix,n])=>
    Array.from({length:n},(_,i)=>prefix+'-'+String(i+1).padStart(3,'0')));
  assert.deepEqual(ids('backend').filter(id=>/^(OSS|URL|AUTH)-/.test(id)),expected);
  assert.deepEqual(new Set(ids('fullstack')),new Set([...ids('backend'),...ids('pc')]));
  for(const type of Object.keys(projectTypes)){
    const list=projectChecklist({type});
    assert.equal(new Set(ids(type)).size,list.items.length);
    assert.ok(list.items.every(r=>r.verify&&r.owner&&r.title&&r.status==='待核实'&&!('severity' in r)));
  }
  assert.ok(ids('generic').every(id=>id.startsWith('GEN-')));
  for(const [type,prefix] of [['pc','PC-'],['pda','PDA-'],['backend','API-']]){
    assert.ok(ids(type).some(id=>id.startsWith(prefix)));
    assert.ok(ids(type).every(id=>!/^(PDA|PC|API)-/.test(id)||id.startsWith(prefix)));
  }
});
test('an explicit type wins, incomplete or conflicting names fall back to shared topics',()=>{
  for(const [name,type] of [['billing-api','backend'],['frontend-app','pc'],['mobile-app-rn','pda'],['web-api','fullstack']]){
    const c=projectChecklist({name});
    assert.equal(c.type,type);
    assert.equal(c.source,'auto');
  }
  for(const name of ['untyped','web-pda','webbing','service2']){
    assert.equal(projectChecklist({name}).source,'fallback');
  }
  assert.equal(projectChecklist({name:'frontend-app',type:'pda'}).type,'pda');
  for(const type of [null,'',true,'toString','__proto__',{},['pc'],'wrong']){
    assert.throws(()=>validateProjectList([{name:'api',type}]),/PROJECT_TYPE/);
  }
});
test('manual entries stay out of findings, summaries, gates and SARIF even for a project with zero hits',()=>{
  const p={name:'web',files:1,checked:1,skipped:0,errors:[],findings:[]};
  const raw={scope:'source',ruleset:{count:1},projects:[p]};
  const original=renderSarif(raw);
  assert.doesNotMatch(renderMarkdown(raw),/业务风险核对清单/);
  p.checklist=projectChecklist(p);
  assert.deepEqual(renderSarif(raw),original);
  assert.equal(exitStatus(raw,'warning'),0);
  assert.equal(reviewModel(raw).rows.length,0);
  assert.match(renderMarkdown(raw),/0 条规则命中[\s\S]*业务风险核对清单[\s\S]*PC-001/);
  p.errors.push('TEST');
  assert.equal(exitStatus(raw,'warning'),2);
});
test('reviewing saved JSON keeps known status and scope without trusting arbitrary text',()=>{
  const checklist=projectChecklist({name:'pda'});
  checklist.label='DO_NOT_COPY';
  const item={...checklist.items[0],status:'不适用',title:'DO_NOT_COPY',owner:'DO_NOT_COPY'};
  checklist.items=[item,{id:'DO_NOT_COPY'},{id:'PC-001'},{...checklist.items[1],status:'DO_NOT_COPY'}];
  const raw={projects:[{name:'app',checklist}]};
  const model=reviewModel(raw);
  assert.deepEqual(model.projects[0].checklist.items.map(r=>r.status),['不适用','待核实']);
  assert.doesNotMatch(JSON.stringify(model)+renderMarkdown(raw),/DO_NOT_COPY|PC-001/);
  checklist.version=999;
  assert.equal(reviewModel(raw).projects[0].checklist,null);
});
