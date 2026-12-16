import assert from 'node:assert/strict';
import test from 'node:test';
import {matchDigest,dedup,verifyCommunity,checkControls} from '../src/community.mjs';

// Mock-only fixtures. No installed engine, cache, checkout or upstream input.
function rule(id='fixture.literal', overrides={}) {
  return {
    id, languages:['php'], pattern:'42', severity:'INFO', message:'Fixture',
    metadata:{category:'security',confidence:'HIGH'}, ...overrides,
  };
}
function entry(item=rule(), examples=[['fixtures/literal.php','// ruleid: literal\n42\n// ok: literal\n42']]) {
  return {rule:item,short:item.id.split('.').at(-1),examples};
}
function mock(issues=[], extra={}) {
  return files=>({scanned:files.map((_,i)=>i), invalid:[], errors:0, issues, ...extra});
}
const hit=(line, file=0, id='fixture.literal')=>[file,id,line,1];

test('neutral controls reject unexpected diagnostics, missing files and noise',()=>{
  const selected=[rule()];
  assert.equal(checkControls(selected,mock()),3);
  for(const engine of [mock([hit(1)]),mock([],{errors:1}),mock([],{scanned:[]}),mock([],{skippedRules:1})]){
    assert.throws(()=>checkControls(selected,engine),/POLICY_CONTROL_FAILED/);
  }
});

test('match digest ignores presentation, normalizes language aliases and preserves the input',()=>{
  const original=rule('a',{languages:['ts','js','ts'],options:{b:false,a:true}});
  const copy=structuredClone(original);
  const alias=rule('b',{
    languages:['javascript','typescript'],mode:'search',options:{a:true,b:false},
    message:'Other fixture',metadata:{category:'security',confidence:'LOW',license:'fixture'},
    severity:'WARNING',fix:'42','fix-regex':{regex:'42',replacement:'42'},
  });
  assert.equal(matchDigest(original),matchDigest(alias));
  assert.deepEqual(original,copy);
});

test('paths, languages, version bounds and options distinguish equal literal patterns',()=>{
  const changes=[
    {paths:{include:['fixtures/**']}},{paths:{exclude:['fixtures/**']}},
    {languages:['js']},{languages:['js','php']},{'min-version':'1.0.0'},
    {'max-version':'1.0.0'},{options:{flag:true}},{options:{flag:false}},
  ];
  const entries=changes.map((change,i)=>entry(rule('scope.'+i,change)));
  const {pending,stats}=dedup([rule()],entries);
  assert.deepEqual(pending,entries);
  assert.equal(stats.sameContent,0);
});

test('dedup keeps the registry version on ID conflicts and rejects repeat IDs and equivalent bodies',()=>{
  const registry=[rule()];
  const before=structuredClone(registry);
  const newItem=entry(rule('new.item',{languages:['javascript']}));
  const entries=[
    entry(rule('fixture.literal',{message:'Updated label'})),
    entry(rule('fixture.literal',{paths:{include:['fixtures/**']}})),
    entry(rule('another.name',{metadata:{category:'security',confidence:'LOW'}})),
    newItem,structuredClone(newItem),
    entry(rule('also.new',{languages:['js']})),
    entry(rule('new.item',{languages:['ts']})),
    entry(rule('team.reserved')),entry(rule('BUG-fixture')),
  ];
  const {pending,stats}=dedup(registry,entries);
  assert.deepEqual(registry,before);
  assert.deepEqual(pending,[newItem]);
  assert.deepEqual(stats,{sameId:2,conflict:2,sameContent:2,excluded:2});
  assert.equal(Object.values(stats).reduce((n,c)=>n+c,0)+pending.length,entries.length);
});

test('verification counts annotated lines once and ignores another rule on the same file',()=>{
  const items=[entry()];
  const [row]=verifyCommunity(items,mock([hit(2),hit(2),hit(4,0,'other.literal')]));
  assert.equal(row.status,'pass');
  assert.deepEqual([row.positive,row.negative,row.missed,row.falsePositive,row.unmarked],[1,1,0,0,0]);
  const [miss]=verifyCommunity(items,mock());
  assert.equal(miss.status,'miss');
  assert.equal(miss.missed,1);
  const [unexpected]=verifyCommunity(items,mock([hit(2),hit(4)]));
  assert.equal(unexpected.status,'false-positive');
  assert.equal(unexpected.falsePositive,1);
  const [extra]=verifyCommunity([entry(rule(),[['a.php','// ruleid: literal\n42\n42']])],mock([hit(2),hit(3)]));
  assert.equal(extra.status,'extra');
  assert.equal(extra.unmarked,1);
});

test('missing, mismatched or negative-only labels never establish compatibility',()=>{
  const items=[
    entry(rule('one.literal'),[['a.php','// ruleid: literal-other\n42\n// ok: literal\n42']]),
    entry(rule('two.literal'),[['b.js','// ruleid: literal\n42']]),
    entry(rule('three.literal'),[]),
  ];
  const rows=verifyCommunity(items,mock());
  assert.deepEqual(rows.map(r=>r.status),['no-example','no-example','no-example']);
  assert.deepEqual(rows.map(r=>r.positive),[0,0,0]);
  assert.equal(rows[0].negative,1);
  const never=()=>assert.fail('No engine call expected');
  assert.deepEqual(verifyCommunity([],never),[]);
  assert.throws(()=>verifyCommunity(items.slice(1),never),/POLICY_COMMUNITY_EMPTY/);
});

test('HTML comment terminators, CRLF and multiple label IDs preserve the next-line annotation',()=>{
  const html=entry(rule('fixture.literal',{languages:['html']}),[
    ['dummy.html','<!-- ruleid: other,literal-->\r\n42\r\n<!-- ok: literal -->\r\n42'],
  ]);
  const [row]=verifyCommunity([html],mock([hit(2)]));
  assert.deepEqual([row.status,row.positive,row.negative],['pass',1,1]);
  const [bad]=verifyCommunity([html],mock([hit(2),hit(4)]));
  assert.equal(bad.status,'false-positive');
});

test('a hit on the unrelated path control fails scope validation',()=>{
  const item=entry(rule('fixture.literal',{paths:{include:['fixtures/**']}}));
  const [ok]=verifyCommunity([item],mock([hit(2)]));
  assert.equal(ok.status,'pass');
  const [bad]=verifyCommunity([item],mock([hit(2),hit(2,1)]));
  assert.equal(bad.status,'scope');
  assert.equal(bad.pathErrors,1);
});

test('rejected, skipped or missing engine results abort verification even with an expected hit',()=>{
  for(const extra of [{errors:1},{engineErrors:1},{skippedRules:1},{invalid:[0]},{scanned:[]}]){
    assert.throws(()=>verifyCommunity([entry()],mock([hit(2)],extra)),/POLICY_COMMUNITY_ENGINE/);
  }
});
