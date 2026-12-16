import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {renderReviewHtml} from '../src/review-html.mjs';

function sample(){
  return {date:'2026-12-16',engine:'local',version:'abc',mode:'仅安全规则',
    projects:[{name:'服务一',complete:true,engine:'0.1.2',dbDate:'2026-12-15'},{name:'服务二',complete:true}],
    rows:[
      {idx:2,project:'服务一',rank:'error',kind:'代码规范',title:'错误级检查',rule:'text.error',location:'test/a.php:5',confidence:'高'},
      {idx:1,project:'服务二',rank:'critical',kind:'依赖漏洞',title:'sample-lib',rule:'ABC-001',location:'aa.lock',
        installed:'1.1',fixed:'1.3',kev:true,fix:'核对依赖',verify:'回归测试'},
      {idx:3,project:'服务一',rank:'high',kind:'疑似凭据',rule:'sample-key',location:'b.js:2',title:'PRIVATE_MARKER'},
      {idx:4,project:'服务一',rank:'info',kind:'提示',rule:'text.note',location:'a.js:1'},
    ]};
}
const script=html=>html.match(/<script>([\s\S]*?)<\/script>/)[1];

test('offline HTML uses separate scales and repeatable print headers, with full local findings',()=>{
  const html=renderReviewHtml(sample());
  assert.deepEqual([...html.matchAll(/data-rank="(\w+)"/g)].map(m=>m[1]),['critical','high','error','info']);
  assert.equal((html.match(/class="entry"/g)??[]).length,4);
  assert.equal((html.match(/<thead>/g)??[]).length,4);
  assert.match(html,/data-filter="priority">危急和高危 <b>2<\/b>/);
  for(const word of ['当前版本','修复版本','1.3','KEV','核对依赖','回归测试','test/a.php:5','2026-12-15','打印当前列表','table-header-group'])
    assert.ok(html.includes(word),word);
  assert.doesNotMatch(html,/PRIVATE_MARKER|https?:\/\//);
  assert.match(renderReviewHtml({}),/检查未完成，暂无可供审查的记录/);
  assert.match(renderReviewHtml({projects:[{complete:true}],rows:[]}),/本次检查未记录命中/);
});
test('only escaped display fields enter markup, with no data in the static code or style',()=>{
  const input=sample(),attack='</script><img src=x onerror=bad()>';
  Object.assign(input.projects[0],{name:attack,complete:false,issues:[attack],stale:true});
  const row=input.rows[1];
  Object.assign(row,{title:attack,project:attack,rule:attack,fix:attack,verify:attack,location:'C:\\PRIVATE_MARKER\\a.ts',
    raw:'PRIVATE_MARKER',secret:'PRIVATE_MARKER',match:'PRIVATE_MARKER',snippet:'PRIVATE_MARKER'});
  const html=renderReviewHtml(input);
  assert.doesNotMatch(html,/<img|PRIVATE_MARKER/);
  assert.match(html,/&lt;img/);
  assert.match(html,/检查不完整/);
  assert.match(html,/漏洞库已过期/);
  assert.match(html,/connect-src 'none'/);
  assert.equal(script(html),script(renderReviewHtml({})));
  for(const value of [script(html),html.match(/<style>([\s\S]*?)<\/style>/)[1]])
    assert.ok(html.includes("'sha256-"+createHash('sha256').update(value).digest('base64')+"'"));
});

// Minimal in-memory DOM for verifying the exact embedded script without a web server.
test('default filters, search, project selection, reset, details and printing operate locally',()=>{
  const model=sample();
  const element=()=>({dataset:{},attrs:{},addEventListener(event,fn){this[event]=fn;},
    setAttribute(k,v){this.attrs[k]=v;},getAttribute(k){return this.attrs[k];},value:'',counter:{},
    querySelector(){return this.counter;}});
  const ids=Object.fromEntries(['tables','search','project','reset','empty','current','print'].map(id=>[id,element()]));
  const buttons=['priority','all','critical','error','source','risk'].map(filter=>({
    ...element(),dataset:{filter},firstChild:{textContent:filter}
  }));
  const sections=model.rows.map(row=>{
    const entry={dataset:{project:row.project,idx:String(row.idx)},textContent:row.title??row.rule};
    return {...element(),entry,dataset:{rank:row.rank},querySelectorAll:()=>[entry]};
  });
  ids.tables.querySelectorAll=()=>sections;
  let printed=false;
  const document={getElementById:k=>ids[k],querySelectorAll:()=>buttons,documentElement:{classList:{add(){}}}};
  runInNewContext(script(renderReviewHtml(model)),{document,window:{print(){printed=true;}}});
  const active=()=>sections.filter(s=>!s.hidden&&!s.entry.hidden).map(s=>s.dataset.rank);
  assert.deepEqual(active(),['critical','high']);
  buttons[4].click();
  assert.deepEqual(active(),['error','info']);
  ids.search.value='错误';
  ids.search.input();
  assert.deepEqual(active(),['error']);
  ids.project.value='服务二';
  ids.project.change();
  assert.equal(ids.empty.hidden,false);
  ids.reset.click();
  assert.deepEqual(active(),['critical','high']);
  ids.search.value='#004';
  ids.search.input();
  assert.deepEqual(active(),['info']);
  ids.reset.click();
  buttons[1].click();
  assert.equal(active().length,4);
  const toggle=element(),item={querySelector:()=>toggle,parentElement:{classList:{toggle(){}}}};
  const event={target:{closest:q=>q==='button'?toggle:item}};
  ids.tables.click(event);
  assert.equal(toggle.attrs['aria-expanded'],'true');
  ids.tables.click(event);
  assert.equal(toggle.attrs['aria-expanded'],'false');
  ids.print.click();
  assert.equal(printed,true);
});
