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
const checklist={type:'pc',label:'PC 前端',source:'auto',items:[
  {id:'PC-001',title:'展示权限',verify:'核对当前角色可见内容。',owner:'前端开发',status:'待核实'}
]};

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
  input.projects[0].checklist={version:2,label:attack,summary:attack,notice:attack,items:[
    {id:attack,title:attack,verify:attack,owner:attack,status:attack,applicability:attack,reason:attack,extra:'PRIVATE_MARKER'}]};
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

test('manual checklists are visible without findings and never counted as scan rows',()=>{
  const model=sample();
  assert.doesNotMatch(renderReviewHtml(model),/id="checklists"|id="to-checklists"/);
  model.projects[0].checklist=checklist;
  model.projects[1].checklist={label:'通用',source:'fallback',items:checklist.items};
  const mixed=renderReviewHtml(model);
  assert.equal((mixed.match(/class="entry"/g)??[]).length,4);
  assert.match(mixed,/全部记录 <b>4<\/b>/);
  const manual=mixed.split('<section id="checklists"')[1].split('</section>')[0];
  assert.doesNotMatch(manual,/data-rank|data-idx|data-filter|class="entry"/);
  for(const value of ['业务风险核对清单','不计入扫描命中数','服务一','服务二','PC 前端','未识别项目类型',...Object.values(checklist.items[0])])
    assert.ok(manual.includes(value),value);
  model.rows=[];
  const empty=renderReviewHtml(model);
  assert.match(empty,/本次检查未记录命中/);
  assert.match(empty,/href="#checklists"/);
  assert.match(empty,/核对当前角色可见内容/);
  assert.doesNotMatch(empty,/class="entry"/);
});

test('feature applicability stays separate from manual progress and from scanner counts',()=>{
  const model=sample();
  model.projects[0].checklist={...checklist,version:1};
  const dynamic=model.projects[1].checklist={...checklist,version:2,
    summary:'确认适用 1 项，可能适用 1 项，不适用 1 项。',notice:'部分文件未能读取。',
    items:[{...checklist.items[0],applicability:'确认适用',reason:'页面渲染 · 组件引用'},
      {...checklist.items[0],id:'PC-002',applicability:'可能适用',reason:'浏览器会话 · 依赖声明',status:'已修复'}],
    excluded:[{id:'OSS-001',title:'已排除的对象存储',applicability:'不适用'}]};
  const html=renderReviewHtml(model);
  assert.match(html,/全部记录 <b>4<\/b>/);
  const [legacy,current]=html.split('<section id="checklists"')[1].split('<table data-project=').slice(1);
  assert.match(legacy,/>状态<\/th>/);
  assert.doesNotMatch(legacy,/适用性与依据|人工进度/);
  for(const text of [dynamic.summary,dynamic.notice,'适用性与依据','人工进度','待核实','已修复',
    ...dynamic.items.flatMap(row=>[row.applicability,row.reason])])assert.ok(current.includes(text),text);
  assert.doesNotMatch(current,/OSS-001|已排除的对象存储|data-rank=|class="entry"/);
  dynamic.items=[];
  dynamic.summary='确认适用 0 项，可能适用 0 项，不适用 1 项。';
  const empty=renderReviewHtml(model);
  assert.ok(empty.includes(dynamic.summary)&&empty.includes(dynamic.notice));
});

// Minimal in-memory DOM for verifying the exact embedded script without a web server.
test('default filters, search, project selection, reset, details and printing operate locally',()=>{
  const model=sample();
  model.projects[0].checklist=checklist;
  const element=()=>({dataset:{},attrs:{},addEventListener(event,fn){this[event]=fn;},
    setAttribute(k,v){this.attrs[k]=v;},getAttribute(k){return this.attrs[k];},value:'',counter:{},
    querySelector(){return this.counter;}});
  const ids=Object.fromEntries(['tables','search','project','reset','empty','current','print','checklists','to-checklists'].map(id=>[id,element()]));
  const manual={dataset:{project:'服务一'}};
  ids.checklists.querySelectorAll=()=>[manual];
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
  assert.equal(manual.hidden,false);
  ids.project.value='服务二';
  ids.project.change();
  assert.equal(ids.empty.hidden,false);
  assert.ok(manual.hidden&&ids.checklists.hidden&&ids['to-checklists'].hidden);
  ids.reset.click();
  assert.ok(!manual.hidden&&!ids.checklists.hidden&&!ids['to-checklists'].hidden);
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
