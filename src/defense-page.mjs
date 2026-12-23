import {inspectDefense,kind,LIMIT,COUNT,LOG_LIMIT} from './defense.mjs';
import {explain,reportPage,results} from './defense-report.mjs';
const el=id=>document.getElementById(id);
const text=s=>new TextEncoder().encode(s);
let current;
const nameOf=f=>f.webkitRelativePath||f.name;
async function read(f,max){
  if(!f)return;
  if(f.size>max)throw Error('LIMIT');
  return new Uint8Array(await f.arrayBuffer());
}
function selection(){
  const all=el('folder').files;
  const scope=all.length?nameOf(all[0]).split('/')[0]:undefined;
  const files=[];
  for(const f of all){
    const name=nameOf(f),path=name.slice(scope.length+1);
    if(!name.startsWith(scope+'/'))throw Error('INPUT');
    if(!kind(path))continue;
    if(files.length>=COUNT)throw Error('LIMIT');
    files.push({path,read:()=>read(f,LIMIT)});
  }
  return {files,scope};
}
function refresh(){
  current=null;
  el('result').replaceChildren();
  el('actions').hidden=true;
  el('state').textContent='';
  const selected=['folder','baseline','log'].map(id=>{
    const f=el(id).files[0];
    el(id+'Name').textContent=f?(id==='folder'?nameOf(f).split('/')[0]:f.name):'未选择';
    return !!f;
  });
  el('start').disabled=(!selected[0]&&!selected[2])||(!selected[0]&&selected[1]);
  if(selected[1]&&!selected[0])el('state').textContent='对照基准时请同时选择仓库目录。';
}
for(const id of ['folder','baseline','log'])el(id).addEventListener('change',refresh);
el('reset').onclick=()=>{HTMLFormElement.prototype.reset.call(el('controls'));refresh();};
el('start').onclick=async()=>{
  el('fields').disabled=true;
  refresh();
  el('state').textContent='正在本机核对材料…';
  try{
    current=await inspectDefense({...selection(),baseline:await read(el('baseline').files[0],LIMIT),
      log:await read(el('log').files[0],LOG_LIMIT)});
    current.review.date=new Date().toLocaleDateString('sv-SE');
    el('result').innerHTML=results(current.review);
    el('state').textContent=current.review.complete?'已完成本次核对。':'未完成全部读取，请查看原因。';
    el('actions').hidden=false;
    el('candidate').hidden=!current.candidate;
  }catch(e){el('state').textContent=explain(e);}
  finally{el('fields').disabled=false;}
};
function download(name,value,type){
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([value],{type}));
  link.download=name;link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
}
el('report').onclick=()=>download('defense.html',reportPage(current.review),'text/html;charset=utf-8');
for(const id of ['review','candidate'])el(id).onclick=()=>download(id==='review'?'defense.json':'candidate.json',
  JSON.stringify(current[id],null,2)+'\n','application/json;charset=utf-8');
el('print').onclick=()=>window.print();
refresh();
