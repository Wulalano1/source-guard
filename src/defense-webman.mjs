// Read only the small PHP subset used by declarative Webman configuration.
// A call, an include or an expression is never evaluated. Unsupported structure
// must yield unknown, rather than looking for keywords in comments/strings.
function parse(source){
  if(source.length>1024*1024)return;
  const lex=/<\?php\b|\?>|\s+|\/\/[^\r\n]*|#[^\r\n]*|\/\*[\s\S]*?\*\/|'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*"|[\\A-Za-z_][\\A-Za-z_0-9]*|\d+(?:\.\d+)?|=>|::|<<<|\/\*|./gys;
  const stack=[{parts:[]}], close={'[':']','(':')','{':'}'};
  let line=1,count=0;
  for(let m;(m=lex.exec(source));){
    const v=m[0],at=line;
    line+=(v.match(/\r\n?|\n/g)||[]).length;
    if(/^\s/.test(v))continue;
    if(v==='/*'||v==='<<<'||v==="'"||v==='"')return;
    if(v.startsWith('//')||v.startsWith('#')||v.startsWith('/*'))continue;
    if(++count>80000||stack.length>48)return;
    if(/^[\])}]$/.test(v)){
      if(stack.length===1||stack.pop().end!==v)return;
      continue;
    }
    const token={v,at};
    stack.at(-1).parts.push(token);
    if(Object.hasOwn(close,v)){
      token.parts=[];token.end=close[v];stack.push(token);
    }
  }
  if(stack.length!==1)return;
  const a=stack[0].parts,imports=new Map();
  let i=0;
  if(a[i++]?.v!=='<?php')return;
  if(a[i]?.v==='declare'&&a[i+1]?.v==='('&&a[i+2]?.v===';')i+=3;
  while(a[i]?.v==='use'){
    const name=a[++i]?.v.replace(/^\\/,''),alias=a[i+1]?.v==='as';
    if(!name)return;
    const short=alias?a[i+2]?.v:name.split('\\').at(-1);
    i+=alias?3:1;
    if(!short||imports.has(short)||a[i++]?.v!==';')return;
    imports.set(short,name);
  }
  if(a[i++]?.v!=='return'||a[i]?.v!=='[')return;
  const root=a[i++];
  if(a[i++]?.v!==';')return;
  if(a[i]?.v==='?>')i++;
  if(i!==a.length)return;
  return {root,imports};
}
function entries(array){
  if(array?.v!=='[')return;
  const list=[];
  let item=[];
  for(const t of array.parts){
    if(t.v!==','){item.push(t);continue;}
    if(!item.length)return;
    list.push(item);item=[];
  }
  if(item.length)list.push(item);
  return list;
}
function str(t){
  const v=t?.v;
  if(!v||!/^(['"])[a-zA-Z0-9_.-]*\1$/.test(v))return;
  return v.slice(1,-1);
}
function get(doc,...keys){
  let tokens=[doc?.root];
  for(const key of keys){
    const list=tokens.length===1&&entries(tokens[0]);
    if(!list)return;
    const seen=new Set();
    let next;
    for(const row of list){
      const k=str(row[0]);
      if(k===undefined||row[1]?.v!=='=>'||row.length<3||seen.has(k))return;
      seen.add(k);
      if(k===key)next=row.slice(2);
    }
    if(!next)return;
    tokens=next;
  }
  return tokens;
}
function single(tokens){
  return tokens?.length===1?tokens[0]:undefined;
}
function bool(v){
  if(/^(true|1)$/i.test(v))return true;
  if(/^(false|0)$/i.test(v))return false;
}
function setting(doc,...keys){
  const ts=get(doc,...keys),t=single(ts);
  const signed=ts?.length===2&&ts[0].v==='-'?'-'+ts[1].v:t?.v;
  const args=ts?.length===2&&ts[0].v==='env'&&ts[1].v==='('?ts[1].parts:[];
  const fallback=args.length===3&&str(args[0])!==undefined&&args[1].v===','?bool(args[2].v):undefined;
  return {at:ts?.[0]?.at,value:bool(t?.v),fallback,number:/^-?\d+(\.\d+)?$/.test(signed)?Number(signed):undefined};
}
function globalList(doc){
  const items=entries(single(get(doc,'')));
  if(!items)return;
  const out=[];
  for(const row of items){
    if(row.length!==3||row[1].v!=='::'||row[2].v!=='class'||!/^\\?[a-z_][a-z0-9_\\]*$/i.test(row[0].v))return;
    const id=row[0].v;
    const name=doc.imports.get(id)||id.replace(/^\\/,'');
    out.push({name,at:row[0].at});
  }
  return out;
}
const verify='请核对该配置对应的发布环境、最终开关和生效记录。只需提供脱敏结论。';
const pathAt=(path,n)=>path+(n?' L'+n:'');
const component=name=>'app\\middleware\\'+name;

// Each configuration directory is checked independently, including configLite.
export function webmanPolicy(dir,files,{record,coverage}){
  const file=name=>dir+'/'+name+'.php';
  const read=name=>{
    const text=files.get(file(name));
    return text!==undefined?parse(text):undefined;
  };
  const middleware=read('middleware'),list=globalList(middleware);
  const lite=dir.split('/').at(-1)==='configLite';
  const expected=component(lite?'DispatchLite':'Dispatch');
  // Avoid treating unrelated PHP frameworks' config/app.php as Webman.
  if(!files.has(file('leakyBucket'))&&!files.has(file('ipBan'))&&
      !list?.some(x=>[component('Dispatch'),component('DispatchLite')].includes(x.name)))return;
  coverage.profiles++;
  const loc=pathAt(file('middleware'),middleware?.root.at);
  const pos=name=>list?.findIndex(item=>item.name===component(name))??-1;
  const index=list?.findIndex(item=>item.name===expected)??-1;
  if(!list){
    record('WM-02','gap',loc,'未能识别静态全局中间件列表','核对所选配置是否完整，或提供合并后的中间件清单。');
  }else if(index<0||list.filter(x=>x.name===expected).length!==1){
    record('WM-02','manual',loc,'全局列表与该分发模式的单入口约定不一致','核对实际入口、替代实现及注册范围，确认该目录是否用于发布。');
  }else{
    record('WM-02','met');
    if(!lite){
      const guards=['IpBan','LeakyBucket','Throttle'];
      const ok=guards.every(n=>pos(n)>=0&&pos(n)<index&&list.filter(x=>x.name===component(n)).length===1);
      if(ok)record('WM-03','met');
      else record('WM-03','manual',pathAt(file('middleware'),list[index].at),
        '主分发中的防护组件登记或顺序与约定不一致','核对 IP 防护、流量控制、频率限制是否在主分发前各登记一次。如已更换实现，请确认替代措施。');
    }
  }
  function toggle(id,name,keys,want,subject,strict){
    const x=setting(read(name),...keys),at=pathAt(file(name),x.at);
    if(x.value===want)record(id,'met');
    else if(x.value!==undefined)record(id,strict?'issue':'manual',at,subject+'在本配置中显式'+(want?'关闭':'开启'),verify);
    else if(x.fallback===!want)record(id,'manual',at,subject+'依赖环境，缺省值与生产检查标准不符',verify);
    else record(id,'gap',at,subject+'的实际值需从运行环境或完整声明确认',verify);
  }
  toggle('WM-01','app',['debug'],false,'调试模式',true);
  if(files.has(file('loginSecurity')))toggle('WM-07','loginSecurity',['enable'],true,'登录保护',false);
  if(pos('IpBan')>=0)toggle('WM-04','ipBan',['enabled'],true,'已登记的 IP 防护',true);
  if(pos('LeakyBucket')>=0){
    toggle('WM-05','leakyBucket',['rate_leaky_bucket','enabled'],true,'已登记的流量控制',true);
    const doc=read('leakyBucket');
    const values=['capacity','rate'].map(k=>setting(doc,'rate_leaky_bucket',k));
    const bad=values.find(x=>x.number<=0);
    if(bad)record('WM-06','manual',pathAt(file('leakyBucket'),bad.at),'流量控制容量或速率声明为非正数','核对限流设计及取值语义，确认有效配置符合预期。');
    else if(values.every(x=>Number.isFinite(x.number)))record('WM-06','met');
    else record('WM-06','gap',pathAt(file('leakyBucket'),values[0].at),'流量控制容量或速率无法静态确认',verify);
  }
}
