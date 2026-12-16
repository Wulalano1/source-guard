import { randomUUID } from 'node:crypto';
import { readFileSync, mkdirSync, writeFileSync, unlinkSync } from 'node:fs';
import { setTimeout as wait } from 'node:timers/promises';
import path from 'node:path';
import { date, LOCAL, atomicWrite } from './engine.mjs';

export const DEFAULT_HOURS=6;
const file=home=>path.join(home,'watch.json');
function record(home){
  try{
    const p=JSON.parse(readFileSync(file(home),'utf8'));
    if(Number.isSafeInteger(p.pid)&&p.pid>0&&/^[0-9a-f-]{36}$/.test(p.id))return p;
  }catch{}
  return null;
}
export function watchStatus(home=LOCAL){
  const p=record(home);
  if(!p)return {running:false};
  try{process.kill(p.pid,0);}catch(e){if(e.code!=='EPERM')return {running:false};}
  return {running:true,pid:p.pid,hours:p.hours,trivyOnly:p.trivyOnly===true,
    result:['updating','success','failed'].includes(p.result)?p.result:'unknown',
    date:/^\d{4}-\d\d-\d\d$/.test(p.date)?p.date:null};
}
// The marker controls only this watch loop. Never terminate an OS process by PID.
export function stopWatch(home=LOCAL){
  const p=record(home);
  if(!p)return false;
  unlinkSync(file(home));
  return true;
}
export async function watchUpdates(update,{hours=DEFAULT_HOURS,trivyOnly=false,home=LOCAL,sleep=wait,now=Date.now}={}){
  if(!Number.isInteger(hours)||hours<1||hours>168)throw Error('USAGE');
  mkdirSync(home,{recursive:true});
  if(watchStatus(home).running)throw Error('WATCH_RUNNING');
  if(record(home))stopWatch(home);
  const p={pid:process.pid,id:randomUUID(),hours,trivyOnly,result:'updating',date:date()};
  try{writeFileSync(file(home),JSON.stringify(p),{flag:'wx',mode:0o600});}
  catch{throw Error('WATCH_RUNNING');}
  const owns=()=>record(home)?.id===p.id;
  try{
    while(owns()){
      const start=now();
      atomicWrite(file(home),JSON.stringify({...p,date:date()}));
      const ok=await update(trivyOnly);
      if(!owns())break;
      atomicWrite(file(home),JSON.stringify({...p,result:ok?'success':'failed',date:date()}));
      const until=start+hours*3600000;
      while(now()<until&&owns())await sleep(Math.min(10000,until-now()));
    }
  }finally{if(owns())stopWatch(home);}
}
