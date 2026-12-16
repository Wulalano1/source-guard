import path from 'node:path';
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { LOCAL, ROOT } from './engine.mjs';
import { reviewModel } from './review-model.mjs';
import { renderReviewHtml } from './review-html.mjs';

// Only normalized display data crosses this pipe, never raw scanner JSON.
// python-docx is optional. Preserve the offline table even on minimal installs.
export function renderReviewWord(model){
  let python;
  try {({python}=JSON.parse(readFileSync(path.join(LOCAL,'engine.json'),'utf8').replace(/^\uFEFF/,'')));}
  catch {return null;}
  if(typeof python!=='string'||!path.isAbsolute(python)||/^[\\/]{2}/.test(python)||
    !/^python(?:3(?:\.\d+)?)?\.exe$/i.test(path.basename(python)))return null;
  const env={};
  for(const k of ['SystemRoot','WINDIR','TEMP','TMP','LOCALAPPDATA','APPDATA','USERPROFILE','SYSTEMDRIVE'])
    if(process.env[k])env[k]=process.env[k];
  const result=spawnSync(python,['-I','-B',path.join(ROOT,'src','review_docx.py')],{
    windowsHide:true,cwd:ROOT,env,input:Buffer.from(JSON.stringify(model)),timeout:90000,maxBuffer:32*1024*1024});
  return result.status===0&&result.stdout?.subarray(0,4).equals(Buffer.from('504b0304','hex'))?result.stdout:null;
}

export function writeReviews(dir,report,word=renderReviewWord){
  const model=reviewModel(report);
  const output={html:path.join(dir,'report.html'),docx:null};
  const local={flag:'wx',mode:0o600};
  writeFileSync(output.html,renderReviewHtml(model),local);
  const bytes=word(model);
  if(bytes){
    output.docx=path.join(dir,'report.docx');
    writeFileSync(output.docx,bytes,local);
  }
  return output;
}
