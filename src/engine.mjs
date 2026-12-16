import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, mkdirSync, copyFileSync, renameSync, writeFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = fileURLToPath(new URL('../', import.meta.url));
export const LOCAL = path.join(ROOT, '.local');
export const CORE_VERSION = '1.189.0';
export const hash = data => createHash('sha256').update(data).digest('hex');
export const date = () => new Date().toLocaleDateString('sv-SE');
const pins = JSON.parse(readFileSync(new URL('./engine-sha256.json',import.meta.url),'utf8'));
const configPath = path.join(LOCAL, 'engine.json');
const bridge = fileURLToPath(new URL('./isolated.py',import.meta.url));

export function atomicWrite(dest, data) {
  mkdirSync(path.dirname(dest), {recursive:true});
  const temp = path.join(path.dirname(dest), '.tmp-'+randomUUID());
  writeFileSync(temp, data, {mode:0o600,flag:'wx'});
  renameSync(temp, dest);
}

export function installEngine(python, dir) {
  if (process.platform !== 'win32' || !path.isAbsolute(python) || !path.isAbsolute(dir) ||
      !/^python(?:3(?:\.\d+)?)?\.exe$/i.test(path.basename(python)) || !statSync(python).isFile()) {
    throw Error('SETUP_PATH');
  }
  const dest=path.join(LOCAL,'engine-'+CORE_VERSION);
  mkdirSync(dest,{recursive:true});
  for (const [name, expected] of Object.entries(pins)) {
    const source=path.join(dir,name);
    if (hash(readFileSync(source))!==expected) throw Error('SETUP_DIGEST');
    const target=path.join(dest,name);
    if (path.resolve(source)===path.resolve(target))continue;
    try {if (hash(readFileSync(target))===expected)continue;}
    catch (err) {if(err.code!=='ENOENT')throw err;}
    const temp=path.join(dest,'.tmp-'+randomUUID());
    copyFileSync(source,temp);
    if(hash(readFileSync(temp))!==expected)throw Error('SETUP_DIGEST');
    renameSync(temp,target);
  }
  atomicWrite(configPath, JSON.stringify({python,engine:dest}));
}

// The engine cannot see the checkout or the parent environment. Only reviewed data
// crosses the JSON pipe, and stdout/stderr from semgrep-core never reach a report.
export function runBridge(script,job,timeout=510000) {
  if (process.platform !== 'win32') throw Error('ISOLATION_UNAVAILABLE');
  let config;
  try {config=JSON.parse(readFileSync(configPath,'utf8').replace(/^\uFEFF/,''));}
  catch {throw Error('SETUP_REQUIRED');}
  if (!path.isAbsolute(config.python)|| !path.isAbsolute(config.engine)) throw Error('SETUP_PATH');
  const env={};
  for (const key of ['SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA',
    'PROGRAMDATA','PROCESSOR_ARCHITECTURE','COMSPEC','SYSTEMDRIVE','NUMBER_OF_PROCESSORS','OS',
    'USERNAME','HOMEDRIVE','HOMEPATH','PUBLIC','ALLUSERSPROFILE']) {
    if(process.env[key])env[key]=process.env[key];
  }
  env.PATH=path.join(process.env.SystemRoot,'System32');
  if(![bridge,path.join(ROOT,'src','trivy_bridge.py')].includes(script))throw Error('ISOLATION_UNAVAILABLE');
  const r=spawnSync(config.python,['-I','-B',script],{
    windowsHide:true, cwd:ROOT,env, input:JSON.stringify({...job,engine:config.engine}),
    encoding:'utf8',maxBuffer:32*1024*1024,timeout
  });
  let output;
  try {output=JSON.parse(r.stdout);} catch {throw Error('ISOLATION_UNAVAILABLE');}
  if(script!==bridge&&r.status===0)return output;
  if (r.status!==0 || !Array.isArray(output.issues) || !Array.isArray(output.scanned)) {
    const kind=String(output?.failure);
    throw Error(['RuntimeError','KeyError','ValueError','TimeoutError','OSError','PermissionError',
      'FileNotFoundError','JSONDecodeError'].includes(kind)?'ISOLATED_'+kind:'ISOLATED_FAILED');
  }
  return output;
}

export function inspectPolicy(files, rules) {
  if (!files.length || !rules.length) throw Error('NO_POLICY_INPUT');
  return runBridge(bridge,{files,rules});
}
