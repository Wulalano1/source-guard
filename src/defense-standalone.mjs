import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {defenseCLI} from './defense-cli.mjs';

// The build fixes the installation path. No project or manifest can choose
// code to load. Manual review remains independent of the installed engines.
const args=process.argv.slice(2);
const dir=path.dirname(process.argv[1]);
const home=path.resolve(dir,typeof SG_INSTALL==='undefined'?'..':SG_INSTALL);
const installed=file=>import(pathToFileURL(path.join(home,'src',file)).href);
async function runScan(projects,opts){
  const {currentScan}=await installed('defense-evidence.mjs');
  const {scan}=await installed('index.mjs');
  return currentScan(projects,scan,opts);
}
defenseCLI(args,!args.length||args.includes('--active')?home:dir,runScan)
  .then(code=>{process.exitCode=code;});
