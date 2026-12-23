// Run on the maintainer's machine. No network, environment or project data in the package.
import { buildSync } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { styles } from '../src/defense-report.mjs';
import pkg from '../package.json' with { type:'json' };
const root=fileURLToPath(new URL('../',import.meta.url));
const out=join(root,'dist','Source-Guard');
mkdirSync(out,{recursive:true});
const read=p=>readFileSync(join(root,p),'utf8');
const save=(name,value)=>writeFileSync(join(out,name),value);
function bundle(file,platform,install="."){
  return buildSync({absWorkingDir:root,entryPoints:[file],platform,write:false,bundle:true,
    minify:true,charset:'utf8',legalComments:'none',target:platform==='node'?'node22':'es2022',
    define:{SG_INSTALL:JSON.stringify(install),'process.env.NODE_ENV':'"production"'}}).outputFiles[0].text;
}
const browser=bundle('src/defense-page.mjs','browser').replace(/<\/script/gi,'<\\/script');
const sha=createHash('sha256').update(browser).digest('base64');
const license=read('node_modules/yaml/LICENSE');
const html=read('src/defense.html').replace('__VERSION__',pkg.version).replace('__SHARED__',()=>styles)
  .replace('__SHA__',sha).replace('__SCRIPT__',()=>browser);
save('Source-Guard.html',html+'\n<!-- yaml\n'+license.replaceAll('--','- -')+'\n-->\n');
const cli=install=>'/* yaml\n'+license+'\n*/\n'+bundle('src/defense-standalone.mjs','node',install);
save('defense.cjs',cli('../..'));
writeFileSync(join(root,'dist','portable.cjs'),cli('.'));
try{
  copyFileSync(join(root,'active.example.json'),join(root,'active.local.json'),constants.COPYFILE_EXCL);
}catch(e){if(e.code!=='EEXIST')throw e;}
save('yaml-LICENSE.txt',license);
for(const file of ['README.txt','review.cmd','主动检查.cmd','review.sh','主动检查.command'])copyFileSync(join(root,'scripts','portable',file),join(out,file));
for(const file of ['使用说明.md','MAC使用说明.md'])copyFileSync(join(root,'docs',file),join(out,file));
copyFileSync(join(root,'suppressions.example.json'),join(out,'suppressions.example.json'));
console.log(out);
