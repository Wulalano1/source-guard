// Windows CLI integration. Use only the generated anonymous contract and local files.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { ROOT } from '../src/engine.mjs';

test('business CLI keeps pending, passing and rejected-but-written cases distinct offline',t=>{
  const home=mkdtempSync(join(tmpdir(),'sg-business-'));
  t.after(()=>rmSync(home,{recursive:true,force:true}));
  const marker='synthetic_'+randomUUID().replaceAll('-','');
  const preload=join(home,'offline.cjs');
  writeFileSync(preload,`
    const deny=()=>process.exit(77);
    globalThis.fetch=deny;
    require('node:net').Socket.prototype.connect=deny;
    require('node:dgram').Socket.prototype.send=deny;
    require('node:dns').lookup=deny;
  `);
  function cli(code,out,...args){
    const r=spawnSync(process.execPath,['--require',preload,'bin/guard.mjs','business',...args,'--out',out],
      {cwd:ROOT,encoding:'utf8',windowsHide:true,timeout:30000});
    assert.ok(!(r.stdout+r.stderr).includes(marker),'untrusted text reached CLI diagnostics');
    assert.equal(r.status,code,r.stderr||r.error?.code);
  }
  function directory(out){
    const children=readdirSync(out);
    assert.equal(children.length,1);
    return join(out,children[0]);
  }
  const plan=join(home,'plan');
  cli(0,plan,'--init','--suite','oss');
  const dir=directory(plan);
  const input=join(dir,'business.local.json');
  const fixture=JSON.parse(readFileSync(input,'utf8'));
  assert.equal(fixture.schema,1);
  assert.equal(fixture.suite,'oss');
  assert.equal(fixture.cases.length,5);
  assert.equal(new Set(fixture.cases.map(c=>c.id)).size,5);
  assert.ok(fixture.cases.every(c=>c.actual===null && c.input && !Object.hasOwn(c,'expected')));
  assert.match(readFileSync(join(dir,'business.md'),'utf8'),/未执行/);

  function check(name,code){
    const out=join(home,name);
    const before=JSON.stringify(fixture);
    writeFileSync(input,before);
    cli(code,out,'--input',input);
    assert.equal(readFileSync(input,'utf8'),before);
    const report=directory(out);
    const data=JSON.parse(readFileSync(join(report,'business.json'),'utf8'));
    assert.ok(!Object.hasOwn(data,'ruleset'));
    const md=readFileSync(join(report,'business.md'),'utf8');
    for(const row of fixture.cases)assert.ok(md.includes(row.id));
    return md;
  }
  assert.match(check('pending',2),/未执行/);
  for(const row of fixture.cases){
    row.actual=row.id==='oss.assigned'?{allowed:true,effects:['assigned']}:{allowed:false,effects:[]};
  }
  assert.match(check('positive',0),/通过|符合/);
  const denied=fixture.cases.find(c=>!c.actual.allowed);
  denied.actual.effects.push('assigned');
  assert.match(check('side-effect',1),/失败|不符/);

  const rejected=join(home,'rejected');
  denied.actual.extra=marker;
  writeFileSync(input,JSON.stringify(fixture));
  cli(2,rejected,'--input',input);
  delete denied.actual.extra;
  for(const invalid of [
    JSON.stringify(fixture).replace('"schema":1','"schema":2,"schema":1'),
    ' '.repeat(65537)+JSON.stringify(fixture),Buffer.from([0xff,0xc1,0xfe])
  ]){
    writeFileSync(input,invalid);
    cli(2,rejected,'--input',input);
  }
  writeFileSync(input,JSON.stringify(fixture));
  cli(2,rejected,'--input',input,'--suite','oss');
  cli(2,rejected,'--input',input+':'+marker+'.json');
  for(const source of ['https://'+marker+'.invalid/result.json','\\\\'+marker+'.invalid\\share\\result.json']){
    cli(2,rejected,'--input',source);
  }
  cli(2,rejected,'--init','--input',input);
  assert.ok(!readdirSync(home).includes('rejected')||!readdirSync(rejected).length);
});
