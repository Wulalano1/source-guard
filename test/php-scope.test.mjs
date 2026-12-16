import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { parseComposer, phpScope, safePhpScope, renderPhpDetails } from '../src/php-scope.mjs';
import { standards } from '../src/standards.mjs';
import { scanSource, exitStatus, readComposerLock } from '../src/source.mjs';
import { renderMarkdown, renderSarif } from '../src/report.mjs';

const model='php.laravel.security.laravel-dangerous-model-construction.laravel-dangerous-model-construction';
const db='php.laravel.security.laravel-sql-injection.laravel-sql-injection';
const rule=(id,category='security',language='php')=>({id,metadata:{category},languages:[language],severity:'INFO'});
const rules=['php.lang.security.sample',model,db,'php.laravel.security.other','php.wordpress-plugins.security.sample',
  'php.symfony.security.sample','php.doctrine.security.audit.doctrine-dbal-example',
  'php.doctrine.security.audit.doctrine-orm-example','custom.unreviewed'].map(id=>rule(id));
const snap={id:'b'.repeat(64),rules,checked:'2026-12-16'};
const pkg=(name,version='v1.0.0')=>({name,version});
const lock=(...names)=>Buffer.from(JSON.stringify({packages:names.map(n=>pkg(n))}));
const fixture=Buffer.from(JSON.stringify({packages:[
  {...pkg('slim/slim','4.15.2'),dist:{url:'PRIVATE_MARKER'}},pkg('illuminate/database','v11.51.0'),
  pkg('php-di/php-di','dev-PRIVATE_MARKER'),pkg('vendor/PRIVATE_MARKER'),pkg('laravel/serializable-closure'),
  pkg('symfony/translation'),pkg('doctrine/inflector')
],'packages-dev':[pkg('laravel/framework'),pkg('doctrine/orm')]}));

test('standalone Eloquent has two conditional rules, package lookalikes and dev packages do not imply a framework',()=>{
  const manifest=parseComposer(fixture);
  const scope=phpScope([...rules,rule('php.lang.security.other','correctness'),rule('foo','security','js')],manifest,[model]);
  assert.deepEqual(scope.summary.counts,{total:9,generic:1,matched:0,conditional:2,noEvidence:5,unknown:1});
  assert.deepEqual(scope.summary.community,{total:1,generic:0,matched:0,conditional:1,noEvidence:0,unknown:0});
  assert.deepEqual(scope.details.filter(r=>r.status==='conditional').map(r=>r.id),[model,db]);
  assert.deepEqual(manifest.components,[{name:'slim/slim',version:'4.15.2'},{name:'php-di/php-di',version:null},
    {name:'illuminate/database',version:'11.51.0'}]);
  const md=renderPhpDetails(scope,snap);
  assert.match(md,/未识别到 Slim 专用规则/);
  assert.doesNotMatch(JSON.stringify(scope)+md,/PRIVATE_MARKER/);
  assert.deepEqual(safePhpScope(scope.summary),scope.summary);
});

test('Slim application, PSR-7 implementation and OSS SDK each need their own dependency signal',()=>{
  const targets={
    'team.SLIM-ERROR-DETAILS':'slim/slim',
    'team.SLIM-PSR7-CORS':'slim/psr7',
    'team.PHP-OSS-WRITE-ACL':'aliyuncs/oss-sdk-php'
  };
  const selected=standards.filter(r=>Object.hasOwn(targets,r.id));
  assert.equal(phpScope(selected,{state:'missing'}).summary.counts.unknown,3);
  for(const [id,name] of Object.entries(targets)){
    const {details,summary}=phpScope(selected,parseComposer(lock(name)));
    assert.deepEqual(details.filter(r=>r.status==='matched').map(r=>r.id),[id]);
    assert.equal(summary.counts.noEvidence,2);
    assert.deepEqual(safePhpScope(summary),summary);
  }
  const scope=phpScope(selected,parseComposer(lock(...Object.values(targets))));
  assert.deepEqual(scope.summary.rows,[
    {family:'Slim',status:'matched',count:2,added:0},
    {family:'阿里云 OSS',status:'matched',count:1,added:0}
  ]);
  assert.doesNotMatch(renderPhpDetails(scope,snap),/未识别到 Slim 专用规则/);
});

test('framework dependencies are distinct and the cached classification is not trusted',()=>{
  const data=parseComposer(lock('laravel/framework','symfony/framework-bundle','doctrine/dbal','roots/wordpress'));
  const {summary,details}=phpScope(rules,data);
  assert.equal(summary.counts.matched,6);
  assert.equal(summary.counts.conditional,0);
  assert.deepEqual(details.filter(r=>r.status==='noEvidence').map(r=>r.family),['Doctrine']);
  summary.counts.total=123;
  summary.components.push(pkg('PRIVATE_MARKER'),pkg('slim/slim','PRIVATE_MARKER'));
  assert.doesNotMatch(JSON.stringify(safePhpScope(summary)),/PRIVATE_MARKER|123/);
  assert.equal(safePhpScope({...summary,state:'toString'}),null);
  assert.equal(safePhpScope({...summary,rows:[{family:'PRIVATE_MARKER'}]}),null);
  for(const input of ['{}','bad','{"packages":[null]}','{"packages":[{}]}','{"packages":{}}'])
    assert.throws(()=>parseComposer(Buffer.from(input)));
  assert.throws(()=>parseComposer(lock('slim/slim','slim/slim')));
});

test('explicit metadata input rejects indirect paths, other file names and network shares',t=>{
  const root=mkdtempSync(join(realpathSync.native(tmpdir()),'sg-lock-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const folder=join(root,'local');
  mkdirSync(folder);
  writeFileSync(join(folder,'composer.lock'),fixture);
  writeFileSync(join(folder,'other.lock'),fixture);
  symlinkSync(folder,join(root,'link'),process.platform==='win32'?'junction':'dir');
  assert.equal(readComposerLock(join(folder,'composer.lock')).state,'available');
  for(const input of [join(root,'link','composer.lock'),join(folder,'other.lock'),'//remote/share/composer.lock'])
    assert.throws(()=>readComposerLock(input),/INVALID_COMPOSER_LOCK/);
});

test('nested lock is metadata only, ambiguous or invalid data leaves findings and gates unchanged',t=>{
  const root=mkdtempSync(join(tmpdir(),'sg-php-scope-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  for(const name of ['service','vendor','service/sub','service2'])mkdirSync(join(root,name));
  writeFileSync(join(root,'service','sub','sample.phtml'),'');
  writeFileSync(join(root,'vendor','composer.lock'),fixture);
  const manifest=join(root,'service','composer.lock');
  const engine=(files,selected)=>{
    assert.ok(files.every(f=>f.lang==='php'));
    assert.ok(rules.every(r=>selected.some(s=>s.id===r.id)));
    return {scanned:files.map((_,i)=>i),issues:[[0,model,1,1]],errors:0,invalid:[]};
  };
  const run=state=>{
    const result=scanSource([{root,name:'test'}],snap,engine,{securityOnly:true});
    const p=result.projects[0],scope=p.coverage.phpScope;
    assert.equal(scope.state,state);
    assert.equal(scope.counts.total,p.coverage.languages[0].applicable);
    assert.equal(scope.counts.noEvidence,state==='available'?7:0);
    assert.equal(scope.counts.matched,state==='available'?1:0);
    assert.equal(p.findings.length,1);
    assert.equal(exitStatus(result,'error'),0);
    assert.equal(p.checked,p.files);
    assert.match(renderMarkdown(result),/PHP 安全规则与框架/);
    assert.deepEqual(renderSarif(result).runs[0].properties.coverage.phpScope,scope);
    assert.doesNotMatch(JSON.stringify([result,renderMarkdown(result),renderSarif(result)]),/PRIVATE_MARKER/);
    return p;
  };
  const first=run('missing');
  writeFileSync(manifest,'PRIVATE_MARKER');
  run('invalid');
  writeFileSync(manifest,Buffer.alloc(8*1024*1024+1,32));
  run('invalid');
  writeFileSync(manifest,fixture);
  const p=run('available');
  assert.deepEqual(first.findings,p.findings);
  assert.equal(p.files,1);
  assert.equal(p.coverage.phpScope.counts.conditional,2);
  writeFileSync(join(root,'service2','sample.php'),'');
  run('unrelated');
  writeFileSync(join(root,'service2','composer.lock'),lock('laravel/framework'));
  run('multiple');
});
