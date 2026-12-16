import test from 'node:test'
import assert from 'node:assert/strict'
import { inspectQuality } from '../src/quality.mjs'
import { policies } from '../src/standards.mjs'
import { describe } from '../src/catalog.mjs'

function lint(text) {
  const result=inspectQuality(text,'example.ts',true)
  assert.deepEqual(result.errors,[])
  return result.findings.filter(x=>x.ruleId.startsWith('team.'))
}
const ids = text => lint(text).map(x=>x.ruleId)
const store='import Storage from "ali-oss"; const obj=new Storage({});\n'
const session='const session=require("express-session");\n'
const acl='obj.putACL(key, "public-read-write");'
const off='session({cookie:{httpOnly:false,secure:false}});'

test('OSS permissions require an identified SDK and an explicit public-write request',()=>{
  const result=lint(store+acl)
  assert.deepEqual(result.map(x=>[x.ruleId,x.kind,x.line,x.column]),[['team.OSS-WRITE-ACL','review',2,17]])
  assert.deepEqual(ids('const Kit=require("ali-oss");new Kit({}).putBucketACL(b,"public-read-write");'),['team.OSS-WRITE-ACL'])
  for(const code of ['obj.putACL(key,"private")','obj.putACL(key,"public-read")',
    'obj.putACL(key,setting)','obj.putACL(...pair,"public-read-write")','log("public-read-write")'])
    assert.deepEqual(ids(store+code),[])
})

test('OSS bucket creation and uploads use different ACL fields, with bucket options taking precedence',()=>{
  const write=['team.OSS-WRITE-ACL']
  const bucket='headers:{"x-oss-acl":"public-read-write"}'
  const object='headers:{"x-oss-object-acl":"public-read-write"}'
  for(const code of [
    'obj.putBucket(b,{acl:"public-read-write"})',
    'obj.putBucket(b,{'+bucket+'})',
    'obj.putBucket(b,{'+bucket+',acl:"public-read-write"})',
    'obj.putBucket(b,{...base,acl:"private",acl:"public-read-write"})',
    'obj.putBucket(b,{headers:{"x-oss-acl":"private"},acl:"public-read-write"})',
    'obj.put(key,body,{'+object+'})'
  ]) assert.deepEqual(ids(store+code),write,code)
  for(const code of [
    'obj.putBucket(b,{acl:"public-read"})','obj.putBucket(b,{acl:"public-read-write",acl:"private"})',
    'obj.putBucket(b,{acl:"public-read-write",...opts})','obj.putBucket(b,{acl:"public-read-write",[k]:v})',
    'obj.putBucket(b,{'+bucket+',acl:"private"})','obj.putBucket(b,{acl:setting,'+bucket+'})',
    'obj.putBucket(b,{...base,'+bucket+'})','obj.putBucket(b,{'+bucket+',get acl(){return mode}})',
    'obj.putBucket(b,{'+object+'})','obj.putBucket(b,{headers:{"x-oss-acl":"public-read-write",...more}})',
    'obj.put(key,body,{'+bucket+'})','obj.put(key,body,{'+object+',headers:{}})',
    'obj.put(key,body,{headers:{"x-oss-object-acl":"public-read-write",[k]:v}})',
    'obj.put(key,body,{headers:{"x-oss-object-acl":"public-read"}})',
    'obj.put(key,...parts,{'+object+'})','obj.put(key,{'+object+'})',
    'obj.putBucket(...parts,{'+bucket+'})','obj.putBucket(b,opts)'
  ]) assert.deepEqual(ids(store+code),[],code)
  const call='obj.put(key,body,{'+object+'})'
  assert.deepEqual(ids(store.replace('ali-oss','other-sdk')+call),[])
  assert.deepEqual(ids(store+'function upload(obj){'+call+'}'),[])
})

test('OSS CORS reviews literal wildcard origins only, independently of write authorization',()=>{
  const rule='team.OSS-CORS-WILDCARD'
  const call='obj.putBucketCORS(b,[{allowedOrigin:"*",allowedMethod:"GET"}])'
  const hits=lint(store+call)
  assert.deepEqual(hits.map(r=>[r.ruleId,r.kind,r.line,r.column]),[[rule,'review',2,call.indexOf('"*"')+1]])
  assert.match(hits[0].fix,/不授予对象写权限/)
  assert.deepEqual(ids(store+'obj.putBucketCORS(b,[{...base,allowedOrigin:["https://one.invalid","*","*"]}])'),[rule])
  assert.deepEqual(ids(store+'obj.putBucketCORS(b,[{allowedOrigin:"*"},{allowedOrigin:["*"]}])'),[rule,rule])
  for(const arg of [
    '[{allowedOrigin:"https://*.example.invalid",allowedHeader:"*"}]',
    '[{allowedOrigin:"*",allowedOrigin:"https://one.invalid"}]',
    '[{allowedOrigin:["*"],...opts}]','[{allowedOrigin:"*",[k]:v}]',
    '[{allowedOrigin:setting}]','[{allowedOrigins:"*"}]','{allowedOrigin:"*"}',
    '[{allowedOrigin:"*"},...others]','rules','[]'
  ]) assert.deepEqual(ids(store+'obj.putBucketCORS(b,'+arg+')'),[],arg)
  assert.deepEqual(ids(store.replace('ali-oss','other-sdk')+call),[])
  assert.deepEqual(ids(store+'function configure(obj){'+call+'}'),[])
  assert.deepEqual(ids(store+call.replace('(b,','(...args,')),[])
})

test('only an explicit HTTP endpoint on an ali-oss constructor is reported, without its value',()=>{
  const use='import Client from "ali-oss";\n'
  const ctor='new Client({endpoint:"http://storage.invalid",secure:true})'
  const rows=lint(use+ctor)
  assert.deepEqual(rows.map(r=>[r.ruleId,r.line,r.column]),[['team.OSS-HTTP-ENDPOINT',2,ctor.indexOf('"http:')+1]])
  assert.ok(!JSON.stringify(rows).includes('storage.invalid'))
  assert.deepEqual(ids('const Client=require("ali-oss");'+ctor.replace('http:','HTTP:')),['team.OSS-HTTP-ENDPOINT'])
  for(const code of [ctor.replace('http:','https:'),ctor.replace('http://',''),
    'new Client({endpoint: config})','new Client({secure:false})','new Client',
    'new Client({endpoint:"http://storage.invalid",...settings})',
    'new Client({endpoint:"http://storage.invalid",endpoint:"https://storage.invalid"})',
    'function f(Client){'+ctor+'}'])assert.deepEqual(ids(use+code),[],code)
  assert.deepEqual(ids(use.replace('ali-oss','other')+ctor),[])
})

test('cors must both reflect origins and enable credentials on a known middleware binding',()=>{
  const use='import allow from "cors";\n'
  const call='allow({origin:true,credentials:true})'
  const expected=['team.CORS-REFLECT-CREDENTIALS']
  assert.deepEqual(ids(use+call),expected)
  const js=inspectQuality('const allow=require("cors");'+call,'middleware.js',true)
  assert.deepEqual(js.errors,[])
  assert.deepEqual(js.findings.map(r=>r.ruleId),expected)
  assert.deepEqual(ids(use+'allow({...base,credentials:true,origin:false,origin:true})'),expected)
  for(const opts of ['','config','{origin:true}','{credentials:true}','{origin:"*",credentials:true}',
    '{origin:["https://one.invalid"],credentials:true}','{origin:true,credentials:false}',
    '{origin:false,credentials:true}','{origin:()=>true,credentials:true}',
    '{origin:true,credentials:"true"}','{origin:true,credentials:true,credentials:false}',
    '{origin:true,credentials:true,...opts}','{origin:true,credentials:true,[key]:false}'])
    assert.deepEqual(ids(use+'allow('+opts+')'),[],opts)
  for(const code of [call,use.replace('"cors"','"other"')+call,use+'function f(allow){'+call+'}',
    'function f(require){const allow=require("cors");'+call+'}']) assert.deepEqual(ids(code),[],code)
})

test('unrelated packages, type-only imports, dynamic bindings and shadowed receivers are ignored',()=>{
  for(const code of [acl, store.replace('ali-oss','unrelated')+acl, store.replace('import','import type')+acl,
    store+'function f(obj){'+acl+'}',store+'{const obj=other;'+acl+'}',
    'function f(require){const Store=require("ali-oss");const obj=new Store({});'+acl+'}',
    store.replace('const obj','let obj')+acl]) assert.deepEqual(ids(code),[])
})

test('session option shapes depend on the package and the last unambiguous value',()=>{
  const both=['team.SESSION-HTTPONLY','team.SESSION-SECURE']
  assert.deepEqual(ids(session+off),both)
  assert.deepEqual(ids('import s from "cookie-session";s({httpOnly:false,secure:false});'),both)
  assert.deepEqual(ids(session+'session({cookie:{...options,secure:false}})'),[both[1]])
  for(const code of ['session({})','session({secure:false})','session({cookie:{secure:"auto"}})',
    'session({cookie:{secure:false,secure:true}})','session({cookie:{secure:false,...later}})',
    'session({cookie:{secure:false},...opts})','session({cookie:{secure:false,[key]:true}})',
    'session({cookie:{httpOnly:true,secure:true}})','session({cookie:calculate()})',
    'function f(session){'+off+'}']) assert.deepEqual(ids(session+code),[])
  assert.deepEqual(ids('import session from "cookie-session";'+off),[])
})

test('reserved names and noisy upstream cookie defaults never re-enter via a cached pack',()=>{
  const rules=['mock.rule','team.any','mobsf.world_readable','BUG-DUPLICATE-KEY',
    'javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-httponly'].map(id=>({id}))
  assert.deepEqual(policies({rules}).filter(r=>rules.includes(r)),[rules[0]])
})

test('the reported CWE and the remediation category use the same primary mapping',()=>{
  const row=describe({id:'synthetic',metadata:{cwe:['CWE-99999','CWE-532','CWE-79']}})
  assert.equal(row.cwe,'CWE-532')
  assert.equal(row.category,'数据保护')
})
