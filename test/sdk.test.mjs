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
  const rules=['mock.rule','team.any','BUG-DUPLICATE-KEY',
    'javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-httponly'].map(id=>({id}))
  assert.deepEqual(policies({rules}).filter(r=>rules.includes(r)),[rules[0]])
})

test('the reported CWE and the remediation category use the same primary mapping',()=>{
  const row=describe({id:'synthetic',metadata:{cwe:['CWE-99999','CWE-532','CWE-79']}})
  assert.equal(row.cwe,'CWE-532')
  assert.equal(row.category,'数据保护')
})
