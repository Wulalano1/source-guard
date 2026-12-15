import assert from 'node:assert/strict'
import test from 'node:test'
import { inspectQuality, qualityRules } from '../src/quality.mjs'

function ids(code, file = 'demo.ts') {
  const { errors, findings } = inspectQuality(code, file)
  assert.deepEqual(errors, [])
  return findings.map(f => f.ruleId)
}

const samples = [
  ['REPEATED-CONDITION',
    'if (n > 0) a(); else if (n < 0) b(); else if (n > 0) c();',
    'if (n > 0) a(); else if (next()) b(); else if (n > 0) c();'],
  ['IDENTICAL-BRANCHES',
    'if (ready) { save(); } else save();',
    'if (ready) { save(); } else recover();'],
  ['DUPLICATE-CASE',
    'switch (x) { case 3: a(); break; case 0x3: b(); }',
    'switch (x) { case "3": a(); break; case 3: b(); }'],
  ['FINALLY-EXIT',
    'function read(){try { return result() } finally { return 0 }}',
    'function read(){try { return result() } finally { close() }}'],
  ['EMPTY-CATCH',
    'try { parse() } catch (error) {}',
    'try { parse() } catch { /* 可选配置，保留默认值 */ }'],
  ['ASYNC-FOREACH',
    'rows.forEach(async row => await record(row));',
    'async function f() { for (const row of rows) await record(row) }'],
  ['ASYNC-EXECUTOR',
    'new Promise(async (resolve) => resolve(await call()));',
    'new Promise((resolve, reject) => forward(resolve, reject));'],
  ['DUPLICATE-KEY',
    'const x = {id, ["id"]: 3};',
    'const x = {id, [key]: 3};'],
  ['NAN-COMPARISON',
    'const bad = (Number.NaN) !== result;',
    'const bad = !Number.isNaN(result);'],
]

test('every rule has actionable metadata and a distinct pair of samples', () => {
  assert.deepEqual(qualityRules.map(r => r.ruleId).sort(), samples.map(([id]) => 'BUG-' + id).sort())
  assert.equal(new Set(qualityRules.map(r => r.ruleId)).size, qualityRules.length)
  for (const r of qualityRules) {
    assert.ok(r.title && r.fix && r.verify && r.category)
    assert.equal(r.kind, 'quality')
    assert.equal(r.cwe, '')
    assert.ok(['warning', 'info'].includes(r.level))
    assert.ok(['medium', 'high'].includes(r.confidence))
  }
})

for (const [id, flagged, clean] of samples) {
  test(id + ' matches its positive example only', () => {
    assert.deepEqual(ids(flagged), ['BUG-' + id])
    assert.deepEqual(ids(clean), [])
  })
}

test('quality and SDK checks can be enabled independently with the same input', () => {
  const source = [
    'import session from "cookie-session";',
    'session({secure: false});',
    ...samples.map(([, flagged]) => flagged),
  ].join('\n')
  const file = 'example.ts'
  const qualityIds = samples.map(([id]) => 'BUG-' + id)
  assert.deepEqual(ids(source), qualityIds)
  const combined = inspectQuality(source, file, true)
  assert.deepEqual(combined.errors, [])
  assert.deepEqual(combined.findings.map(f => f.ruleId), ['team.SESSION-SECURE', ...qualityIds])
  assert.deepEqual(inspectQuality(source, file, true, true), combined)
  assert.deepEqual(inspectQuality(source, file, true, false),
    { findings: [combined.findings[0]], errors: [] })
  assert.deepEqual(inspectQuality(source, file, false, false), { findings: [], errors: [] })
})

test('SDK-only mode keeps lexical bindings and ignores shadowed calls', () => {
  const source = [
    'import session from "express-session";',
    'function inner(session) { session({cookie: {httpOnly: false}}) }',
    'function local() { session({cookie: {httpOnly: false}}); var session = other; }',
    'function outer() { session({cookie: {httpOnly: false}}) }',
    'try { read() } catch {}',
  ].join('\n')
  for (const includeQuality of [true, false]) {
    const result = inspectQuality(source, 'scope.ts', true, includeQuality)
    assert.deepEqual(result.errors, [])
    assert.deepEqual(result.findings.map(f => [f.ruleId, f.line]), [
      ['team.SESSION-HTTPONLY', 4],
      ...(includeQuality ? [['BUG-EMPTY-CATCH', 5]] : []),
    ])
  }
})

test('SDK-only mode reports parse failures even without a recognized import', () => {
  for (const source of ['const input = ;', 'import session from "cookie-session"; session({']) {
    assert.deepEqual(inspectQuality(source, 'broken.ts', true, false),
      { findings: [], errors: ['QUALITY_PARSE_ERROR'] })
  }
})

test('file formats are recognized explicitly and source snippets are never executed', () => {
  for (const ext of ['js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'TS']) {
    assert.deepEqual(ids('throw Error("must not execute"); if (NaN == input) reject();',
      'demo.' + ext), ['BUG-NAN-COMPARISON'])
  }
  for (const ext of ['tsx', 'jsx']) {
    assert.deepEqual(ids('const label = <b>NaN == data</b>;', 'demo.' + ext), [])
    assert.deepEqual(ids('const label = <b>{data == NaN}</b>;', 'demo.' + ext), ['BUG-NAN-COMPARISON'])
  }
})

test('comments, plain strings, templates and regular expression text are ignored', () => {
  assert.deepEqual(ids([
    '// a.forEach(async () => 1)',
    '/* try {} catch {} */',
    'const example = "x == NaN";',
    'const more = ' + String.fromCharCode(96) + '{ a:1, a:2 }' + String.fromCharCode(96) + ';',
    'const pattern = /a === NaN/;',
  ].join('\n')), [])
})

test('condition comparison ignores trivia but preserves whitespace in string literals', () => {
  assert.deepEqual(ids('if (v === 1) f(); else if(v/* note */===1) g();'), ['BUG-REPEATED-CONDITION'])
  assert.deepEqual(ids('if (v === "a b") f(); else if(v==="ab") g();'), [])
})

test('a condition chain is inspected once and stateful expressions break the chain', () => {
  assert.deepEqual(ids('if (a) f(); else if(a) g(); else if (a) h();'),
    ['BUG-REPEATED-CONDITION', 'BUG-REPEATED-CONDITION'])
  assert.deepEqual(ids('if (other()) run(); else if (other()) go();'), [])
  assert.deepEqual(ids('if (count++) run(); else if (count++) go();'), [])
  assert.deepEqual(ids('if (read()) log(); else log();'), [])
})

test('nested functions and caught exceptions do not exit the outer finally', () => {
  assert.deepEqual(ids('try {} finally { const nested = () => { return 1 }; try { throw x } catch { clean() } }'), [])
  assert.deepEqual(ids('try {} finally { if (failed) throw reason; }'), ['BUG-FINALLY-EXIT'])
  assert.deepEqual(ids('try {} catch { // expected\n}'), [])
})

test('an explanation next to an empty catch is respected', () => {
  assert.deepEqual(ids('try { parse() } catch {} // deliberately ignored'), [])
  assert.deepEqual(ids('try { parse() } catch (e) /* optional */ {}'), [])
  assert.deepEqual(ids('try { parse() } catch {}\n// unrelated\nnext()'), ['BUG-EMPTY-CATCH'])
})

test('semicolon-only catches are empty unless an explanatory comment is present', () => {
  assert.deepEqual(ids('try { parse() } catch { ; ; }'), ['BUG-EMPTY-CATCH'])
  assert.deepEqual(ids('try { parse() } catch { ; /* ignore missing preference */ ; }'), [])
  assert.deepEqual(ids('try { parse() } catch { ; } // optional setting'), [])
})

test('object keys use property semantics without mistaking destructuring for overwrites', () => {
  assert.deepEqual(ids('const x = {get value(){return 1}, set value(v){} };'), [])
  assert.deepEqual(ids('const x = { 1: "a", "1": "b" };'), ['BUG-DUPLICATE-KEY'])
  assert.deepEqual(ids('({entry:{x: a,x: b}} = source); for ({a:x,a:y} of rows) {}'), [])
  assert.deepEqual(ids('const obj = { a(){}, a(){} };'), ['BUG-DUPLICATE-KEY'])
})

test('a data property replaced by a complete accessor pair is only overwritten once', () => {
  assert.deepEqual(ids('const obj = { ...defaults, enabled: true };'), [])
  assert.deepEqual(ids('const obj = {a: 1, get a(){return 2}, set a(v){} };'), ['BUG-DUPLICATE-KEY'])
  assert.deepEqual(ids('const obj = {set a(v){}, get a(){return 1}, get a(){return 2}};'), ['BUG-DUPLICATE-KEY'])
  assert.deepEqual(ids('const obj = {__proto__: null, ["__proto__"]: 1};'), [])
  assert.deepEqual(ids('const obj = {["__proto__"]: 1, ["__proto__"]: 2};'), ['BUG-DUPLICATE-KEY'])
})

test('the callback form matters, and shadowed built-ins do not produce diagnostics', () => {
  assert.deepEqual(ids('rows?.["forEach"]?.(async function(item) { await log(item) })'), ['BUG-ASYNC-FOREACH'])
  assert.deepEqual(ids('list.forEach(item => visit(item)); items.map(async item => item);'), [])
  assert.deepEqual(ids('function f(NaN, Number, Promise) { a===NaN; Number.NaN !== v; new Promise(async () => 0) }'), [])
})

test('shadowing applies to the enclosing scope and does not leak into siblings', () => {
  const code = [
    'function f(NaN, Number, Promise) { x===NaN; x==Number.NaN; new Promise(async()=>0) }',
    'function g() { x===NaN; x==Number.NaN; new Promise(async()=>0) }',
    '{ const {inner:{value:NaN}}=source; x==NaN; }',
    'try { load() } catch(Number) { x === Number.NaN }',
    'for (const NaN of items) { x === NaN; }',
    'x === NaN;',
  ].join('\n')
  const result = inspectQuality(code, 'sample.ts')
  assert.deepEqual(result.errors, [])
  assert.deepEqual(result.findings.map(f => [f.ruleId, f.line]), [
    ['BUG-NAN-COMPARISON', 2], ['BUG-NAN-COMPARISON', 2], ['BUG-ASYNC-EXECUTOR', 2], ['BUG-NAN-COMPARISON', 6],
  ])
})

test('hoisted var and named expressions hide globals only inside the proper scope', () => {
  assert.deepEqual(ids('function f(){ new Promise(async()=>0); if (flag) {var Promise=make()} }'), [])
  assert.deepEqual(ids('function f(){ if (flag) {let Promise=make()} new Promise(async()=>0) }'), ['BUG-ASYNC-EXECUTOR'])
  assert.deepEqual(ids('const f=function NaN(){x===NaN}; x===NaN'), ['BUG-NAN-COMPARISON'])
  assert.deepEqual(ids('new Promise(async (Promise) => work(Promise))'), ['BUG-ASYNC-EXECUTOR'])
})

test('type declarations and property names do not replace runtime globals', () => {
  assert.deepEqual(ids('const obj={Number(){},Promise(){}}; x===Number.NaN; new Promise(async()=>0);'),
    ['BUG-NAN-COMPARISON', 'BUG-ASYNC-EXECUTOR'])
  assert.deepEqual(ids('import type {Promise} from "lib"; new Promise(async()=>0);'), ['BUG-ASYNC-EXECUTOR'])
  assert.deepEqual(ids('import {type Promise} from "lib"; new Promise(async()=>0);'), ['BUG-ASYNC-EXECUTOR'])
  assert.deepEqual(ids('import {Wrapper as Promise} from "lib"; new Promise(async()=>0);'), [])
})

test('NaN on either side is checked independently, including static bracket notation', () => {
  assert.deepEqual(ids('function f(NaN){ return NaN === Number["NaN"] }'), ['BUG-NAN-COMPARISON'])
  assert.deepEqual(ids('const bad = globalThis.NaN === candidate;'), ['BUG-NAN-COMPARISON'])
  assert.deepEqual(ids('function f(globalThis) { return globalThis.NaN === x }'), [])
  assert.deepEqual(ids('const bad = NaN === Number.NaN;'), ['BUG-NAN-COMPARISON'])
})

test('parse failures return stable codes with no source or path information', () => {
  assert.deepEqual(inspectQuality('const x = "PRIVATE_INPUT', 'personal.ts'),
    { findings: [], errors: ['QUALITY_PARSE_ERROR'] })
  assert.deepEqual(inspectQuality('not JS', 'demo.txt'),
    { findings: [], errors: ['QUALITY_UNSUPPORTED_LANGUAGE'] })
})

test('findings only contain metadata and ordered one-based source positions', () => {
  const result = inspectQuality('a === NaN;\r\n  try { secretValue() } catch {}\r\n', 'internal.ts')
  assert.deepEqual(result.findings.map(f => [f.ruleId, f.line, f.column]),
    [['BUG-NAN-COMPARISON', 1, 3], ['BUG-EMPTY-CATCH', 2, 25]])
  assert.doesNotMatch(JSON.stringify(result), /secretValue|internal\.ts/)
})
