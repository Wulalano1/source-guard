import { extname } from 'node:path'
import ts from 'typescript'
import {usesSdk, checkSdk} from './sdk.mjs'

// Parsing only. Never construct a Program or a compiler host for the target project.
const kinds = new Map([
  ...['.js', '.cjs', '.mjs'].map(ext => [ext, ts.ScriptKind.JS]),
  ...['.ts', '.cts', '.mts'].map(ext => [ext, ts.ScriptKind.TS]),
  ['.jsx', ts.ScriptKind.JSX], ['.tsx', ts.ScriptKind.TSX],
])

function rule(id, title, fix, verify, confidence = 'high', level = 'warning') {
  return Object.freeze({
    ruleId: 'BUG-' + id, kind: 'quality', category: '代码缺陷',
    title, fix, verify, level, confidence, cwe: '',
  })
}

const rules = {
  repeated: rule('REPEATED-CONDITION', '同一组条件分支重复判断',
    '核对后一个分支是否写错了条件。若判断依赖会变化的属性，先明确每次读取的含义。',
    '用不同输入验证各分支能按预期进入。', 'medium'),
  identical: rule('IDENTICAL-BRANCHES', '条件成立和不成立时执行相同语句',
    '核对两种情况的业务意图。合并分支前保留必要的条件求值。',
    '分别传入满足条件和不满足条件的数据，核对返回值及副作用。', 'medium'),
  duplicateCase: rule('DUPLICATE-CASE', 'switch 中出现相同的常量分支',
    '检查重复的 case 值，修正枚举值或合并相同处理。',
    '逐个覆盖分支值和默认分支，确认执行结果及贯穿行为。'),
  finallyExit: rule('FINALLY-EXIT', 'finally 中的退出语句可能覆盖原返回值或异常',
    '将返回逻辑放在清理代码之外。若清理也会失败，明确保留原始异常的方式。',
    '分别模拟正常返回、业务异常、清理失败，检查最终返回值和异常。', 'medium'),
  emptyCatch: rule('EMPTY-CATCH', '空 catch 可能静默忽略异常',
    '处理或转交异常。若可安全忽略，请在块内注明原因。',
    '模拟一次异常，确认调用方能获得预期结果或明确的失败状态。', 'medium', 'info'),
  asyncForEach: rule('ASYNC-FOREACH', 'forEach 使用异步回调',
    '原生 forEach 不等待回调。需要串行时用 for…of 配合 await，并发时显式收集并等待任务。',
    '加入慢任务及失败任务，确认完成顺序正确且拒绝得到处理。', 'medium'),
  asyncExecutor: rule('ASYNC-EXECUTOR', 'Promise 构造函数使用异步执行器',
    '优先直接返回异步函数的结果。包装回调时使用同步执行器并显式传递错误。',
    '让内部操作分别成功、拒绝和抛出异常，检查外层 Promise 都能结束。'),
  duplicateKey: rule('DUPLICATE-KEY', '对象字面量的同名键互相覆盖',
    '删除重复定义或改用不同的属性名，避免覆盖先前的值。',
    '断言对象最终保留的字段、取值及访问器行为。'),
  nan: rule('NAN-COMPARISON', '使用相等运算符判断 NaN',
    '使用 Number.isNaN 判断数值，判断非 NaN 时对结果取反。',
    '分别覆盖 NaN、普通数字及非数字类型。'),
}

export const qualityRules = Object.freeze(Object.values(rules))

function unwrap(node) {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
         ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) ||
         ts.isSatisfiesExpression(node)) node = node.expression
  return node
}

const K = ts.SyntaxKind
const comparisons = new Set([K.EqualsEqualsToken, K.EqualsEqualsEqualsToken,
  K.ExclamationEqualsToken, K.ExclamationEqualsEqualsToken])
const testOperators = new Set([...comparisons, K.LessThanToken, K.LessThanEqualsToken,
  K.GreaterThanToken, K.GreaterThanEqualsToken, K.AmpersandAmpersandToken, K.BarBarToken])

// Keep primitive types distinct for switch, but convert property keys to strings.
function literal(node) {
  node = unwrap(node)
  if (ts.isStringLiteralLike(node)) return node.text
  if (ts.isNumericLiteral(node)) return Number(node.text)
  if (node.kind === K.TrueKeyword || node.kind === K.FalseKeyword) return node.kind === K.TrueKeyword
  if (node.kind === K.NullKeyword) return null
  if (ts.isPrefixUnaryExpression(node) && ts.isNumericLiteral(node.operand)) {
    if (node.operator === K.MinusToken) return -Number(node.operand.text)
    if (node.operator === K.PlusToken) return Number(node.operand.text)
  }
  return undefined
}

// Whitelist simple expressions and restart at calls, assignments or updates.
// Even a getter can change between reads, so these are review prompts.
function simpleTest(node, depth = 0) {
  if (depth > 32) return false
  node = unwrap(node)
  const simple = child => simpleTest(child, depth + 1)
  if (ts.isIdentifier(node) || literal(node) !== undefined || node.kind === K.ThisKeyword) return true
  if (ts.isPropertyAccessExpression(node) || ts.isTypeOfExpression(node)) return simple(node.expression)
  if (ts.isPrefixUnaryExpression(node)) return node.operator === K.ExclamationToken && simple(node.operand)
  return ts.isBinaryExpression(node) && testOperators.has(node.operatorToken.kind) &&
    simple(node.left) && simple(node.right)
}

function checkChain(head, emit) {
  if (!head.elseStatement || !ts.isIfStatement(head.elseStatement)) return
  if (ts.isIfStatement(head.parent) && head.parent.elseStatement === head) return
  const seen = new Set()
  for (let node = head; node && ts.isIfStatement(node); node = node.elseStatement) {
    const condition = unwrap(node.expression)
    if (!simpleTest(condition)) {
      seen.clear()
      continue
    }
    // Ignore whitespace and comments between tokens, but keep spaces inside strings.
    const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, condition.getText())
    const tokens = []
    while (scanner.scan() !== K.EndOfFileToken) tokens.push(scanner.getTokenText())
    const key = JSON.stringify(tokens)
    if (seen.has(key)) emit(rules.repeated, condition)
    seen.add(key)
  }
}

function checkBranches(node, emit) {
  const single = n => ts.isBlock(n) ? (n.statements.length === 1 ? n.statements[0] : null) : n
  const yes = single(node.thenStatement)
  const no = single(node.elseStatement)
  if (yes && no && yes.kind === no.kind &&
      (ts.isReturnStatement(yes) || ts.isThrowStatement(yes) || ts.isExpressionStatement(yes)) &&
      yes.getWidth() === no.getWidth() && yes.getText() === no.getText() &&
      simpleTest(node.expression)) emit(rules.identical, no)
}

function checkSwitch(node, emit) {
  const seen = new Set()
  for (const clause of node.caseBlock.clauses) {
    if (!ts.isCaseClause(clause)) continue
    const value = literal(clause.expression)
    if (value === undefined) continue
    if (seen.has(value)) emit(rules.duplicateCase, clause)
    seen.add(value)
  }
}

function isAssignmentPattern(node) {
  for (let child = node, p = child.parent; p; child = p, p = p.parent) {
    if (ts.isBinaryExpression(p)) return p.left === child && p.operatorToken.kind === K.EqualsToken
    if (ts.isForOfStatement(p) || ts.isForInStatement(p)) return p.initializer === child
    if (!(ts.isPropertyAssignment(p) || ts.isObjectLiteralExpression(p) ||
          ts.isArrayLiteralExpression(p) || ts.isParenthesizedExpression(p))) break
  }
  return false
}

function checkObject(node, emit) {
  if (node.properties.length < 2 || isAssignmentPattern(node)) return
  const keys = new Map()
  for (const property of node.properties) {
    const { name } = property
    if (!name) continue
    const raw = ts.isComputedPropertyName(name) ? literal(name.expression) : name.text
    if (raw === undefined) continue
    // Only a noncomputed "__proto__: value" sets the prototype. Computed names,
    // shorthands and methods named "__proto__" create ordinary own properties.
    if (raw === '__proto__' && ts.isPropertyAssignment(property) && !ts.isComputedPropertyName(name)) continue
    const key = String(raw)
    // A getter and a setter may legitimately share one property.
    const data = 4
    const mask = ts.isGetAccessorDeclaration(property) ? 1 : ts.isSetAccessorDeclaration(property) ? 2 : data
    const prior = keys.get(key) ?? 0
    if (prior && (mask === data || prior === data || (prior & mask))) emit(rules.duplicateKey, name)
    keys.set(key, mask === data || prior === data ? mask : prior | mask)
  }
}

function exitsFinally(node) {
  for (let child = node, p = child.parent; p; child = p, p = p.parent) {
    if (ts.isFunctionLike(p)) return false
    if (!ts.isTryStatement(p)) continue
    if (p.finallyBlock === child) return true
    if (ts.isThrowStatement(node) && p.tryBlock === child && p.catchClause) return false
  }
  return false
}

function hasCatchExplanation(block, file) {
  const words = /[\p{L}\p{N}]/u
  if (words.test(block.getFullText(file))) return true
  return ts.getTrailingCommentRanges(file.text, block.end)?.some(comment =>
    words.test(file.text.slice(comment.pos, comment.end)))
}

function isAsyncCallback(node) {
  if (!node) return false
  node = unwrap(node)
  return (ts.isFunctionExpression(node) || ts.isArrowFunction(node)) &&
    node.modifiers?.some(modifier => modifier.kind === K.AsyncKeyword)
}

function isForEach(node) {
  node = unwrap(node)
  if (ts.isPropertyAccessExpression(node)) return node.name.text === 'forEach'
  return ts.isElementAccessExpression(node) && literal(node.argumentExpression) === 'forEach'
}

function nanGlobal(node) {
  node = unwrap(node)
  if (ts.isIdentifier(node) && node.text === 'NaN') return 'NaN'
  if ((ts.isPropertyAccessExpression(node) && node.name.text === 'NaN') ||
      (ts.isElementAccessExpression(node) && literal(node.argumentExpression) === 'NaN')) {
    const base = unwrap(node.expression)
    if (ts.isIdentifier(base) && (base.text === 'Number' || base.text === 'globalThis')) return base.text
  }
}

// Resolve after traversal so later declarations and hoisted vars also shadow
// a name. Retain other bindings only when checking imported SDKs.
const builtins = new Set(['NaN', 'Number', 'Promise', 'globalThis'])

function enclosingScope(decl, hoist) {
  for (let p = decl.parent; p; p = p.parent) {
    if (ts.isSourceFile(p) || ts.isModuleBlock(p)) return p
    if (ts.isBlock(p) && (!hoist || ts.isFunctionLike(p.parent) || ts.isClassStaticBlockDeclaration(p.parent))) return p
    if (!hoist && (ts.isCaseBlock(p) || ts.isCatchClause(p) || ts.isForStatement(p) ||
                   ts.isForInStatement(p) || ts.isForOfStatement(p))) return p
  }
}

function recordBindings(node, scopes, all) {
  if (!node.name) return
  const bind = name => {
    if (ts.isBindingPattern(name)) {
      for (const element of name.elements) if (ts.isBindingElement(element)) bind(element.name)
      return
    }
    if (!ts.isIdentifier(name) || (!all && !builtins.has(name.text))) return
    let scope
    if (ts.isParameter(node)) scope = node.parent
    else if (ts.isFunctionExpression(node) || ts.isClassExpression(node)) scope = node
    else if (ts.isVariableDeclaration(node)) {
      const hoist = ts.isVariableDeclarationList(node.parent) && !(node.parent.flags & ts.NodeFlags.BlockScoped)
      scope = enclosingScope(node, hoist)
    } else if (ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) ||
               ts.isEnumDeclaration(node) || ts.isModuleDeclaration(node) ||
               (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly) ||
               (ts.isImportClause(node) && !node.isTypeOnly) ||
               (ts.isNamespaceImport(node) && !node.parent.isTypeOnly) ||
               (ts.isImportSpecifier(node) && !node.isTypeOnly && !node.parent.parent.isTypeOnly)) {
      scope = enclosingScope(node, false)
    }
    if (!scope) return
    if (!scopes.has(scope)) scopes.set(scope, new Map())
    const bindings=scopes.get(scope)
    bindings.set(name.text, bindings.has(name.text) ? null : node)
  }
  bind(node.name)
}

function unshadowed(name, node, scopes) {
  if (!name) return false
  for (let p = node; p; p = p.parent) {
    if (scopes.get(p)?.has(name)) return false
  }
  return true
}

export function inspectQuality(text, path, includeSdk = false, includeQuality = true) {
  const kind = typeof path === 'string' && kinds.get(extname(path).toLowerCase())
  if (!kind) return { findings: [], errors: ['QUALITY_UNSUPPORTED_LANGUAGE'] }
  if (typeof text !== 'string') return { findings: [], errors: ['QUALITY_PARSE_ERROR'] }
  try {
    const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, kind)
    if (file.parseDiagnostics.length) return { findings: [], errors: ['QUALITY_PARSE_ERROR'] }
    const findings = []
    const scopes = new WeakMap()
    const globals = []
    const sdk = includeSdk && usesSdk(text)
    const calls = []
    function resolve(id) {
      for (let p=id; p; p=p.parent) {
        const bindings=scopes.get(p)
        if (bindings?.has(id.text)) return bindings.get(id.text)
      }
    }
    function emit(rule, node) {
      const { line, character } = file.getLineAndCharacterOfPosition(node.getStart(file))
      findings.push({ ...rule, line: line + 1, column: character + 1 })
    }
    function checkQuality(node) {
      if (ts.isIfStatement(node)) {
        checkChain(node, emit)
        if (node.elseStatement) checkBranches(node, emit)
      } else if (ts.isSwitchStatement(node)) checkSwitch(node, emit)
      else if (ts.isObjectLiteralExpression(node)) checkObject(node, emit)
      else if (ts.isCatchClause(node) && node.block.statements.every(ts.isEmptyStatement)) {
        if (!hasCatchExplanation(node.block, file)) emit(rules.emptyCatch, node)
      } else if ((ts.isThrowStatement(node) || ts.isReturnStatement(node)) && exitsFinally(node)) {
        emit(rules.finallyExit, node)
      } else if (ts.isCallExpression(node) && isForEach(node.expression) && isAsyncCallback(node.arguments[0])) {
        emit(rules.asyncForEach, node.arguments[0])
      } else if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) &&
                 node.expression.text === 'Promise' && isAsyncCallback(node.arguments?.[0])) {
        globals.push([['Promise'], rules.asyncExecutor, node.arguments[0], node.expression])
      } else if (ts.isBinaryExpression(node) && comparisons.has(node.operatorToken.kind)) {
        const left = nanGlobal(node.left)
        const right = nanGlobal(node.right)
        if (left || right) globals.push([[left, right], rules.nan, node.operatorToken, node])
      }
    }
    function visit(node) {
      recordBindings(node, scopes, sdk)
      if (sdk && (ts.isCallExpression(node) || ts.isNewExpression(node))) calls.push(node)
      if (includeQuality) checkQuality(node)
      ts.forEachChild(node, visit)
    }
    if (includeQuality || sdk) visit(file)
    for (const call of calls) checkSdk(call, resolve, emit)
    for (const [names, rule, target, context] of globals) {
      if (names.some(name => unshadowed(name, context, scopes))) emit(rule, target)
    }
    findings.sort((a, b) => a.line - b.line || a.column - b.column)
    return { findings, errors: [] }
  } catch {
    // Parser exceptions and stack overflows may include source text in the message.
    return { findings: [], errors: ['QUALITY_ANALYSIS_ERROR'] }
  }
}
