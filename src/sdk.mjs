import ts from 'typescript'

// Only flag a literal from a recognized SDK binding. Options built at runtime,
// proxies, server defaults and effective cloud policies require separate review.
function policy(name, category, cwe, title, fix, verify) {
  return Object.freeze({ruleId: 'team.'+name, category, cwe: 'CWE-'+cwe, kind: 'review',
    level: 'warning', confidence: 'high', title, fix, verify})
}

const acl = policy('OSS-WRITE-ACL','对象存储','732',
  'ali-oss 调用明确请求公共读写权限',
  '核对公开写入的必要性。优先使用私有权限，按对象为业务操作授权。',
  '用 SDK 替身核对最终请求的 ACL，再由管理员确认实际策略和阻止公共访问设置。')
const httpOnly = policy('SESSION-HTTPONLY','会话管理','1004',
  '会话中间件显式设置 httpOnly 为 false',
  '确认会话标识无需脚本读取，使用 HttpOnly。前端所需的非敏感状态单独传递。',
  '用测试会话检查登录、续期和退出，核对下发的会话 Cookie 具有 HttpOnly 属性。')
const secure = policy('SESSION-SECURE','会话管理','614',
  '会话中间件显式设置 secure 为 false',
  '确认该配置是否用于生产，使用 HTTPS，核对反向代理和 Secure 属性。',
  '在测试环境通过应用的代理配置验证登录和续期，检查实际 Set-Cookie 响应。')

export const sdkRules = Object.freeze([acl, httpOnly, secure])
export const usesSdk = text => /ali-oss|express-session|cookie-session/.test(text)

function constant(decl) {
  if (decl && ts.isVariableDeclaration(decl) && ts.isIdentifier(decl.name) &&
      ts.isVariableDeclarationList(decl.parent) && (decl.parent.flags & ts.NodeFlags.Const))
    return decl.initializer
}

function packageOf(identifier, resolve) {
  if (!ts.isIdentifier(identifier)) return
  const decl = resolve(identifier)
  if (!decl) return
  if (ts.isImportClause(decl) && !decl.isTypeOnly && ts.isImportDeclaration(decl.parent))
    return decl.parent.moduleSpecifier.text
  const call = constant(decl)
  if (call && ts.isCallExpression(call) && ts.isIdentifier(call.expression) &&
      call.expression.text === 'require' && resolve(call.expression) === undefined &&
      call.arguments.length === 1 && ts.isStringLiteralLike(call.arguments[0]))
    return call.arguments[0].text
}

// The last property wins. A later spread, computed property or getter makes
// the result uncertain. Avoid guessing a value in those cases.
function property(node, key) {
  if (!node || !ts.isObjectLiteralExpression(node)) return
  for (let i=node.properties.length-1; i>=0; i--) {
    const p=node.properties[i]
    if (!p.name || ts.isComputedPropertyName(p.name)) return
    if (p.name.text === key) return ts.isPropertyAssignment(p) ? p.initializer : undefined
  }
}

export function checkSdk(call, resolve, emit) {
  const callee = call.expression
  if (ts.isPropertyAccessExpression(callee) && ['putACL','putBucketACL'].includes(callee.name.text)) {
    const arg=call.arguments[1]
    if (!arg || !ts.isStringLiteralLike(arg) || arg.text !== 'public-read-write' ||
        ts.isSpreadElement(call.arguments[0])) return
    const client = ts.isIdentifier(callee.expression) ? constant(resolve(callee.expression)) : callee.expression
    if (client && ts.isNewExpression(client) && packageOf(client.expression, resolve) === 'ali-oss') emit(acl,arg)
    return
  }
  const lib = packageOf(callee,resolve)
  if (lib !== 'express-session' && lib !== 'cookie-session') return
  const options = call.arguments[0]
  const cookie = lib === 'express-session' ? property(options,'cookie') : options
  for (const [key, rule] of [['httpOnly',httpOnly],['secure',secure]]) {
    const value=property(cookie,key)
    if (value?.kind === ts.SyntaxKind.FalseKeyword) emit(rule,value)
  }
}
