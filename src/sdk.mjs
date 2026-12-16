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
const ossCors = policy('OSS-CORS-WILDCARD','访问控制','942',
  'ali-oss 跨域规则将允许来源设为 *',
  '核对是否确需面向任意网站。按业务需要限定来源、方法和请求头。CORS 本身不授予对象写权限。',
  '用 SDK 替身核对提交的来源清单，分别测试允许和未允许的来源。线上是否生效需另行确认。')
const ossEndpoint = policy('OSS-HTTP-ENDPOINT','传输保护','319',
  'ali-oss 客户端显式使用 HTTP 地址',
  '核对是否仅用于本地测试。生产端点使用受信任的 HTTPS 地址。显式指定 HTTP 时，仅设置 secure 为 true 不会替换协议。',
  '用本地替身核对最终请求的协议和主机，确认上传和下载都使用预期地址。此项无法判定线上地址是否已被劫持。')
const reflectCors = policy('CORS-REFLECT-CREDENTIALS','访问控制','942',
  'cors 中间件回显请求来源并允许携带凭据',
  '对需要凭据的接口明确列出可信来源。无需凭据时关闭 credentials，并单独检查接口鉴权。',
  '在本地用可信和非可信来源分别测试，确认只有可信来源能读取带凭据请求的响应。')
const httpOnly = policy('SESSION-HTTPONLY','会话管理','1004',
  '会话中间件显式设置 httpOnly 为 false',
  '确认会话标识无需脚本读取，使用 HttpOnly。前端所需的非敏感状态单独传递。',
  '用测试会话检查登录、续期和退出，核对下发的会话 Cookie 具有 HttpOnly 属性。')
const secure = policy('SESSION-SECURE','会话管理','614',
  '会话中间件显式设置 secure 为 false',
  '确认该配置是否用于生产，使用 HTTPS，核对反向代理和 Secure 属性。',
  '在测试环境通过应用的代理配置验证登录和续期，检查实际 Set-Cookie 响应。')

export const sdkRules = Object.freeze([acl, ossCors, ossEndpoint, reflectCors, httpOnly, secure])
export const usesSdk = text => /ali-oss|express-session|cookie-session|['"`]cors['"`]/.test(text)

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
// the result uncertain (undefined). Only a known absent key returns null.
function property(node, key) {
  if (!node || !ts.isObjectLiteralExpression(node)) return
  for (let i=node.properties.length-1; i>=0; i--) {
    const p=node.properties[i]
    if (!p.name || ts.isComputedPropertyName(p.name)) return
    if (p.name.text === key) return ts.isPropertyAssignment(p) ? p.initializer : undefined
  }
  return null
}

function checkOss(method, args, emit) {
  const index = method === 'put' ? 2 : 1
  if (args.length <= index || args.slice(0,index+1).some(ts.isSpreadElement)) return
  let value = args[index]
  if (method === 'putBucketCORS') {
    if (!ts.isArrayLiteralExpression(value) || !value.elements.every(ts.isObjectLiteralExpression)) return
    for (const rule of value.elements) {
      const origins = property(rule,'allowedOrigin')
      if (!origins) continue
      const items = ts.isArrayLiteralExpression(origins) ? origins.elements : [origins]
      const wildcard = items.find(item=>ts.isStringLiteralLike(item) && item.text === '*')
      if (wildcard) emit(ossCors,wildcard)
    }
    return
  }
  if (method === 'putBucket') {
    // ali-oss copies a supplied ACL over the bucket header. Do not fall back
    // to the header when a spread, getter or dynamic ACL may override it.
    const option = property(value,'acl')
    value = option === null ? property(property(value,'headers'),'x-oss-acl') : option
  } else if (method === 'put') {
    value = property(property(value,'headers'),'x-oss-object-acl')
  }
  if (value && ts.isStringLiteralLike(value) && value.text === 'public-read-write') emit(acl,value)
}

export function checkSdk(call, resolve, emit) {
  const callee = call.expression
  if (ts.isNewExpression(call)) {
    if (packageOf(callee, resolve) !== 'ali-oss') return
    const endpoint = property(call.arguments?.[0], 'endpoint')
    if (endpoint && ts.isStringLiteralLike(endpoint) && /^http:\/\/[^/\s]/i.test(endpoint.text))
      emit(ossEndpoint,endpoint)
    return
  }
  if (ts.isPropertyAccessExpression(callee) &&
      ['putACL','putBucketACL','putBucket','put','putBucketCORS'].includes(callee.name.text)) {
    const client = ts.isIdentifier(callee.expression) ? constant(resolve(callee.expression)) : callee.expression
    if (client && ts.isNewExpression(client) && packageOf(client.expression, resolve) === 'ali-oss')
      checkOss(callee.name.text,call.arguments,emit)
    return
  }
  const lib = packageOf(callee,resolve)
  const options = call.arguments[0]
  if (lib === 'cors') {
    const origin = property(options,'origin')
    if (origin?.kind === ts.SyntaxKind.TrueKeyword && property(options,'credentials')?.kind === ts.SyntaxKind.TrueKeyword)
      emit(reflectCors,origin)
    return
  }
  if (lib !== 'express-session' && lib !== 'cookie-session') return
  const cookie = lib === 'express-session' ? property(options,'cookie') : options
  for (const [key, rule] of [['httpOnly',httpOnly],['secure',secure]]) {
    const value=property(cookie,key)
    if (value?.kind === ts.SyntaxKind.FalseKeyword) emit(rule,value)
  }
}
