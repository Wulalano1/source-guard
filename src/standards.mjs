import { mobileRules, mobileAdvice } from './mobile-standards.mjs';

// These guardrails are shipped with the CLI. Only the public upstream packs
// are replaceable by update; a remote rule cannot replace a team rule.
const either=patterns=>({'pattern-either':patterns.map(p=>typeof p==='string'?{pattern:p}:p)});
const inside=pattern=>({'pattern-inside':pattern});
const scoped=(setup,expressions)=>({patterns:[either(setup.map(inside)),either(expressions)]});
const phpAcl=['"public-read-write"','OSS\\OssClient::OSS_ACL_TYPE_PUBLIC_READ_WRITE'];
const aclFix='按业务需要设为私有，通过独立授权共享文件，核对桶及对象的真实访问策略。';
const aclTest='用 SDK 替身检查最终 ACL，分别验证所有者和未授权账号的访问边界。';
const specs=[
  ['HEADERS-LOG',['javascript','typescript'],'532',
    ['console.log($R.headers)','console.debug($R.headers)','console.log(JSON.stringify($R.headers))'],
    '控制台输出完整请求头','通过日志适配器只记录请求编号、接口名和状态。','用合成请求头触发正常和失败分支，断言日志不含测试标记。'],
  ['RN-STORAGE',['javascript','typescript'],'312',
    ['AsyncStorage.setItem("access_token", $V)','AsyncStorage.setItem("refresh_token", $V)','AsyncStorage.setItem("accessToken", $V)','AsyncStorage.setItem("refreshToken", $V)'],
    '会话数据使用通用客户端存储','先核实是否已加密。使用系统保护的存储，并为旧会话提供迁移或重新登录流程。','检查升级安装、会话恢复和退出清理，确认普通存储无明文会话值。'],
  ['PHP-REQUEST-LOG',['php'],'532',
    ['error_log(json_encode($_SERVER));','error_log(json_encode($_COOKIE));','error_log(json_encode($_POST));'],
    '错误日志记录了完整请求数据','按字段筛选后记录请求编号和必要状态，排除 Cookie 及请求正文。','以合成字段执行一次请求，检查调试日志和异常日志不含标记。'],
  ['MOBILE-HEADERS-LOG',['kotlin','java'],'532',
    ['Log.d($TAG, $R.headers().toString())','Log.i($TAG, $R.headers().toString())'],
    '移动端日志输出完整请求头','仅记录经筛选的诊断信息，区分调试版和发布版。','验证正常请求和异常重试期间设备日志均不包含测试标记。'],
  ['PHP-OSS-WRITE-ACL',['php'],'732',[
    scoped(['$OSS = new OSS\\OssClient(...);\n...','function $F(..., OSS\\OssClient $OSS, ...) { ... }'],
      phpAcl.flatMap(v=>['$OSS->createBucket($B, '+v+', ...)','$OSS->putBucketAcl($B, '+v+', ...)',
        '$OSS->putObjectAcl($B, $KEY, '+v+', ...)']))],
    '阿里云 PHP SDK 请求公共读写权限',aclFix,aclTest],
  ['GO-OSS-WRITE-ACL',['go'],'732',[
    scoped(['package $P\n...\nimport "github.com/aliyun/aliyun-oss-go-sdk/oss"\n...'],[
      '$C.SetBucketACL($B, oss.ACLPublicReadWrite, ...)','$B.SetObjectACL($K, oss.ACLPublicReadWrite, ...)',
      '$C.CreateBucket($B, ..., oss.ACL(oss.ACLPublicReadWrite), ...)'])],
    'Go OSS 调用使用公共读写 ACL 常量',aclFix,aclTest],
  ['SLIM-ERROR-DETAILS',['php'],'209',[
    scoped(['$APP = Slim\\Factory\\AppFactory::create(...);\n...',
      'function $FN(..., Slim\\App $APP, ...) { ... }'],['$APP->addErrorMiddleware(true, $LOG, $DETAILS, ...)']),
    'new Slim\\Middleware\\ErrorMiddleware($CALLABLE, $FACTORY, true, $LOG, $DETAILS, ...)'],
    'Slim 错误中间件向客户端显示错误详情','确认发布配置关闭 displayErrorDetails，保留所需的服务端日志。',
    '在测试环境触发受控异常，核对响应不含堆栈和路径，内部日志仍可按请求编号定位。'],
  ['SLIM-PSR7-CORS',['php'],'942',[
    scoped(['$R = new Slim\\Psr7\\Response(...);\n...','function $FN(..., Slim\\Psr7\\Response $R, ...) { ... }'],
      ['$R->withHeader("Access-Control-Allow-Origin", "*")','$R->withAddedHeader("Access-Control-Allow-Origin", "*")'])],
    'Slim PSR-7 响应设置任意跨域来源','确认是否供所有网站读取。私有接口按允许清单返回来源，独立执行服务端授权。',
    '分别核对允许和未允许来源的最终响应头。PSR-7 返回新响应，需确认该响应被实际发送。'],
  ['SPRING-REMAINING-PERMIT-ALL',['java'],'862',[
    {patterns:[inside('import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n...'),
      {pattern:'$AUTH.anyRequest().permitAll()'}]}],
    'Spring Security 允许当前链中剩余请求匿名访问','检查前序匹配器、其他过滤链及方法级授权。仅对确需公开的请求放行。',
    '用匿名、普通和授权角色核对公共与受限路由的预期响应。'],
  ['DRF-DEFAULT-ALLOW-ANY',['python'],'862',[
    'REST_FRAMEWORK = {..., "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"], ...}',
    'REST_FRAMEWORK = {..., "DEFAULT_PERMISSION_CLASSES": ("rest_framework.permissions.AllowAny",), ...}'],
    'Django REST Framework 默认权限显式允许匿名访问','确认默认策略是否符合公开接口范围，受限视图需设置权限并核对对象归属。',
    '用匿名和不同归属的测试账号核对视图权限，注意视图可覆盖全局配置。'],
  ['IOS-FILE-PROTECTION',['swift'],'311',[
    '$DATA.write(to: $URL, options: .noFileProtection)','$DATA.write(to: $URL, options: [..., .noFileProtection, ...])'],
    'Swift 写文件显式选择无文件保护','核对数据敏感性和后台访问需求，为敏感文件选择适当的系统文件保护级别。',
    '核对写入后的文件保护属性，并在测试设备锁屏及解锁后回归读写。'],
  ['IOS-TLS-MINIMUM',['swift'],'757',[
    '$C.tlsMinimumSupportedProtocolVersion = .TLSv10','$C.tlsMinimumSupportedProtocolVersion = .TLSv11',
    '$C.tlsMinimumSupportedProtocolVersion = tls_protocol_version_t.TLSv10',
    '$C.tlsMinimumSupportedProtocolVersion = tls_protocol_version_t.TLSv11'],
    'Swift 会话将最低 TLS 版本设为 1.0 或 1.1','核对兼容性要求并恢复系统默认值，或将最低版本设为 TLS 1.2 及以上。',
    '在本地测试端验证协议协商及正常请求，配置值并不代表实际协商版本。'],
  ['IOS-KEYCHAIN-ALWAYS',['swift'],'922',[
    '$Q[kSecAttrAccessible] = kSecAttrAccessibleAlways','$Q[kSecAttrAccessible] = kSecAttrAccessibleAlwaysThisDeviceOnly',
    '$Q[kSecAttrAccessible as String] = kSecAttrAccessibleAlways',
    '$Q[kSecAttrAccessible as String] = kSecAttrAccessibleAlwaysThisDeviceOnly'],
    '钥匙串属性设为始终可访问','根据后台任务和迁移需求选择更严格的钥匙串可访问性，核对已有条目的迁移。',
    '确认该字典用于写入而非仅查询。在测试设备上检查锁屏、解锁和后台恢复行为。']
];
export const standards=specs.map(([key,languages,cwe,patterns,title])=>({
  id:'team.'+key,languages,metadata:{category:'security',confidence:'MEDIUM',cwe:['CWE-'+cwe]},
  severity:'WARNING',message:title,...either(patterns)
})).concat(mobileRules);
export const standardAdvice=new Map([...specs.map(([key,,,,title,fix,verify])=>['team.'+key,{title,fix,verify}]),...mobileAdvice]);
// Six broad cookie-setting audits warn even when framework defaults are safe.
// Keep them in the upstream snapshot for traceability, not in the active set.
const broadCookieAudit='javascript.express.security.audit.express-cookie-settings.';
export function publicRules(snapshot){
  return snapshot.rules.filter(r=>!r.id.startsWith('team.')&&!r.id.startsWith('mobsf.')&&!r.id.startsWith('BUG-')&&
    !r.id.startsWith(broadCookieAudit));
}
export function policies(snapshot){
  return [...standards,...publicRules(snapshot)];
}
