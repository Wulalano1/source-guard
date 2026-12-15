// These guardrails are shipped with the CLI. Only the public upstream packs
// are replaceable by update; a remote rule cannot replace a team rule.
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
    '移动端日志输出完整请求头','仅记录经筛选的诊断信息，区分调试版和发布版。','验证正常请求和异常重试期间设备日志均不包含测试标记。']
];
export const standards=specs.map(([key,languages,cwe,patterns,title])=>({
  id:'team.'+key,languages,metadata:{category:'security',confidence:'MEDIUM',cwe:['CWE-'+cwe]},
  severity:'WARNING',message:title,'pattern-either':patterns.map(pattern=>({pattern}))
}));
export const standardAdvice=new Map(specs.map(([key,,,,title,fix,verify])=>['team.'+key,{title,fix,verify}]));
// Six broad cookie-setting audits warn even when framework defaults are safe.
// Keep them in the upstream snapshot for traceability, not in the active set.
const broadCookieAudit='javascript.express.security.audit.express-cookie-settings.';
export function publicRules(snapshot){
  return snapshot.rules.filter(r=>!r.id.startsWith('team.')&&!r.id.startsWith('BUG-')&&
    !r.id.startsWith(broadCookieAudit));
}
export function policies(snapshot){
  return [...standards,...publicRules(snapshot)];
}
export const standardFixtures=[
 ['server.ts','console.log(req.headers);','console.log(req.id);'],
 ['mobile.ts','AsyncStorage.setItem("accessToken", example);','AsyncStorage.setItem("language", example);'],
 ['endpoint.php','<?php error_log(json_encode($_POST));','<?php error_log("completed");'],
 ['Mobile.kt','fun sample() { Log.d(tag, request.headers().toString()) }','fun sample() { Log.d(tag, "completed") }'],
 ['Mobile.java','class Sample {void check() { Log.i(tag, request.headers().toString()); }}','class Sample {void check() { Log.i(tag, "completed"); }}']
];
