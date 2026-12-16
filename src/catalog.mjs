// Only source languages are enabled. Generic text, secrets, IaC, repository
// workflows and host configuration are deliberately outside this provider.
export const extensions = Object.freeze({
  js:'javascript',jsx:'javascript',cjs:'javascript',mjs:'javascript',
  ts:'typescript',tsx:'typescript',cts:'typescript',mts:'typescript',
  php:'php',phtml:'php',kt:'kotlin',kts:'kotlin',java:'java',swift:'swift',
  py:'python',go:'go',rb:'ruby',rs:'rust',cs:'csharp',sh:'bash',bash:'bash',
  scala:'scala',c:'c',html:'html'
});
const aliases=new Map(Object.entries({js:'javascript',ts:'typescript',kt:'kotlin',sh:'bash','c#':'csharp'}));
export const normalizeLanguage=key=>aliases.get(key.toLowerCase())??key.toLowerCase();
export const languages=new Set(Object.values(extensions));
export const validId=id=>typeof id==='string' && /^[A-Za-z0-9_][\w.:/-]{0,239}$/.test(id);
export function supports(rule,lang){
  return rule.languages.some(x=>normalizeLanguage(x)===lang);
}

const guidance=[
  ['79 80 83 116','网页内容输出','检查动态内容的渲染边界','优先使用文本节点。富文本统一走受维护的清洗组件。','用纯文本和允许的富文本做组件回归，核对最终渲染。'],
  ['89 90 943','数据查询','检查查询构造方式','值使用参数绑定，字段名和排序选项用固定映射。','核对查询参数与绑定值，运行包含空值、特殊字符和分页的测试。'],
  ['77 78 94 95 917','解释器调用','检查动态执行与参数传递','使用固定的库接口，将数据和可执行逻辑分开。','检查参数类型、拒绝路径以及正常业务流程。'],
  ['22 23 36 73 434','文件操作','复核文件路径和上传策略','使用服务端分配的文件名，限制根目录、格式和大小。','验证合法文件、越界目录及超过大小上限的输入处理。'],
  ['918 601','网络请求与跳转','复核允许的目标地址','将允许的协议和目标配置集中维护，每次跳转重新核对。','使用本地替身分别验证允许和拒绝的目标。'],
  ['295 296 297 319 757','传输保护','检查传输和证书校验配置','使用可信证书链并开启主机名校验，隔离测试配置。','在隔离环境检查有效证书成功、失效证书被拒绝。'],
  ['327 328 330 338 326 916','密码学与随机数','复核算法用途和密钥管理','区分兼容用途与安全用途，后者使用平台推荐的安全库。','复测历史数据兼容性、校验失败和密钥轮换。'],
  ['200 209 215 532 311 312 359 798 922','数据保护','复核日志、调试输出和本地存储','使用允许输出的字段清单，关闭发布版调试输出，敏感数据交给专用存储。','用合成标记核对响应、日志和错误处理，不记录实际凭据。'],
  ['502 611 915','数据解析','检查反序列化和解析选项','限制类型和结构，使用安全解析模式，关闭不必要的外部引用。','用合法文档和格式错误的文档验证解析边界。'],
  ['352 614 1004 1275 384 613','会话管理','复核浏览器会话配置','按业务域配置 Cookie 属性和请求来源校验。','回归正常登录、退出、过期以及不受信任来源。'],
  ['287 306 307 347 345 290','身份认证','复核认证和签名校验','统一使用认证组件，校验失败时终止操作。','用合成身份检查有效、无效和过期状态。'],
  ['276 284 285 639 732 862 863 942','访问控制','复核访问边界','按用户、角色和资源归属逐项授权，默认拒绝。','补充分角色、跨租户和跨仓库的授权单测。'],
  ['400 770 1333 772','资源管理','检查资源上限和释放路径','限定处理规模及等待时间，保证异常路径也释放资源。','测试正常、超限与取消三种路径。'],
  ['703 754 390 391','异常处理','复核异常路径','明确失败信号、资源回收和日志脱敏策略。','通过本地故障替身检查回退和状态一致性。']
];
// These messages describe a reviewed API call more precisely than the generic
// CWE family. The upstream CWE is preserved as supplied by the publisher.
const apiAdvice = new Map([
  ['team.PHP-OSS-WRITE-ACL',{category:'对象存储'}],
  ['team.GO-OSS-WRITE-ACL',{category:'对象存储'}],
  ['php.lang.security.curl-ssl-verifypeer-off.curl-ssl-verifypeer-off', {
    title:'PHP cURL 可能关闭了对端证书验证',
    fix:'确认最终参数。开启 CURLOPT_SSL_VERIFYPEER，配置可信 CA 并保留主机名校验。',
    verify:'在本地 TLS 测试中确认可信证书请求成功，证书不受信任时请求失败。'
  }],
  ['php.lang.security.phpinfo-use.phpinfo-use', {
    title:'调用 phpinfo 输出运行环境信息',
    fix:'核对生产入口是否可达。移除公开诊断输出，仅保留经过授权和筛选的健康检查字段。',
    verify:'在测试环境确认普通请求不返回环境信息，原有健康检查仍成功。'
  }],
  ['typescript.react.security.audit.react-dangerouslysetinnerhtml.react-dangerouslysetinnerhtml', {
    title:'React 直接渲染 HTML，需确认内容来源',
    fix:'普通文本通过 JSX 输出。必须保留的富文本先经过统一清洗，核对上游是否已处理。',
    verify:'组件测试覆盖纯文本、允许的富文本和不允许的元素，断言最终 DOM 符合约定。'
  }]
]);
export function describe(rule) {
  const m=rule.metadata??{};
  const codes=(JSON.stringify(m.cwe??[]).match(/CWE-\d+/gi)??[]).map(x=>x.slice(4));
  const primary=codes.find(code=>guidance.some(([keys])=>keys.split(' ').includes(code)))??codes[0];
  const guide=guidance.find(([keys])=>keys.split(' ').includes(primary));
  const [,category,title,fix,verify]=guide??['',m.category==='security'?'其他安全类别':'代码规范','复核安全编码规范','依据规则编号检查调用上下文，并对照团队安全规范调整。','补充正常与异常路径的单测，使用相同规则版本复检。'];
  return {ruleId:rule.id,level:rule.severity==='ERROR'?'error':rule.severity==='WARNING'?'warning':'info',
    category,title,fix,verify,cwe:primary?'CWE-'+primary:'',confidence:({high:'high',medium:'medium',low:'low'})[String(m.confidence||'').toLowerCase()]??'unknown',
    kind:m.category==='correctness'?'quality':m.confidence==='HIGH'?'policy':'review',
    ...apiAdvice.get(rule.id)};
}
export const riskCategories = guidance.map(([,category])=>category);
export const review = [
 {title:'OSS 对象路径和授权',verify:'核对服务端如何确定对象名与租户目录，签名是否限定对象、操作和有效期。用本地存储替身确认本人可以上传，跨租户写入和过期请求被拒绝。ACL 和跨域规则无法证明这些条件成立。'},
 {title:'下载地址和跳转',verify:'核对最终请求的协议、域名和端口，每次重定向都应重新校验。用本地替身检查允许和拒绝的目标。静态规则无法判定线上 DNS、代理或 CDN 是否已被劫持。'},
 {title:'会话保护',verify:'核实生产环境实际下发的 Cookie 属性、代理配置、登录后会话轮换及退出失效。代码命中无法证明已发生劫持。'},
 {title:'用户、租户和仓库隔离',verify:'为列表、详情、导出和修改操作补充角色与对象归属矩阵，检查拒绝后无数据变更。'},
 {title:'提交重试和并发一致性',verify:'对离线重放、重复提交、并发修改和中途失败做幂等及事务测试。'},
 {title:'客户端与服务端的信任边界',verify:'核对金额、数量、角色、状态迁移是否由服务端重新确认。'},
 {title:'接口资源消耗与异常恢复',verify:'核对分页边界、操作频率和超时回退。使用合成数据回归错误路径。'},
 {title:'移动端发布配置',verify:'核对真机存储、权限、升级签名和依赖清单。静态规则无法验证安装后的运行行为。'}
];
