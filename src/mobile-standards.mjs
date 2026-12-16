// Matching expressions are unmodified data from the pinned, separately licensed
// MobSF subset. See vendor/mobsfscan/NOTICE.md. Never load a project rule file.
import upstream from '../vendor/mobsfscan/rules.json' with {type:'json'};

const mixed=['WebView 显式允许混合内容','将子资源迁移到 HTTPS，按需设为禁止混合内容。',
  '在测试页分别加载安全与非安全子资源，核对发布配置和页面功能。'];
const tls=['WebView 证书出错后仍继续加载','取消证书无效的请求，修复证书链或开发环境信任配置。',
  '用本地测试证书验证可信页面能打开，证书无效时停止加载。'];
const readable=['Android 存储请求其他应用可读权限','使用应用私有存储，确需共享时单独授权。',
  '在支持的 Android 版本核对文件权限、共享范围及旧数据迁移。'];
const writable=['Android 存储请求其他应用可写权限','使用应用私有存储，将共享写操作限制到授权对象。',
  '验证应用自身可以写入，未获授权的测试应用不能修改文件。'];
const advice={
  webview_mixed_content:mixed, android_kotlin_webview_mixed_content:mixed,
  ignore_ssl_certificate_errors:tls, android_kotlin_webview_ignore_ssl:tls,
  world_readable:readable, android_kotlin_world_readable:readable,
  world_writeable:writable, android_kotlin_world_writable:writable,
  android_kotlin_webview_allow_file_from_url:['WebView 放宽本地文件页面的访问权限',
    '核对本地页面来源，关闭不需要的跨文件和跨来源访问，优先使用 WebViewAssetLoader。',
    '用本地测试页确认受信资源能加载，非授权资源不可读取。']
};

export const mobileAdvice=new Map();
export const mobileRules=Object.entries(upstream).map(([key,{languages,patterns,severity,cwe}])=>{
  const [title,fix,verify]=advice[key];
  mobileAdvice.set('mobsf.'+key,{title,fix,verify});
  return {id:'mobsf.'+key,languages,patterns,severity,message:title,
    metadata:{category:'security',cwe:[cwe.toUpperCase()],license:'LGPL-3.0-or-later',technology:['android'],
      confidence:'MEDIUM',source:'MobSF/mobsfscan 1.2.0'}};
});
