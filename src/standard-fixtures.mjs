// Syntax only. Keep the expected ID next to each positive and negative pair.
function pair(id,file,template,yes,no){
  return [id,file,template.replace('@',()=>yes),template.replace('@',()=>no)];
}
const java='class Sample { void check() { @; } }';
const kotlin='fun sample() { @ }';
const mixed=['WebSettings.MIXED_CONTENT_ALWAYS_ALLOW','WebSettings.MIXED_CONTENT_NEVER_ALLOW'];
const go='package demo\nimport "github.com/aliyun/aliyun-oss-go-sdk/oss"\nfunc configure(){ @ }';
const php='<?php use OSS\\OssClient; $o = new OssClient(); @;';
const spring='import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n'+
  'class Sample { void config(HttpSecurity http) { http.authorizeHttpRequests(auth -> auth.anyRequest().@()); } }';
const drf='REST_FRAMEWORK = {"DEFAULT_THROTTLE_CLASSES": ["test.Throttle"], "DEFAULT_THROTTLE_RATES": {"user":"1/day"}, "DEFAULT_PERMISSION_CLASSES": @}';
export const standardFixtures=[
  pair('team.HEADERS-LOG','server.ts','console.log(req.@);','headers','id'),
  pair('team.HEADERS-LOG','server.js','console.debug(req.@);','headers','id'),
  pair('team.RN-STORAGE','mobile.ts','AsyncStorage.setItem("@", example);','accessToken','language'),
  pair('team.RN-STORAGE','mobile.js','AsyncStorage.setItem("@", example);','refresh_token','theme'),
  pair('team.PHP-REQUEST-LOG','endpoint.php','<?php error_log(@);','json_encode($_POST)','"completed"'),
  pair('team.MOBILE-HEADERS-LOG','Mobile.kt',kotlin,'Log.d(tag, request.headers().toString())','Log.d(tag, "completed")'),
  pair('team.MOBILE-HEADERS-LOG','Mobile.java',java,'Log.i(tag, request.headers().toString())','Log.i(tag, "completed")'),
  pair('team.PHP-OSS-WRITE-ACL','Object.php',php,'$o->putObjectAcl($b, $k, "public-read-write")','$o->putObjectAcl($b, $k, "private")'),
  pair('team.PHP-OSS-WRITE-ACL','Bucket.php','<?php use OSS\\OssClient; function setup(OssClient $o) { $o->putBucketAcl($b, @); }',
    'OssClient::OSS_ACL_TYPE_PUBLIC_READ_WRITE','OssClient::OSS_ACL_TYPE_PRIVATE'),
  pair('team.PHP-OSS-WRITE-ACL','Client.php','<?php use @\\OssClient; $o = new OssClient(); $o->createBucket($b, "public-read-write");','OSS','Other'),
  pair('team.GO-OSS-WRITE-ACL','bucket.go',go,'c.SetBucketACL(b, oss.ACLPublicReadWrite)','c.SetBucketACL(b, oss.ACLPrivate)'),
  pair('team.GO-OSS-WRITE-ACL','object.go',go,'b.SetObjectACL(k, oss.ACLPublicReadWrite)','b.SetObjectACL(k, oss.ACLPrivate)'),
  pair('team.GO-OSS-WRITE-ACL','create.go',go,'c.CreateBucket(b, oss.ACL(oss.ACLPublicReadWrite))','c.CreateBucket(b, oss.ACL(oss.ACLPrivate))'),
  pair('team.GO-OSS-WRITE-ACL','import.go','package demo\nimport (\n "fmt"\n "@/oss"\n)\nfunc configure(){ c.SetBucketACL(b, oss.ACLPublicReadWrite) }',
    'github.com/aliyun/aliyun-oss-go-sdk','example.invalid/test'),
  pair('team.SLIM-ERROR-DETAILS','App.php','<?php use Slim\\Factory\\AppFactory; $app = AppFactory::create(); $app->addErrorMiddleware(@, true, true);','true','false'),
  pair('team.SLIM-ERROR-DETAILS','Middleware.php','<?php use Slim\\Middleware\\ErrorMiddleware; new ErrorMiddleware($c, $f, @, true, true);','true','false'),
  pair('team.SLIM-ERROR-DETAILS','Setup.php','<?php use @\\App; function setup(App $app) { $app->addErrorMiddleware(true, false, false); }','Slim','Other'),
  pair('team.SLIM-PSR7-CORS','Response.php','<?php use Slim\\Psr7\\Response; $r = new Response(); return $r->withHeader("Access-Control-Allow-Origin", "@");','*','https://test.invalid'),
  pair('team.SLIM-PSR7-CORS','Headers.php','<?php use @\\Psr7\\Response; function reply(Response $r) { return $r->withAddedHeader("Access-Control-Allow-Origin", "*"); }','Slim','Other'),
  pair('team.SPRING-REMAINING-PERMIT-ALL','Config.java',spring,'permitAll','authenticated'),
  pair('team.SPRING-REMAINING-PERMIT-ALL','Import.java',spring.replace('@','permitAll').replace('org.springframework','@'),'org.springframework','other'),
  pair('team.DRF-DEFAULT-ALLOW-ANY','settings.py',drf,'["rest_framework.permissions.AllowAny"]','["rest_framework.permissions.IsAuthenticated"]'),
  pair('team.DRF-DEFAULT-ALLOW-ANY','tuple.py',drf,'("rest_framework.permissions.AllowAny",)','("rest_framework.permissions.AllowAny","custom.Restricted")'),
  pair('team.IOS-FILE-PROTECTION','Write.swift','try data.write(to: url, options: @)','.noFileProtection','.completeFileProtection'),
  pair('team.IOS-FILE-PROTECTION','Options.swift','try data.write(to: url, options: [.atomic, @])','.noFileProtection','.completeFileProtection'),
  pair('team.IOS-TLS-MINIMUM','Session.swift','config.tlsMinimumSupportedProtocolVersion = @','.TLSv10','.TLSv12'),
  pair('team.IOS-TLS-MINIMUM','Protocol.swift','config.tlsMinimumSupportedProtocolVersion = tls_protocol_version_t.@','TLSv11','TLSv13'),
  pair('team.IOS-KEYCHAIN-ALWAYS','Key.swift','q[kSecAttrAccessible as String] = @','kSecAttrAccessibleAlways','kSecAttrAccessibleWhenUnlocked'),
  pair('team.IOS-KEYCHAIN-ALWAYS','Query.swift','q[kSecAttrAccessible] = @','kSecAttrAccessibleAlwaysThisDeviceOnly','kSecAttrAccessibleWhenUnlockedThisDeviceOnly'),
  pair('mobsf.webview_mixed_content','View.java','class View { void check() { settings.setMixedContentMode(@); } }',...mixed),
  pair('mobsf.ignore_ssl_certificate_errors','Handler.java','class Sample { void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { h.@(); } }','proceed','cancel'),
  pair('mobsf.android_kotlin_webview_allow_file_from_url','File.kt','fun sample() { settings.allowUniversalAccessFromFileURLs = @ }','true','false'),
  pair('mobsf.android_kotlin_webview_ignore_ssl','Handler.kt','fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { h.@() }','proceed','cancel'),
  pair('mobsf.android_kotlin_webview_mixed_content','View.kt','fun sample() { settings.mixedContentMode = @ }',...mixed),
  ...['READABLE','WRITEABLE'].flatMap(mode=>[
    pair('mobsf.world_'+mode.toLowerCase(),'Mode.java',java,'int mode = Context.MODE_WORLD_'+mode,'int mode = Context.MODE_PRIVATE'),
    pair('mobsf.android_kotlin_world_'+(mode==='READABLE'?'readable':'writable'),'Mode.kt',kotlin,
      'val mode = Context.MODE_WORLD_'+mode,'val mode = Context.MODE_PRIVATE')
  ])
];
