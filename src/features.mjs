// Technology inventory only. Keep a single evidence code per capability,
// never a source fragment, path, URL, credential, package version or value.
export const featureLabels=Object.freeze({
  oss:'对象存储',network:'请求与跳转',auth:'身份与权限',tenant:'多租户',upload:'文件传输',
  render:'页面渲染',cors:'跨域',storage:'本地存储',sync:'离线同步',webview:'内嵌页与外链',
  update:'应用更新',device:'设备权限',query:'查询与命令',parse:'数据解析',api:'接口服务',
  transaction:'业务写入',retry:'重试'
});

export function validateFeatures(features){
  if(features===undefined)return;
  if(!features||typeof features!=='object'||Array.isArray(features)||
    Object.entries(features).some(([key,v])=>!Object.hasOwn(featureLabels,key)||typeof v!=='boolean'))
    throw Error('PROJECT_FEATURES');
}

// Exact package identifiers only. Declared and transitive packages alone
// never establish that the application uses the feature.
const packages=new Map(Object.entries({
  oss:'ali-oss aliyun-oss-sdk @aws-sdk/client-s3 @aws-sdk/lib-storage @alicloud/oss-client alibabacloud/oss-sdk-v2 aliyuncs/oss-sdk-php minio react-native-aliyun-oss react-native-aliyun-oss-sdk',
  network:'axios got node-fetch ky superagent guzzlehttp/guzzle symfony/http-client',
  auth:'jsonwebtoken passport express-session next-auth @auth/core firebase/php-jwt lcobucci/jwt tymon/jwt-auth',
  tenant:'stancl/tenancy spatie/laravel-multitenancy',
  upload:'multer formidable busboy react-native-document-picker',
  render:'react-dom vue @angular/platform-browser twig/twig',
  cors:'cors @koa/cors fruitcake/laravel-cors',
  storage:'@react-native-async-storage/async-storage react-native-mmkv react-native-keychain expo-secure-store',
  webview:'react-native-webview @capacitor/browser',update:'react-native-code-push expo-updates react-native-update',
  device:'react-native-permissions react-native-vision-camera expo-camera react-native-camera',
  query:'mysql2 pg knex sequelize typeorm @prisma/client doctrine/dbal illuminate/database',
  api:'express koa @nestjs/core fastify slim/slim symfony/routing laravel/framework',retry:'axios-retry p-retry'
}).flatMap(([key,names])=>names.split(' ').map(name=>[name,key])));

const signals={
  oss:/\b(?:new\s+(?:\\?OSS\\|\\?Aws\\S3\\)?(?:OSS|AliOSS|OssClient|S3Client)\b|oss2\.Bucket|boto3\.(?:client|resource)\(\s*__S3__|(?:oss|s3)\.(?:New|NewFromConfig|NewBucket)\b|(?:putObject|getObjectUrl|signObjectUrl|multipartUpload|PutObjectCommand)\s*\()/i,
  network:/\b(?:fetch|curl_init|curl_exec|redirect|wp_redirect|openURL|sendRedirect|HttpClient|XMLHttpRequest|URLSession|OkHttpClient)\s*\(|\b(?:axios|requests|http|https|URLSession|Linking|window\.location)\s*\.\s*(?:get|post|put|request|shared|openURL|assign|replace)\b|\baxios\s*\(/i,
  auth:/\b(?:session_start|session_regenerate_id|login|logout|signIn|signOut|authenticate|hasPermission|isAuthenticated|checkPermission|requireAuth|verifyToken|password_verify|setcookie)\s*\(|\b(?:Auth|JWT|passport|jwt)\s*(?:\.|::)\s*\w+|\$_SESSION\b|\bdocument\.cookie\b/,
  tenant:/\b(?:tenantId|tenant_id|tenantUuid|currentTenant|getTenantId|TenantContext|TenantScope|tenantKey)\b/i,
  upload:/\b(?:FormData|UploadedFile|MultipartFile|uploadFile|downloadFile|move_uploaded_file|getUploadedFiles|is_uploaded_file|MultipartBody|fileUpload)\s*\(|\$_FILES\b|\bUploadedFileInterface\b/i,
  render:/<(?:div|span|form|template|section|main|html|body|button|table)\b|\b(?:createRoot|createApp|createElement|renderToString)\s*\(|\b(?:innerHTML|v-html|dangerouslySetInnerHTML)\b/i,
  cors:/\b(?:cors|enableCors|CorsMiddleware|CorsConfiguration|CorsFilter|withCredentials|CrossOrigin)\b/,
  storage:/\b(?:AsyncStorage|SecureStore|Keychain|EncryptedStorage|UserDefaults|SharedPreferences|localStorage|sessionStorage)\s*\.|\b(?:MMKV|getSharedPreferences|openDatabase)\s*\(/,
  sync:/\b(?:offlineQueue|offlineSync|syncOffline\w*|syncPending\w*|pendingUploads|syncQueue|OfflineManager|flushQueue|enqueueOffline\w*)\b/i,
  webview:/<WebView\b|\b(?:WebView|WKWebView|SFSafariViewController|addJavascriptInterface|onShouldStartLoadWithRequest|evaluateJavascript|loadUrl|openURL|handleDeepLink)\s*\(|\b(?:android\.webkit\.WebView|WKWebViewConfiguration|Linking\.addEventListener)\b/,
  update:/\b(?:codePush|CodePush|Updates|HotUpdate)\s*\.\s*(?:sync|checkForUpdate\w*|fetchUpdateAsync|downloadUpdate|restartApp)\b|\b(?:hotUpdate|installApk|checkForUpdateAsync|updateApk|downloadApk|checkAppUpdate)\s*\(/,
  device:/\b(?:PermissionsAndroid|Camera|CameraRoll|AVCaptureDevice|Manifest\.permission)\s*\.|\b(?:requestPermissions?|requestCameraPermission|launchCamera|scanBarcode|AVCaptureSession|CameraX)\s*\(|<Camera\b/,
  query:/\b(?:PDO|mysqli\w*|createConnection|createPool|PrismaClient|mysql_query|pg_query|shell_exec|execFile|spawnSync|ProcessBuilder)\s*\(|\b(?:DB|Schema|Model|mysqli|prisma|sequelize|knex|db|connection)\s*(?:\.|::|->)\s*\w+|\b(?:Illuminate\\Database|java\.sql)\b/i,
  parse:/\b(?:json_decode|simplexml_load_string|getParsedBody|JSON\.parse|json\.loads?|JSONDecoder|JSONSerialization\.jsonObject|JsonConvert\.DeserializeObject|json\.Unmarshal)\s*\(/,
  api:/\b(?:app|router|routes|Route|server|group)\s*(?:\.|->|::)\s*(?:get|post|put|patch|delete|map|group|route|listen)\s*\(|\b(?:Slim\\|RestController\b|RequestMapping\b|APIView\b|FastAPI\s*\(|http\.HandleFunc\s*\()/i,
  transaction:/\b(?:beginTransaction|startTransaction|updateOrder|saveOrder|submitOrder|updateStatus|setRole|changeRole|createPayment|updateQuantity|DB::transaction)\s*\(/i,
  retry:/\b(?:retry|retryWhen|retryAsync|retryUntil|enqueueRetry|backoff|scheduleRetry|retryLater)\s*\(|\b(?:maxRetries|retryCount|retryDelay|retryPolicy)\b/i
};
const hints={
  oss:/\b(?:ossClient|ossConfig|ossBucket|ossEndpoint|ossUpload|uploadToOss|ossService|ossSdk|aliOss|s3Bucket|s3Client|s3Config|objectStorage|oss_bucket|oss_endpoint|oss2|MinioClient)\b/i,
  network:/\b(?:baseURL|httpClient|requestUrl|downloadUrl|redirectUrl)\b/i,
  auth:/\b(?:accessToken|refreshToken|userRole|sessionId|authService|permissionList)\b/i,
  upload:/\b(?:uploadUrl|uploadService|fileUploader)\b/i
};
export const featureManifests=new Set(['package.json','composer.json','package-lock.json','composer.lock','yarn.lock','pnpm-lock.yaml']);
export const featureExtensions=new Set(['vue','svelte','m','mm','dart']);
const strength=['lock','dependency','hint','import','code'];
const literals=/\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\r\n]*|<!--[\s\S]*?(?:-->|$)|"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60/g;

export function featureInventory(){
  const signalsFound=new Map();
  let sources=0,oversized=0,partial=false;
  function mark(key,kind){
    if(key&&strength.indexOf(kind)>strength.indexOf(signalsFound.get(key)))signalsFound.set(key,kind);
  }
  function manifest(name,text){
    const dependency=id=>mark(packages.get(id),'dependency');
    const locked=id=>mark(packages.get(id),'lock');
    if(name==='yarn.lock'||name==='pnpm-lock.yaml'){
      for(const line of text.split('\n')){
        const match=/^\s{0,4}["']?\/?((?:@[\w.-]+\/)?[\w.-]+)@/.exec(line);
        if(match)locked(match[1]);
      }
      return;
    }
    const j=JSON.parse(text);
    if(name==='package.json'||name==='composer.json'){
      const groups=name==='package.json'?[j.dependencies,j.optionalDependencies,j.peerDependencies]:[j.require];
      for(const group of groups)for(const key of Object.keys(group??{}))dependency(key);
    }else if(name==='composer.lock'){
      for(const pkg of j.packages??[])locked(pkg.name);
    }else{
      for(const key of Object.keys(j.packages??{}))locked(key.split('node_modules/').at(-1));
      for(const key of Object.keys(j.dependencies??{}))locked(key);
    }
  }
  function observe({relative,content,ext}){
    if(/(?:^|\/)(?:docs?|samples?|mocks?|demos?|stories|__stories__|spec|specs)(?:\/|$)|\.(?:stories|mock|example)\./i.test(relative))return;
    const name=relative.split('/').at(-1);
    if(featureManifests.has(name)){
      try{manifest(name,content);}catch{partial=true;}
      return;
    }
    if(['py','rb','php','phtml','sh','bash'].includes(ext))content=content.replace(/^\s*#[^\r\n]*/gm,' ');
    const constructors=new Set();
    const code=content.replace(literals,(token,pos)=>{
      if(token[0]!=='"'&&token[0]!=="'"&&token[0]!=='\x60')return ' ';
      const id=token.slice(1,-1);
      if(packages.has(id)){
        const prefix=content.slice(Math.max(0,pos-200),pos);
        if(/\b(?:import\s*|from\s*|(?:import|require)\s*\(\s*)$/.test(prefix)&&!/\bimport\s+type\b[^;]*$/.test(prefix)){
          mark(packages.get(id),'import');
          if(packages.get(id)==='oss'){
            const match=/(?:\bimport\s+([\w$]+)\s+from\s*|\b(?:const|let|var)\s+([\w$]+)\s*=\s*require\s*\(\s*)$/.exec(prefix);
            if(match)constructors.add(match[1]??match[2]);
          }
        }
      }
      return id==='s3'?'__S3__':' ';
    });
    if(!code.trim())return;
    sources++;
    if(constructors.size)for(const [,name] of code.matchAll(/\bnew\s+([\w$]+)\s*\(/g)){
      if(constructors.has(name))mark('oss','code');
    }
    for(const [key,re] of Object.entries(signals))if(re.test(code))mark(key,'code');
    for(const [key,re] of Object.entries(hints))if(re.test(code))mark(key,'hint');
  }
  return {
    observe,
    skip(large=false){partial=true;if(large)oversized++;},
    result(){return {evidence:signalsFound,sources,partial,oversized};}
  };
}
