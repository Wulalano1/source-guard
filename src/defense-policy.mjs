// Offline production policy. Only the relative location and fixed messages are reported.
// Missing fields and dynamic declarations are not evidence of compliance or a failure.
const rules={
  'DF-01':'外部基础镜像使用明确标签或摘要',
  'SD-01':'服务声明非 root 或动态运行身份',
  'SD-02':'服务声明禁止获得新权限',
  'DC-01':'容器不申请特权模式',
  'DC-02':'不授予全部 Linux 能力',
  'DC-03':'不显式关闭隔离或提权限制',
  'DC-04':'共享宿主命名空间须有例外审批',
  'DC-05':'显式指定根用户须有例外审批',
  'DC-06':'不关闭容器日志驱动',
  'DC-07':'镜像声明显式版本或摘要',
  'DC-08':'编排配置可独立核对',
  'WM-01':'生产调试开关关闭',
  'WM-02':'全局分发链声明完整且唯一',
  'WM-03':'主分发的防护组件顺序符合约定',
  'WM-04':'IP 防护开关与登记的组件一致',
  'WM-05':'流量控制开关与登记的组件一致',
  'WM-06':'流量控制容量和速率为正数',
  'WM-07':'登录保护开关有明确依据',
  'GW-01':'网关不透传未校验的客户端 IP 头',
  'GW-02':'生产网关入口启用 HTTPS，不暴露明文 HTTP 业务端口',
  'GW-03':'静态文件服务关闭目录列举并拦截隐藏文件',
  'GW-04':'网关声明核心安全响应头',
  'GW-05':'非网关端口不向 0.0.0.0 暴露以防绕过网关直连',
  'GW-06':'网关请求体上限按接口隔离，避免宽泛大包 DoS',
};
export function policyAudit(add){
  const rows=new Map();
  const coverage={compose:0,services:0,profiles:0,dockerfiles:0,units:0,gateways:0,rules:[]};
  function record(rule,state,location,reason,verify){
    if(!rows.has(rule))rows.set(rule,{rule,title:rules[rule],met:0,issue:0,manual:0,gap:0});
    rows.get(rule)[state]++;
    if(state!=='met')add(state,rule,location,reason,verify);
  }
  function result(){
    coverage.rules=[...rows.values()].sort((a,b)=>a.rule.localeCompare(b.rule));
    return coverage;
  }
  return {record,coverage,result};
}
const object=x=>!!x&&typeof x==='object'&&!Array.isArray(x);
const dynamic=x=>typeof x==='string'&&x.includes('$');
const finalConfig='由发布负责人核对脱敏后的最终配置和例外审批。工具不读取环境文件。';

export function composePolicy({data,line},file,{record,coverage}){
  coverage.compose++;
  if(!object(data.services)||!Object.keys(data.services).length){
    record('DC-08','gap',file,'本文件没有可独立检查的服务声明',finalConfig);
    return;
  }
  if(Object.hasOwn(data,'include')||Object.hasOwn(data,'<<')){
    record('DC-08','gap',file,'本文件引用其他配置，仅核对本地直接声明',finalConfig);
  }
  for(const [name,s] of Object.entries(data.services)){
    const path=['services',name];
    const at=(...keys)=>file+(line([...path,...keys])||line(path)||line(['services']));
    if(!object(s)){
      record('DC-08','gap',at(),'服务声明无法独立解析',finalConfig);
      continue;
    }
    coverage.services++;
    if(Object.hasOwn(s,'extends')||Object.hasOwn(s,'<<')){
      record('DC-08','gap',at(),'服务包含继承或合并项，仅核对显式字段',finalConfig);
    }
    function field(id,key,evaluate){
      if(!Object.hasOwn(s,key))return;
      const v=s[key],loc=at(key);
      const gap=()=>record(id,'gap',loc,rules[id]+'，变量或非标准写法需要确认',finalConfig);
      const report=(state,why,how)=>record(id,state,loc,why,how);
      if(v==null||dynamic(v))return gap();
      evaluate(v,report,gap);
    }
    field('DC-01','privileged',(v,report,gap)=>{
      if(!/^(true|false)$/i.test(String(v))||Array.isArray(v))return gap();
      if(String(v).toLowerCase()==='true')report('issue','服务显式申请特权模式，超出普通容器的权限要求',
        '核对工作负载所需权限。仅保留必要授权，特殊采集任务需有审批和隔离记录。');
      else report('met');
    });
    for(const [key,id,exception,reason,advice] of [
      ['cap_add','DC-02',/^all$/i,'服务显式申请了全部 Linux 能力','对照运行要求逐项核准，确认是否可以只授予必要能力。'],
      ['security_opt','DC-03',/^(?:(?:seccomp|apparmor)[:=]unconfined|label[:=]disable|no-new-privileges[:=]false)$/i,
        '服务显式放宽了容器隔离或提权限制','核对平台实际采用的安全策略和例外记录，确认是否可恢复默认限制。']
    ]){
      field(id,key,(v,report,gap)=>{
        if(!Array.isArray(v))return gap();
        const flags=v.filter(x=>typeof x==='string'&&!dynamic(x));
        if(flags.some(x=>exception.test(x.trim())))report('issue',reason,advice);
        else if(flags.length!==v.length)gap();
        else report('met');
      });
    }
    for(const key of ['network_mode','pid','ipc']){
      field('DC-04',key,(v,report,gap)=>{
        if(typeof v!=='string'||!v.trim())return gap();
        if(v.trim()==='host')report('manual',key+' 声明与宿主机共享命名空间',
          '核对共享的必要性及审批范围。采集、网络代理等服务可能有合理需求。');
        else report('met');
      });
    }
    field('DC-05','user',(v,report,gap)=>{
      if(!['string','number'].includes(typeof v)||!String(v).split(':')[0].trim())return gap();
      if(/^(?:0+|root)(?::|$)/.test(String(v).trim()))report('manual','运行用户显式指定为根用户',
        '检查服务启动后是否降权，并核对按非特权用户运行的可行性。');
      else report('met');
    });
    field('DC-06','logging',(v,report,gap)=>{
      if(!object(v)||typeof v.driver!=='string'||!v.driver.trim()||dynamic(v.driver))return gap();
      if(v.driver==='none')report('manual','服务关闭了容器日志驱动','确认另有日志采集和留存渠道，提供脱敏的检索记录。');
      else report('met');
    });
    field('DC-07','image',(v,report,gap)=>{
      if(typeof v!=='string'||!v.trim())return gap();
      const ref=v.trim().split('/').at(-1);
      if(!ref.includes('@')&&(!ref.includes(':')||ref.endsWith(':latest')||ref.endsWith(':')))
        report('manual','镜像未指定版本或使用 latest，单凭模板无法追溯发布版本',
          '核对发布记录中的版本与摘要。建议按发布版本或摘要管理镜像，开发模板可单独说明。');
      else report('met');
    });
    field('GW-05','ports',(v,report,gap)=>{
      if(!Array.isArray(v))return gap();
      const entries=[];
      for(const item of v){
        if(typeof item==='string'){
          if(dynamic(item))return gap();
          entries.push(item.trim());
        }else if(object(item)&&item.published!=null){
          if(dynamic(String(item.published))||dynamic(String(item.host_ip??'')))return gap();
          entries.push((item.host_ip?item.host_ip+':':'')+item.published+':'+(item.target??item.published));
        }else return gap();
      }
      const exposed=[];
      for(const spec of entries){
        const clean=spec.replace(/\/(?:tcp|udp)$/i,'');
        const parts=clean.split(':');
        let hostIp='',hostPort='';
        if(parts.length===1){hostPort=parts[0];}
        else if(parts.length===2){hostPort=parts[0];}
        else if(parts.length>=3){hostIp=parts.slice(0,-2).join(':');hostPort=parts.at(-2);}
        const isPublic=!hostIp||hostIp==='0.0.0.0'||hostIp==='::'||hostIp==='[::]';
        const portNum=Number(hostPort);
        if(isPublic&&Number.isInteger(portNum)&&portNum!==80&&portNum!==443){
          exposed.push(portNum);
        }
      }
      const criticalPorts=new Set([3306,5432,5433,6379,9000,9200,15432,27017]);
      if(exposed.some(p=>criticalPorts.has(p))){
        report('issue','数据库或内部基础端口（'+exposed.filter(p=>criticalPorts.has(p)).join(', ')+'）未限定内网/回环地址，直接向 0.0.0.0 暴露',
          '立即改为 127.0.0.1 或内网私网 IP 绑定（或移除 ports 仅走 Docker 内部网络），并核对宿主机防火墙/云安全组（注意 Docker 默认绕过 UFW）。');
      }else if(exposed.length){
        report('manual','非 80/443 端口（'+exposed.join(', ')+'）向 0.0.0.0 暴露，若未在安全组拦截可能绕过 Caddy/Dispatch 防护直连服务',
          '确认是否仅需内网访问；如无需公网直连，请绑定 127.0.0.1/私网 IP 或移除宿主机端口映射，统一经由 Caddy 与 Dispatch 入口转发。');
      }else{
        report('met');
      }
    });
  }
}

// Only read literal declarations. Never resolve a base image, start a build,
// expand systemd specifiers, or consult installed units on the host.
export function dockerfilePolicy(text,file,{coverage,record}){
  coverage.dockerfiles++;
  const stages=new Set();
  let count=0;
  const gap=where=>record('DF-01','gap',where,'无法从静态声明确认基础镜像版本',
    '核对构建参数和发布清单中的实际镜像版本或摘要。');
  for(const [i,raw] of text.split(/\r?\n/).entries()){
    const line=raw.trim(),at=file+' L'+(i+1);
    if(!line||line.startsWith('#'))continue;
    // A here-document may itself contain lines beginning with FROM.
    if(line.includes('<<')){gap(at);return;}
    if(!/^FROM\b/i.test(line))continue;
    count++;
    const match=/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+([\w.-]+))?$/i.exec(line);
    if(!match){gap(at);continue;}
    const ref=match[1],name=ref.toLowerCase(),last=ref.split('/').at(-1);
    const internal=stages.has(name);
    if(match[2])stages.add(match[2].toLowerCase());
    if(internal)continue;
    if(name==='scratch'){record('DF-01','met');continue;}
    if(dynamic(ref)||!last||/[\\'"]/.test(ref)){gap(at);continue;}
    if(ref.includes('@')&&!/@sha256:[a-f0-9]{64}$/i.test(last)){gap(at);continue;}
    if(!last.includes('@')&&(!last.includes(':')||last.endsWith(':latest')||last.endsWith(':'))){
      record('DF-01','manual',at,'构建阶段的基础镜像缺少版本标签或使用 latest',
        '确认实际构建使用的镜像摘要和审批版本。测试镜像与正式发布镜像分别核对。');
    }else record('DF-01','met');
  }
  if(!count)gap(file);
}

export function servicePolicy(text,file,{coverage,record}){
  coverage.units++;
  let service=false,at=file;
  const settings=new Map();
  const verify='请核对实际生效的服务单元、覆盖配置及运行身份。此处仅有仓库模板。';
  for(const [i,raw] of text.split(/\r?\n/).entries()){
    const line=raw.trim();
    if(!line||/^[#;]/.test(line))continue;
    if(line.startsWith('[')){
      service=line==='[Service]';
      if(service)at=file+' L'+(i+1);
      continue;
    }
    if(!service)continue;
    if(line.endsWith('\\')){
      record('SD-01','gap',file+' L'+(i+1),'服务段有续行，无法可靠拆分配置',verify);
      return;
    }
    const match=/^(User|DynamicUser|NoNewPrivileges)\s*=\s*(.*)$/.exec(line);
    if(!match)continue;
    const key=match[1];
    settings.set(key,{value:settings.has(key)?'':match[2],location:file+' L'+(i+1)});
  }
  const user=settings.get('User'),dynamic=settings.get('DynamicUser'),limit=settings.get('NoNewPrivileges');
  const enabled=v=>/^(yes|true|on|1)$/i.test(v);
  if(user&&/^(root|0+)$/.test(user.value)){
    record('SD-01','manual',user.location,'服务模板明确指定根用户','请确认所需的最低权限，以及是否有批准的运行身份例外。');
  }else if((user&&/^(?:[a-z_][\w.-]*|[1-9]\d*)$/i.test(user.value))||(!user&&enabled(dynamic?.value))){
    record('SD-01','met');
  }else record('SD-01','gap',user?.location??at,'模板未明确可核实的服务运行身份',verify);
  if(enabled(limit?.value))record('SD-02','met');
  else if(/^(no|false|off|0)$/i.test(limit?.value)){
    record('SD-02','manual',limit.location,'模板将 NoNewPrivileges 设为关闭',verify);
  }else record('SD-02','gap',limit?.location??at,'本文件无法确认是否启用 NoNewPrivileges',verify);
}

export function gatewayPolicy(text,file,{coverage,record}){
  const isCaddy=/(?:^|\/)Caddyfile$/i.test(file);
  const isNginx=/(?:^|\/)nginx\.conf$/i.test(file);
  if(!isCaddy&&!isNginx)return;
  const lines=text.split(/\r?\n/);
  const activeLines=[];
  for(let i=0;i<lines.length;i++){
    const clean=lines[i].replace(/#.*$/,'').trim();
    if(clean)activeLines.push({n:i+1,text:clean});
  }
  const joined=activeLines.map(x=>x.text).join('\n');
  // Only evaluate real gateway configs containing proxy/server/listen directives (ignore dummy test files).
  const looksReal=isCaddy
    ?/\b(?:reverse_proxy|php_fastcgi|file_server|header_up|trusted_proxies|respond|redir)\b|^https?:\/\//m.test(joined)
    :/\b(?:proxy_pass|fastcgi_pass|listen|server_name|location)\b/.test(joined);
  if(!looksReal)return;
  coverage.gateways++;

  // GW-01: Unvalidated client IP header forwarding (IP spoofing bypass of Dispatch IpBan / Throttle)
  let spoofFound=false;
  for(const {n,text:line} of activeLines){
    if(isCaddy&&(/\{http\.request\.header\.(?:X-Real-IP|X-Forwarded-For)\}/i.test(line)||
      /^header_up\s+(?:X-Real-IP|X-Forwarded-For)\s+.*\{http\.request\.header\./i.test(line))){
      spoofFound=true;
      record('GW-01','issue',file+' L'+n,'网关直接读取并透传客户端原始 X-Real-IP / X-Forwarded-For 请求头，攻击者可伪造 IP 绕过 Dispatch 的 IpBan 与限流',
        '改为使用 Caddy 结合 trusted_proxies 校验后的 {client_ip}（例如 header_up X-Real-IP {client_ip}），避免信任未清洗的客户端请求头。');
    }
    if(isNginx&&/^proxy_set_header\s+(?:X-Real-IP|X-Forwarded-For)\s+.*\$http_x_(?:real_ip|forwarded_for)\b/i.test(line)){
      spoofFound=true;
      record('GW-01','issue',file+' L'+n,'Nginx 直接透传未校验的客户端 $http_x_real_ip / $http_x_forwarded_for，可伪造 IP 绕过上游限流与封禁',
        '使用 set_real_ip_from + real_ip_header 严格限定上游反代白名单，并透传 $remote_addr / $proxy_add_x_forwarded_for。');
    }
  }
  if(!spoofFound&&/\b(?:reverse_proxy|php_fastcgi|proxy_pass)\b/.test(joined))record('GW-01','met');

  // GW-02: Plaintext HTTP sites or bare non-80 ports (e.g. http://prod... or :8888)
  let plainFound=false;
  for(const {n,text:line} of activeLines){
    if(isCaddy&&(/^http:\/\/\S+\s*\{/.test(line)||/^:(?!80\b|443\b)\d+\s*\{/.test(line))){
      plainFound=true;
      record('GW-02','manual',file+' L'+n,'网关声明了明文 HTTP 站点或非 80/443 裸端口入口，存在明文传输或绕过主入口直连风险',
        '确认是否仅限内网/过渡用途；生产公网业务应强制 HTTPS 并收敛非标准端口（如 :8888 避免绕过 Dispatch 直连 PHP-FPM）。');
    }
  }
  if(!plainFound)record('GW-02','met');

  // GW-03: Directory listing or static file_server without dotfile protection
  let staticIssue=false;
  for(const {n,text:line} of activeLines){
    if((isCaddy&&/\bfile_server\b.*\bbrowse\b/i.test(line))||(isNginx&&/\bautoindex\s+on\b/i.test(line))){
      staticIssue=true;
      record('GW-03','issue',file+' L'+n,'静态文件服务显式开启了目录列举（browse / autoindex on），可能泄露敏感文件清单',
        '立即关闭目录列举（移除 browse 或设为 autoindex off）。');
    }
  }
  const hasStatic=isCaddy?/\bfile_server\b/.test(joined):/\broot\s+/.test(joined);
  const blocksDotfiles=/\\\.|\/\.\*|location\s+~.*\\\.|path_regexp.*\./.test(joined);
  if(hasStatic&&!staticIssue&&!blocksDotfiles){
    record('GW-03','manual',file,'启用了静态文件服务，但未见显式拦截隐藏文件（如 /.env、/.git）的规则',
      '建议在网关显式拒绝以点号开头的隐藏路径（如 @dotfiles path_regexp ^/\\. 或 location ~ /\\. { deny all; }），防止误挂载导致凭据或源码泄露。');
  }else if(hasStatic&&!staticIssue){
    record('GW-03','met');
  }

  // GW-04: Security response headers
  const hasHsts=/Strict-Transport-Security/i.test(joined);
  const hasNosniff=/X-Content-Type-Options/i.test(joined);
  const hasFrame=/X-Frame-Options|frame-ancestors/i.test(joined);
  if(!hasHsts||!hasNosniff||!hasFrame){
    const missing=[!hasHsts&&'Strict-Transport-Security',!hasNosniff&&'X-Content-Type-Options',!hasFrame&&'X-Frame-Options/CSP'].filter(Boolean);
    record('GW-04','manual',file,'网关未统一声明核心安全响应头（缺少 '+missing.join('、')+'）',
      '建议在公共站点片段统一添加 X-Content-Type-Options: nosniff、X-Frame-Options: SAMEORIGIN 与 HTTPS 下的 Strict-Transport-Security。');
  }else{
    record('GW-04','met');
  }

  // GW-06: Broad large request_body / client_max_body_size (>= 50MB)
  let largeBody=false;
  for(const {n,text:line} of activeLines){
    const m=line.match(/\b(?:max_size|client_max_body_size)\s+(\d+)\s*([kmg])b?/i);
    if(m){
      const val=Number(m[1]),unit=m[2].toLowerCase();
      const mb=unit==='g'?val*1024:unit==='m'?val:val/1024;
      if(mb>=50){
        largeBody=true;
        record('GW-06','manual',file+' L'+n,'站点全局请求体上限较大（'+m[1]+m[2].toUpperCase()+'B），存在慢速大包 DoS 消耗风险',
          '建议仅在明确的文件上传路由放宽请求体大小，普通 API 接口收紧至 2MB~10MB。');
      }
    }
  }
  if(!largeBody&&/\b(?:max_size|client_max_body_size)\b/i.test(joined))record('GW-06','met');
}
