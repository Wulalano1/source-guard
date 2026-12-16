// A checklist is a list of questions for the project team. It never creates
// scanner findings, sets a severity or drives a release decision.
export const projectTypes=Object.freeze({
  pc:'PC 前端',pda:'PDA 移动端',backend:'后端服务',fullstack:'PC 前端与后端',generic:'通用服务'
});
export const checklistStatuses=['待核实','已确认风险','已修复','验证通过','不适用'];

// One row per risk, including one row for each of the 16 former cases.
// Scopes are responsibilities. A combined repository gets their union.
const catalog=[
  ['GEN-001','all','敏感信息','日志、错误信息和导出内容是否避开凭据及不必要的个人数据？'],
  ['GEN-002','all','依赖与发布','发布产物实际包含哪些第三方组件？公告涉及的版本是否随包发布？'],
  ['GEN-003','all','运行配置','生产配置是否关闭调试输出，并对账号和服务凭据限制使用范围？'],
  ['GEN-004','all','异常与重试','超时重试或中途失败后，是否会重复写入、发送或提交同一业务操作？'],

  ['OSS-001','pc pda backend','上传对象归属','正常上传时，最终对象是否与服务端为当前用户分配的对象一致？'],
  ['OSS-002','backend','同租户对象覆盖','同一租户内，更换对象名能否改写未获授权的文件？拒绝后原文件应保持不变。'],
  ['OSS-003','backend','跨租户写入','存储目录和对象授权是否限定在当前租户，拒绝后其他租户的文件是否保持不变？'],
  ['OSS-004','pc pda backend','临时授权过期','授权过期后是否停止写入，并在重新授权前核实当前身份和对象归属？'],
  ['OSS-005','backend','只读授权','只读授权是否仅允许读取，不能新增或覆盖对象？'],

  ['URL-001','pc pda backend','可信目标','下载、请求和跳转是否能正常到达业务批准的 HTTPS 来源？'],
  ['URL-002','pc pda backend','非预期主机','最终目标的主机是否属于允许范围，未批准的外部地址是否被阻止？'],
  ['URL-003','pc pda backend','传输协议','即使主机可信，要求加密的请求是否仍禁止降级到 HTTP？'],
  ['URL-004','backend','目标端口','对外请求是否同时限制主机和服务端口？'],
  ['URL-005','pc pda backend','重定向','首次请求通过后，是否仍逐次核对跳转目标，避免访问未批准的来源？'],

  ['AUTH-001','pc pda backend','本人编辑范围','编辑者能否保存本人有权修改的记录，且变更只作用于选定记录？'],
  ['AUTH-002','pc pda backend','只读可见范围','只读用户能否正常查看本人有权访问的记录和字段？'],
  ['AUTH-003','backend','只读角色写入','只读角色申请修改时，服务端是否拒绝并保持原记录不变？'],
  ['AUTH-004','backend','同租户私有数据','同一租户内，详情、列表和导出是否都排除了无权查看的私有记录？'],
  ['AUTH-005','backend','跨租户修改','修改前是否核实记录所属租户和仓库，并确保拒绝后没有数据变更？'],
  ['AUTH-006','pc pda backend','匿名访问','未登录或会话失效后，是否停止返回、显示和缓存受保护的数据？'],

  ['PC-001','pc','页面内容与 XSS','用户输入和富文本渲染前是否按使用场景转义或清洗？'],
  ['PC-002','pc','浏览器会话','登录、切换账号和退出后，Cookie、缓存和页面可见数据是否与当前身份一致？'],
  ['PC-003','pc','页面权限与导出','切换角色后，路由、操作按钮及导出字段是否随权限更新？最终授权需由服务端确认。'],
  ['CORS-001','pc backend','跨域与跨站请求','携带会话的跨域请求是否仅面向可信来源，敏感写操作是否校验请求来源？'],

  ['PDA-001','pda','本地存储','会话和离线业务数据是否受系统保护，退出时是否清除原账号数据？'],
  ['PDA-002','pda','离线同步','换账号或换仓后，待同步的操作是否仍绑定原身份和仓库？'],
  ['PDA-003','pda','内嵌页与外链','WebView、深度链接和原生桥接是否只开放给允许的来源和功能？'],
  ['PDA-004','pda','更新与签名','安装包和热更新资源是否核对来源、签名与完整性？'],
  ['PDA-005','pda','设备与原生权限','扫码、相机和文件权限是否按需申请，设备解绑后旧会话是否失效？'],

  ['API-001','backend','查询与命令','数据库查询和系统命令是否区分固定结构与外部参数？'],
  ['API-002','backend','文件处理','上传与下载是否限制目录、文件类型、大小和访问权限？'],
  ['API-003','backend','身份与签名','接口是否核对身份、签名和有效期，并在校验失败时停止处理？'],
  ['API-004','backend','数据解析','外部数据是否按约定结构解析，仅允许需要的字段和类型？'],
  ['API-005','backend','资源限制','分页、批量操作、请求频率和超时是否有合理上限？'],
  ['API-006','backend','业务字段校验','金额、数量、角色和状态变更是否由服务端核实，并在失败时回滚？']
];

export function validateProjectType(type){
  if(type!==undefined&&(typeof type!=='string'||!Object.hasOwn(projectTypes,type)))throw Error('PROJECT_TYPE');
}

// Never open a repository to produce a checklist. Ambiguous names get common
// questions only. An explicit type always wins, including an explicit generic.
function inferType(name){
  const tokens=name.toLowerCase().split(/[-_. ]+/);
  const has=(...keys)=>keys.some(k=>tokens.includes(k));
  const mobile=has('mobile','pda','android','ios','rn')||/移动端|手持端/.test(name);
  const pc=has('web','frontend','pc')||/前端/.test(name);
  const backend=has('backend','api','server')||/后端/.test(name);
  if(mobile)return pc||backend?'generic':'pda';
  if((pc&&backend)||has('fullstack'))return 'fullstack';
  return pc?'pc':backend?'backend':'generic';
}

export function projectChecklist({name='',type}){
  validateProjectType(type);
  const selected=type??inferType(name);
  const source=type?'config':selected==='generic'?'fallback':'auto';
  const teams=selected==='fullstack'?['pc','backend']:[selected];
  const owners={pc:'前端',pda:'PDA',backend:'后端',generic:'项目开发'};
  const items=[];
  for(const [id,scope,title,verify] of catalog){
    const roles=teams.filter(team=>scope==='all'||scope.split(' ').includes(team));
    if(!roles.length)continue;
    const owner=roles.map(team=>owners[team]).join('、');
    items.push({id,title,verify,owner,status:'待核实'});
  }
  return {version:1,type:selected,label:projectTypes[selected],source,items};
}

// Re-render only saved IDs and known statuses. Never trust free-form fields in
// imported report JSON, and never silently add today's checks to older reports.
export function safeChecklist(raw){
  if(raw?.version!==1||typeof raw.type!=='string'||!Object.hasOwn(projectTypes,raw.type)||
    !Array.isArray(raw.items)||!['config','auto','fallback'].includes(raw.source))return null;
  const known=projectChecklist({type:raw.type});
  const states=new Map(raw.items.map(item=>[item?.id,item?.status]));
  const items=known.items.filter(row=>states.has(row.id));
  for(const item of items){
    const status=states.get(item.id);
    if(checklistStatuses.includes(status))item.status=status;
  }
  return items.length?{...known,source:raw.source,items}:null;
}
