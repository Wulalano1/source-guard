// Full-chain network intrusion-defense view: dispatch -> frontend -> caddy -> backend.
// Correlates gateway/config findings with dual-engine (Semgrep + Trivy) findings
// to highlight cross-layer bypasses and high-risk intrusion entry points.

const STAGE_DEFS = [
  { id: 'dispatch', label: '① 入口分发层 (dispatch)', desc: 'IP 封禁、限流、登录防护、反代上游分发' },
  { id: 'frontend', label: '② 前端接入层 (frontend)', desc: 'Web / 移动端入口、XSS 边界、前端依赖漏洞' },
  { id: 'caddy', label: '③ 网关与编排层 (caddy / compose)', desc: 'TLS/HTTPS、真实 IP 清洗、安全响应头、端口收敛' },
  { id: 'backend', label: '④ 后端业务与数据层 (backend)', desc: '核心 API、动态执行/反序列化、依赖高危/KEV 漏洞' }
];

export function classifyStage(scope, projectReview) {
  const name = String(scope || '').toLowerCase();
  if (name.includes('dispatch')) return 'dispatch';
  if (name.includes('frontend') || name.includes('mobile') || name.includes('web-ui')) return 'frontend';
  if (
    name.includes('caddy') ||
    name.includes('nginx') ||
    name.includes('compose') ||
    name.includes('gateway') ||
    (projectReview?.policy?.gateways ?? 0) > 0
  ) {
    return 'caddy';
  }
  return 'backend';
}

export function buildChainView({ projects = [], scan = null }) {
  const byStage = new Map(
    STAGE_DEFS.map((def) => [
      def.id,
      {
        ...def,
        projects: [],
        critical: 0,
        high: 0,
        kev: 0,
        sourceError: 0,
        configIssue: 0,
        configManual: 0,
        gatewayFindings: []
      }
    ])
  );

  const stageOfProject = new Map();
  for (const p of projects) {
    const stageId = classifyStage(p.scope, p);
    stageOfProject.set(p.scope, stageId);
    const s = byStage.get(stageId);
    s.projects.push(p.scope);
    if (p.counts) {
      s.configIssue += p.counts.issue || 0;
      s.configManual += p.counts.manual || 0;
    }
    for (const f of p.findings || []) {
      if (/^(?:GW-|WM-|DC-0[1-4])/.test(f.rule) && ['issue', 'manual'].includes(f.state)) {
        s.gatewayFindings.push({ project: p.scope, state: f.state, rule: f.rule, location: f.location, reason: f.reason });
      }
    }
  }

  for (const r of scan?.rows || []) {
    const stageId = stageOfProject.get(r.project) || classifyStage(r.project, null);
    const s = byStage.get(stageId);
    if (!s) continue;
    if (r.source === 'Trivy') {
      if (r.rank === 'critical') s.critical++;
      else if (r.rank === 'high') s.high++;
      if (r.kev === true) s.kev++;
    } else if (r.rank === 'error') {
      s.sourceError++;
    }
  }

  const allFindings = projects.flatMap((p) => (p.findings || []).map((f) => ({ ...f, project: p.scope })));
  const links = [];

  const gw01 = allFindings.filter((f) => f.rule === 'GW-01' && f.state === 'issue');
  if (gw01.length) {
    links.push({
      id: 'CHAIN-01',
      severity: 'issue',
      path: 'caddy → dispatch',
      title: '客户端 IP 头伪造可绕过 Dispatch IP 封禁与限流',
      detail: `发现 ${gw01.length} 处网关透传未校验的 X-Real-IP / X-Forwarded-For（如 ${gw01[0].project}/${gw01[0].location}），攻击者可每次请求随机伪造请求头绕过 IpBan / LeakyBucket / Throttle。`,
      fix: '在 Caddyfile 中统一改用经 trusted_proxies 校验后的 {client_ip}（header_up X-Real-IP {client_ip}），严禁透传原始 {http.request.header.X-Real-IP}。'
    });
  }

  const gw05Issue = allFindings.filter((f) => f.rule === 'GW-05' && f.state === 'issue');
  const gw05Manual = allFindings.filter((f) => f.rule === 'GW-05' && f.state === 'manual');
  if (gw05Issue.length || gw05Manual.length) {
    links.push({
      id: 'CHAIN-02',
      severity: gw05Issue.length ? 'issue' : 'manual',
      path: 'caddy / compose → frontend / backend',
      title: gw05Issue.length ? '数据库/内部端口向 0.0.0.0 暴露，存在绕过网关直连风险' : '存在非 80/443 端口向 0.0.0.0 暴露，可能绕过 Caddy/Dispatch 直连',
      detail: `检测到 ${gw05Issue.length} 处高危内部端口暴露、${gw05Manual.length} 处应用端口（如 8888 / 3000）绑定 0.0.0.0。Docker 端口映射默认绕过 UFW，若云安全组未收紧，攻击者可跳过 Dispatch 直连前端或后端 PHP-FPM。`,
      fix: '非对外端口统一绑定 127.0.0.1 或内网私网 IP，或移除宿主机 ports 映射，仅通过 Docker 内网由 Caddy / Dispatch 转发。'
    });
  }

  const gw02 = allFindings.filter((f) => f.rule === 'GW-02');
  const gw03 = allFindings.filter((f) => f.rule === 'GW-03');
  const gw04 = allFindings.filter((f) => f.rule === 'GW-04');
  if (gw02.length || gw03.length || gw04.length) {
    links.push({
      id: 'CHAIN-03',
      severity: gw03.some((f) => f.state === 'issue') ? 'issue' : 'manual',
      path: 'caddy 边界加固',
      title: '网关存在明文 HTTP、静态隐藏文件或安全响应头缺口',
      detail: `明文/裸端口入口 ${gw02.length} 处、静态文件防护提示 ${gw03.length} 处、安全响应头缺失 ${gw04.length} 处。`,
      fix: '生产站点收敛明文 http:// 入口，在公共配置统一添加 Strict-Transport-Security、X-Content-Type-Options: nosniff、X-Frame-Options: SAMEORIGIN 及 /.env、/.git 拒绝规则。'
    });
  }

  const execRows = (scan?.rows || []).filter((r) => r.source !== 'Trivy' && /exec-use|dangerous-model|insecure-innerhtml|insecure-document/i.test(r.rule || ''));
  const critTrivy = (scan?.rows || []).filter((r) => r.source === 'Trivy' && (r.rank === 'critical' || r.kev === true));
  if (execRows.length || critTrivy.length) {
    links.push({
      id: 'CHAIN-04',
      severity: 'issue',
      path: 'dispatch / frontend / backend 代码与依赖入侵面',
      title: `存在 ${critTrivy.length} 项危急/KEV 依赖漏洞与 ${execRows.length} 处高危代码执行/反序列化/XSS 风险点`,
      detail: '上述风险位于请求处理链路上，若被外部流量触发可能导致远程代码执行（RCE）、敏感数据泄露或账号劫持。',
      fix: '优先在 review.html 中点击“危急和高危”逐项升级依赖并复核动态命令执行、反序列化及前端渲染边界。'
    });
  }

  return {
    stages: [...byStage.values()],
    links
  };
}
