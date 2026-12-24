import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectDefense } from '../src/defense.mjs';
import { buildChainView } from '../src/defense-chain.mjs';
import { activePage } from '../src/defense-report.mjs';

const file = (path, content) => ({ path, read: () => Buffer.from(content, 'utf8') });

test('gatewayPolicy detects IP spoofing (GW-01), plaintext HTTP (GW-02), browse/dotfiles (GW-03), missing headers (GW-04), and large body (GW-06)', async () => {
  const caddy = `
(bad_headers) {
  header_up X-Real-IP {http.request.header.X-Real-IP}
}
http://demo.example.com {
  request_body {
    max_size 100MB
  }
  file_server browse
  reverse_proxy dispatch:8787 {
    import bad_headers
  }
}
`;
  const { review } = await inspectDefense({
    scope: 'docker-compose',
    active: true,
    files: [file('production/caddy/Caddyfile', caddy)]
  });
  const rules = new Set(review.findings.map((f) => f.rule));
  assert.ok(rules.has('GW-01'));
  assert.ok(rules.has('GW-02'));
  assert.ok(rules.has('GW-03'));
  assert.ok(rules.has('GW-04'));
  assert.ok(rules.has('GW-06'));
  assert.equal(review.policy.gateways, 1);
  assert.doesNotMatch(JSON.stringify(review.findings),/Dispatch|PHP-FPM|CHAIN-/);
});

test('composePolicy detects public 0.0.0.0 port exposure (GW-05) while allowing private IP binds and 80/443', async () => {
  const compose = `
services:
  caddy:
    image: caddy:2.11.2
    ports:
      - "80:80"
      - "443:443"
  frontend:
    image: app/frontend:1.0.0
    ports:
      - "3000:3000"
  db:
    image: postgres:15.4
    ports:
      - "5432:5432"
  safe_db:
    image: postgres:15.4
    ports:
      - "127.0.0.1:5433:5432"
`;
  const { review } = await inspectDefense({
    scope: 'docker-compose',
    active: true,
    files: [file('docker-compose.yml', compose)]
  });
  const gw05 = review.findings.filter((f) => f.rule === 'GW-05');
  assert.equal(gw05.filter((f) => f.state === 'issue').length, 1);
  assert.equal(gw05.filter((f) => f.state === 'manual').length, 1);
});

test('buildChainView maps dispatch -> frontend -> caddy -> backend and flags cross-layer bypass links', () => {
  const baseProj = (scope, counts, findings = []) => ({
    scope, complete: true, checked: 1, configs: [], inventory: {}, counts, findings
  });
  const projects = [
    baseProj('dispatch-on-webman', { issue: 0, manual: 1, gap: 0 }),
    baseProj('frontend-app', { issue: 0, manual: 0, gap: 0 }),
    baseProj('docker-compose', { issue: 1, manual: 1, gap: 0 }, [
      { state: 'issue', rule: 'GW-01', location: 'production/caddy/Caddyfile L55', reason: 'IP spoof', verify: 'fix' },
      { state: 'manual', rule: 'GW-05', location: 'production/zipto/docker-compose.yml L4', reason: 'port 3000', verify: 'fix' }
    ]),
    baseProj('backend-app', { issue: 0, manual: 0, gap: 0 })
  ];
  const scan = {
    complete: true,
    projects: projects.map((p) => ({ name: p.scope, complete: true, issues: [], checked: 1, files: 1 })),
    rows: [
      { project: 'backend-app', source: 'Trivy', rank: 'critical', kev: true, rule: 'CVE-2026-1', label: '危急', kind: '依赖漏洞', title: 'pkg', location: 'composer.lock', fix: 'upgrade', verify: 'retest' },
      { project: 'dispatch-on-webman', source: '源码规则', rank: 'error', rule: 'php.lang.security.exec-use.exec-use', label: '错误', kind: '解释器调用', title: 'exec', location: 'a.php:1', fix: 'fix', verify: 'test' }
    ]
  };
  const chain = buildChainView({ projects, scan });
  assert.deepEqual(chain.stages.map((s) => s.id), ['dispatch', 'frontend', 'caddy', 'backend']);
  assert.equal(chain.stages[0].sourceError, 1);
  assert.equal(chain.stages[3].critical, 1);
  assert.equal(chain.stages[3].kev, 1);
  const linkIds = new Set(chain.links.map((l) => l.id));
  assert.ok(linkIds.has('CHAIN-01'));
  assert.ok(linkIds.has('CHAIN-02'));
  assert.ok(linkIds.has('CHAIN-04'));

  const html = activePage({ date: '2026-12-20', projects, complete: true, scan, chain });
  assert.match(html, /全链路防入侵视图/);
  assert.match(html, /CHAIN-01/);
  assert.doesNotMatch(html, /<script/i);
});
