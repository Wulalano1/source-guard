import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

// Only metadata is pinned. The two official asset links are in the checklist.
// ASVS 5.0.0 .flat.json (SHA-256 8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311)
// Projected as requirements.map(r => [r.req_id, r.L]) in upstream order.
// MASVS 2.1.0 YAML (SHA-256 1175fe92ddb846c327b48f8efbd3fcb0148397cfb1ae0bb5a06f8c169e5e34a8)
// Projected as groups.flatMap(g => g.controls.map(c => c.id)) in upstream order.
const expected = {
  asvs: '38164273c719048ac2fe0a27b608b077d16962b2ea1e5ffbf7e2a13090f1786d',
  masvs: '80372d34e4beff937bedda3b00a8575ad1d0d0dc01fceea83ba1f170b5b79cc8',
};
const digest = rows => createHash('sha256').update(JSON.stringify(rows)).digest('hex');
const doc = readFileSync(new URL('./OWASP-核对清单.md', import.meta.url), 'utf8');
assert.match(doc, /^## ASVS 5\.0\.0 /m);
assert.match(doc, /^## MASVS 2\.1\.0 /m);
const asvs = [], masvs = [];
let chapter = '', section = '', group = '';
let chapters = 0, sections = 0, groups = 0;
for (const line of doc.split(/\r?\n/)) {
  if (line.startsWith('### V')) {
    chapter = line.split(' ')[1];
    section = '';
    chapters++;
  } else if (line.startsWith('#### V')) {
    section = line.split(' ')[1];
    assert.equal(section.split('.')[0], chapter, 'ASVS 章节归属错误');
    sections++;
  } else if (line.startsWith('### MASVS-')) {
    group = line.split(' ')[1];
    groups++;
  } else if (/^\|\s*(?:V\d|MASVS-)/.test(line)) {
    const cells = line.split('|').slice(1, -1).map(s => s.trim());
    assert.equal(cells.length, 4, '核对项应含四个栏位');
    const [id, value, status] = cells;
    assert.ok(value && status, '核对项缺少最低级别、提示或状态');
    if (id.startsWith('V')) {
      assert.equal(id.slice(0, id.lastIndexOf('.')), section, 'ASVS 条款归属错误');
      assert.match(value, /^L[123]$/);
      asvs.push([id, value.slice(1)]);
    } else {
      assert.equal(id.slice(0, id.lastIndexOf('-')), group, 'MASVS 控制组归属错误');
      masvs.push(id);
    }
  }
}
assert.deepEqual([chapters, sections, asvs.length, groups, masvs.length], [17, 80, 345, 8, 24]);
assert.equal(digest(asvs), expected.asvs, 'ASVS 编号、顺序或最低级别与固定版本不符');
assert.equal(digest(masvs), expected.masvs, 'MASVS 编号或顺序与固定版本不符');
console.log('人工核对清单校验通过。ASVS 5.0.0 共 345 条，MASVS 2.1.0 共 24 项。');
