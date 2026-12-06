const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

test('node enrollment wizard aligns script action copy, upload/run example, and glossary', () => {
  const source = read('src/components/node-enrollment.tsx');

  // 按钮、步骤、撤销提示与「下载接入脚本」实际动作一致
  assert.equal(source.includes('生成接入脚本'), true);
  assert.equal(source.includes('重新获取接入脚本'), true);
  assert.equal(source.includes('下载接入脚本'), true);
  assert.equal(source.includes('下载并运行脚本'), true);
  assert.equal(source.includes('撤销后，这份接入脚本将无法使用。'), true);
  assert.equal(source.includes('生成接入命令'), false);
  assert.equal(source.includes('这份接入命令'), false);

  // 提供清晰的上传与运行示例
  assert.equal(source.includes('scp switchyard-join.sh root@'), true);
  assert.equal(source.includes('sh /tmp/switchyard-join.sh'), true);

  // 路由器统一称「节点」，不混用「设备」
  assert.equal(source.includes('节点核对'), true);
  assert.equal(source.includes('等待节点连接'), true);
  assert.equal(source.includes('节点已连接，正在读取接口'), true);
  assert.equal(source.includes('节点证书已过期'), true);
  assert.equal(source.includes('设备核对'), false);
  assert.equal(source.includes('等待设备连接'), false);
  assert.equal(source.includes('设备已连接'), false);
  assert.equal(source.includes('设备证书已过期'), false);
});

test('node enrollment completion and interface confirmation link to egress creation with nodeId context', () => {
  const enrollment = read('src/components/node-enrollment.tsx');
  assert.equal(enrollment.includes('设为稳定出口'), true);
  assert.match(enrollment, /\/egresses\?\$\{new URLSearchParams\(\{\s*tenantId,\s*nodeId:\s*record\.nodeId!?,\s*create:\s*'1'\s*\}\)\}/);

  const inventory = read('src/pages/inventory.tsx');
  assert.equal(inventory.includes('已保存接口确认'), true);
  assert.equal(inventory.includes('setConfirmedNodeId(original.request.nodeId)'), true);
  assert.equal(inventory.includes('设为稳定出口'), true);
  assert.match(inventory, /\/egresses\?\$\{new URLSearchParams\(\{\s*tenantId:\s*directory\.tenantId,\s*nodeId:\s*confirmedNodeId,\s*create:\s*'1'\s*\}\)\}/);
  assert.match(inventory, /\/egresses\?\$\{new URLSearchParams\(\{\s*tenantId:\s*directory\.tenantId,\s*nodeId:\s*selected\.observation\.nodeId,\s*create:\s*'1'\s*\}\)\}/);

  // 保留浏览器自动化关键选择器
  assert.equal(inventory.includes("<h1>{roles ? '接入角色' : '节点与接口'}</h1>"), true);
  assert.equal(inventory.includes('>查看角色</a>'), true);
  assert.equal(inventory.includes('title="确认接口对应关系"'), true);

  // /egresses 解析 URL 节点参数并透传 initialNodeId 到 EgressRegistrationDrawer
  const egresses = read('src/pages/egresses.tsx');
  assert.equal(egresses.includes("params.get('nodeId')"), true);
  assert.equal(egresses.includes("params.get('create') === '1'"), true);
  assert.equal(egresses.includes('initialNodeId={creating ? prefillNodeId : undefined}'), true);

  const registration = read('src/components/egress-registration.tsx');
  assert.equal(registration.includes('initialNodeId?: string'), true);
  assert.match(registration, /initialNodeId\s*&&\s*nodes\.some\(resource => resource\.resourceId === initialNodeId\)\s*\?\s*initialNodeId\s*:\s*nodes\[0\]\?\.resourceId/);
});

test('interface confirmation modal explains business purpose and guarantees no router config change', () => {
  const inventory = read('src/pages/inventory.tsx');
  assert.equal(inventory.includes('允许将其登记为稳定出口或用于设备策略绑定'), true);
  assert.equal(inventory.includes('不会修改路由器配置'), true);
  assert.equal(inventory.includes('修改设备配置'), false);
});

test('egress availability hints distinguish first-time node check and cross-site paths with actionable links', () => {
  const registration = read('src/components/egress-registration.tsx');

  // 清除旧的死胡同提示
  assert.equal(registration.includes('该节点暂无可用的安装路径'), false);

  // 区分首次配置核对与跨站路径，并提供对应处理入口
  assert.equal(registration.includes('首次配置核对'), true);
  assert.equal(registration.includes('前往设备策略核对'), true);
  assert.match(registration, /href=\{'\/subjects\?' \+ new URLSearchParams\(\{\s*tenantId,/);

  assert.equal(registration.includes('跨站路径核对'), true);
  assert.match(registration, /href=\{'\/nodes\?' \+ new URLSearchParams\(\{\s*tenantId,\s*view:\s*'links',.*#device-exit-path'/);

  // 新建/更换来源时未确认出口接口的明确指引与入口
  assert.equal(registration.includes('该节点的出口接口尚未确认，确认后才可登记为稳定出口。'), true);
  assert.equal(registration.includes('该节点暂未采集到可用出口接口，请先检查节点采集状态并确认接口。'), true);
  assert.equal(registration.includes('查看并确认接口'), true);
});
