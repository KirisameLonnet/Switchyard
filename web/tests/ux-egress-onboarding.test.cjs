const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

function load(relative, dependencies = {}) {
  const source = read(relative);
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const mod = new Module(relative);
  mod.require = name => {
    if (name in dependencies) return dependencies[name];
    throw new Error(`Unexpected runtime dependency ${name}`);
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

test('parseEgressPageIntent handles create=1, nodeId truncation, and egressId precedence at runtime', () => {
  const {
    MAX_QUERY_PARAM_LENGTH,
    egressCreateURL,
    parseEgressPageIntent,
  } = load('src/api/egress-onboarding.ts');

  // 1. 无参数返回空意图
  assert.deepEqual(parseEgressPageIntent(''), {});
  assert.deepEqual(parseEgressPageIntent('?tenantId=t-1'), {});
  assert.deepEqual(parseEgressPageIntent('?create=0'), {});

  // 2. create=1 无 nodeId 仅打开新建抽屉，不预填 nodeId
  assert.deepEqual(parseEgressPageIntent('?tenantId=t-1&create=1'), { create: {} });
  assert.deepEqual(parseEgressPageIntent('?create=1&nodeId=%20%20'), { create: {} });

  // 3. 仅携带 nodeId 或由 egressCreateURL 生成的链接均触发预填新建
  const url = egressCreateURL('租户/甲', 'node-α');
  assert.equal(url.startsWith('/egresses?'), true);
  assert.deepEqual(parseEgressPageIntent(url.slice('/egresses'.length)), { create: { nodeId: 'node-α' } });
  assert.deepEqual(parseEgressPageIntent('?tenantId=t-1&nodeId=node-2'), { create: { nodeId: 'node-2' } });

  // 4. nodeId 与 egressId 均受 MAX_QUERY_PARAM_LENGTH (1024) 截断
  const oversized = 'n'.repeat(MAX_QUERY_PARAM_LENGTH + 50);
  const truncatedCreate = parseEgressPageIntent(`?create=1&nodeId=${oversized}`);
  assert.equal(truncatedCreate.create.nodeId.length, MAX_QUERY_PARAM_LENGTH);
  assert.equal(truncatedCreate.create.nodeId, 'n'.repeat(MAX_QUERY_PARAM_LENGTH));

  const oversizedEgress = 'e'.repeat(MAX_QUERY_PARAM_LENGTH + 20);
  const truncatedEgress = parseEgressPageIntent(`?egressId=${oversizedEgress}`);
  assert.equal(truncatedEgress.egressId.length, MAX_QUERY_PARAM_LENGTH);

  // 5. egressId 与 create=1 / nodeId 共存时，egressId 优先且不触发 create
  assert.deepEqual(
    parseEgressPageIntent('?tenantId=t-1&egressId=exit-1&nodeId=node-2&create=1'),
    { egressId: 'exit-1' },
  );
  assert.deepEqual(
    parseEgressPageIntent('?egressId=%20&nodeId=node-2'),
    { create: { nodeId: 'node-2' } },
  );
});

test('resolveInitialEgressNodeId selects matching preferred node and falls back safely', () => {
  const { resolveInitialEgressNodeId } = load('src/api/egress-onboarding.ts');
  const nodes = [{ resourceId: 'node-a' }, { resourceId: 'node-b' }];

  assert.equal(resolveInitialEgressNodeId(nodes, 'node-b'), 'node-b');
  assert.equal(resolveInitialEgressNodeId(nodes, '  node-b  '), 'node-b');
  assert.equal(resolveInitialEgressNodeId(nodes, 'node-missing'), 'node-a');
  assert.equal(resolveInitialEgressNodeId(nodes, ''), 'node-a');
  assert.equal(resolveInitialEgressNodeId(nodes, undefined), 'node-a');
  assert.equal(resolveInitialEgressNodeId([], 'node-b'), '');
});

test('egressUnavailableTargets builds distinct node-check and cross-site path URLs', () => {
  const { egressUnavailableTargets } = load('src/api/egress-onboarding.ts');

  const withContext = egressUnavailableTargets('tenant-1', 'node-1', 'egress-1');
  assert.equal(withContext.nodeCheckURL, '/subjects?tenantId=tenant-1&nodeId=node-1');
  assert.equal(withContext.crossSiteURL, '/nodes?tenantId=tenant-1&view=links&egressId=egress-1#device-exit-path');

  const minimal = egressUnavailableTargets('tenant-1');
  assert.equal(minimal.nodeCheckURL, '/subjects?tenantId=tenant-1');
  assert.equal(minimal.crossSiteURL, '/nodes?tenantId=tenant-1&view=links#device-exit-path');
});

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

test('node enrollment completion and interface confirmation wire shared egress onboarding helpers', () => {
  const enrollment = read('src/components/node-enrollment.tsx');
  assert.equal(enrollment.includes('设为稳定出口'), true);
  assert.equal(enrollment.includes('egressCreateURL(tenantId, record.nodeId'), true);

  const inventory = read('src/pages/inventory.tsx');
  assert.equal(inventory.includes('已保存接口确认'), true);
  assert.equal(inventory.includes('setConfirmedNodeId(original.request.nodeId)'), true);
  assert.equal(inventory.includes('设为稳定出口'), true);
  assert.equal(inventory.includes('egressCreateURL(directory.tenantId, confirmedNodeId)'), true);
  assert.equal(inventory.includes('egressCreateURL(directory.tenantId, selected.observation.nodeId)'), true);

  // 保留浏览器自动化关键选择器
  assert.equal(inventory.includes("<h1>{roles ? '接入角色' : '节点与接口'}</h1>"), true);
  assert.equal(inventory.includes('>查看角色</a>'), true);
  assert.equal(inventory.includes('title="确认接口对应关系"'), true);

  // /egresses 与 EgressRegistrationDrawer 使用共享纯函数
  const egresses = read('src/pages/egresses.tsx');
  assert.equal(egresses.includes('parseEgressPageIntent(location.search)'), true);
  assert.equal(egresses.includes('initialNodeId={creating ? prefillNodeId : undefined}'), true);

  const registration = read('src/components/egress-registration.tsx');
  assert.equal(registration.includes('initialNodeId?: string'), true);
  assert.equal(registration.includes('resolveInitialEgressNodeId(nodes, initialNodeId)'), true);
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
  assert.equal(registration.includes('egressUnavailableTargets(tenantId, existing?.selection?.interface?.nodeId, existing?.egressId)'), true);
  assert.equal(registration.includes('首次配置核对'), true);
  assert.equal(registration.includes('前往设备策略核对'), true);
  assert.equal(registration.includes('href={unavailableTargets.nodeCheckURL}'), true);
  assert.equal(registration.includes('跨站路径核对'), true);
  assert.equal(registration.includes('href={unavailableTargets.crossSiteURL}'), true);

  // 新建/更换来源时未确认出口接口的明确指引与入口
  assert.equal(registration.includes('该节点的出口接口尚未确认，确认后才可登记为稳定出口。'), true);
  assert.equal(registration.includes('该节点暂未采集到可用出口接口，请先检查节点采集状态并确认接口。'), true);
  assert.equal(registration.includes('查看并确认接口'), true);
});
