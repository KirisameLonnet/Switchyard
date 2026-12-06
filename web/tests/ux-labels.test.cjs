const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

function load(relative, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const mod = new Module(relative);
  mod.require = name => {
    if (name in dependencies) return dependencies[name];
    throw new Error(`Unexpected runtime dependency ${name}`);
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

test('node and resource labels prefer aliases and abbreviate raw identifiers', () => {
  const { nodeLabel, resourceLabel } = load('src/api/resource-label.ts');
  const resources = [{ resourceId: 'node-abc', alias: '公司路由器', kind: 'node', operations: [] }];
  assert.equal(nodeLabel(resources, 'node-abc'), '公司路由器');
  assert.equal(nodeLabel(resources, `node-${'d'.repeat(64)}`), `节点 · …${'d'.repeat(8)}`);
  assert.equal(nodeLabel(resources, ''), '');
  const binding = {
    kind: 'role-binding', resourceId: `role-binding-${'c'.repeat(64)}`,
    roleSubject: { subjectId: 'subj-1', nodeId: 'node-abc', ingressPointId: 'ing-1' },
  };
  assert.equal(resourceLabel(binding, resources), 'subj-1 · 公司路由器 / ing-1');
  assert.equal(resourceLabel({ kind: 'egress-target', resourceId: `egress-target-${'e'.repeat(64)}` }, resources), `稳定出口 · …${'e'.repeat(6)}`);
});

test('inventory messages avoid 清单, 观察 and 修订 wording', () => {
  class ControlError extends Error {
    constructor(status) { super(String(status)); this.status = status; }
  }
  const { inventoryMessage } = load('src/api/inventory.ts', {
    'openapi-fetch': { default: () => ({}) },
    './control': { ControlError },
  });
  assert.equal(inventoryMessage(new ControlError(409)), '列表数据已更新，请返回第一页重新查看后再操作。');
  assert.equal(inventoryMessage(new ControlError(412)), '接口采集已过期或当前节点暂不支持此操作，请刷新后重试。');
  assert.equal(inventoryMessage(new ControlError(418)), '列表或操作结果暂时无法确认，请稍后重试。');
});

test('console glossary unifies core concepts, actions, status and removes English leftovers', () => {
  const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

  // 1. 恢复直连（解绑/撤下策略）与确认按钮
  const devicePolicy = read('src/components/device-policy-workbench.tsx');
  assert.equal(devicePolicy.includes('恢复直连（解绑策略）'), true);
  assert.equal(devicePolicy.includes('恢复直连（撤下策略）'), true);
  assert.equal(devicePolicy.includes('确认恢复直连'), true);
  assert.equal(devicePolicy.includes('撤下此设备策略'), false);
  assert.equal(devicePolicy.includes('Rule ID'), false);
  assert.equal(devicePolicy.includes('规则 ID'), true);

  const deviceBatch = read('src/components/device-policy-batch.tsx');
  assert.equal(deviceBatch.includes('恢复直连（解绑策略）'), true);
  assert.equal(deviceBatch.includes('确认恢复直连'), true);
  assert.equal(deviceBatch.includes('网络范围'), false);
  assert.equal(deviceBatch.includes('命名空间'), true);

  // 2. BindingWorkbench：恢复直连（解绑策略）、提交编号、去除 CIDR 与 Work ID
  const binding = read('src/components/binding-workbench.tsx');
  assert.equal(binding.includes('恢复直连（解绑策略）'), true);
  assert.equal(binding.includes('提交编号'), true);
  assert.equal(binding.includes('Work ID'), false);
  assert.equal(binding.includes('CIDR'), false);

  // 3. 提交编号全站统一
  for (const file of ['src/components/console-layout.tsx', 'src/components/work-record.tsx', 'src/components/object-workbench.tsx']) {
    const content = read(file);
    assert.equal(content.includes('提交编号'), true, file);
    assert.equal(content.includes('Work ID'), false, file);
  }

  // 4. 节点 vs 设备区分
  assert.equal(read('src/components/work-record.tsx').includes('节点当前'), true);
  assert.equal(read('src/components/work-record.tsx').includes('设备当前'), false);
  assert.equal(read('src/components/node-retirement.tsx').includes('收回节点规则'), true);
  assert.equal(read('src/components/node-retirement.tsx').includes('收回设备规则'), false);
  assert.equal(read('src/components/topology-path-check.tsx').includes('正在向节点核对路由配置'), true);
  assert.equal(read('src/components/topology-path-check.tsx').includes('回报'), false);
  assert.equal(read('src/components/tenant-members.tsx').includes('查看节点采集结果'), true);

  // 5. 终端设备口径统一（保留接入角色导航/标题以兼容浏览器驱动）
  const inventory = read('src/pages/inventory.tsx');
  assert.equal(inventory.includes('已登记设备'), true);
  assert.equal(inventory.includes('已登记角色'), false);
  assert.equal(inventory.includes('搜索设备名称或 IP'), true);

  const discovered = read('src/components/discovered-clients.tsx');
  assert.equal(discovered.includes('未命名设备'), true);
  assert.equal(discovered.includes('未命名终端'), false);
  assert.equal(discovered.includes('登记设备'), true);
  assert.equal(discovered.includes('登记为角色'), false);

  const registration = read('src/components/client-registration.tsx');
  assert.equal(registration.includes('title="登记设备"'), true);
  assert.equal(registration.includes('设备名称'), true);
  assert.equal(registration.includes('角色名称'), false);

  const aliasEditor = read('src/components/role-alias-editor.tsx');
  assert.equal(aliasEditor.includes('title="修改设备名称"'), true);
  assert.equal(aliasEditor.includes('label="设备名称"'), true);
  assert.equal(aliasEditor.includes('角色名称'), false);

  const applyDevice = read('src/components/policy-apply-device.tsx');
  assert.equal(applyDevice.includes('按设备分组'), true);
  assert.equal(applyDevice.includes('角色分组'), false);
  assert.equal(applyDevice.includes('命名空间'), true);
  assert.equal(applyDevice.includes('网络范围'), false);

  const selectionGroups = read('src/components/object-selection-groups.tsx');
  assert.equal(selectionGroups.includes("'设备分组'"), true);
  assert.equal(selectionGroups.includes('角色分组'), false);

  // 6. 稳定出口 & 规则 ID
  assert.equal(read('src/pages/egresses.tsx').includes('新建稳定出口'), true);
  assert.equal(read('src/components/egress-registration.tsx').includes('新建稳定出口'), true);
  assert.equal(read('src/components/egress-workbench.tsx').includes('可选出口接口'), true);
  assert.equal(read('src/components/egress-workbench.tsx').includes('出口候选'), false);

  const ruleEditor = read('src/components/policy-rule-editor.tsx');
  assert.equal(ruleEditor.includes('label="稳定出口"'), true);
  assert.equal(ruleEditor.includes('label="规则 ID"'), true);
  assert.equal(ruleEditor.includes('Rule ID'), false);

  // 7. 采集 / 核对口径统一
  const dns = read('src/components/dns-diagnostic.tsx');
  assert.equal(dns.includes('采集时间'), true);
  assert.equal(dns.includes('回报'), false);

  const traffic = read('src/components/traffic-diagnostic.tsx');
  assert.equal(traffic.includes('节点核对已过期'), true);
  assert.equal(traffic.includes('节点尚未核对确认此版本'), true);
  assert.equal(traffic.includes('回读'), false);
  assert.equal(traffic.includes('规则 ID'), true);
});