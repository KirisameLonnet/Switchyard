const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

function loadTsxModule(relative) {
  const source = read(relative);
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
    },
  }).outputText;
  const mod = new Module(relative);
  const stub = new Proxy(function () { return null; }, {
    get: (_target, prop) => {
      if (prop === '__esModule') return true;
      if (prop === 'default') return stub;
      return stub;
    },
  });
  mod.require = name => {
    if (name === 'react/jsx-runtime') {
      return { jsx: () => null, jsxs: () => null, Fragment: Symbol.for('react.fragment') };
    }
    if (name === '../components/object-workbench') {
      return loadTsxModule('src/components/object-workbench.tsx');
    }
    return stub;
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

test('inventory pure helpers cover first-use detection, namespace visibility, batch mutex, and empty states', () => {
  const {
    FIRST_USE_ONBOARDING_STEPS,
    hasTenantNodes,
    collectInterfaceNamespaces,
    shouldShowNamespaceFilter,
    describeBatchSelectionConstraint,
    describeInventoryEmptyState,
  } = loadTsxModule('src/pages/inventory.tsx');

  // 1. 无节点租户判定与三步轻引导
  assert.equal(hasTenantNodes([]), false);
  assert.equal(hasTenantNodes([{ kind: 'tenant', operations: ['manage-tenant'] }]), false);
  assert.equal(hasTenantNodes([{ kind: 'node', operations: [] }]), true);
  assert.equal(hasTenantNodes([{ kind: 'other', operations: ['inventory.list-subjects'] }]), true);
  assert.equal(hasTenantNodes([{ kind: 'other', operations: ['inventory.list-interfaces'] }]), true);
  assert.equal(FIRST_USE_ONBOARDING_STEPS.length, 3);
  assert.match(FIRST_USE_ONBOARDING_STEPS[0], /接入节点/);
  assert.match(FIRST_USE_ONBOARDING_STEPS[1], /确认接口并登记稳定出口/);
  assert.match(FIRST_USE_ONBOARDING_STEPS[2], /登记设备并设置策略/);

  // 2. 单命名空间隐藏主筛选，多命名空间显示筛选控件
  const singleNs = collectInterfaceNamespaces([
    { observedInterface: { observation: { namespaceId: 'root' } } },
    { observedInterface: { observation: { namespaceId: 'root' } } },
  ]);
  assert.deepEqual(singleNs, ['root']);
  assert.equal(shouldShowNamespaceFilter(singleNs, ''), false);
  assert.equal(shouldShowNamespaceFilter([], ''), false);

  const multiNs = collectInterfaceNamespaces(
    [{ observedInterface: { observation: { namespaceId: 'guest' } } }],
    singleNs,
  );
  assert.deepEqual(multiNs, ['guest', 'root']);
  assert.equal(shouldShowNamespaceFilter(multiNs, ''), true);
  assert.equal(shouldShowNamespaceFilter(singleNs, 'root'), true);

  // 3. 普通终端与聚合设备（整接口）批量互斥说明
  const deviceRow = { id: 'r1', subject: { registeredClient: true } };
  const aggregateRow = { id: 'r2', subject: { registeredClient: false } };

  const onlyDevices = describeBatchSelectionConstraint([deviceRow], [deviceRow]);
  assert.equal(onlyDevices.hasMixedTypes, false);
  assert.equal(onlyDevices.banner, undefined);

  const mixedUnselected = describeBatchSelectionConstraint([deviceRow, aggregateRow], []);
  assert.equal(mixedUnselected.hasMixedTypes, true);
  assert.equal(mixedUnselected.banner, undefined);
  assert.match(mixedUnselected.tooltip, /普通终端设备与聚合设备（整接口）需分别批量配置/);

  const mixedDeviceSelected = describeBatchSelectionConstraint([deviceRow, aggregateRow], [deviceRow]);
  assert.equal(mixedDeviceSelected.hasMixedTypes, true);
  assert.equal(mixedDeviceSelected.selectedKind, 'device');
  assert.match(mixedDeviceSelected.banner, /聚合设备（整接口）/);
  assert.match(mixedDeviceSelected.banner, /不可混选/);

  const mixedAggregateSelected = describeBatchSelectionConstraint([deviceRow, aggregateRow], [aggregateRow]);
  assert.equal(mixedAggregateSelected.selectedKind, 'aggregate');
  assert.match(mixedAggregateSelected.banner, /普通终端设备/);
  assert.match(mixedAggregateSelected.banner, /不可混选/);

  // 4. 列表空态前置条件与下一步
  const nodesEmptyEnrollable = describeInventoryEmptyState({ kind: 'nodes', complete: true, canEnroll: true });
  assert.equal(nodesEmptyEnrollable.action?.kind, 'enroll');
  assert.equal(nodesEmptyEnrollable.action?.label, '接入节点');

  const nodesEmptyReadonly = describeInventoryEmptyState({ kind: 'nodes', complete: true, canEnroll: false });
  assert.equal(nodesEmptyReadonly.action, undefined);
  assert.match(nodesEmptyReadonly.description, /请联系管理员/);

  const subjectsEmpty = describeInventoryEmptyState({ kind: 'subjects', complete: true });
  assert.equal(subjectsEmpty.action?.kind, 'discovered');
  assert.match(subjectsEmpty.description, /发现的设备/);

  const interfacesNoNode = describeInventoryEmptyState({ kind: 'interfaces', complete: true, hasNode: false });
  assert.equal(interfacesNoNode.action?.kind, 'nodes');

  const interfacesNsFiltered = describeInventoryEmptyState({ kind: 'interfaces', complete: true, hasNode: true, namespaceFilter: 'guest' });
  assert.equal(interfacesNsFiltered.action?.kind, 'clear-namespace');
  assert.match(interfacesNsFiltered.description, /guest/);
});

test('objects & object-workbench helpers cover empty states and section discoverability', () => {
  const {
    OBJECT_LIBRARY_SECTIONS,
    normalizeObjectWorkbenchFocus,
  } = loadTsxModule('src/components/object-workbench.tsx');
  const { describeObjectsEmptyState } = loadTsxModule('src/pages/objects.tsx');

  // 1. 四个对象分类完整暴露
  assert.deepEqual(
    OBJECT_LIBRARY_SECTIONS.map(item => item.key),
    ['address', 'sources', 'roleGroups', 'egressGroups'],
  );
  assert.deepEqual(
    OBJECT_LIBRARY_SECTIONS.map(item => item.label),
    ['地址组', '外部地址源', '设备分组', '出口分组'],
  );

  // 2. 分区聚焦规范化
  assert.equal(normalizeObjectWorkbenchFocus('address', 'roleGroups'), 'roleGroups');
  assert.equal(normalizeObjectWorkbenchFocus('address', 'egressGroups'), 'egressGroups');
  assert.equal(normalizeObjectWorkbenchFocus('address', 'sources'), 'sources');
  assert.equal(normalizeObjectWorkbenchFocus('address', 'unknown'), 'address');
  assert.equal(normalizeObjectWorkbenchFocus('service', 'roleGroups'), 'address');

  // 3. 空态区分搜索、可创建、无权限
  const searchEmpty = describeObjectsEmptyState({ search: 'office', canCreate: true });
  assert.equal(searchEmpty.action?.kind, 'clear-search');
  assert.match(searchEmpty.description, /office/);

  const creatableEmpty = describeObjectsEmptyState({ search: '', canCreate: true });
  assert.equal(creatableEmpty.action?.kind, 'create');
  assert.equal(creatableEmpty.action?.label, '新建对象库');
  assert.match(creatableEmpty.description, /设备分组/);
  assert.match(creatableEmpty.description, /出口分组/);
  assert.match(creatableEmpty.description, /外部地址源/);

  const readonlyEmpty = describeObjectsEmptyState({ search: '', canCreate: false });
  assert.equal(readonlyEmpty.action, undefined);
  assert.match(readonlyEmpty.description, /无创建对象库权限/);
});

test('egresses, installations, and node-topology empty-state helpers explain prerequisites and next steps', () => {
  const { describeEgressEmptyState } = loadTsxModule('src/pages/egresses.tsx');
  const { describeInstallationEmptyState } = loadTsxModule('src/pages/installations.tsx');
  const { describeTopologyEmptyState } = loadTsxModule('src/components/node-topology.tsx');

  // 1. 稳定出口空态
  const egressReady = describeEgressEmptyState({ search: '', tenantId: 't-1', canManageTenant: true, hasInterfaceNodes: true });
  assert.equal(egressReady.action?.kind, 'create');
  assert.equal(egressReady.secondaryAction?.href, '/nodes?tenantId=t-1');
  assert.match(egressReady.description, /接入节点并确认/);

  const egressNoNode = describeEgressEmptyState({ search: '', tenantId: 't-1', canManageTenant: true, hasInterfaceNodes: false });
  assert.equal(egressNoNode.action?.kind, 'nodes');
  assert.equal(egressNoNode.action?.primary, true);
  assert.match(egressNoNode.description, /尚未接入节点/);

  const egressReadonly = describeEgressEmptyState({ search: '', tenantId: 't-1', canManageTenant: false, hasInterfaceNodes: false });
  assert.equal(egressReadonly.action, undefined);

  // 2. 安装记录空态（保留 binding.cjs 与 control.cjs 精确标题匹配）
  const installNoResources = describeInstallationEmptyState({ mode: 'no-resources', tenantId: 't-1' });
  assert.equal(installNoResources.title, '暂无可查看的对象');
  assert.match(installNoResources.hint, /策略包/);
  assert.equal(installNoResources.actions.length, 2);
  assert.equal(installNoResources.actions[0].href, '/policies?tenantId=t-1');
  assert.equal(installNoResources.actions[1].href, '/subjects?tenantId=t-1');

  const installPolicyEmpty = describeInstallationEmptyState({
    mode: 'no-commits',
    tenantId: 't-1',
    selected: { kind: 'policy', resourceId: 'pol-1' },
  });
  assert.equal(installPolicyEmpty.title, '这个对象还没有提交过变更');
  assert.match(installPolicyEmpty.hint, /策略包/);
  assert.equal(installPolicyEmpty.actions[0].href, '/policies?tenantId=t-1&resourceId=pol-1');

  for (const selected of [
    { kind: 'object-library', resourceId: 'obj-1', libraryId: 'lib-1' },
    { kind: 'egress-target', resourceId: 'egr-1', egressId: 'exit-1' },
    { kind: 'role-binding', resourceId: 'rb-1' },
    undefined,
  ]) {
    const state = describeInstallationEmptyState({ mode: 'no-commits', tenantId: 't-1', selected });
    assert.equal(state.title, '这个对象还没有提交过变更');
    assert.equal(typeof state.hint, 'string');
    assert.equal(state.hint.length > 0, true);
  }

  const installLookupOnly = describeInstallationEmptyState({ mode: 'lookup-only', tenantId: 't-1' });
  assert.equal(installLookupOnly.title, '当前权限仅支持按编号查看记录');
  assert.equal(installLookupOnly.hint, undefined);
  assert.equal(installLookupOnly.actions[0].kind, 'find-record');

  // 3. 既有链路空态
  const topoOneNode = describeTopologyEmptyState('t-1', [{ resourceId: 'n-1', operations: ['inventory.list-interfaces'] }]);
  assert.equal(topoOneNode.actionKind, 'nodes');
  assert.match(topoOneNode.description, /至少接入两个节点/);

  const topoTwoNodes = describeTopologyEmptyState('t-1', [
    { resourceId: 'n-1', operations: ['inventory.list-interfaces'] },
    { resourceId: 'n-2', operations: ['inventory.list-interfaces'] },
  ]);
  assert.equal(topoTwoNodes.actionKind, 'interfaces');
  assert.equal(topoTwoNodes.href, '/nodes?tenantId=t-1&nodeId=n-1');
  assert.match(topoTwoNodes.description, /WireGuard 接口/);
});

test('components preserve browser automation selectors and console glossary compliance', () => {
  const inventory = read('src/pages/inventory.tsx');
  assert.equal(inventory.includes("<h1>{roles ? '接入角色' : '节点与接口'}</h1>"), true);
  assert.equal(inventory.includes('>查看角色</a>'), true);
  assert.equal(inventory.includes("setNotice('已保存接口确认')"), true);
  assert.equal(inventory.includes('title="确认接口对应关系"'), true);
  assert.equal(inventory.includes('前往接入节点'), true);
  assert.equal(inventory.includes('按命名空间筛选（回车）'), false);
  assert.equal(inventory.includes('shouldShowNamespaceFilter(observedNamespaces, namespaceFilter)'), true);
  assert.equal(inventory.includes('describeBatchSelectionConstraint(visibleItems, selectedRoles)'), true);

  const objects = read('src/pages/objects.tsx');
  assert.equal(objects.includes('配置对象库'), true);
  assert.equal(objects.includes('编辑对象库'), true);
  assert.equal(objects.includes('编辑服务组'), true);
  assert.equal(objects.includes('focusSection={selectedFocus}'), true);

  const workbench = read('src/components/object-workbench.tsx');
  assert.equal(workbench.includes('OBJECT_LIBRARY_SECTIONS'), true);
  assert.equal(workbench.includes('设备分组与出口分组'), true);
  assert.equal(workbench.includes('外部地址源'), true);

  const installations = read('src/pages/installations.tsx');
  assert.equal(installations.includes('当前权限仅支持按编号查看记录'), true);
  assert.equal(installations.includes("title: '这个对象还没有提交过变更'"), true);
  assert.equal(installations.includes('<div>{empty.title}</div>{empty.hint && <div>{empty.hint}</div>}'), true);

  // 确保修改的文件主路径不含禁词
  for (const file of [
    'src/pages/inventory.tsx',
    'src/pages/objects.tsx',
    'src/components/object-workbench.tsx',
    'src/pages/egresses.tsx',
    'src/pages/installations.tsx',
    'src/components/node-topology.tsx',
  ]) {
    const text = read(file);
    assert.doesNotMatch(text, /\bCIDR\b|\bRule ID\b|\bWork ID\b|回报|回读|网络范围|未命名终端/, file);
  }
});
