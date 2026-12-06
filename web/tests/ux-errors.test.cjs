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

test('control message keeps raw node and field diagnostics out of the primary banner', () => {
  const control = load('src/api/control.ts', {
    'openapi-fetch': { default: () => ({}) },
    './binding-installation': {},
    './domain-groups': {},
    './service-group': { validServiceGroup: () => true },
    './object-selection-group': {},
  });
  const diagnostic = {
    reason: 'PLAN_REJECTED',
    metadata: { compileCode: 'mesh-rebind-required', compileField: `meshReplacement.${'a'.repeat(64)}`, compileNodeId: 'node-secret' },
  };
  let failure;
  try {
    control.requireSuccess(new Response('', { status: 412 }), diagnostic);
  } catch (error) {
    failure = error;
  }
  const message = control.controlMessage(failure);
  assert.equal(message, '这条策略包含已随节点停用撤下的路径。请显式确认用当前设备替换旧路径。');
  assert.equal(message.includes('node-secret'), false);
  assert.equal(message.includes('meshReplacement'), false);
});

test('compile rejection banners use user language with a cause and an action', () => {
  const control = load('src/api/control.ts', {
    'openapi-fetch': { default: () => ({}) },
    './binding-installation': {},
    './domain-groups': {},
    './service-group': { validServiceGroup: () => true },
    './object-selection-group': {},
  });
  const messageFor = code => {
    try {
      control.requireSuccess(new Response('', { status: 412 }), { reason: 'PLAN_REJECTED', metadata: { compileCode: code } });
    } catch (error) {
      return control.controlMessage(error);
    }
  };
  assert.equal(messageFor('invalid-intent'), '规则配置有误，无法生成下发方案，请检查规则字段。');
  assert.equal(messageFor('ownership-conflict'), '节点上的接口或出口配置已被其他策略占用，请检查冲突后重试。');
  assert.equal(messageFor('stale-input'), '策略依赖的节点或对象信息已过期，请刷新后重新预览。');
  assert.equal(messageFor('mesh-retirement-unverified'), '旧节点停用收尾尚未完成，请等待对端路由器完成清理后再试。');
  assert.equal(messageFor('pf-continuation-capability-required'), 'OPNsense 节点版本过旧，请先升级节点代理，再重新预览。');
  assert.equal(messageFor('pf-continuation-scope-retired'), '这台 OPNsense 节点已停用。请先接入新节点，再重新绑定并发布。');
  assert.equal(messageFor('not-a-known-code'), '无法根据当前配置生成下发方案，请刷新后重新预览。');
});

test('oversized DNS rule files produce an accurate local validation message', () => {
  const validation = load('src/api/local-validation.ts');
  assert.equal(validation.dnsRuleFileSizeError(validation.MAX_DNS_RULE_FILE_BYTES), undefined);
  assert.equal(validation.dnsRuleFileSizeError(validation.MAX_DNS_RULE_FILE_BYTES + 1), '文件超过 1 MiB，请拆分或精简后再上传。');
});

test('all requested acknowledgement banners use the complete shared copy', () => {
  const { ACK_UNKNOWN_MESSAGE } = load('src/components/ack-unknown.ts');
  assert.equal(ACK_UNKNOWN_MESSAGE, '网络可能中断，操作可能已经生效。重试会沿用原请求，不会重复执行。');
  for (const file of [
    'src/components/device-policy-workbench.tsx',
    'src/components/device-policy-batch.tsx',
    'src/components/tenant-members.tsx',
    'src/components/local-accounts.tsx',
    'src/components/node-retirement.tsx',
    'src/components/egress-registration.tsx',
    'src/components/domain-groups.tsx',
    'src/components/role-alias-editor.tsx',
    'src/components/dns-rule-sources.tsx',
    'src/components/object-library-name.tsx',
    'src/components/client-registration.tsx',
    'src/components/password-change.tsx',
    'src/pages/policies.tsx',
  ]) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.equal(source.includes('ACK_UNKNOWN_MESSAGE'), true, file);
    assert.equal(source.includes('重试会沿用本次提交。'), false, file);
    assert.equal(source.includes('重试会沿用原请求。'), false, file);
  }
});

test('icsm-1346: clear-track removes dead formatInterfaceIdentityStatus export and forbidden copy', () => {
  const clearTrack = fs.readFileSync(path.join(__dirname, '..', 'src/components/clear-track.tsx'), 'utf8');
  assert.equal(clearTrack.includes('formatInterfaceIdentityStatus'), false);
  assert.equal(clearTrack.includes('接口身份'), false);
  assert.equal(clearTrack.includes('身份已确认'), false);
});

test('icsm-1346: work-record hides namespace column for single root deployments and keeps multi/non-root namespaces visible', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src/components/work-record.tsx'), 'utf8');
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  }).outputText;
  const mod = new Module('src/components/work-record.tsx');
  const stub = new Proxy(function () { return null; }, {
    get: (_target, prop) => (prop === '__esModule' ? true : stub),
  });
  mod.require = name => (name === 'react/jsx-runtime'
    ? { jsx: () => null, jsxs: () => null, Fragment: Symbol.for('react.fragment') }
    : stub);
  mod._compile(compiled, 'src/components/work-record.tsx');

  const { shouldShowWorkNamespaceColumn } = mod.exports;
  assert.equal(shouldShowWorkNamespaceColumn([]), false);
  assert.equal(shouldShowWorkNamespaceColumn([{ namespaceId: 'root' }]), false);
  assert.equal(shouldShowWorkNamespaceColumn([{ namespaceId: 'root' }, { namespaceId: 'root' }]), false);
  assert.equal(shouldShowWorkNamespaceColumn([{ namespaceId: '' }, { namespaceId: 'root' }]), false);
  assert.equal(shouldShowWorkNamespaceColumn([{ namespaceId: 'guest' }]), true);
  assert.equal(shouldShowWorkNamespaceColumn([{ namespaceId: 'root' }, { namespaceId: 'guest' }]), true);

  assert.equal(source.includes('showNamespaceColumn ? [{ title: \'命名空间\''), true);
  assert.equal(source.includes('!showNamespaceColumn && rowNamespaces.length > 0'), true);
});

test('icsm-1346: low-frequency boundary states keep expected guards and copy', () => {
  // 1) 域名组非空编辑两步抽屉与对象库归档引用阻断
  const domainGroups = fs.readFileSync(path.join(__dirname, '..', 'src/components/domain-groups.tsx'), 'utf8');
  assert.equal(domainGroups.includes('编辑域名组'), true);
  assert.equal(domainGroups.includes('新建域名组'), true);
  assert.equal(domainGroups.includes("title: '配置'"), true);
  assert.equal(domainGroups.includes("title: '确认变更'"), true);
  const objectLibraryName = fs.readFileSync(path.join(__dirname, '..', 'src/components/object-library-name.tsx'), 'utf8');
  assert.equal(objectLibraryName.includes('仍有策略或设备正在引用此对象库，请先移除引用后再归档。'), true);

  // 2) 接口离线过期横幅与禁用确认按钮
  const inventory = fs.readFileSync(path.join(__dirname, '..', 'src/pages/inventory.tsx'), 'utf8');
  assert.equal(inventory.includes('接口采集信息已过期，当前显示上次结果，刷新后才能确认接口。'), true);
  assert.equal(inventory.includes('disabled={!!busy || !canConfirm(selected)}'), true);

  // 3) 失联 OPNsense 强制停用两步抽屉
  const nodeRetirement = fs.readFileSync(path.join(__dirname, '..', 'src/components/node-retirement.tsx'), 'utf8');
  const pfScopeRetirement = fs.readFileSync(path.join(__dirname, '..', 'src/components/pf-scope-retirement.tsx'), 'utf8');
  assert.equal(nodeRetirement.includes("title: '填写隔离声明'"), true);
  assert.equal(nodeRetirement.includes("title: '确认永久停用'"), true);
  assert.equal(pfScopeRetirement.includes('强制停用失联 OPNsense 节点'), true);
});
