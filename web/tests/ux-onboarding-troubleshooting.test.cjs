const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

function load(relative, dependencies = {}, jsx = false) {
  const source = fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      ...(jsx ? { jsx: ts.JsxEmit.ReactJSX } : {}),
    },
  }).outputText;
  const mod = new Module(relative);
  mod.require = name => {
    if (name in dependencies) return dependencies[name];
    throw new Error(`Unexpected runtime dependency ${name}`);
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

test('icsm-1335: discovered clients and registration explain identity-only takeover and direct policy handoff', () => {
  const discovered = read('src/components/discovered-clients.tsx');
  assert.equal(discovered.includes('登记只用于标识设备，不会改变当前网络连接'), true);
  assert.equal(discovered.includes('登记完成后可直接进入策略配置'), true);
  assert.equal(discovered.includes('onConfigurePolicy'), true);
  assert.equal(discovered.includes('登记为角色'), false);
  assert.equal(discovered.includes('未命名终端'), false);

  const registration = read('src/components/client-registration.tsx');
  assert.equal(registration.includes('登记只用于标识设备，不会改变当前网络连接'), true);
  assert.equal(registration.includes('登记完成后可直接进入策略配置'), true);
  assert.equal(registration.includes('onConfigurePolicy'), true);
  assert.equal(registration.includes('立即设置上网策略'), true);
  assert.equal(registration.includes('设置上网策略'), true);
  assert.equal(registration.includes('registeredRoleURL('), true);
});

test('icsm-1335: first-time node verification banner states reason, read-only nature, no rule changes and ETA', () => {
  const workbench = read('src/components/device-policy-workbench.tsx');
  assert.equal(workbench.includes('首次在此节点下发策略前，需要先核对节点配置'), true);
  assert.equal(workbench.includes('正在核对节点防火墙与出口配置…'), true);
  assert.equal(workbench.includes('此核对为只读操作，不会修改节点现有规则，预计耗时约 10–30 秒'), true);
  assert.equal(workbench.includes('正在执行只读核对，不会修改节点现有规则，预计耗时约 10–30 秒'), true);
  assert.equal(workbench.includes('防火墙与出口状态'), true);
  assert.equal(workbench.includes('核对节点配置'), true);
  assert.equal(workbench.includes('回报'), false);
  assert.equal(workbench.includes('回读'), false);
});

test('icsm-1337: device-policy helpers identify mesh-retired-role and build policy fix URL', async () => {
  class ControlError extends Error {
    constructor(status, compilation) {
      super(String(status));
      this.status = status;
      this.compilation = compilation;
    }
  }
  let postedPath;
  const api = load('src/api/device-policy.ts', {
    'openapi-fetch': {
      default: () => ({
        POST: async (url) => {
          postedPath = url;
          return {
            response: new Response('', { status: 200 }),
            data: { path: { state: 'withdrawn' }, retirementWorkId: 'work-' + 'a'.repeat(64) },
          };
        },
      }),
    },
    './control': {
      ControlError,
      decodeIntent: async () => ({}),
      getIntent: async () => ({ tenantId: 't-1', resourceId: 'pol-1', revision: '5', sha256: 'b'.repeat(64), intent: {} }),
      previewIntent: async () => ({}),
      requireSuccess: () => {},
    },
  });

  assert.equal(api.isMeshRetiredRoleError(new ControlError(412, { code: 'mesh-retired-role', nodeId: 'node-1' })), true);
  assert.equal(api.isMeshRetiredRoleError(new ControlError(412, { code: 'stale-input' })), false);
  assert.equal(api.isMeshRetiredRoleError(new Error('other')), false);

  assert.equal(api.meshPolicyFixURL('tenant-1', 'policy-abc'), '/policies?tenantId=tenant-1&resourceId=policy-abc');
  assert.equal(api.meshPolicyFixURL('tenant-1', undefined), undefined);
  assert.equal(api.meshPolicyFixURL('', 'policy-abc'), undefined);

  await assert.rejects(
    () => api.previewMeshDeviceWithdrawal(
      { tenantId: 't-1', nodeId: 'node-old', ingressPointId: 'ing-1', subjectId: 'subj-1' },
      'pol-1',
      '5',
      new AbortController().signal,
    ),
    error => api.isMeshRetiredRoleError(error) && error.status === 412 && error.compilation?.nodeId === 'node-old',
  );
  assert.equal(postedPath, '/v1/topology-path:prepareWithdrawal');
});

test('icsm-1337: device policy workbench provides direct policy fix button for mesh-retired-role', () => {
  const workbench = read('src/components/device-policy-workbench.tsx');
  assert.equal(workbench.includes('isMeshRetiredRoleError(problem) && meshPolicyURL'), true);
  assert.equal(workbench.includes('<Button href={meshPolicyURL}>前往策略包移除旧引用</Button>'), true);
  assert.equal(workbench.includes('tenantId={subject.tenantId}'), true);
});

test('icsm-1337: work record links node names to /nodes and conflict diagnostics to policy republish', () => {
  const workRecordMod = load('src/components/work-record.tsx', {
    './motion-primitives': { SyDiagnosticReveal: () => null, SyPulse: () => null, syMotionTable: {} },
    antd: { Button: () => null, Collapse: () => null, Descriptions: () => null, Table: () => null, Typography: { Paragraph: () => null } },
    '@ant-design/icons': { InfoCircleOutlined: () => null },
    '../api/resource-label': { nodeLabel: (_, id) => id },
    './clear-track': { HashChip: () => null, InlineStateBanner: () => null, StatusBadge: () => null, VersionTruthRail: () => null },
    './work-status': { workPresentation: () => ({}) },
    'react/jsx-runtime': { jsx: () => null, jsxs: () => null, Fragment: null },
  }, true);

  assert.equal(workRecordMod.workNodeStatusURL('node-42', 'tenant-1'), '/nodes?tenantId=tenant-1&nodeId=node-42');
  assert.equal(workRecordMod.workNodeStatusURL('node-42'), '/nodes?nodeId=node-42');

  const resources = [
    { resourceId: 'pol-1', kind: 'policy', operations: [] },
    { resourceId: 'egress-1', kind: 'egress-target', operations: [] },
  ];
  assert.equal(workRecordMod.workPolicyRepublishURL('pol-1', resources, 'tenant-1'), '/policies?tenantId=tenant-1&resourceId=pol-1');
  assert.equal(workRecordMod.workPolicyRepublishURL('egress-1', resources, 'tenant-1'), undefined);
  assert.equal(workRecordMod.workPolicyRepublishURL('device-deployment-123', [], 'tenant-1'), undefined);
  assert.equal(workRecordMod.workPolicyRepublishURL('', resources, 'tenant-1'), undefined);

  const src = read('src/components/work-record.tsx');
  assert.equal(src.includes('前往策略包重新发布'), true);
  assert.equal(src.includes('查看节点状态'), true);
  assert.equal(src.includes('workNodeStatusURL(row.nodeId, resolvedTenantId)'), true);
  assert.equal(src.includes('workPolicyRepublishURL(resourceId, resources, resolvedTenantId)'), true);
});

test('icsm-1337: node retirement blocker lists unbind/withdraw entry points and rule-clearance verification steps', () => {
  const src = read('src/components/node-retirement.tsx');
  assert.equal(src.includes('前往接入角色解绑/撤下'), true);
  assert.equal(src.includes('前往策略包撤下'), true);
  assert.equal(src.includes('恢复直连（解绑策略）'), true);
  assert.equal(src.includes('恢复直连（撤下策略）'), true);
  assert.equal(src.includes('核对最新撤下或变更已由该节点确认、规则已清空'), true);
  assert.equal(src.includes('重新检查'), true);
  assert.equal(src.includes('查看安装记录'), true);
});
