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
  ]) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.equal(source.includes('ACK_UNKNOWN_MESSAGE'), true, file);
    assert.equal(source.includes('重试会沿用本次提交。'), false, file);
    assert.equal(source.includes('重试会沿用原请求。'), false, file);
  }
});
