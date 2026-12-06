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