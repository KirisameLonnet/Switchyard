const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

function loadTypescript(file) {
  const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const mod = new Module(file);
  mod._compile(compiled, file);
  return mod.exports;
}
const source = file => fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
const rule = (id, sources, action) => ({ id, order: 1, match: sources ? { sources } : {}, action });
const intent = rules => ({ schemaVersion: 'switchyard.intent.v1', tenantId: 't', defaultAction: { kind: 'block' }, addressGroups: [], rules });
const preparedPath = () => loadTypescript('src/api/prepared-path.ts');

test('matchPreparedRules matches bare device addresses and ignores other rules', () => {
  const { matchPreparedRules } = preparedPath();
  const rules = [rule('r1', ['192.0.2.5/32'], { kind: 'block' }), rule('r2', ['198.51.100.9'], { kind: 'block' })];
  assert.deepEqual(matchPreparedRules(rules, '192.0.2.5').map(item => item.id), ['r1']);
  assert.deepEqual(matchPreparedRules(rules, '192.0.2.5/32').map(item => item.id), ['r1']);
  assert.deepEqual(matchPreparedRules(rules, undefined), []);
});

test('routePreparedRules converts matched rules to the prepared egress and keeps others', () => {
  const { routePreparedRules } = preparedPath();
  const base = intent([
    rule('r1', ['192.0.2.5'], { kind: 'block' }),
    rule('r2', ['192.0.2.5'], { kind: 'route', egress: 'old-exit', alternatives: ['old-exit', 'new-exit'], egressGroup: { groupId: 'g' } }),
    rule('r3', ['198.51.100.9'], { kind: 'route', egress: 'new-exit' }),
  ]);
  const routed = routePreparedRules(base, { source: '192.0.2.5', egressId: 'new-exit' });
  assert.equal(routed.rules[0].action.kind, 'route');
  assert.equal(routed.rules[0].action.egress, 'new-exit');
  assert.equal(routed.rules[1].action.egress, 'new-exit');
  assert.deepEqual(routed.rules[1].action.alternatives, ['old-exit']);
  assert.equal('egressGroup' in routed.rules[1].action, false);
  assert.deepEqual(routed.rules[2], base.rules[2]);
});

test('routePreparedRules keeps the intent identical when nothing changes', () => {
  const { routePreparedRules } = preparedPath();
  const base = intent([rule('r1', ['192.0.2.5'], { kind: 'route', egress: 'new-exit' })]);
  assert.equal(routePreparedRules(base, { source: '192.0.2.5', egressId: 'new-exit' }), base);
  assert.equal(routePreparedRules(base, { source: '192.0.2.5' }), base);
});

test('preparedEgressApplied requires every matched rule to route to the prepared egress', () => {
  const { preparedEgressApplied } = preparedPath();
  const target = { source: '192.0.2.5', egressId: 'new-exit' };
  assert.equal(preparedEgressApplied([rule('r1', ['192.0.2.5'], { kind: 'route', egress: 'new-exit' })], target), true);
  assert.equal(preparedEgressApplied([
    rule('r1', ['192.0.2.5'], { kind: 'route', egress: 'new-exit' }),
    rule('r2', ['192.0.2.5'], { kind: 'block' }),
  ], target), false);
  assert.equal(preparedEgressApplied([rule('r1', ['198.51.100.9'], { kind: 'route', egress: 'new-exit' })], target), false);
});

test('device workbench offers a cross-site egress entry for non-mesh devices', () => {
  const src = source('src/components/device-policy-workbench.tsx');
  assert.match(src, /经其他站点出口/);
  assert.match(src, /配置跨站出口/);
  assert.match(src, /view: 'links'[\s\S]*egressId: crossEgressId/);
});

test('topology path check accepts a prepared egress and explains the destination field', () => {
  const src = source('src/components/topology-path-check.tsx');
  assert.match(src, /initialEgress/);
  assert.match(src, /sy-section-intro/);
  assert.match(src, /例如 1\.1\.1\.1/);
  assert.match(src, /确认替换并准备预览/);
  assert.match(src, /被替换的旧路径/);
  assert.match(src, /preparedEgress: flow\.egressId/);
});

test('policies page guards the primary button until the prepared egress is applied', () => {
  const src = source('src/pages/policies.tsx');
  assert.match(src, /新出口路径已核对就绪/);
  assert.match(src, /已通过跨站路径核对/);
  assert.match(src, /routePreparedRules/);
  assert.match(src, /preparedEgressApplied/);
  assert.match(src, /台设备使用中/);
  assert.match(src, /恢复按路由器默认规则上网/);
});

test('inventory links carry the prepared egress into the path check', () => {
  const src = source('src/pages/inventory.tsx');
  assert.match(src, /'egressId'/);
  assert.match(src, /initialEgress=/);
});

test('rule editor accepts a prefill for the prepared cross-site rule', () => {
  const src = source('src/components/policy-rule-editor.tsx');
  assert.match(src, /prefill\?: \{ nodeId\?: string; subjectId\?: string; egressId\?: string \}/);
  assert.match(src, /prefill\?\.subjectId \? \[prefill\.subjectId\] : undefined/);
});