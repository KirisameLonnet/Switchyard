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

const control = { ControlError: class ControlError extends Error {}, requireSuccess: () => {} };

test('the egress page labels candidates by alias and never falls back to a selector identity', () => {
  const { egressLabel, groupEgressLabel, groupTitle } = load('src/api/egress-health.ts', { 'openapi-fetch': { default: () => ({ GET: async () => ({}), POST: async () => ({}) }) }, './control': { ControlError: class ControlError extends Error {}, requireSuccess: () => {} } });
  const group = {
    groupKey: '0123456789abcdef',
    egresses: [{ egressId: 'egress-a', alias: '宿舍主出口' }, { egressId: 'egress-b' }],
  };
  assert.equal(egressLabel(group.egresses[0]), '宿舍主出口');
  // An unlabelled candidate shows a short tail, never the full identifier.
  assert.equal(egressLabel(group.egresses[1]), '出口 · …ress-b');
  assert.equal(egressLabel(undefined), '');
  assert.equal(groupEgressLabel(group, 'egress-a'), '宿舍主出口');
  assert.equal(groupEgressLabel(group, 'missing'), '');
  assert.equal(groupTitle({ groupKey: '0123456789abcdef' }), '出口分组');
  assert.equal(groupTitle({ groupKey: '0123456789abcdef', title: '宿舍出口' }), '宿舍出口');
});

test('phase tone separates healthy, degraded and failed candidates', () => {
  const { phaseTone } = load('src/api/egress-health.ts', { 'openapi-fetch': { default: () => ({ GET: async () => ({}), POST: async () => ({}) }) }, './control': { ControlError: class ControlError extends Error {}, requireSuccess: () => {} } });
  assert.equal(phaseTone('healthy'), 'ok');
  assert.equal(phaseTone('suspect'), 'warn');
  assert.equal(phaseTone('recovering'), 'warn');
  assert.equal(phaseTone('down'), 'bad');
  assert.equal(phaseTone(undefined), 'none');
});

test('the page never renders a plan hash or selector identity as a label', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/pages/egress-health.tsx'), 'utf8');
  // The identifiers exist only as request keys and version pins, never in a
  // cell label; a rendered hash would leak the authority's internals.
  assert.equal(/HashChip|<h1>[^<]*(hash|selector)/i.test(source), false);
  // The selector identity is a row key, never a rendered cell.
  assert.equal(/<Typography[^>]*>\s*\{[^}]*groupKey/.test(source), false);
  assert.ok(source.includes('groupEgressLabel'));
  // Fixed and limit are described in operator terms, not directive enums.
  assert.ok(source.includes('临时固定'));
  assert.ok(source.includes('切换上限'));
});

test('the page shows evidence gaps in operator words and never selector positions', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/pages/egress-health.tsx'), 'utf8');
  assert.ok(source.includes('证据不连续'));
  assert.equal(/选择位(?!、)(?!或)/.test(source.replace(/\/\/.*$/gm, '')), false);
});

test('the group drawer renders the switch history as a table without plan or selector identity', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/pages/egress-health.tsx'), 'utf8');
  assert.ok(source.includes('切换历史'));
  assert.ok(source.includes('dataSource={group.switches ?? []}'));
  for (const column of ['时间', '原出口', '新出口', '原因']) assert.ok(source.includes(`title: '${column}'`));
  assert.ok(source.includes('record.blocked'));
  assert.ok(source.includes('record.gap'));
  assert.equal(/record\.(planHash|position|fromPosition|toPosition)/.test(source), false);
});

test('the limit form lets the operator choose the highest priority tier and sends it', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/pages/egress-health.tsx'), 'utf8');
  assert.ok(source.includes('name="ceilingEgressId"'));
  assert.ok(source.includes('最高优先档'));
  let body;
  const post = async (_url, init) => { body = init.body; return { data: { operationId: 'op-1' }, response: {}, error: undefined }; };
  const { issueDirective } = load('src/api/egress-health.ts', { 'openapi-fetch': { default: () => ({ GET: async () => ({}), POST: post }) }, './control': control });
  await issueDirective({ action: 'limit', tenantId: 't', nodeId: 'n', namespaceId: 'r', groupKey: '0123456789abcdef', planHash: 'a', maxSwitches: 4, switchWindowSeconds: 600, ceilingEgressId: 'egress-b', requestId: 'r1' }, new AbortController().signal);
  assert.equal(body.ceilingEgressId, 'egress-b');
  await issueDirective({ action: 'limit', tenantId: 't', nodeId: 'n', namespaceId: 'r', groupKey: '0123456789abcdef', planHash: 'a', maxSwitches: 4, switchWindowSeconds: 600, ceilingEgressId: '', requestId: 'r2' }, new AbortController().signal);
  assert.equal(body.ceilingEgressId, undefined);
});
