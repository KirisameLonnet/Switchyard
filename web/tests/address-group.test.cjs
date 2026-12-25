const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
function load(relative) {
  const compiled = ts.transpileModule(read(relative), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const mod = new Module(relative);
  mod.require = name => { throw new Error(`Unexpected runtime dependency ${name}`); };
  mod._compile(compiled, relative);
  return mod.exports;
}
const groups = load('src/api/address-group.ts');

const tenantId = 'tenant', sha256 = 'a'.repeat(64);
const ref = groupId => ({ tenantId, groupId });
const rule = (id, order, match) => ({ id, order, match, action: { kind: 'block' } });
const library = (over = {}) => ({ libraryId: 'lib', name: '主库', revision: '2', sha256, sources: new Set(['中国大陆IP']), groups: [
  { id: '全部', members: [{ id: 'n1', groupId: '游戏机' }] },
  { id: '游戏机', members: [{ id: 'm1', prefix: '192.0.2.1/32' }] },
  { id: '绕过', members: [{ id: 'k1', groupId: '中国大陆IP' }] },
], ...over });
const intent = (rules = [], addressGroups = []) => ({ schemaVersion: 'switchyard.intent.v1', tenantId, defaultAction: { kind: 'block' }, rules, addressGroups });
const pick = groupId => ({ libraryId: 'lib', groupId });

test('addresses become the canonical masked prefixes the library stores', () => {
  for (const [value, expected] of [['192.0.2.1', '192.0.2.1/32'], ['192.0.2.9/24', '192.0.2.0/24'], ['0.0.0.0/0', '0.0.0.0/0'], ['255.255.255.255/1', '128.0.0.0/1'],
    ['::/0', '::/0'], ['2001:DB8::1', '2001:db8::1/128'], ['2001:db8:ffff::/33', '2001:db8:8000::/33'], ['::ffff:1', '::ffff:1/128'],
    ['64:ff9b::192.0.2.1', '64:ff9b::c000:201/128'], ['2001:db8:0:1:0:0:0:1/64', '2001:db8:0:1::/64']]) {
    assert.equal(groups.normalizePrefix(value), expected, value);
  }
  for (const value of ['', '192.0.2', '192.0.2.1.', '192.0.2.256', '192.0.2.01', '192.0.2.0/33', '192.0.2.0/', '192.0.2.0/024', '192.0.2.0/24/1',
    '::ffff:192.0.2.1', '::ffff:192.0.2.0/120', 'fe80::1%eth0', '2001:db8::/129', '2001:db8', 'example.com', '1::2::3']) {
    assert.equal(groups.normalizePrefix(value), undefined, value);
  }
  assert.equal(groups.validGroupName('日本优先'), true);
  for (const name of ['', ' a', 'a\u0007', '组'.repeat(86)]) assert.equal(groups.validGroupName(name), false);
});

test('library edits keep member IDs, follow renames and leave the input untouched', () => {
  const config = { schemaVersion: 'switchyard.object-library.v1', ruleSources: [], addressGroups: library().groups };
  const frozen = JSON.stringify(config);
  const edited = groups.saveLibraryGroup(config, { id: '主机', addresses: ['192.0.2.1/32', '192.0.2.2/32'], groups: [] }, '游戏机');
  assert.equal(JSON.stringify(config), frozen);
  assert.deepEqual(edited.addressGroups[0].members, [{ id: 'n1', groupId: '主机' }]);
  assert.deepEqual(edited.addressGroups[1].members[0], { id: 'm1', prefix: '192.0.2.1/32' });
  assert.equal(edited.addressGroups[1].members[1].prefix, '192.0.2.2/32');
  const added = groups.saveLibraryGroup(config, { id: '新组', addresses: [], groups: ['游戏机'] });
  assert.deepEqual(groups.libraryGroupChanges(config, added), [{ id: '新组', kind: 'added', added: ['地址组「游戏机」'], removed: [] }]);
  assert.deepEqual([...groups.containingLibraryGroups(config.addressGroups, ['游戏机'])], ['游戏机', '全部']);
});

test('picking a library group copies its contained groups with a pinned version', () => {
  const linked = groups.linkGroups(intent(), [library()], [pick('全部')]);
  assert.deepEqual(linked.addressGroups.map(group => group.id), ['全部', '游戏机']);
  assert.deepEqual(linked.addressGroups[0], { tenantId, id: '全部', library: { tenantId, libraryId: 'lib', revision: '2', sha256 },
    members: [{ id: 'n1', group: ref('游戏机') }] });
  assert.equal(groups.pickProblem(intent(), library(), '全部'), undefined);
  assert.match(groups.pickProblem(intent(), library(), '绕过'), /中国大陆IP/);
  const source = { tenantId, id: '中国大陆IP', members: [{ id: 'prefix:10.0.0.0/8', prefix: '10.0.0.0/8' }] };
  assert.equal(groups.pickProblem(intent([], [source]), library(), '绕过'), undefined);
  assert.match(groups.pickProblem(intent([], [{ tenantId, id: '游戏机', members: [{ id: 'x', prefix: '10.0.0.1/32' }] }]), library(), '全部'), /同名地址组「游戏机」/);
});

test('an update is offered only when the group itself changed, and unused copies are dropped', () => {
  const linked = groups.linkGroups(intent([rule('r', 10, { sourceGroups: [ref('全部')] })]), [library()], [pick('全部')]);
  assert.deepEqual(groups.outdatedGroups(linked, [library({ revision: '3' })]), []);
  const next = library({ revision: '3', groups: library().groups.map(group => group.id === '游戏机' ? { ...group, members: [{ id: 'm9', prefix: '192.0.2.9/32' }] } : group) });
  assert.deepEqual(groups.outdatedGroups(linked, [next]), [pick('游戏机')]);
  const updated = groups.linkGroups(linked, [next], [pick('游戏机')]);
  assert.deepEqual(groups.outdatedGroups(updated, [next]), []);
  assert.deepEqual(groups.addressGroupChanges(linked, updated), [{ id: '游戏机', kind: 'changed', added: ['192.0.2.9/32'], removed: ['192.0.2.1/32'] }]);
  assert.deepEqual(updated.addressGroups.map(group => group.library.revision), ['3', '3']);
  assert.equal(groups.pruneLinkedGroups(updated), updated);
  const nested = library({ revision: '4', groups: library().groups.map(group => group.id === '游戏机' ? { ...group, members: [{ id: 'z', groupId: '中国大陆IP' }] } : group) });
  assert.match(groups.pickProblem(linked, nested, '游戏机'), /中国大陆IP/);
  assert.deepEqual(groups.pruneLinkedGroups({ ...updated, rules: [] }).addressGroups, []);
});

test('package-only groups move into the library while source groups stay', () => {
  const local = [
    { tenantId, id: '游戏机', members: [{ id: 'a', prefix: '192.0.2.10' }] },
    { tenantId, id: '日本优先', members: [{ id: 'b', prefix: '192.0.2.20/32' }, { id: 'c', group: ref('游戏机') }] },
    { tenantId, id: '中国大陆IP', members: [{ id: 'any', prefix: '10.0.0.0/8' }] },
    { tenantId, id: '其他来源', members: [{ id: 'prefix:10.0.0.0/8', prefix: '10.0.0.0/8' }] },
  ];
  const draft = intent([], local);
  const own = groups.localGroups(draft, [library()]);
  assert.deepEqual(own.map(group => group.id), ['游戏机', '日本优先', '其他来源']);
  assert.deepEqual(groups.localGroups(draft, [library()], 'unreadable').map(group => group.id), ['游戏机', '日本优先']);
  own.pop();
  assert.deepEqual(groups.withContained(own, ['日本优先']).map(group => group.id), ['游戏机', '日本优先']);
  const empty = { schemaVersion: 'switchyard.object-library.v1', addressGroups: [], ruleSources: [] };
  const moved = groups.transferGroups(empty, own);
  assert.deepEqual(moved.addressGroups, [{ id: '游戏机', members: [{ id: 'a', prefix: '192.0.2.10/32' }] },
    { id: '日本优先', members: [{ id: 'b', prefix: '192.0.2.20/32' }, { id: 'c', groupId: '游戏机' }] }]);
  const linked = groups.linkGroups(draft, [library({ groups: moved.addressGroups })], own.map(group => pick(group.id)));
  assert.deepEqual(groups.addressGroupChanges(draft, linked), []);
  assert.deepEqual(groups.localGroups(linked, [library()]).map(group => group.id), ['其他来源']);
  assert.equal(groups.transferGroups({ ...empty, addressGroups: library().groups }, own).addressGroups.find(group => group.id === '游戏机').members[0].id, 'm1');
});

test('address groups have one management entry', () => {
  const policies = read('src/pages/policies.tsx'), editor = read('src/components/policy-rule-editor.tsx');
  assert.doesNotMatch(policies, />地址组<\/Button>/);
  assert.match(editor, /在对象库中管理地址组/);
  assert.ok(editor.indexOf('name="sourceGroups"') < editor.indexOf("label: '更多匹配条件'"));
  assert.ok(editor.indexOf('name="destinationGroups"') < editor.indexOf("label: '更多匹配条件'"));
});
