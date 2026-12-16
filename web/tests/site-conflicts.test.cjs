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

class ControlError extends Error { constructor(status) { super(String(status)); this.status = status; } }
function api(overrides = {}) {
  return load('src/api/site-conflict.ts', {
    'openapi-fetch': { default: () => overrides.client ?? { GET: async () => ({}), POST: async () => ({}) } },
    './control': { ControlError, requireSuccess: response => { if (!response.ok) throw new ControlError(response.status); } },
  });
}

test('the diff aligns equal lines and marks changed and one-sided lines', () => {
  const { diffLines } = api();
  const rows = diffLines('{\n  "a": 1,\n  "b": 2\n}', '{\n  "a": 1,\n  "b": 3,\n  "c": 4\n}');
  assert.deepEqual(rows.map(row => row.kind), ['same', 'same', 'changed', 'remote-only', 'same']);
  assert.equal(rows[2].local, '  "b": 2');
  assert.equal(rows[2].remote, '  "b": 3,');
  assert.deepEqual(diffLines('x', 'x').map(row => row.kind), ['same']);
  // A deleted side has no lines: everything on the other side is one-sided.
  assert.deepEqual(diffLines('', 'a\nb').map(row => row.kind), ['remote-only', 'remote-only']);
  assert.deepEqual(diffLines('a', '').map(row => row.kind), ['local-only']);
  assert.deepEqual(diffLines('', ''), []);
});

test('version vectors and deleted sides read in plain form', () => {
  const { vectorText, sideLabel } = api();
  assert.equal(vectorText({ office: '2', dorm: '1' }), 'dorm:1  office:2');
  assert.equal(vectorText(undefined), '—');
  assert.equal(sideLabel({ deleted: true }), '已删除');
  assert.equal(sideLabel(undefined), '无内容');
});

test('conflict errors are explained in conflict terms, not policy terms', () => {
  const { conflictMessage } = api();
  assert.match(conflictMessage(new ControlError(409)), /冲突已变化/);
  assert.match(conflictMessage(new ControlError(412)), /未启用站间复制/);
  assert.match(conflictMessage(new ControlError(404)), /已不存在/);
  assert.equal(conflictMessage(new ControlError(500)), undefined);
  assert.equal(conflictMessage(new Error('x')), undefined);
});

test('a decision names the group version it was based on and sends a rewrite only with its key', async () => {
  const posted = [];
  const { resolveConflict } = api({ client: { POST: async (_, init) => { posted.push(init.body); return { response: { ok: true }, data: { groupId: 'g', resolvedKeys: 2, remainingKeys: 0, auditEventId: 'event-1' } }; } } });
  const version = 'a'.repeat(64);
  const outcome = await resolveConflict({ tenantId: 't', groupId: 'g', choice: 'keep-local', expectedVersion: version, rewriteKey: 'k', rewriteContent: '{}', requestId: 'r' }, new AbortController().signal);
  assert.equal(outcome.resolvedKeys, 2);
  assert.equal(posted[0].choice, 'SITE_CONFLICT_CHOICE_KEEP_LOCAL');
  assert.equal(posted[0].expectedVersion, version);
  assert.equal(posted[0].rewriteKey, undefined);
  assert.equal(posted[0].rewriteContent, undefined);
  await resolveConflict({ tenantId: 't', groupId: 'g', choice: 'rewrite', expectedVersion: version, rewriteKey: 'k', rewriteContent: '{"a":1}', requestId: 'r' }, new AbortController().signal);
  assert.equal(posted[1].choice, 'SITE_CONFLICT_CHOICE_REWRITE');
  assert.equal(posted[1].rewriteKey, 'k');
  await assert.rejects(resolveConflict({ tenantId: 't', groupId: 'other', choice: 'adopt-remote', expectedVersion: version, requestId: 'r' }, new AbortController().signal), /Invalid resolution/);
});

test('a disabled deployment is reported as disabled, not as an empty list', async () => {
  const { readReplicationStatus, listConflicts } = api({ client: {
    GET: async path => path.endsWith('/status')
      ? { response: { ok: true }, data: { enabled: false } }
      : { response: { ok: true }, data: { enabled: false, groups: [] } } } });
  assert.equal((await readReplicationStatus(new AbortController().signal)).enabled, false);
  assert.equal((await listConflicts('t', undefined, new AbortController().signal)).enabled, false);
});

test('list entries without a valid version are dropped so a decision can never lack one', async () => {
  const good = 'b'.repeat(64);
  const { listConflicts } = api({ client: { GET: async () => ({ response: { ok: true }, data: { enabled: true, hiddenGroups: 1, groups: [
    { groupId: 'g1', version: good, keyCount: 2 }, { groupId: 'g2', version: 'short' }, { version: good }] } }) } });
  const list = await listConflicts('t', undefined, new AbortController().signal);
  assert.deepEqual(list.groups.map(group => group.groupId), ['g1']);
  assert.equal(list.hiddenGroups, 1);
});

test('the pages show a status header, a table, side by side diff, three decisions and a confirmation', () => {
  const list = fs.readFileSync(path.join(__dirname, '../src/pages/site-conflicts.tsx'), 'utf8');
  const detail = fs.readFileSync(path.join(__dirname, '../src/pages/site-conflict.tsx'), 'utf8');
  for (const label of ['对端连接', '未决冲突', '最近事件', '检测时间', '对端站点', '冲突键数', '未启用站间复制']) assert.ok(list.includes(label), label);
  assert.ok(list.indexOf('复制状态') < list.indexOf('rowKey="groupId"'), 'status sits above the conflict table');
  for (const label of ['keep-local', 'adopt-remote', "decide('rewrite'"]) assert.ok(detail.includes(label), label);
  assert.ok(detail.includes('Modal.confirm'));
  assert.ok(detail.includes('className="sc-diff"') && detail.includes('本站版本') && detail.includes('对端版本'));
  assert.ok(detail.includes('凭据字段已隐去'));
  // The decision carries the version that was displayed.
  assert.ok(detail.includes('expectedVersion: detail.group.version'));
  // The opaque group identifier is a request key only, never a label.
  assert.equal(/<Typography[^>]*>\s*\{[^}]*groupId/.test(list + detail), false);
});

test('the console navigation and routes include the conflict pages', () => {
  const nav = fs.readFileSync(path.join(__dirname, '../src/components/clear-track.tsx'), 'utf8');
  const routes = fs.readFileSync(path.join(__dirname, '../.umirc.ts'), 'utf8');
  assert.ok(nav.includes("'/site-conflicts'") && nav.includes('站间冲突'));
  assert.ok(routes.includes("path: '/site-conflicts'") && routes.includes("path: '/site-conflicts/detail'"));
});
