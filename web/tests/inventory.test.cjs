const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');
const source = fs.readFileSync(path.join(__dirname, '../src/api/inventory.ts'), 'utf8');
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
const mod = new Module('inventory');
mod.require = name => {
  if (name === 'openapi-fetch') return { default: () => ({}) };
  if (name === './control') return { ControlError: class extends Error {} };
  throw new Error(`Unexpected runtime dependency ${name}`);
};
mod._compile(compiled, 'inventory.js');
const { validateCatalog, confirmationRequest } = mod.exports;
const query = { tenantId: '租户/甲', nodeId: 'node-α', kind: 'interfaces' };
const fixture = () => ({ snapshotHash: 'a'.repeat(64), authorityEpoch: 'epoch-a', authorityGeneration: '1', complete: true, items: [{ id: 'row-a', observedInterface: {
  observation: { tenantId: query.tenantId, nodeId: query.nodeId, namespaceId: 'root', ingressPointId: 'point-a', sourceKind: 'INVENTORY_SOURCE_KIND_LINUX_NETLINK', sourceKey: 'native', observationSha256: 'b'.repeat(64), sequence: '18446744073709551615', observedAt: '2026-12-01T00:00:00Z', nativeVersion: 'fixture-linux' },
  interface: { interfaceId: 'interface-a', nativeName: 'wg-a', addressFamilies: ['ipv4', 'ipv6'] }, freshness: 'INVENTORY_FRESHNESS_FRESH',
  identityResolution: { state: 'INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION' },
} }] });

test('inventory data cannot escape the requested tenant/node/source confirmation scope', () => {
  assert.equal(validateCatalog(fixture(), query).items.length, 1);
  for (const mutate of [
    v => v.items[0].observedInterface.observation.tenantId = 'other',
    v => v.items[0].observedInterface.observation.nodeId = 'other',
    v => v.items.push(structuredClone(v.items[0])),
    v => v.items[0].subject = { tenantId: query.tenantId },
    v => v.items[0].observedInterface.interface.addressFamilies = {},
    v => v.items[0].observedInterface.interface.nativeDescription = {},
    v => v.items[0].observedInterface.observation.sequence = '18446744073709551616',
    v => v.items[0].observedInterface.identityResolution.confirmation = { revision: '1', tenantId: 'other' },
  ]) {
    const value = fixture(); mutate(value); assert.throws(() => validateCatalog(value, query));
  }
  const scoped = { ...query, namespaceId: 'different' };
  assert.throws(() => validateCatalog(fixture(), scoped));
});

test('unknown collection remains distinct from authoritative emptiness and consent pins exact observation', () => {
  const unobserved = { ...fixture(), complete: false, items: [] };
  assert.equal(validateCatalog(unobserved, query).complete, false);
  assert.equal(validateCatalog({ ...unobserved, complete: true }, query).complete, true);
  const row = fixture().items[0].observedInterface;
  const request = confirmationRequest(row, 'operation-a');
  assert.equal(request.tenantId, query.tenantId);
  assert.equal(request.observationSha256, row.observation.observationSha256);
  assert.equal(request.expectedRevision, '0');
  assert.equal(request.operationId, 'operation-a');
  assert.throws(() => confirmationRequest({ ...row, freshness: 'INVENTORY_FRESHNESS_STALE' }, 'operation-b'));
  assert.throws(() => confirmationRequest({ ...row, observation: { ...row.observation, nativeVersion: '' } }, 'operation-b'));
});
