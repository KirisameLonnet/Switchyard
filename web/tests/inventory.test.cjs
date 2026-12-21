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

test('interface confirmation and egress refresh helpers tolerate only unchanged evidence under newer observations', () => {
  const helperSource = fs.readFileSync(path.join(__dirname, '../src/components/interface-confirmation-state.ts'), 'utf8');
  const helperCompiled = ts.transpileModule(helperSource, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const helperMod = new Module('interface-confirmation-state');
  helperMod._compile(helperCompiled, 'interface-confirmation-state.js');
  const { sameObservedInterfaceIdentity, sameConfirmedEgressInterfaceEvidence } = helperMod.exports;

  const base = {
    freshness: 'INVENTORY_FRESHNESS_FRESH',
    observation: {
      tenantId: 'lonnet',
      nodeId: 'node-1',
      namespaceId: 'root',
      ingressPointId: 'node',
      sourceKind: 'INVENTORY_SOURCE_KIND_OPENWRT_NETIFD',
      sourceKey: 'native',
      authorityId: 'auth-1',
      authorityEpoch: 'epoch-1',
      authorityGeneration: '1',
      bootId: 'boot-1',
      nativeVersion: 'ImmortalWrt 24.10.4',
      observationSha256: 'a'.repeat(64),
      sequence: '10',
      observedAt: '2026-12-21T08:06:42Z',
    },
    interface: {
      interfaceId: 'iface-tun2',
      identity: 'INVENTORY_INTERFACE_IDENTITY_UNCERTAIN',
      nativeConfigId: 'network/tun2',
      nativeName: 'tun2',
      nativeDescription: '',
      link: 'INVENTORY_LINK_STATE_UP',
      mtu: 1380,
      addressFamilies: ['ipv4', 'ipv6'],
    },
    identityResolution: { state: 'INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION' },
  };
  const refreshed = structuredClone(base);
  refreshed.observation.observationSha256 = 'b'.repeat(64);
  refreshed.observation.sequence = '11';
  refreshed.observation.observedAt = '2026-12-21T08:07:12Z';
  assert.equal(sameObservedInterfaceIdentity(base, refreshed), true);
  assert.equal(sameObservedInterfaceIdentity(base, structuredClone(base)), false);
  for (const mutate of [
    v => v.freshness = 'INVENTORY_FRESHNESS_STALE',
    v => v.identityResolution.state = 'INVENTORY_IDENTITY_STATE_CONFIRMED',
    v => v.observation.bootId = 'boot-2',
    v => v.observation.nativeVersion = 'ImmortalWrt 24.10.5',
    v => v.interface.nativeConfigId = 'network/tun3',
    v => v.interface.nativeName = 'tun3',
    v => v.interface.mtu = 1280,
    v => v.interface.addressFamilies = ['ipv4'],
    v => v.identityResolution.confirmation = { revision: '1' },
  ]) {
    const mutated = structuredClone(refreshed);
    mutate(mutated);
    assert.equal(sameObservedInterfaceIdentity(base, mutated), false);
  }

  const confirmedBase = structuredClone(base);
  confirmedBase.identityResolution = { state: 'INVENTORY_IDENTITY_STATE_CONFIRMED', confirmation: { revision: '1' } };
  confirmedBase.egressPaths = [{ observationId: 'path-v4', family: 'ipv4', nativeDevice: 'tun2', routingTable: 10002, gateway: '', metric: 0 }];
  const confirmedFresh = structuredClone(confirmedBase);
  confirmedFresh.observation.observationSha256 = 'c'.repeat(64);
  assert.equal(sameConfirmedEgressInterfaceEvidence(confirmedBase, confirmedFresh, ['path-v4']), true);
  for (const mutate of [
    v => v.identityResolution.state = 'INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION',
    v => v.identityResolution.confirmation.revision = '2',
    v => v.egressPaths[0].gateway = '192.0.2.1',
    v => v.egressPaths[0].routingTable = 10003,
    v => v.egressPaths[0].nativeDevice = 'tun3',
    v => v.egressPaths = [],
  ]) {
    const mutated = structuredClone(confirmedFresh);
    mutate(mutated);
    assert.equal(sameConfirmedEgressInterfaceEvidence(confirmedBase, mutated, ['path-v4']), false);
  }

  const inventoryPage = fs.readFileSync(path.join(__dirname, '../src/pages/inventory.tsx'), 'utf8');
  assert.match(inventoryPage, /original\.state === 'review' && attempt < 2 && error instanceof ControlError && error\.status === 409/);
  assert.match(inventoryPage, /sameObservedInterfaceIdentity\(activeRow, candidate\)/);
  assert.match(inventoryPage, /if \(failed && result\) \{[\s\S]*?setSelected\(undefined\);[\s\S]*?void load\(result\.query\);/);
  const egressDrawer = fs.readFileSync(path.join(__dirname, '../src/components/egress-registration.tsx'), 'utf8');
  assert.match(egressDrawer, /!unconfirmed && attempt < 2 && error instanceof ControlError && error\.status === 409 && activeReview\.selection && activeRow/);
  assert.match(egressDrawer, /sameConfirmedEgressInterfaceEvidence\(activeRow!, candidate, activeReview\.selection!\.pathIds\)/);
});
