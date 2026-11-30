const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');
const source = fs.readFileSync(path.join(__dirname, '../src/api/binding-installation.ts'), 'utf8');
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
const mod = new Module('binding-installation'); mod._compile(compiled, 'binding-installation.js');
const { readBindingInstallation } = mod.exports;
const digest = 'a'.repeat(64);
const fixture = () => ({ phase: 'ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED', desiredRevision: '7', assignedRevision: '7', confirmedRevision: '7', nodeId: 'native-node', namespaceId: 'native-namespace',
  observedDigest: digest, receiptDigest: 'b'.repeat(64), nativeHealth: 'ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED' });

test('durable binding confirmation does not imply fresh native health', () => {
  const row = readBindingInstallation(fixture(), '7');
  assert.equal(row.phase, 'confirmed'); assert.equal(row.nativeHealth, 'unobserved'); assert.equal(row.confirmedRevision, '7');
  for (const [wire, expected] of [['FRESH', 'fresh'], ['STALE', 'stale'], ['CONFLICTED', 'conflicted'], ['UNKNOWN', 'unknown']]) {
    const value = { ...fixture(), nativeHealth: `ROLE_BINDING_NATIVE_HEALTH_${wire}`, nativeObservedAt: '2026-12-01T00:00:00.123456789Z' };
    if (wire !== 'UNKNOWN') value.nativeDigest = wire === 'CONFLICTED' ? 'c'.repeat(64) : digest;
    const parsed = readBindingInstallation(value, '7');
    assert.equal(parsed.phase, 'confirmed'); assert.equal(parsed.nativeHealth, expected);
  }
});

test('binding parser preserves exact revisions and rejects contradictory installation/observation evidence', () => {
  const large = { ...fixture(), desiredRevision: '18446744073709551615', assignedRevision: '18446744073709551615', confirmedRevision: '18446744073709551615' };
  assert.equal(readBindingInstallation(large, large.desiredRevision).confirmedRevision, large.desiredRevision);
  for (const mutate of [v => v.assignedRevision = '6', v => v.confirmedRevision = '8', v => v.desiredRevision = 7,
    v => v.confirmedRevision = '18446744073709551616', v => v.receiptDigest = '', v => v.nodeId = '',
    v => v.nativeHealth = 'toString', v => v.nativeHealth = 'ROLE_BINDING_NATIVE_HEALTH_UNRECOGNIZED',
    v => { v.nativeHealth = 'ROLE_BINDING_NATIVE_HEALTH_FRESH'; },
    v => { v.nativeHealth = 'ROLE_BINDING_NATIVE_HEALTH_FRESH'; v.nativeObservedAt = '2026-02-30T00:00:00Z'; v.nativeDigest = digest; },
    v => { v.nativeHealth = 'ROLE_BINDING_NATIVE_HEALTH_CONFLICTED'; v.nativeObservedAt = '2026-12-01T00:00:00Z'; v.nativeDigest = digest; },
    v => { v.nativeHealth = 'ROLE_BINDING_NATIVE_HEALTH_FRESH'; v.nativeObservedAt = '2026-12-01T00:00:00Z'; v.nativeDigest = 'c'.repeat(64); }]) {
    const value = fixture(); mutate(value);
    assert.equal(readBindingInstallation(value, '7').phase, 'unknown');
  }
  const previous = { ...fixture(), desiredRevision: '8', phase: 'ROLE_BINDING_INSTALLATION_PHASE_SUPERSEDED' };
  assert.equal(readBindingInstallation(previous, '7').phase, 'superseded');
  const pending = { phase: 'ROLE_BINDING_INSTALLATION_PHASE_AWAITING_CONFIRMATION', desiredRevision: '7', assignedRevision: '7', nodeId: 'node', namespaceId: 'scope', nativeHealth: 'ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED' };
  assert.equal(readBindingInstallation(pending, '7').phase, 'awaiting');
});
