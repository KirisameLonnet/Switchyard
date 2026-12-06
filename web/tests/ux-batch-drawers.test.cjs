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

test('batch withdrawal separates mesh-managed devices from local unbind', () => {
  const { batchDeviceAction } = loadTypescript('src/components/device-policy-batch-state.ts');
  assert.equal(batchDeviceAction({ meshManaged: true }, 'unbind'), 'mesh-withdraw');
  assert.equal(batchDeviceAction({ meshManaged: true, binding: { managed: true } }, 'unbind'), 'mesh-withdraw');
  assert.equal(batchDeviceAction({ binding: { managed: true } }, 'unbind'), 'update');
  assert.equal(batchDeviceAction({}, 'unbind'), 'keep');
});

test('batch binding action depends on the selected published policy revision', () => {
  const { batchDeviceAction } = loadTypescript('src/components/device-policy-batch-state.ts');
  const target = { resourceId: 'policy-a', revision: '3' };
  assert.equal(batchDeviceAction({ binding: { managed: true, policy: target } }, 'bind', target), 'keep');
  assert.equal(batchDeviceAction({ binding: { managed: true, policy: { ...target, revision: '2' } } }, 'bind', target), 'update');
  assert.equal(batchDeviceAction({}, 'bind', target), 'update');
});

test('all four write drawers use the shared drawer with safe-area footer handling', () => {
  for (const file of [
    'src/components/client-registration.tsx',
    'src/components/role-alias-editor.tsx',
    'src/components/object-library-name.tsx',
    'src/components/local-accounts.tsx',
  ]) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.match(source, /<SyDrawer\b/, file);
    assert.doesNotMatch(source, /<Drawer\b/, file);
  }
  const motion = fs.readFileSync(path.join(__dirname, '../src/theme/motion.css'), 'utf8');
  assert.match(motion, /:is\(\.sy-drawer, \.sy-mobile-nav\) \.ant-drawer-footer[\s\S]*padding-bottom: calc\(12px \+ var\(--sy-safe-bottom\)\)/);
});

test('drawers without prior steps expose configuration and confirmation stages', () => {
  for (const file of ['src/components/role-alias-editor.tsx', 'src/components/object-library-name.tsx']) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.match(source, /<Steps\b/, file);
    assert.match(source, /title: '配置'/, file);
    assert.match(source, /title: '确认变更'/, file);
  }
});
