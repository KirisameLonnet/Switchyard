const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

function load(relative) {
  const source = fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const mod = new Module(relative);
  mod.require = name => {
    throw new Error(`Unexpected runtime dependency ${name}`);
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

const read = relative => fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');

test('summarizeConditionItems and formatConditionSummary collapse lists above threshold', () => {
  const {
    DEFAULT_VISIBLE_CONDITIONS,
    FILTER_CONDITION_THRESHOLD,
    summarizeConditionItems,
    formatConditionSummary,
  } = load('src/components/policy-condition-summary-state.ts');

  assert.equal(DEFAULT_VISIBLE_CONDITIONS, 3);
  assert.equal(FILTER_CONDITION_THRESHOLD, 20);

  assert.deepEqual(summarizeConditionItems([]), {
    empty: true,
    visible: [],
    remaining: 0,
    total: 0,
    collapsed: false,
  });
  assert.equal(formatConditionSummary([]), '不限');
  assert.equal(formatConditionSummary([], '不限来源'), '不限来源');

  const small = ['10.0.0.1/32', '10.0.0.2/32', '10.0.0.3/32'];
  assert.deepEqual(summarizeConditionItems(small), {
    empty: false,
    visible: small,
    remaining: 0,
    total: 3,
    collapsed: false,
  });
  assert.equal(formatConditionSummary(small), '10.0.0.1/32、10.0.0.2/32、10.0.0.3/32');

  const four = [...small, '10.0.0.4/32'];
  assert.deepEqual(summarizeConditionItems(four), {
    empty: false,
    visible: small,
    remaining: 1,
    total: 4,
    collapsed: true,
  });
  assert.equal(formatConditionSummary(four), '10.0.0.1/32、10.0.0.2/32、10.0.0.3/32 等共 4 项');

  const large = Array.from({ length: 3972 }, (_, i) => `198.18.${Math.floor(i / 256)}.${i % 256}/32`);
  const summary = summarizeConditionItems(large);
  assert.equal(summary.visible.length, 3);
  assert.equal(summary.remaining, 3969);
  assert.equal(summary.total, 3972);
  assert.equal(summary.collapsed, true);
  assert.ok(formatConditionSummary(large).endsWith('等共 3972 项'));
});

test('filterConditionItems matches case-insensitively and preserves full list on empty query', () => {
  const { filterConditionItems } = load('src/components/policy-condition-summary-state.ts');
  const items = ['192.168.1.1/32', '116.224.0.0/12', 'Example-Group', 'claude.ai'];

  assert.deepEqual(filterConditionItems(items, ''), items);
  assert.deepEqual(filterConditionItems(items, '   '), items);
  assert.deepEqual(filterConditionItems(items, '116.224'), ['116.224.0.0/12']);
  assert.deepEqual(filterConditionItems(items, 'example'), ['Example-Group']);
  assert.deepEqual(filterConditionItems(items, 'CLAUDE'), ['claude.ai']);
  assert.deepEqual(filterConditionItems(items, 'nonexistent'), []);
});

test('policy display surfaces use PolicyConditionSummary and follow glossary rules', () => {
  for (const file of [
    'src/pages/policies.tsx',
    'src/components/policy-rule-editor.tsx',
    'src/components/policy-history.tsx',
  ]) {
    assert.ok(read(file).includes('PolicyConditionSummary'), `${file} must use PolicyConditionSummary`);
  }

  const forbidden = [/\bCIDR\b/, /\bRule ID\b/, /\bWork ID\b/, /回报/, /回读/];
  for (const file of [
    'src/components/policy-condition-summary-state.ts',
    'src/components/policy-condition-summary.tsx',
  ]) {
    const content = read(file);
    for (const pattern of forbidden) {
      assert.doesNotMatch(content, pattern, `${file} contains forbidden term ${pattern}`);
    }
  }
});
