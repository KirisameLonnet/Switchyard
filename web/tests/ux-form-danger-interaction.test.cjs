const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

const webRoot = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(webRoot, file), 'utf8');

function loadTsxExports(file) {
  const source = read(file);
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
    },
  }).outputText;
  const mod = new Module(file);
  const originalRequire = mod.require.bind(mod);
  mod.require = request => {
    if (request === 'react/jsx-runtime') return { jsx: () => null, jsxs: () => null, Fragment: Symbol('Fragment') };
    if (request === 'react' || request === 'antd' || request === '@ant-design/icons' || request.startsWith('.')) {
      return new Proxy({}, { get: () => () => null });
    }
    return originalRequire(request);
  };
  mod._compile(compiled, file);
  return mod.exports;
}

test('shouldOpenDiscoveredRow opens on row cells and ignores interactive controls', () => {
  const { shouldOpenDiscoveredRow } = loadTsxExports('src/components/discovered-clients.tsx');
  assert.equal(typeof shouldOpenDiscoveredRow, 'function');

  const cell = { closest: () => null };
  const buttonChild = { closest: sel => (sel.includes('button') ? {} : null) };
  const checkboxChild = { closest: sel => (sel.includes('.ant-checkbox-wrapper') ? {} : null) };
  const linkChild = { closest: sel => (sel.includes('a') ? {} : null) };
  const roleButton = { closest: sel => (sel.includes('[role="button"]') ? {} : null) };

  assert.equal(shouldOpenDiscoveredRow(null), true);
  assert.equal(shouldOpenDiscoveredRow(cell), true);
  assert.equal(shouldOpenDiscoveredRow(buttonChild), false);
  assert.equal(shouldOpenDiscoveredRow(checkboxChild), false);
  assert.equal(shouldOpenDiscoveredRow(linkChild), false);
  assert.equal(shouldOpenDiscoveredRow(roleButton), false);
});

test('form validation, lookup, policy rule and traffic diagnostic guidance are complete in Chinese', () => {
  const layout = read('src/components/console-layout.tsx');
  assert.match(layout, /message:\s*'请选择对象'/);
  assert.match(layout, /placeholder="粘贴以 work- 开头的提交编号"/);
  assert.match(layout, /可在提交结果或安装记录的「技术详情」中复制/);

  const dnsSources = read('src/components/dns-rule-sources.tsx');
  assert.match(dnsSources, /message:\s*'请输入规则源名称'/);
  assert.match(dnsSources, /message:\s*'请选择文件格式'/);
  assert.match(dnsSources, /message:\s*'请填写上游版本号（如发布日期）'/);
  assert.match(dnsSources, /message:\s*'请输入以 https:\/\/ 开头的有效地址'/);
  assert.match(dnsSources, /不超过 1 MB（1024 KB）/);
  assert.match(dnsSources, /规则文件超过 1 MB（1024 KB）上限/);

  const policies = read('src/pages/policies.tsx');
  assert.match(policies, /按顺序首条命中，未命中按默认动作处理/);
  assert.match(policies, /从草稿中删除这条规则？/);
  assert.match(policies, /仅修改当前草稿，需预览并确认下发后才会生效/);
  assert.match(policies, /尚未创建策略包/);
  assert.match(policies, />新建策略包<\/Button>\}<\/Empty>/);
  for (const selector of ['添加规则', '保存草稿', '预览首个版本', '确认并下发']) {
    assert.ok(policies.includes(selector), `policies.tsx must preserve selector: ${selector}`);
  }

  const editor = read('src/components/policy-rule-editor.tsx');
  assert.match(editor, /同时满足（AND）/);
  assert.match(editor, /留空表示不限/);
  for (const selector of ['下一步', '保存到草稿']) {
    assert.ok(editor.includes(selector), `policy-rule-editor.tsx must preserve selector: ${selector}`);
  }

  const traffic = read('src/components/traffic-diagnostic.tsx');
  assert.match(traffic, /若排查域名，请先前往<a href=\{dnsURL\}>DNS 排查<\/a>解析得到 IP，再填入目标 IP/);
  assert.match(traffic, /aria-label="目的 IP"/);
});

test('discovered clients supports empty-state guidance, single-click and Enter key row opening', () => {
  const discovered = read('src/components/discovered-clients.tsx');
  assert.doesNotMatch(discovered, /onDoubleClick/);
  assert.match(discovered, /tabIndex:\s*0/);
  assert.match(discovered, /onClick:\s*event => \{[\s\S]*shouldOpenDiscoveredRow\(event\.target\)/);
  assert.match(discovered, /onKeyDown:\s*event => \{[\s\S]*event\.key === 'Enter'[\s\S]*shouldOpenDiscoveredRow\(event\.target\)/);
  assert.match(discovered, /暂无可查询的节点。请先在「节点与接口」接入节点/);
  assert.match(discovered, /前往节点与接口/);
  assert.match(discovered, /暂未发现终端设备。请确认节点在线且局域网或 WireGuard 下有活跃设备/);
});

test('ack_unknown abandon popconfirm copy is unified across all write drawers', () => {
  const expectedTitle = '关闭后无法继续重试本次提交（不会撤回可能已生效的变更）';
  for (const file of [
    'src/components/node-retirement.tsx',
    'src/pages/policies.tsx',
    'src/components/object-library-name.tsx',
    'src/components/domain-groups.tsx',
    'src/components/dns-rule-sources.tsx',
    'src/components/egress-registration.tsx',
    'src/components/role-alias-editor.tsx',
    'src/components/local-accounts.tsx',
    'src/components/password-change.tsx',
  ]) {
    const source = read(file);
    assert.ok(source.includes(expectedTitle), `${file} should use unified abandon popconfirm title`);
    assert.match(source, /okText="放弃并关闭"/, file);
    assert.match(source, /cancelText="继续核对"/, file);
  }
});

test('all .sy-binding-impact containers include InfoCircleOutlined icon and high-risk actions use danger', () => {
  for (const file of [
    'src/components/node-retirement.tsx',
    'src/pages/policies.tsx',
    'src/components/policy-rule-editor.tsx',
    'src/components/object-library-name.tsx',
    'src/components/domain-groups.tsx',
    'src/components/dns-rule-sources.tsx',
    'src/components/egress-registration.tsx',
    'src/components/device-policy-batch.tsx',
    'src/components/native-policy-import.tsx',
    'src/components/discovered-clients.tsx',
  ]) {
    const source = read(file);
    const matches = [...source.matchAll(/<div className="sy-binding-impact"[^>]*>([\s\S]{0,120})/g)];
    assert.ok(matches.length > 0, `${file} should contain .sy-binding-impact`);
    for (const match of matches) {
      assert.match(match[1], /<InfoCircleOutlined\b/, `${file} .sy-binding-impact must include InfoCircleOutlined`);
    }
  }

  const egress = read('src/components/egress-registration.tsx');
  assert.match(egress, /danger=\{\!\!review\?\.archive\}/);
  assert.match(egress, /归档后将从稳定出口列表隐藏/);
  assert.match(egress, /历史版本与审计记录仍可查询/);
  assert.match(egress, /设备现有连接不受影响/);

  const accounts = read('src/components/local-accounts.tsx');
  assert.match(accounts, /danger=\{\!\!selection && \(action\.mode === 'disable' \|\| action\.mode === 'reset'\)\}/);

  const policies = read('src/pages/policies.tsx');
  assert.match(policies, /okButtonProps=\{\{\s*danger:\s*true\s*\}\}/);
  assert.match(policies, /danger=\{packageAction\.mode === 'archive'\}/);
});

test('modified files comply with icsm-1334 glossary without forbidden terms', () => {
  const forbidden = [/\bCIDR\b/, /\bRule ID\b/, /\bWork ID\b/, /回报/, /回读/];
  for (const file of [
    'src/components/console-layout.tsx',
    'src/components/dns-rule-sources.tsx',
    'src/pages/policies.tsx',
    'src/components/policy-rule-editor.tsx',
    'src/components/traffic-diagnostic.tsx',
    'src/components/discovered-clients.tsx',
    'src/components/node-retirement.tsx',
    'src/components/object-library-name.tsx',
    'src/components/domain-groups.tsx',
    'src/components/egress-registration.tsx',
    'src/components/role-alias-editor.tsx',
    'src/components/local-accounts.tsx',
    'src/components/password-change.tsx',
    'src/components/device-policy-batch.tsx',
    'src/components/native-policy-import.tsx',
  ]) {
    const source = read(file);
    for (const pattern of forbidden) {
      assert.doesNotMatch(source, pattern, `${file} should not contain ${pattern}`);
    }
  }
});
