const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const Module = require('node:module');

function load(relative, dependencies = {}) {
  const source = fs.readFileSync(path.join(__dirname, '..', relative), 'utf8');
  const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText;
  const mod = new Module(relative);
  mod.require = name => {
    if (name in dependencies) return dependencies[name];
    throw new Error(`Unexpected runtime dependency ${name}`);
  };
  mod._compile(compiled, relative);
  return mod.exports;
}

const pfDependencies = () => ({
  '@ant-design/icons': { InfoCircleOutlined: () => null },
  antd: { Button: () => null, Form: Object.assign(() => null, { useForm: () => [{}] }), Input: () => null, Select: () => null },
  react: { forwardRef: fn => fn, useEffect: () => {}, useImperativeHandle: () => {}, useRef: () => ({ current: null }), useState: () => [undefined, () => {}] },
  'react/jsx-runtime': { jsx: () => null, jsxs: () => null, Fragment: null },
  '../api/control': { ControlError: class ControlError extends Error {}, controlMessage: () => '结果暂时无法确认，请稍后重试。' },
  './clear-track': { InlineStateBanner: () => null },
});

test('PF retirement peer cleanup states use user language', () => {
  const { peerCleanupView } = load('src/components/pf-scope-retirement.tsx', pfDependencies());
  assert.deepEqual(peerCleanupView('confirmed'), { status: 'confirmed', title: '对端路由器已完成转发清理' });
  assert.deepEqual(peerCleanupView('protected'), { status: 'in_progress', title: '对端已停止转发，正在清理旧规则' });
  assert.deepEqual(peerCleanupView(undefined), { status: 'pending', title: '正在等待对端路由器停止转发' });
});

test('PF retirement main path keeps Work/workId chip, bare Alert and jargon out', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src/components/pf-scope-retirement.tsx'), 'utf8');
  assert.equal(source.includes('<Alert'), false);
  assert.equal(source.includes('HashChip'), false);
  assert.equal(source.includes('type="primary"'), false, '正文不得再有实心主按钮，唯一主按钮属于抽屉底栏');
  for (const banned of ['退役 Work', '作用域', '签名确认', '原生状态未核实', '操作者声明，未经独立核验', '验证密码并退役']) {
    assert.equal(source.includes(banned), false, banned);
  }
  for (const required of ['强制停用失联 OPNsense 节点', '输入确认标识', '永久吊销后旧节点凭据无法恢复', 'ack_unknown', '未收到服务器确认', '重新输入密码']) {
    assert.equal(source.includes(required), true, required);
  }
});

test('node retirement drawer switches to the two-step PF flow, locks and completes', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src/components/node-retirement.tsx'), 'utf8');
  assert.equal(source.includes('填写隔离声明'), true);
  assert.equal(source.includes('确认永久停用'), true);
  assert.equal(source.includes('退役记录编号'), true, 'workId 下沉技术详情并改用用户语言标签');
  assert.equal(source.includes('>完成</Button>'), true);
  assert.equal(source.includes('onClose(true)'), true, '完成后关闭必须刷新节点列表');
  assert.equal(source.includes('ACK_UNKNOWN_MESSAGE'), true);
  assert.equal(source.includes('关闭后无法继续重试本次提交（不会撤回可能已生效的变更）'), true);
  assert.equal(source.includes('节点可能已经停用，关闭后请刷新核对。'), false);
  assert.equal(source.includes('请先在「接入角色」或「策略包」中解绑或撤下仍下发到该节点的策略'), true);
});