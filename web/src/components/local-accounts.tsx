import { SyDrawer, SyDrawerPresence } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Dropdown, Form, Input, Space, Steps, Table } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { components, paths } from '../api/schema.gen';
import { HashChip, InlineStateBanner } from './clear-track';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { validateNewPassword } from './password-change';

type Account = components['schemas']['switchyard.v1.LocalAccount'] & { username: string; credentialVersion: string };
type CredentialInput = { username?: string; password: string; confirmPassword: string };
type Action = { mode: 'create' | 'reset' | 'enable' | 'disable'; account?: Account; operationId: string };
type Selection = { username: string; password?: string };

const labels = { create: '创建账户', reset: '重置密码', enable: '启用账户', disable: '停用账户' };
const states: Record<string, string> = { active: '已启用', disabled: '已停用', pending: '密码处理中' };
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(18000)]),
}) });

function checkResult(response: Response, error?: unknown) {
  if (response.ok) return;
  const reason = typeof error === 'object' && error && 'reason' in error ? error.reason : undefined;
  const message = reason === 'LAST_ADMINISTRATOR' ? '此账户是至少一个租户的最后一名管理员。请先为这些租户指定另一名管理员。' :
    reason === 'ACCOUNT_CHANGE_CONFLICT' ? '账户状态已更新，请重新检查后操作。' :
    reason === 'ACCOUNT_RESET_PENDING' ? '服务器正在核对本次改密。可继续重试本次提交。' :
    reason === 'CREDENTIAL_OPERATIONS_UNAVAILABLE' ? '当前仅支持启用和停用账户。' :
    reason === 'ACCOUNT_INPUT_REJECTED' ? '无法使用这个账户名或密码，请修改后再试。' : undefined;
  throw Object.assign(new ControlError(response.status), { userMessage: message, reason });
}

function failureMessage(problem: unknown) {
  return problem instanceof ControlError && 'userMessage' in problem && typeof problem.userMessage === 'string' ?
    problem.userMessage : controlMessage(problem);
}

export function LocalAccounts() {
  const [accounts, setAccounts] = useState<Account[]>();
  const [cursor, setCursor] = useState<string>();
  const [credentialOperations, setCredentialOperations] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [action, setAction] = useState<Action>();
  const [selection, setSelection] = useState<Selection>();
  const [actionProblem, setActionProblem] = useState<unknown>();
  const [awaiting, setAwaiting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(false);
  const [form] = Form.useForm<CredentialInput>();
  const lifetime = useRef<AbortController>();
  const working = useRef(false);

  async function load(signal: AbortSignal, pageToken?: string) {
    setLoading(true);
    setProblem(undefined);
    try {
      const result = await client.GET('/v1/local-accounts', { params: { query: { pageToken } }, signal });
      checkResult(result.response, result.error);
      if (result.data?.accounts?.some(account => !account.username || !account.credentialVersion || !/^[1-9][0-9]*$/.test(account.credentialVersion))) {
        throw new Error('Invalid account response');
      }
      if (!signal.aborted) {
        const next = (result.data?.accounts ?? []) as Account[];
        setAccounts(previous => pageToken ?
          [...new Map([...(previous ?? []), ...next].map(account => [account.username, account])).values()] : next);
        setCursor(result.data?.nextPageToken);
        setCredentialOperations(result.data?.credentialOperationsAvailable === true);
      }
    } catch (error) {
      if (signal.aborted) return;
      setAccounts(undefined); setCursor(undefined); setCredentialOperations(false); setProblem(error);
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    } finally { if (!signal.aborted) setLoading(false); }
  }
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load(controller.signal);
    return () => controller.abort();
  }, []);

  const close = () => {
    form.resetFields(); setAction(undefined); setSelection(undefined); setActionProblem(undefined); setAwaiting(false);
  };
  function start(mode: Action['mode'], account?: Account) {
    setAction({ mode, account, operationId: crypto.randomUUID() });
    setSelection(undefined);
  }
  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !action || !selection || working.current) return;
    working.current = true;
    setBusy(true); setActionProblem(undefined);
    const { username, password } = selection;
    const { account, mode, operationId } = action;
    try {
      const result = mode === 'create' && password ? await client.POST('/v1/local-accounts:create', {
        body: { username, password, operationId }, signal,
      }) : mode === 'reset' && password ? await client.POST('/v1/local-accounts:resetPassword', {
        body: { username, password, operationId }, signal,
      }) : account && (mode === 'enable' || mode === 'disable') ? await client.POST('/v1/local-accounts:setEnabled', {
        body: { username, enabled: mode === 'enable', operationId, expectedCredentialVersion: account.credentialVersion }, signal,
      }) : undefined;
      if (!result) throw new Error('Missing account change');
      checkResult(result.response, result.error);
      if (result.data?.account?.username !== username) throw new Error('Unexpected account result');
      if (signal.aborted) return;
      close();
      await load(signal);
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [401, 403].includes(error.status)) {
        close(); setAccounts(undefined); setProblem(error);
        if (error.status === 401) location.replace('/login');
      } else {
        setActionProblem(error);
        setAwaiting(!(error instanceof ControlError) || error.status >= 500 && (!('reason' in error) || error.reason !== 'CREDENTIAL_OPERATIONS_UNAVAILABLE'));
      }
    } finally { working.current = false; if (!signal.aborted) setBusy(false); }
  }

  if (!accounts) return problem !== undefined && (!(problem instanceof ControlError) || ![401, 403, 404].includes(problem.status)) ?
    <InlineStateBanner status="unknown" title="账户列表暂时无法读取。" actions={<Button onClick={() => lifetime.current && void load(lifetime.current.signal)}>重试</Button>} /> : null;
  const credentialAction = action?.mode === 'create' || action?.mode === 'reset';
  const transfer = action?.mode === 'disable' ? '停用后，此账户会退出登录，并失去所有租户的访问权限。' :
    action?.mode === 'enable' ? '启用后，此账户可重新登录，并恢复已有的租户权限。' :
    action?.mode === 'reset' ? '新密码会用于此账户访问的所有租户。其当前会话将退出。' :
    '创建后，可在租户成员中为此账户分配权限。';

  return <section className="sy-surface sy-install-detail" aria-label="平台账户">
    <div className="sy-members-toolbar"><div className="sy-governance-heading"><h2>平台账户</h2>
      <span>账户状态适用于所有租户</span></div>
      {credentialOperations && <Button disabled={loading || !!action} onClick={() => start('create')}>创建账户</Button>}
    </div>
    {!credentialOperations && <p className="sy-governance-note">当前仅支持启用和停用账户。</p>}
    <Table<Account> className="sy-table" rowKey="username" dataSource={accounts} loading={loading} pagination={false} size="small" columns={[
      { title: '登录名', dataIndex: 'username', render: (username, account) => <div className="sy-governance-account"><strong>{username}</strong>
        {account.installationOwner && <span>平台负责人</span>}</div> },
      { title: '状态', key: 'state', render: (_, account) => states[account.state ?? ''] ?? '—' },
      { title: '操作', key: 'action', render: (_, account) => account.installationOwner ? '—' : <Dropdown trigger={['click']} menu={{
        items: [
          ...(account.state !== 'pending' ? [{ key: account.state === 'disabled' ? 'enable' : 'disable', label: account.state === 'disabled' ? labels.enable : labels.disable }] : []),
          ...(credentialOperations && account.state === 'active' ? [{ key: 'reset', label: labels.reset }] : []),
        ], onClick: ({ key }) => start(key as Action['mode'], account),
      }} disabled={account.state === 'pending' || loading || !!action}><Button type="link">管理账户</Button></Dropdown> },
    ]} />
    {cursor && <Button disabled={loading || !!action} onClick={() => lifetime.current && void load(lifetime.current.signal, cursor)}>加载更多账户</Button>}
    <SyDrawerPresence>{action && <SyDrawer rootClassName="sy-drawer" open title={labels[action.mode]} width={540}
      onClose={busy || awaiting ? undefined : close} closable={!busy && !awaiting} keyboard={!busy && !awaiting} maskClosable={!busy && !awaiting}
      footer={<div className="sy-binding-footer"><Space>
        {awaiting ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => {
          close(); if (lifetime.current) void load(lifetime.current.signal);
        }} okText="放弃并关闭" cancelText="继续核对"><Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
          <Button disabled={busy} onClick={selection ? () => {
            setSelection(undefined); setActionProblem(undefined);
            setAction({ ...action, operationId: crypto.randomUUID() });
          } : close}>
            {selection ? '返回修改' : '取消'}
          </Button>}
        <Button type="primary" danger={!!selection && (action.mode === 'disable' || action.mode === 'reset')} loading={busy} onClick={() => {
          if (selection) { void submit(); return; }
          if (!credentialAction && action.account) { setSelection({ username: action.account.username }); return; }
          void form.validateFields().then(values => {
            setActionProblem(undefined);
            setSelection({ username: action.account?.username ?? values.username!.trim(), password: values.password });
          }).catch(() => {});
        }}>{awaiting ? '重试本次提交' : selection ? labels[action.mode] : '下一步'}</Button>
      </Space></div>}>
      <div className="sy-binding-flow">
        <Steps size="small" current={selection ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
        {actionProblem !== undefined && <InlineStateBanner status={awaiting ? 'ack_unknown' : 'unknown'} title={awaiting ? '未收到服务器确认' : failureMessage(actionProblem)}>
          {awaiting && ACK_UNKNOWN_MESSAGE}
        </InlineStateBanner>}
        {selection ? <>
          <div className="sy-governance-review"><h3>{selection.username}</h3><p>{transfer}</p></div>
          {(action.account?.actorId || awaiting) && <Collapse className="sy-technical" size="small" items={[{ key: 'technical', label: '技术详情', children: <Space wrap>
            {action.account?.actorId && <HashChip label="账户编号" value={action.account.actorId} />}
            {awaiting && <HashChip label="排障请求号" value={action.operationId} />}
          </Space> }]} />}
        </> : <Form form={form} layout="vertical" requiredMark={false}>
          {action.account ? <Form.Item label="登录名"><strong>{action.account.username}</strong></Form.Item> :
            <Form.Item name="username" label="登录名" rules={[{ required: true, message: '请输入登录名。' },
              { pattern: /^[a-z0-9._-]{3,64}$/, message: '用 3–64 个小写字母、数字、点、下划线或连字符。' }]}>
              <Input autoComplete="off" maxLength={64} />
            </Form.Item>}
          {credentialAction && <>
            <Form.Item name="password" label="新密码" rules={[{ validator: (_, value) => validateNewPassword(value) }]}>
              <Input.Password autoComplete="new-password" maxLength={72} />
            </Form.Item>
            <Form.Item name="confirmPassword" label="确认新密码" dependencies={['password']} rules={[{ required: true, message: '请再次输入新密码。' }, {
              validator: (_, value) => !value || value === form.getFieldValue('password') ? Promise.resolve() : Promise.reject(new Error('两次输入的密码不一致。')),
            }]}>
              <Input.Password autoComplete="new-password" maxLength={72} />
            </Form.Item>
          </>}
        </Form>}
      </div>
    </SyDrawer>}</SyDrawerPresence>
  </section>;
}
