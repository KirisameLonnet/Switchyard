import { SyDrawer, SyDrawerPresence, SyPermissionAccordion, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Checkbox, Collapse, Form, Input, Space, Steps, Table } from 'antd';
import { SyPopconfirm as Popconfirm, SyTooltip as Tooltip } from './popup-motion';
import createClient from 'openapi-fetch';
import type { ConsoleResource } from '../api/console-directory';
import { controlMessage, ControlError } from '../api/control';
import { resourceLabel } from '../api/resource-label';
import type { components, paths } from '../api/schema.gen';
import { HashChip, InlineStateBanner } from './clear-track';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';

type Schema = components['schemas'];
type Grant = Schema['switchyard.v1.TenantMemberGrant'];
type Member = Schema['switchyard.v1.TenantMember'] & { actorId: string };
type Change = Schema['switchyard.v1.TenantMemberChange'];
type Preview = Schema['switchyard.v1.PreviewTenantMemberChangeResponse'];
type MemberList = { revision: string; members: Member[] };
type Draft = { member?: Member; username: string; grants: string[] };
type Submission = { change: Change; planDigest: string; operationId: string; preview: Preview };
type PermissionResource = { id: string; kind: string; name: string; nameTooltip?: string; operations: string[] };

const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const labels: Record<string, string> = {
  'manage-tenant': '管理成员权限',
  'nodes.enroll': '接入节点',
  'inventory.list-nodes': '查看节点列表',
  'inventory.list-interfaces': '查看接口',
  'inventory.confirm-interface': '确认接口',
  'inventory.list-subjects': '查看接入角色',
  'inventory.get-subject': '查看角色详情',
  'inventory.list-clients': '查看发现的设备',
  'inventory.register-client': '登记设备',
  'inventory.rename-subject': '修改设备名称',
  'inventory.list-egresses': '查看可用出口',
  'inventory.get-observation': '查看设备采集结果',
  'intent.get-current': '查看配置',
  'commit-intent': '提交配置变更',
  'operation.list-commit-work': '查看安装记录',
  'operation.get-commit-work': '查看安装详情',
  'operation.get-commit-work-artifact': '查看安装的规则',
  'audit.list-events': '查看审计记录',
  'audit.get-event': '查看审计详情',
};
const readWorkOperations = ['operation.list-commit-work', 'operation.get-commit-work', 'operation.get-commit-work-artifact', 'audit.list-events', 'audit.get-event'];
const operationsByKind: Record<string, string[]> = {
  scope: ['manage-tenant', 'nodes.enroll', 'inventory.list-nodes'],
  node: ['inventory.list-interfaces', 'inventory.confirm-interface', 'inventory.list-subjects', 'inventory.list-clients',
    'inventory.register-client', 'inventory.rename-subject', 'inventory.get-observation', 'audit.list-events', 'audit.get-event'],
  policy: ['intent.get-current', 'commit-intent', 'inventory.list-egresses', ...readWorkOperations],
  'role-binding': ['intent.get-current', 'commit-intent', ...readWorkOperations],
  'object-library': ['intent.get-current', 'commit-intent', ...readWorkOperations],
  'egress-target': ['intent.get-current', 'commit-intent', ...readWorkOperations],
};
const accountStates: Record<string, string> = { active: '已启用', disabled: '已停用', pending: '密码处理中' };
const modules = [
  { kind: 'scope', title: '租户管理', fallback: '当前租户' },
  { kind: 'node', title: '节点与接口', fallback: '未命名节点' },
  { kind: 'role-binding', title: '接入角色', fallback: '未命名角色' },
  { kind: 'policy', title: '策略包', fallback: '未命名策略包' },
  { kind: 'object-library', title: '对象库', fallback: '未命名对象库' },
  { kind: 'egress-target', title: '稳定出口', fallback: '未命名出口' },
  { kind: 'other', title: '其他资源', fallback: '未命名资源' },
];
const basicRead = new Set(['inventory.list-nodes', 'inventory.list-interfaces', 'inventory.list-clients', 'inventory.list-subjects',
  'inventory.get-subject', 'inventory.list-egresses', 'intent.get-current']);
const basicWrite = new Set(['nodes.enroll', 'inventory.confirm-interface', 'inventory.register-client', 'inventory.rename-subject', 'commit-intent']);
const encodeGrant = (grant: Grant) => JSON.stringify([grant.resourceId, grant.operation]);
const permissionKey = (resourceId: string, operation: string) => encodeGrant({ resourceId, operation });
function decodeGrant(value: string): Grant {
  const [resourceId, operation] = JSON.parse(value);
  return { resourceId, operation };
}

function memberLabel(member: Schema['switchyard.v1.TenantMember'], resources: ConsoleResource[]) {
  if (member.username) return member.username;
  if (!member.actorId?.startsWith('mtls:v1:')) return '未命名账户';
  if (!member.serviceNodeId) return `服务账户 · …${member.actorId.slice(-8)}`;
  const node = resources.find(resource => resource.kind === 'node' && resource.resourceId === member.serviceNodeId);
  return `${node?.alias || member.serviceNodeId} · 服务账户`;
}

function permissionResources(tenantId: string, resources: ConsoleResource[], retained: Grant[]) {
  const rows = new Map<string, PermissionResource>();
  for (const resource of resources) {
    const kind = resource.resourceId === tenantId ? 'scope' : resource.kind || 'other';
    const group = modules.find(module => module.kind === kind) ?? modules[modules.length - 1];
    const operations = [...new Set([...resource.operations, ...(operationsByKind[kind] ?? [])])].filter(operation => labels[operation]);
    const shortenedNode = kind === 'node' && !resource.alias && /^node-[0-9a-f]{32,}$/i.test(resource.resourceId);
    const nodeName = shortenedNode ? `节点 · …${resource.resourceId.slice(-8)}` : resource.alias || resource.resourceId;
    const name = kind === 'scope' ? '当前租户' : kind === 'node' ? nodeName :
      kind === 'other' ? resource.alias || group.fallback : resourceLabel(resource, resources);
    rows.set(resource.resourceId, { id: resource.resourceId, kind: group.kind, name, nameTooltip: shortenedNode ? resource.resourceId : undefined, operations });
  }
  for (const { resourceId, operation } of retained) {
    const row = rows.get(resourceId) ?? { id: resourceId, kind: 'other', name: '目录外资源', operations: [] };
    if (!row.operations.includes(operation)) row.operations.push(operation);
    rows.set(resourceId, row);
  }
  return [...rows.values()].filter(row => row.operations.length).sort((left, right) => left.name.localeCompare(right.name));
}

function ResourcePermissions({ rows, selected, onChange }: { rows: PermissionResource[]; selected: string[]; onChange: (next: string[]) => void }) {
  const granted = new Set(selected);
  function update(resource: PermissionResource, operations: string[], checked: boolean) {
    const next = new Set(granted);
    for (const operation of operations) {
      const key = permissionKey(resource.id, operation);
      if (checked) next.add(key); else next.delete(key);
    }
    onChange([...next]);
  }
  function groupToggle(resource: PermissionResource, operations: Set<string>, label: string) {
    const available = resource.operations.filter(operation => operations.has(operation));
    if (!available.length) return <span className="sy-settings-muted">—</span>;
    const count = available.filter(operation => granted.has(permissionKey(resource.id, operation))).length;
    return <Checkbox aria-label={`${label} ${resource.name}`} checked={count === available.length} indeterminate={count > 0 && count < available.length}
      onChange={event => update(resource, available, event.target.checked)} />;
  }
  return <SyPermissionAccordion items={modules.flatMap(module => {
    const group = rows.filter(row => row.kind === module.kind);
    if (!group.length) return [];
    const count = group.filter(row => row.operations.some(operation => granted.has(permissionKey(row.id, operation)))).length;
    return [{ key: module.kind, label: module.title, extra: count ? <span className="sy-permission-count">已选 {count} 个资源</span> : null,
      children: <Table<PermissionResource> className="sy-table sy-permission-table" rowKey="id" dataSource={group} size="small" pagination={false} tableLayout="fixed"
        columns={[
          { title: '资源', key: 'name', render: (_, row) => <Tooltip title={row.nameTooltip} trigger={['hover', 'focus']}>
            <span className="sy-permission-resource-name" tabIndex={row.nameTooltip ? 0 : undefined}>{row.name}</span>
          </Tooltip> },
          { title: '查看', key: 'read', align: 'center', width: 72, render: (_, row) => groupToggle(row, basicRead, '查看') },
          { title: '变更', key: 'write', align: 'center', width: 72, render: (_, row) => groupToggle(row, basicWrite, '变更') },
        ]}
        expandable={{
          expandIconColumnIndex: 3,
          columnWidth: 92,
          expandIcon: ({ expanded, onExpand, record }) => <Button type="link" aria-expanded={expanded}
            aria-label={`${expanded ? '收起' : '查看'}${record.name}的详细权限`} onClick={event => onExpand(record, event)}>{expanded ? '收起' : '详细权限'}</Button>,
          expandedRowRender: row => <div className="sy-permission-detail">
            <div className="sy-permission-options" role="group" aria-label={`${row.name}的操作`}>
              {row.operations.map(operation => <Checkbox key={operation} checked={granted.has(permissionKey(row.id, operation))}
                onChange={event => update(row, [operation], event.target.checked)}>{labels[operation] ?? '其他操作权限'}</Checkbox>)}
            </div>
            <Collapse ghost size="small" items={[{ key: 'id', label: '技术详情', children: <HashChip label="资源编号" value={row.id} /> }]} />
          </div>,
        }} />,
    }];
  })} />;
}

function assertOK(response: Response, error?: unknown) {
  if (response.ok) return;
  const reason = typeof error === 'object' && error && 'reason' in error ? error.reason : undefined;
  const message = reason === 'LAST_ADMINISTRATOR' ? '租户至少需要保留一名已启用的管理员。' :
    reason === 'NO_MEMBER_CHANGE' ? '当前权限没有变化。' :
    reason === 'MEMBER_NOT_FOUND' ? '没有找到可以加入租户的账户。' :
    reason === 'MEMBER_CHANGE_CONFLICT' ? '权限刚刚更新，请刷新后重新预览。' : undefined;
  throw Object.assign(new ControlError(response.status), { userMessage: message });
}

function errorMessage(error: unknown) {
  return error instanceof ControlError && 'userMessage' in error && typeof error.userMessage === 'string' ?
    error.userMessage : controlMessage(error);
}

export function TenantMembers({ tenantId, resources }: { tenantId: string; resources: ConsoleResource[] }) {
  const [list, setList] = useState<MemberList>();
  const [problem, setProblem] = useState<unknown>();
  const [draft, setDraft] = useState<Draft>();
  const [submission, setSubmission] = useState<Submission>();
  const [editProblem, setEditProblem] = useState<unknown>();
  const [needsRetry, setNeedsRetry] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const lifetime = useRef<AbortController>();
  const requestInProgress = useRef(false);

  async function refresh(signal: AbortSignal): Promise<MemberList | undefined> {
    setLoading(true);
    setProblem(undefined);
    try {
      const result = await client.GET('/v1/tenant-members', { params: { query: { tenantId } }, signal });
      assertOK(result.response, result.error);
      const data = result.data;
      if (data?.tenantId !== tenantId || !data.authorizationRevision || !/^[1-9][0-9]*$/.test(data.authorizationRevision) ||
          data.members?.some(member => !member.actorId)) throw new Error('Invalid tenant members');
      if (signal.aborted) return;
      const next = { revision: data.authorizationRevision, members: (data.members ?? []) as Member[] };
      setList(next);
      return next;
    } catch (error) {
      if (signal.aborted) return;
      setList(undefined);
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void refresh(controller.signal);
    return () => controller.abort();
  }, [tenantId]);

  const permissionRows = permissionResources(tenantId, resources, draft?.member?.grants ?? []);
  const resourceName = (resourceId: string) => permissionRows.find(row => row.id === resourceId)?.name || '目录外资源';
  const close = () => { setDraft(undefined); setSubmission(undefined); setEditProblem(undefined); setNeedsRetry(false); };

  async function changeMember(action: 'preview' | 'submit') {
    const signal = lifetime.current?.signal;
    if (!signal || requestInProgress.current || !draft || !list) return;
    requestInProgress.current = true;
    setBusy(true);
    setEditProblem(undefined);
    try {
      if (action === 'submit') {
        if (!submission) return;
        const { change, planDigest, operationId } = submission;
        const result = await client.POST('/v1/tenant-members:submit', { body: { change, planDigest, operationId }, signal });
        assertOK(result.response, result.error);
        if (!result.data?.authorizationRevision) throw new Error('Missing authorization revision');
        if (signal.aborted) return;
        close();
        await refresh(signal);
      } else {
        const change: Change = {
          tenantId, expectedRevision: list.revision,
          ...(draft.member ? { actorId: draft.member.actorId } : { username: draft.username.trim() }),
          grants: draft.grants.map(decodeGrant),
        };
        const result = await client.POST('/v1/tenant-members:preview', { body: { change }, signal });
        assertOK(result.response, result.error);
        if (!result.data?.planDigest || !result.data.after?.actorId) throw new Error('Invalid membership preview');
        if (!signal.aborted) setSubmission({ change, planDigest: result.data.planDigest, operationId: crypto.randomUUID(), preview: result.data });
      }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [401, 403].includes(error.status)) {
        close();
        setList(undefined);
        setProblem(error);
        if (error.status === 401) location.replace('/login');
      } else if (action === 'submit' && (!(error instanceof ControlError) || error.status >= 500)) {
        setNeedsRetry(true);
      } else {
        setEditProblem(error);
        if (error instanceof ControlError && error.status === 409 && action === 'submit') setSubmission(undefined);
      }
    } finally {
      requestInProgress.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  const reviewedMember = draft?.member ?? submission?.preview.after;
  const current = submission?.preview.before?.grants ?? [];
  const next = submission?.preview.after?.grants ?? [];
  const changed = (left: Grant[], right: Grant[]) => left.filter(grant => !right.some(other => encodeGrant(grant) === encodeGrant(other)));
  const summaries: { title: string; grants: Grant[] }[] = [
    { title: '新增权限', grants: changed(next, current) }, { title: '移除权限', grants: changed(current, next) },
  ];
  return <section className="sy-surface sy-install-detail" aria-label="租户成员">
    <div className="sy-members-toolbar">
      <div className="sy-governance-heading"><h2>租户成员</h2><span>权限仅在当前租户生效</span></div>
      <Space>
        {lifetime.current && <Button disabled={loading || !!draft} onClick={() => void refresh(lifetime.current!.signal)}>刷新</Button>}
        {list && <Button type="primary" disabled={loading} onClick={() => setDraft({ username: '', grants: [] })}>添加成员</Button>}
      </Space>
    </div>
    {problem !== undefined && <InlineStateBanner status="unknown" title={errorMessage(problem)} />}
    <Table className="sy-table" rowKey="actorId" pagination={false} size="small" loading={loading} dataSource={list?.members ?? []}
      locale={{ emptyText: '暂无成员' }} columns={[
        { title: '账户', key: 'account', render: (_, member) => <strong>{memberLabel(member, resources)}</strong> },
        { title: '账户状态', key: 'state', render: (_, member) => accountStates[member.accountState ?? ''] || '—' },
        { title: '授权范围', key: 'grants', render: (_, member) => {
          const assigned = member.grants ?? [];
          return assigned.some(grant => grant.resourceId === tenantId && grant.operation === 'manage-tenant') ?
            '租户管理员' : `${new Set(assigned.map(grant => grant.resourceId)).size} 个授权资源`;
        } },
        { title: '操作', key: 'action', render: (_, member) => <Button type="link" onClick={() =>
          setDraft({ member, username: member.username ?? '', grants: (member.grants ?? []).map(encodeGrant) })
        }>管理权限</Button> },
      ]} />
    <SyDrawerPresence>{draft && <SyDrawer rootClassName="sy-drawer" title={draft.member ? '管理成员权限' : '添加成员'} open width={680}
      onClose={!busy && !needsRetry ? close : undefined} closable={!busy && !needsRetry} keyboard={!busy && !needsRetry} maskClosable={!busy && !needsRetry}
      footer={<div className="sy-binding-footer"><Space>
        {needsRetry ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => {
          close();
          if (lifetime.current) void refresh(lifetime.current.signal);
        }} okText="关闭" cancelText="继续查看"><Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
          <Button disabled={busy} onClick={submission ? () => { setSubmission(undefined); setEditProblem(undefined); } : close}>{submission ? '返回修改' : '取消'}</Button>}
        <Button type="primary" loading={busy} disabled={loading || !list || !draft.member && (!draft.username.trim() || !draft.grants.length)}
          onClick={() => void changeMember(submission ? 'submit' : 'preview')}>
          {needsRetry ? '重试本次提交' : submission ? '确认变更' : '预览变更'}
        </Button>
      </Space></div>}>
      <div className="sy-binding-flow">
        <Steps size="small" current={submission ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
        {needsRetry && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">{ACK_UNKNOWN_MESSAGE}</InlineStateBanner>}
        {editProblem !== undefined && <InlineStateBanner status="stale" title={errorMessage(editProblem)}>
          {editProblem instanceof ControlError && editProblem.status === 409 && !submission && <Button size="small" onClick={() => {
            const signal = lifetime.current?.signal;
            if (!signal || !list) return;
            const before = draft.member?.grants ?? [];
            const added = changed(draft.grants.map(decodeGrant), before);
            const removed = changed(before, draft.grants.map(decodeGrant));
            void refresh(signal).then(latest => {
              if (!latest) return;
              const member = latest.members.find(item => item.actorId === draft.member?.actorId);
              if (draft.member && !member) { close(); return; }
              const merged = [...changed(member?.grants ?? [], removed), ...added];
              setDraft({ ...draft, member, grants: [...new Set(merged.map(encodeGrant))] });
              setEditProblem(undefined);
            });
          }}>刷新权限</Button>}
        </InlineStateBanner>}
        <SyStepSlide step={submission ? 'review' : 'config'} index={Number(!!submission)}>{submission ? <>
          <div className="sy-governance-review">
            <h3>{reviewedMember && memberLabel(reviewedMember, resources)}</h3>
            {summaries.filter(summary => summary.grants.length).map(summary => <section key={summary.title}>
              <h4>{summary.title}</h4>
              <ul>{[...new Set(summary.grants.map(grant => grant.resourceId))].map(id => <li key={id}>
                <strong>{resourceName(id)}</strong><span>{summary.grants.filter(grant => grant.resourceId === id).map(grant => labels[grant.operation] ?? '其他操作权限').join('、')}</span>
              </li>)}</ul>
            </section>)}
            {!next.length && <InlineStateBanner status="pending" title="确认后，此账户将失去在当前租户的访问权限。" />}
          </div>
          <Collapse className="sy-technical" items={[{ key: 'technical', label: '技术详情', children: <Space wrap>
            {submission.preview.after?.actorId && <HashChip label="账户编号" value={submission.preview.after.actorId} />}
            <HashChip label="授权修订" value={submission.change.expectedRevision} />
            <HashChip label="变更摘要" value={submission.planDigest} />
            {needsRetry && <HashChip label="排障请求号" value={submission.operationId} />}
          </Space> }]} />
        </> : <Form layout="vertical" requiredMark={false}>
          <Form.Item label="账户">{draft.member ? <strong>{memberLabel(draft.member, resources)}</strong> : <Input value={draft.username} maxLength={64}
            onChange={event => setDraft({ ...draft, username: event.target.value })} placeholder="输入已有账户的登录名" />}</Form.Item>
          <Form.Item label="资源权限">
            <ResourcePermissions rows={permissionRows} selected={draft.grants} onChange={grants => setDraft({ ...draft, grants })} />
          </Form.Item>
          {draft.member && <Collapse className="sy-technical" size="small" items={[{ key: 'identity', label: '技术详情',
            children: <HashChip label="账户编号" value={draft.member.actorId} /> }]} />}
        </Form>}</SyStepSlide>
      </div>
    </SyDrawer>}</SyDrawerPresence>
  </section>;
}
