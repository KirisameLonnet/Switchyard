import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Drawer, Input, Modal, Select, Space, Table, Tabs, Tag } from 'antd';
import { SearchOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, logout } from '../api/control';
import { confirmInterface, confirmationRequest, inventoryMessage, listInventory } from '../api/inventory';
import type { CatalogItem, CatalogKind, CatalogPage, ConfirmationRequest, InventoryQuery, ObservedInterface } from '../api/inventory';
import { ConsoleLayout } from '../components/console-layout';
import { BindingWorkbench } from '../components/binding-workbench';
import { CursorPager, FloatingBatchBar, PathRibbon } from '../components/clear-track';
import { bindingStatus, getBindings, roleSubject, subjectKey, type BindingSummary } from '../api/role-binding';

type Fields = { tenantId: string; nodeId?: string; namespaceId?: string; ingressPointId?: string };
type Result = { query: InventoryQuery; page: CatalogPage; token?: string; previousTokens: (string | undefined)[]; stale?: boolean };
type Consent = { row: ObservedInterface; request: ConfirmationRequest; problem?: unknown; state: 'review' | 'unknown' | 'failed' };
const fresh = 'INVENTORY_FRESHNESS_FRESH';
const identityLabels: Record<string, string> = {
  INVENTORY_IDENTITY_STATE_UNOBSERVED: '尚无观察', INVENTORY_IDENTITY_STATE_MISSING: '接口已缺失', INVENTORY_IDENTITY_STATE_STALE: '确认依据已过期',
  INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION: '需要身份确认', INVENTORY_IDENTITY_STATE_CONFIRMED: '身份已确认',
};
const managementLabels: Record<string, string> = { MANAGEMENT_STATE_UNMANAGED: '未托管', MANAGEMENT_STATE_MANAGED: '已托管' };
const sourceLabels: Record<string, string> = { INVENTORY_SOURCE_KIND_LINUX_NETLINK: 'Linux netlink', INVENTORY_SOURCE_KIND_OPENWRT_NETIFD: 'OpenWrt netifd', INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD: 'OPNsense configd' };
const linkLabels: Record<string, string> = { INVENTORY_LINK_STATE_UP: '链路 up', INVENTORY_LINK_STATE_DOWN: '链路 down' };
const value = (text?: string) => text || '未知';
const label = (labels: Record<string, string>, key?: string, fallback = '未知') => key && Object.hasOwn(labels, key) ? labels[key] : fallback;
const scopeURL = (route: string, tenantId?: string, nodeId?: string) => `${route}?${new URLSearchParams({ tenantId: tenantId ?? '', ...(nodeId ? { nodeId } : {}) })}`;

export default function InventoryPage() {
  const directory = useConsoleDirectory();
  const roles = location.pathname === '/subjects';
  const [kind, setKind] = useState<CatalogKind>(() => roles ? 'subjects' : new URLSearchParams(location.search).get('nodeId') ? 'interfaces' : 'nodes');
  const [nodeFilter, setNodeFilter] = useState('');
  const [namespaceFilter, setNamespaceFilter] = useState('');
  const [nodeSearch, setNodeSearch] = useState('');
  const [result, setResult] = useState<Result>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState<'load' | 'confirm' | 'logout'>();
  const [selected, setSelected] = useState<ObservedInterface>();
  const [consent, setConsent] = useState<Consent>();
  const [notice, setNotice] = useState<string>();
  const [bindings, setBindings] = useState<BindingSummary[]>([]);
  const [selectedRoles, setSelectedRoles] = useState<CatalogItem[]>([]);
  const [workbench, setWorkbench] = useState<CatalogItem[]>();
  const [roleNode, setRoleNode] = useState('');
  const [roleSearch, setRoleSearch] = useState('');
  const [clock, setClock] = useState(Date.now());
  const sequence = useRef(0);
  const request = useRef<AbortController>();
  const [initial] = useState(() => {
    const params = new URLSearchParams(location.search);
    return Object.fromEntries(['tenantId', 'nodeId'].map(key => [key, params.get(key)?.slice(0, 1024) ?? '']));
  });
  useEffect(() => {
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => { clearInterval(timer); sequence.current++; request.current?.abort(); };
  }, []);
  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const operation = kind === 'subjects' ? 'inventory.list-subjects' : 'inventory.list-interfaces';
    const nodes = directory.resources.filter(r => r.operations.includes(operation));
    const nodeId = nodeFilter || initial.nodeId || nodes[0]?.resourceId || '';
    setNodeFilter(nodeId);
    if (roles) setRoleNode(nodeId);
    if (kind === 'nodes' || nodeId) void search({ tenantId: directory.tenantId, nodeId });
  }, [directory, kind]);

  function clear() {
    sequence.current++;
    request.current?.abort();
    setBindings([]); setSelectedRoles([]); setWorkbench(undefined);
    setResult(undefined); setSelected(undefined); setConsent(undefined); setProblem(undefined); setNotice(undefined); setBusy(undefined);
  }

  function nextRequest() {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    return { controller, current: ++sequence.current };
  }

  async function load(query: InventoryQuery, token?: string, previousTokens: (string | undefined)[] = [], previous?: Result) {
    const { controller, current } = nextRequest();
    setBusy('load'); setProblem(undefined); setSelected(undefined); setResult(previous);
    setBindings([]); setSelectedRoles([]);
    try {
      const page = await listInventory(query, controller.signal, token);
      if (current !== sequence.current) return;
      if (token && previous && page.snapshotHash !== previous.page.snapshotHash) throw new ControlError(409);
      setResult({ query, token, previousTokens, page });
      if (query.kind === 'subjects') {
        try {
          const summaries = await getBindings(page.items.map(roleSubject), controller.signal);
          if (current === sequence.current) setBindings(summaries);
        } catch (error) {
          if (current !== sequence.current) return;
          if (error instanceof ControlError && [401, 403, 404].includes(error.status)) throw error;
        }
      }
    } catch (error) {
      if (current !== sequence.current) return;
      setProblem(error);
      // A failed refresh retains a labelled last observation. Losing access,
      // scope, or snapshot continuity removes protected rows immediately.
      setResult(previous && !token && !(error instanceof ControlError && [400, 401, 403, 404, 409].includes(error.status)) ? { ...previous, stale: true } : undefined);
    } finally { if (current === sequence.current) setBusy(undefined); }
  }

  function search(fields: Fields) {
    const query: InventoryQuery = { tenantId: directory.tenantId, kind,
      ...(kind !== 'nodes' ? { nodeId: fields.nodeId?.trim() } : {}),
      ...(kind === 'interfaces' && fields.namespaceId?.trim() ? { namespaceId: fields.namespaceId.trim() } : {}),
      ...(kind === 'subjects' && fields.ingressPointId?.trim() ? { ingressPointId: fields.ingressPointId.trim() } : {}),
    };
    setNotice(undefined);
    return load(query);
  }

  function openNode(row: CatalogItem) {
    clear(); setNodeFilter(row.node?.nodeId ?? ''); setNamespaceFilter(''); setKind('interfaces');
  }

  function review(row: ObservedInterface) {
    try { setConsent({ row, request: confirmationRequest(row, crypto.randomUUID()), state: 'review' }); }
    catch (error) { setProblem(error); }
  }

  async function commitConfirmation() {
    if (!consent || !result) return;
    const original = consent, previous = result;
    const { controller, current } = nextRequest(); setBusy('confirm');
    try {
      const saved = await confirmInterface(original.request, controller.signal);
      if (current !== sequence.current) return;
      setConsent(undefined); setSelected(undefined);
      setNotice(`已保存身份确认 r${saved.revision}`);
      await load(previous.query);
    } catch (error) {
      if (current !== sequence.current) return;
      const rejected = error instanceof ControlError && [400, 401, 403, 409, 412].includes(error.status);
      if (error instanceof ControlError && [401, 403].includes(error.status)) {
        setConsent(undefined); setResult(undefined); setSelected(undefined); setProblem(error);
      } else { setConsent({ ...original, problem: error, state: rejected ? 'failed' : 'unknown' }); }
    } finally { if (current === sequence.current) setBusy(undefined); }
  }

  async function exitSession() {
    const { current } = nextRequest(); setBusy('logout');
    try { await logout(); location.assign('/login'); }
    catch (error) { if (current === sequence.current) { setProblem(error); setResult(undefined); setSelected(undefined); setConsent(undefined); setBusy(undefined); } }
  }

  const expired = !!result && (result.stale || clock - result.page.fetchedAt > 120000);
  const rowExpired = (row: ObservedInterface) => expired || row.freshness !== fresh || clock - Date.parse(row.observation?.observedAt ?? '') >= 120000;
  const canConfirm = (row: ObservedInterface) => !rowExpired(row) && !!row.observation?.nativeVersion && ['INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION', 'INVENTORY_IDENTITY_STATE_STALE'].includes(row.identityResolution?.state ?? '');
  const columns: ColumnsType<CatalogItem> = kind === 'nodes' ? [
    { title: '节点', key: 'node', render: (_, row) => value(row.node?.nodeId) },
    { title: '网络命名空间', key: 'namespace', render: (_, row) => value(row.node?.namespaceId) },
    { title: '操作', key: 'actions', render: (_, row) => <Space size={12}>
      <Button type="link" onClick={() => openNode(row)}>查看接口</Button>
      <a href={scopeURL('/subjects', result?.query.tenantId, row.node?.nodeId)}>查看角色</a>
    </Space> },
  ] : kind === 'subjects' ? [
    { title: '接入角色', key: 'identity', render: (_, row) => <span className="sy-ident__alias">{row.subject?.alias || '未设置别名'}</span> },
    { title: '接入路径', key: 'path', render: (_, row) => {
      const summary = bindings.find(binding => subjectKey(binding.subject) === subjectKey(roleSubject(row)));
      const policy = summary?.current?.binding.policy;
      return <PathRibbon node={{ alias: row.subject?.nodeId ?? '' }} accessPoint={{ alias: row.subject?.ingressPointId ?? '' }}
        policy={policy ? { alias: directory.resources.find(resource => resource.resourceId === policy.resourceId)?.alias || policy.resourceId, version: '版本 ' + policy.revision } : null} policyUnknown={!summary?.current} install={bindingStatus(summary)} />;
    } },
    { title: '', key: 'workbench', width: 110, render: (_, row) => {
      const binding = bindings.find(item => subjectKey(item.subject) === subjectKey(roleSubject(row)))?.current;
      return <Button size="small" disabled={!!busy} onClick={() => setWorkbench([row])}>{binding && !binding.binding.managed ? '绑定策略' : '管理绑定'}</Button>;
    } },
  ] : [
    { title: '原生名称', key: 'name', render: (_, row) => row.observedInterface?.interface?.nativeName },
    { title: '原生描述', key: 'description', render: (_, row) => row.observedInterface?.interface?.nativeDescription || '未设置' },
    { title: '接入点', key: 'point', render: (_, row) => row.observedInterface?.observation?.ingressPointId },
    { title: '地址族', key: 'families', render: (_, row) => row.observedInterface?.interface?.addressFamilies?.join('、') || '未知' },
    { title: '观察', key: 'freshness', render: (_, row) => <Tag>{rowExpired(row.observedInterface!) ? '观察已过期或未知' : '观察新鲜'}</Tag> },
    { title: '身份', key: 'identity', render: (_, row) => rowExpired(row.observedInterface!) ? '确认需重新核验' : label(identityLabels, row.observedInterface?.identityResolution?.state, '身份未知') },
    { title: '详情', key: 'details', render: (_, row) => <Button type="link" disabled={!!busy} aria-label={`查看接口 ${row.observedInterface?.interface?.nativeName}`} onClick={() => setSelected(row.observedInterface)}>查看</Button> },
  ];

  return <ConsoleLayout directory={directory} page={roles ? 'subjects' : 'nodes'} context={[directory.tenantId, ...(result?.query.nodeId ? [result.query.nodeId] : [])]}
    busy={!!busy || !!workbench} loggingOut={busy === 'logout'} onLogout={exitSession}>
    <h1>{roles ? '接入角色' : '节点与接口'}</h1>
    {!roles && <Tabs activeKey={kind} onChange={key => { clear(); setKind(key as CatalogKind); }} items={[{ key: 'nodes', label: '节点' }, { key: 'interfaces', label: '接口' }]} />}
    {problem !== undefined && <Alert className="policy-alert" type="warning" showIcon message={inventoryMessage(problem)} action={problem instanceof ControlError && problem.status === 401 ? <Button type="link" href="/login">重新登录</Button> : undefined} />}
    {notice && <Alert className="policy-alert" type="info" showIcon message={notice} />}
    <div className="sy-surface"><div className="sy-toolbar">
      {roles ? <div className="sy-role-filters">
        <Select aria-label="节点" value={roleNode || undefined} disabled={!!workbench} options={directory.resources.filter(resource => resource.operations.includes('inventory.list-subjects')).map(resource => ({ value: resource.resourceId, label: resource.alias || resource.resourceId }))}
          onChange={nodeId => { clear(); setRoleNode(nodeId); setRoleSearch(''); void search({ tenantId: directory.tenantId, nodeId }); }} />
        <Input aria-label="搜索角色或接入点" placeholder="搜索本页角色、接入点" prefix={<SearchOutlined />} allowClear value={roleSearch} disabled={!!workbench}
          onChange={event => { setRoleSearch(event.target.value); setSelectedRoles([]); }} />
        <Button aria-label="刷新" disabled={!roleNode || !!busy || !!workbench} loading={busy === 'load'} onClick={() => void search({ tenantId: directory.tenantId, nodeId: roleNode })}>刷新</Button>
      </div> : <div className="sy-role-filters">
        {kind === 'nodes' ? <Input aria-label="搜索节点" placeholder="搜索本页节点、命名空间" prefix={<SearchOutlined />} allowClear value={nodeSearch}
          onChange={event => setNodeSearch(event.target.value)} /> : <>
          <Select aria-label="节点" value={nodeFilter || undefined} disabled={!!consent}
            options={directory.resources.filter(r => r.operations.includes('inventory.list-interfaces')).map(r => ({ label: r.alias || r.resourceId, value: r.resourceId }))}
            onChange={nodeId => { clear(); setNodeFilter(nodeId); setNamespaceFilter(''); void search({ tenantId: directory.tenantId, nodeId }); }} />
          <Input aria-label="命名空间筛选" placeholder="按命名空间筛选（回车）" allowClear maxLength={1024} value={namespaceFilter} disabled={!!consent}
            onChange={event => { setNamespaceFilter(event.target.value); if (!event.target.value) { clear(); void search({ tenantId: directory.tenantId, nodeId: nodeFilter }); } }}
            onPressEnter={() => { clear(); void search({ tenantId: directory.tenantId, nodeId: nodeFilter, namespaceId: namespaceFilter }); }} />
        </>}
        <Button aria-label="刷新" loading={busy === 'load'} disabled={!!busy || !!consent || (kind === 'interfaces' && !nodeFilter)}
          onClick={() => result && (result.query.namespaceId ?? '') === namespaceFilter.trim() ? void load(result.query, undefined, [], result) : void search({ tenantId: directory.tenantId, nodeId: nodeFilter, namespaceId: namespaceFilter })}>刷新</Button>
      </div>}
    </div>
    {result && <>
      {kind === 'interfaces' && expired && <Alert className="policy-alert" type="warning" showIcon message="清单已过期，以下为上次查询结果；身份确认已停用。" />}
      {!result.page.complete && <Alert className="policy-alert" type="warning" showIcon message="观察尚不完整，不能据此判断该范围没有资源。" />}
      <Table<CatalogItem> className="sy-table" size="small" rowKey="id" dataSource={result.page.items.filter(row => kind !== 'nodes' || !nodeSearch.trim() || [row.node?.nodeId, row.node?.namespaceId].some(value => value?.toLocaleLowerCase().includes(nodeSearch.trim().toLocaleLowerCase()))).filter(row => !roles || !roleSearch.trim() || [row.subject?.alias, row.subject?.ingressPointId].some(value => value?.toLocaleLowerCase().includes(roleSearch.trim().toLocaleLowerCase())))} columns={columns} pagination={false} scroll={{ x: 850 }} loading={busy === 'load'}
        rowClassName={roles || kind === 'nodes' ? 'sy-role-row' : undefined} onRow={roles || kind === 'nodes' ? row => ({ tabIndex: 0, onClick: event => { if (!busy && !(event.target as HTMLElement).closest('button,a,input,.ant-checkbox-wrapper')) roles ? setWorkbench([row]) : openNode(row); }, onKeyDown: event => { if (!busy && event.target === event.currentTarget && event.key === 'Enter') roles ? setWorkbench([row]) : openNode(row); } }) : undefined}
        rowSelection={kind === 'subjects' ? { selectedRowKeys: selectedRoles.map(row => row.id!), onChange: (_, rows) => setSelectedRoles(rows), getCheckboxProps: () => ({ disabled: !!busy || !!workbench }) } : undefined}
        locale={{ emptyText: result.page.complete ? '该范围没有记录' : '尚无完整观察' }} />
      <CursorPager pageSize={8} pageSizeOptions={[8]} onPageSize={() => {}} sortHint={`本页 ${result.page.items.length} 条`}
        hasPrev={!busy && !consent && !workbench && result.previousTokens.length > 0} hasNext={!busy && !consent && !workbench && !!result.page.nextPageToken}
        onPrev={() => void load(result.query, result.previousTokens.at(-1), result.previousTokens.slice(0, -1), result)}
        onNext={() => void load(result.query, result.page.nextPageToken, [...result.previousTokens, result.token], result)} />
    </>}
    </div>
    {roles && !workbench && <FloatingBatchBar count={selectedRoles.length} onClear={() => setSelectedRoles([])}><Button type="primary" disabled={!!busy} onClick={() => setWorkbench(selectedRoles)}>绑定策略</Button></FloatingBatchBar>}
    {workbench && <BindingWorkbench roles={workbench} resources={directory.resources} onClose={() => { setWorkbench(undefined); if (result) void load(result.query, result.token, result.previousTokens, result); }}
      onAccessLost={error => { clear(); setProblem(error); }} />}
    <Drawer title="接口详情" width={620} open={!!selected} onClose={() => setSelected(undefined)} extra={selected && <Button disabled={!!busy || !canConfirm(selected)} onClick={() => review(selected)}>确认接口身份</Button>}>
      {selected && <>
        <Descriptions column={1} bordered size="small" items={[
          { key: 'id', label: '接口 ID', children: selected.interface?.interfaceId },
          { key: 'name', label: '原生名称', children: selected.interface?.nativeName },
          { key: 'description', label: '原生描述', children: selected.interface?.nativeDescription || '未设置' },
          { key: 'config', label: '原生配置引用', children: selected.interface?.nativeConfigId || '未提供' },
          { key: 'scope', label: '节点 / 命名空间 / 接入点', children: [selected.observation?.nodeId, selected.observation?.namespaceId, selected.observation?.ingressPointId].join(' / ') },
          { key: 'source', label: '来源', children: `${label(sourceLabels, selected.observation?.sourceKind)} / ${value(selected.observation?.sourceKey)}` },
          { key: 'version', label: '原生版本', children: value(selected.observation?.nativeVersion) },
          { key: 'families', label: '地址族', children: selected.interface?.addressFamilies?.join('、') || '未知' },
          { key: 'link', label: '链路观察', children: label(linkLabels, selected.interface?.link, '链路未知') },
          { key: 'mtu', label: 'MTU', children: selected.interface?.mtu || '未知' },
          { key: 'time', label: '最后观察时间', children: selected.observation?.observedAt },
          { key: 'freshness', label: '观察时效', children: rowExpired(selected) ? '观察已过期或未知' : '观察新鲜' },
          { key: 'visibility', label: '角色可见性', children: label({ INVENTORY_VISIBILITY_INDIVIDUAL: '逐角色', INVENTORY_VISIBILITY_AGGREGATE: '聚合入口' }, selected.observation?.visibility) },
          { key: 'identity', label: '身份确认', children: rowExpired(selected) ? '确认需重新核验' : label(identityLabels, selected.identityResolution?.state, '身份未知') },
          { key: 'revision', label: '确认修订', children: selected.identityResolution?.confirmation?.revision ?? '尚无确认' },
          { key: 'management', label: '原始托管状态', children: label(managementLabels, selected.interface?.managementState) },
        ]} />
      </>}
    </Drawer>
    <Modal title="确认接口身份" open={!!consent} closable={busy !== 'confirm' && consent?.state !== 'unknown'} maskClosable={false}
      cancelButtonProps={{ disabled: busy === 'confirm' || consent?.state === 'unknown' }} cancelText="取消" onCancel={() => setConsent(undefined)}
      okText={consent?.state === 'unknown' ? '重试原确认请求' : '保存身份确认'} okButtonProps={{ disabled: consent?.state === 'failed' }} confirmLoading={busy === 'confirm'} onOk={commitConfirmation}>
      {consent && <>
        <p>确认 {consent.row.interface?.nativeName} 对应当前节点和接入点的接口 ID {consent.request.interfaceId}。</p>
        <p>依据观察时间：{consent.row.observation?.observedAt}；当前确认修订：{consent.request.expectedRevision}。</p>
        <p>确认不会绑定策略或修改原生接口；接口重建、启动或版本变化后需要重新核验。</p>
        {consent.state === 'unknown' && <Alert type="warning" showIcon message="操作结果未知。重试将保留相同操作号与观察依据，避免重复确认。" />}
        {consent.problem !== undefined && <Alert type="warning" showIcon message={inventoryMessage(consent.problem)} />}
      </>}
    </Modal>
  </ConsoleLayout>;
}
