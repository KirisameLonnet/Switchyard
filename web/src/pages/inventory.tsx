import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Descriptions, Drawer, Input, Modal, Select, Space, Table, Tabs } from 'antd';
import { InfoCircleOutlined, SearchOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, logout } from '../api/control';
import { confirmInterface, confirmationRequest, inventoryMessage, listInventory } from '../api/inventory';
import type { CatalogItem, CatalogKind, CatalogPage, ConfirmationRequest, InventoryQuery, ObservedInterface } from '../api/inventory';
import { ConsoleLayout } from '../components/console-layout';
import { BindingWorkbench } from '../components/binding-workbench';
import { DiscoveredClients } from '../components/discovered-clients';
import { CursorPager, FloatingBatchBar, HashChip, InlineStateBanner, PathRibbon, StatusBadge } from '../components/clear-track';
import { bindingStatus, getBindings, roleSubject, subjectKey, type BindingSummary } from '../api/role-binding';

type Fields = { tenantId: string; nodeId?: string; namespaceId?: string; ingressPointId?: string };
type Result = { query: InventoryQuery; page: CatalogPage; token?: string; previousTokens: (string | undefined)[]; stale?: boolean };
type Consent = { row: ObservedInterface; request: ConfirmationRequest; problem?: unknown; state: 'review' | 'unknown' | 'failed' };
const fresh = 'INVENTORY_FRESHNESS_FRESH';
const identityLabels: Record<string, string> = {
  INVENTORY_IDENTITY_STATE_UNOBSERVED: '暂未采集', INVENTORY_IDENTITY_STATE_MISSING: '接口已缺失', INVENTORY_IDENTITY_STATE_STALE: '需重新确认',
  INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION: '待确认', INVENTORY_IDENTITY_STATE_CONFIRMED: '已确认',
};
const managementLabels: Record<string, string> = { MANAGEMENT_STATE_UNMANAGED: '未接管', MANAGEMENT_STATE_MANAGED: '已接管' };
const sourceLabels: Record<string, string> = { INVENTORY_SOURCE_KIND_LINUX_NETLINK: 'Linux netlink', INVENTORY_SOURCE_KIND_OPENWRT_NETIFD: 'OpenWrt netifd', INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD: 'OPNsense configd' };
const linkLabels: Record<string, string> = { INVENTORY_LINK_STATE_UP: '已连通', INVENTORY_LINK_STATE_DOWN: '未连通' };
const formatFamilies = (families?: string[]) => families?.map(family => family === 'ipv4' ? 'IPv4' : family === 'ipv6' ? 'IPv6' : family).join(' / ') || '未知';
const value = (text?: string) => text || '未知';
const label = (labels: Record<string, string>, key?: string, fallback = '未知') => key && Object.hasOwn(labels, key) ? labels[key] : fallback;
const scopeURL = (route: string, tenantId?: string, nodeId?: string) => `${route}?${new URLSearchParams({ tenantId: tenantId ?? '', ...(nodeId ? { nodeId } : {}) })}`;

export default function InventoryPage() {
  const directory = useConsoleDirectory();
  const roles = location.pathname === '/subjects';
  const [subjectTab, setSubjectTab] = useState('registered');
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
    if (roles && subjectTab === 'discovered') return;
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const operation = kind === 'subjects' ? 'inventory.list-subjects' : 'inventory.list-interfaces';
    const nodes = directory.resources.filter(r => r.operations.includes(operation));
    const nodeId = nodeFilter || initial.nodeId || nodes[0]?.resourceId || '';
    setNodeFilter(nodeId);
    if (roles) setRoleNode(nodeId);
    if (kind === 'nodes' || nodeId) void search({ tenantId: directory.tenantId, nodeId });
  }, [directory, kind, subjectTab]);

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
      setNotice('已保存接口确认');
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
    { title: '操作', key: 'actions', render: (_, row) => <Space size={16}>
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
    { title: '接口名称', key: 'name', render: (_, row) => row.observedInterface?.interface?.nativeName },
    { title: '说明', key: 'description', render: (_, row) => row.observedInterface?.interface?.nativeDescription || '—' },
    { title: '接入点', key: 'point', render: (_, row) => row.observedInterface?.observation?.ingressPointId },
    { title: 'IP 类型', key: 'families', render: (_, row) => formatFamilies(row.observedInterface?.interface?.addressFamilies) },
    { title: '采集状态', key: 'freshness', render: (_, row) => <StatusBadge status={rowExpired(row.observedInterface!) ? 'stale' : 'confirmed'} label={rowExpired(row.observedInterface!) ? '已过期' : '正常'} /> },
    { title: '确认状态', key: 'identity', render: (_, row) => rowExpired(row.observedInterface!) ? '需重新确认' : label(identityLabels, row.observedInterface?.identityResolution?.state, '状态未知') },
    { title: '操作', key: 'details', render: (_, row) => <Button type="link" disabled={!!busy} aria-label={`查看接口 ${row.observedInterface?.interface?.nativeName}`} onClick={() => setSelected(row.observedInterface)}>查看</Button> },
  ];

  const roleTabs = roles && <Tabs activeKey={subjectTab} onChange={key => { clear(); setSubjectTab(key); }} items={[{ key: 'registered', label: '已登记角色' }, { key: 'discovered', label: '发现的设备' }]} />;
  if (roles && subjectTab === 'discovered') return <ConsoleLayout directory={directory} page="subjects" context={[directory.tenantId]} busy={false} loggingOut={busy === 'logout'} onLogout={exitSession}>
    <h1>接入角色</h1>{roleTabs}
    {!directory.loading && !directory.problem && <DiscoveredClients key={directory.tenantId} tenantId={directory.tenantId} nodes={directory.resources} />}
  </ConsoleLayout>;
  return <ConsoleLayout directory={directory} page={roles ? 'subjects' : 'nodes'} context={[directory.tenantId, ...(result?.query.nodeId ? [result.query.nodeId] : [])]}
    busy={!!busy || !!workbench} loggingOut={busy === 'logout'} onLogout={exitSession}>
    <h1>{roles ? '接入角色' : '节点与接口'}</h1>
    {roleTabs}
    {!roles && <Tabs activeKey={kind} onChange={key => { clear(); setKind(key as CatalogKind); }} items={[{ key: 'nodes', label: '节点' }, { key: 'interfaces', label: '接口' }]} />}
    {problem !== undefined && <div className="policy-alert"><InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={inventoryMessage(problem)} actions={problem instanceof ControlError && problem.status === 401 ? <Button type="link" href="/login">重新登录</Button> : undefined} /></div>}
    {notice && <div className="policy-alert"><InlineStateBanner status="confirmed" title={notice} /></div>}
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
      {kind === 'interfaces' && expired && <div className="sy-install-message"><InlineStateBanner status="stale" title="清单已过期，以下为上次查询结果；已停用接口确认。" /></div>}
      {!result.page.complete && <div className="sy-install-message"><InlineStateBanner status="unknown" title="采集尚不完整，当前列表不代表全部范围。" /></div>}
      <Table<CatalogItem> className="sy-table" size="small" rowKey="id" dataSource={result.page.items.filter(row => kind !== 'nodes' || !nodeSearch.trim() || [row.node?.nodeId, row.node?.namespaceId].some(value => value?.toLocaleLowerCase().includes(nodeSearch.trim().toLocaleLowerCase()))).filter(row => !roles || !roleSearch.trim() || [row.subject?.alias, row.subject?.ingressPointId].some(value => value?.toLocaleLowerCase().includes(roleSearch.trim().toLocaleLowerCase())))} columns={columns} pagination={false} scroll={{ x: 850 }} loading={busy === 'load'}
        rowClassName={roles || kind === 'nodes' ? 'sy-role-row' : undefined} onRow={roles || kind === 'nodes' ? row => ({ tabIndex: 0, onClick: event => { if (!busy && !(event.target as HTMLElement).closest('button,a,input,.ant-checkbox-wrapper')) roles ? setWorkbench([row]) : openNode(row); }, onKeyDown: event => { if (!busy && event.target === event.currentTarget && event.key === 'Enter') roles ? setWorkbench([row]) : openNode(row); } }) : undefined}
        rowSelection={kind === 'subjects' ? { selectedRowKeys: selectedRoles.map(row => row.id!), onChange: (_, rows) => setSelectedRoles(rows), getCheckboxProps: () => ({ disabled: !!busy || !!workbench }) } : undefined}
        locale={{ emptyText: result.page.complete ? '该范围没有记录' : '暂未采集到完整记录' }} />
      <CursorPager pageSize={8} pageSizeOptions={[8]} onPageSize={() => {}} sortHint={`本页 ${result.page.items.length} 条`}
        hasPrev={!busy && !consent && !workbench && result.previousTokens.length > 0} hasNext={!busy && !consent && !workbench && !!result.page.nextPageToken}
        onPrev={() => void load(result.query, result.previousTokens.at(-1), result.previousTokens.slice(0, -1), result)}
        onNext={() => void load(result.query, result.page.nextPageToken, [...result.previousTokens, result.token], result)} />
    </>}
    </div>
    {roles && !workbench && <FloatingBatchBar count={selectedRoles.length} onClear={() => setSelectedRoles([])}><Button type="primary" disabled={!!busy} onClick={() => setWorkbench(selectedRoles)}>绑定策略</Button></FloatingBatchBar>}
    {workbench && <BindingWorkbench roles={workbench} resources={directory.resources} onClose={() => { setWorkbench(undefined); if (result) void load(result.query, result.token, result.previousTokens, result); }}
      onAccessLost={error => { clear(); setProblem(error); }} />}
    <Drawer rootClassName="sy-drawer" title="接口详情" width={620} open={!!selected} onClose={() => setSelected(undefined)} extra={selected && <Button type="primary" disabled={!!busy || !canConfirm(selected)} onClick={() => review(selected)}>确认此接口</Button>}>
      {selected && <div className="sy-binding-flow">
        <div className="sy-binding-identity">
          <strong>{selected.interface?.nativeName}</strong>
          <StatusBadge status={rowExpired(selected) ? 'stale' : 'confirmed'} label={rowExpired(selected) ? '采集已过期' : '采集正常'} />
        </div>
        <dl className="sy-detail-list">
          <div><dt>说明</dt><dd>{selected.interface?.nativeDescription || '未设置'}</dd></div>
          <div><dt>所属节点</dt><dd>{selected.observation?.nodeId || '未知'}</dd></div>
          <div><dt>命名空间</dt><dd>{selected.observation?.namespaceId || '未知'}</dd></div>
          <div><dt>接入点</dt><dd>{selected.observation?.ingressPointId || '未知'}</dd></div>
          <div><dt>IP 类型</dt><dd>{formatFamilies(selected.interface?.addressFamilies)}</dd></div>
          <div><dt>链路状态</dt><dd>{label(linkLabels, selected.interface?.link, '链路未知')}</dd></div>
          <div><dt>MTU</dt><dd>{selected.interface?.mtu || '未知'}</dd></div>
          <div><dt>最近采集</dt><dd>{selected.observation?.observedAt ? new Date(selected.observation.observedAt).toLocaleString('zh-CN', { hour12: false }) : '未知'}</dd></div>
          <div><dt>确认状态</dt><dd>{rowExpired(selected) ? '需重新确认' : label(identityLabels, selected.identityResolution?.state, '状态未知')}</dd></div>
        </dl>
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[
          { key: 'id', label: '接口 ID', children: selected.interface?.interfaceId ? <HashChip value={selected.interface.interfaceId} label="接口 ID" /> : '—' },
          { key: 'config', label: '配置引用', children: selected.interface?.nativeConfigId || '未提供' },
          { key: 'source', label: '采集来源', children: `${label(sourceLabels, selected.observation?.sourceKind)} / ${value(selected.observation?.sourceKey)}` },
          { key: 'version', label: '设备版本', children: value(selected.observation?.nativeVersion) },
          { key: 'revision', label: '确认版本', children: selected.identityResolution?.confirmation?.revision ? `版本 ${selected.identityResolution.confirmation.revision}` : '尚未确认' },
          { key: 'management', label: '接管状态', children: label(managementLabels, selected.interface?.managementState) },
          { key: 'visibility', label: '角色可见', children: label({ INVENTORY_VISIBILITY_INDIVIDUAL: '逐角色', INVENTORY_VISIBILITY_AGGREGATE: '聚合入口' }, selected.observation?.visibility) },
        ]} /> }]} />
      </div>}
    </Drawer>
    <Modal title="确认接口对应关系" open={!!consent} closable={busy !== 'confirm' && consent?.state !== 'unknown'} maskClosable={false}
      cancelButtonProps={{ disabled: busy === 'confirm' || consent?.state === 'unknown' }} cancelText="取消" onCancel={() => setConsent(undefined)}
      okText={consent?.state === 'unknown' ? '重试本次确认' : '确认并保存'} okButtonProps={{ disabled: consent?.state === 'failed' }} confirmLoading={busy === 'confirm'} onOk={commitConfirmation}>
      {consent && <div className="sy-binding-flow">
        <dl className="sy-detail-list">
          <div><dt>接口名称</dt><dd>{consent.row.interface?.nativeName}</dd></div>
          <div><dt>采集时间</dt><dd>{consent.row.observation?.observedAt ? new Date(consent.row.observation.observedAt).toLocaleString('zh-CN', { hour12: false }) : '未知'}</dd></div>
          <div><dt>确认版本</dt><dd>{consent.request.expectedRevision === '0' ? '首次确认' : `版本 ${consent.request.expectedRevision}`}</dd></div>
        </dl>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>仅记录平台与设备接口的对应关系，不会绑定策略或修改设备配置；接口重建、重启或版本变化后需重新确认。</span></div>
        {consent.state === 'unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次确认也许已经生效。重试会沿用原请求，不会重复确认。</InlineStateBanner>}
        {consent.problem !== undefined && <InlineStateBanner status="unknown" title={inventoryMessage(consent.problem)} />}
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[{ key: 'id', label: '接口 ID', children: <HashChip value={consent.request.interfaceId} label="接口 ID" /> }]} /> }]} />
      </div>}
    </Modal>
  </ConsoleLayout>;
}
