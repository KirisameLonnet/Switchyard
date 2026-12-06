import { SyDrawerPresence, SyEmptyDataSwap } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Empty, Input, Space, Table, Typography } from 'antd';
import { SearchOutlined } from '@ant-design/icons';
import { readConsoleDirectory, type ConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import { parseEgressPageIntent } from '../api/egress-onboarding';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner, StatusBadge } from '../components/clear-track';
import { EgressWorkbench } from '../components/egress-workbench';
import { EgressRegistrationDrawer } from '../components/egress-registration';

export type EgressEmptyState = {
  description: string;
  action?: { kind: 'clear-search' | 'create' | 'nodes'; label: string; href?: string; primary?: boolean };
  secondaryAction?: { label: string; href: string };
};

export function describeEgressEmptyState(input: {
  search: string;
  tenantId: string;
  canManageTenant: boolean;
  hasInterfaceNodes: boolean;
}): EgressEmptyState {
  const query = input.search.trim();
  if (query) {
    return {
      description: `没有匹配「${query}」的稳定出口。`,
      action: { kind: 'clear-search', label: '清空搜索' },
    };
  }
  const nodesHref = `/nodes?${new URLSearchParams({ tenantId: input.tenantId })}`;
  if (input.canManageTenant && input.hasInterfaceNodes) {
    return {
      description: '当前租户暂无稳定出口。新建前需先在「节点与接口」接入节点并确认外网接口，再在此新建稳定出口。',
      action: { kind: 'create', label: '新建稳定出口' },
      secondaryAction: { label: '前往节点与接口', href: nodesHref },
    };
  }
  if (input.canManageTenant) {
    return {
      description: '当前租户尚未接入节点，暂无法新建稳定出口。请先前往「节点与接口」接入节点并确认接口。',
      action: { kind: 'nodes', label: '前往接入节点', href: nodesHref, primary: true },
    };
  }
  return {
    description: '当前租户暂无可访问的稳定出口。需先由管理员接入节点、确认接口并新建稳定出口。',
  };
}

export default function EgressesPage() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<ConsoleResource>();
  const [creating, setCreating] = useState(false);
  const [prefillNodeId, setPrefillNodeId] = useState<string>();
  const [locked, setLocked] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  const initialIntent = useRef(parseEgressPageIntent(location.search));
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, []);
  async function refresh() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setSelected(undefined); setCreating(false); setPrefillNodeId(undefined); setProblem(undefined); setDirectory(old => ({ ...old, resources: [], loading: true }));
    try {
      const tenant = new URLSearchParams(location.search).get('tenantId') ?? '';
      const result = await readConsoleDirectory(tenant, abort.signal);
      if (!abort.signal.aborted) {
        setDirectory(result);
        const intent = initialIntent.current;
        initialIntent.current = {};
        if (intent.egressId && result.tenantId === tenant) setSelected(result.resources.find(resource => resource.kind === 'egress-target' &&
          resource.egressId === intent.egressId && ['ready', 'unpublished', 'registered'].includes(resource.availability ?? '')));
        else if (intent.create && (!tenant || result.tenantId === tenant)) {
          const allowed = result.resources.some(r => r.resourceId === result.tenantId && r.operations.includes('manage-tenant')) &&
            result.resources.some(r => r.operations.includes('inventory.list-interfaces'));
          if (allowed) {
            setPrefillNodeId(intent.create.nodeId);
            setCreating(true);
          }
        }
      }
    } catch (error) {
      if (abort.signal.aborted) return;
      setDirectory(old => ({ ...old, resources: [], loading: false, problem: error }));
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    }
  }
  function accessLost(error: unknown) {
    setSelected(undefined); setCreating(false); setLocked(false); setProblem(error);
    setDirectory(old => ({ ...old, resources: [] }));
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
  }
  const entries = directory.resources.filter(r => r.kind === 'egress-target' && r.availability !== 'archived' &&
    `${r.alias || ''} ${r.egressId || ''}`.toLowerCase().includes(search.toLowerCase()));
  const canManageTenant = directory.resources.some(r => r.resourceId === directory.tenantId && r.operations.includes('manage-tenant'));
  const hasInterfaceNodes = directory.resources.some(r => r.operations.includes('inventory.list-interfaces'));
  const canCreate = canManageTenant && hasInterfaceNodes;
  const emptyState = describeEgressEmptyState({ search, tenantId: directory.tenantId, canManageTenant, hasInterfaceNodes });
  const name = (r: ConsoleResource) => r.alias || r.egressId || `未初始化出口（…${r.resourceId.slice(-6)}）`;
  const available = (r: ConsoleResource) => !!r.egressId && ['ready', 'unpublished', 'registered'].includes(r.availability ?? '');
  const isRegistration = selected?.availability === 'registered';
  return <ConsoleLayout page="egresses" directory={directory} context={[directory.tenantId]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>稳定出口</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={controlMessage(problem)} />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters"><Input aria-label="搜索稳定出口" placeholder="搜索稳定出口…" prefix={<SearchOutlined />} value={search} disabled={locked} onChange={event => { setSearch(event.target.value); setSelected(undefined); }} style={{ width: 260 }} />
        <Button disabled={locked} onClick={() => void refresh()}>刷新</Button>
        {canCreate && <Button type="primary" disabled={locked || !!selected} onClick={() => { setPrefillNodeId(undefined); setCreating(true); }}>新建稳定出口</Button>}
      </div>
      <SyEmptyDataSwap hasData={entries.length > 0}><Table className="sy-table" size="small" rowKey="resourceId" pagination={false} dataSource={entries} loading={directory.loading}
        locale={{ emptyText: <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyState.description}>
          {(emptyState.action || emptyState.secondaryAction) && <Space wrap>
            {emptyState.action?.kind === 'clear-search' && <Button onClick={() => setSearch('')}>{emptyState.action.label}</Button>}
            {emptyState.action?.kind === 'create' && <Button disabled={locked || !!selected} onClick={() => { setPrefillNodeId(undefined); setCreating(true); }}>{emptyState.action.label}</Button>}
            {emptyState.action?.kind === 'nodes' && <Button type={emptyState.action.primary ? 'primary' : undefined} href={emptyState.action.href}>{emptyState.action.label}</Button>}
            {emptyState.secondaryAction && <Button href={emptyState.secondaryAction.href}>{emptyState.secondaryAction.label}</Button>}
          </Space>}
        </Empty> }}
        onRow={record => ({ onClick: () => { if (available(record)) setSelected(record); }, onKeyDown: event => { if (event.target === event.currentTarget && event.key === 'Enter' && available(record)) setSelected(record); }, tabIndex: available(record) ? 0 : undefined, className: available(record) ? 'sy-role-row' : '' })}
        columns={[
          { title: '稳定出口', key: 'name', render: (_, row) => <span title={row.egressId ? undefined : '尚未在控制面完成首次初始化，暂无法从浏览器编辑'}><Typography.Text strong>{name(row)}</Typography.Text></span> },
          { title: '版本', key: 'version', render: (_, row) => row.revision && row.revision !== '0' ? `版本 ${row.revision}` : '尚未保存' },
          { title: '状态', key: 'status', render: (_, row) => <StatusBadge status={available(row) ? row.revision === '0' ? 'unbound_rev0' : 'config_only' : 'unknown'}
            label={row.availability === 'registered' ? '已登记' : available(row) ? row.revision === '0' ? '尚未保存' : '已保存' : '暂不可用'} /> },
          { title: '', key: 'action', render: (_, row) => <Button type="link" disabled={!available(row)} onClick={event => { event.stopPropagation(); setSelected(row); }}>{row.operations.includes('commit-intent') ? row.revision === '0' ? '配置稳定出口' : '编辑稳定出口' : '查看稳定出口'}</Button> },
        ]} /></SyEmptyDataSwap>
    </div>
    <SyDrawerPresence>{selected?.egressId && !isRegistration && <EgressWorkbench key={selected.resourceId} scope={{ tenantId: directory.tenantId, egressId: selected.egressId, resourceId: selected.resourceId }}
      resources={directory.resources} editable={selected.operations.includes('commit-intent')} onLocked={setLocked} onAccessLost={accessLost}
      onClose={() => { setSelected(undefined); setLocked(false); void refresh(); }} />}</SyDrawerPresence>
    <SyDrawerPresence>{(creating || isRegistration) && <EgressRegistrationDrawer key={selected?.resourceId ?? (prefillNodeId ? `new:${prefillNodeId}` : 'new')} selected={creating ? undefined : selected}
      initialNodeId={creating ? prefillNodeId : undefined} tenantId={directory.tenantId} resources={directory.resources} editable={creating || !!selected?.operations.includes('commit-intent')}
      onAccessLost={accessLost} onClose={updated => {
        setCreating(false); setPrefillNodeId(undefined); setSelected(undefined);
        if (updated) void refresh();
      }} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
