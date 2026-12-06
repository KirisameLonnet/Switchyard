import { SyDrawer, SyDrawerPresence } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Empty, Input, Select, Space, Table } from 'antd';
import { InfoCircleOutlined, SearchOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { ControlError } from '../api/control';
import { inventoryMessage, listInventory, registeredRoleURL } from '../api/inventory';
import type { CatalogPage, DiscoveredClient, IngressSubject } from '../api/inventory';
import { nodeLabel } from '../api/resource-label';
import { CursorPager, FloatingBatchBar, HashChip, InlineStateBanner, StatusBadge } from './clear-track';
import { ClientRegistration } from './client-registration';

type Props = {
  tenantId: string;
  nodes: { resourceId: string; alias?: string; operations: string[] }[];
  onConfigurePolicy?: (subject: IngressSubject, address?: string) => void;
};
type Page = { data: CatalogPage; token?: string; previous: (string | undefined)[] };
const sourceNames: Record<string, string> = { 'dhcp-v4': 'DHCP 租约', 'neighbor-v4': 'IPv4 邻居记录', 'neighbor-v6': 'IPv6 邻居记录', 'wireguard-allowed-ips': '隧道配置', 'wireguard-handshake': '近期握手' };
const deviceName = (row: DiscoveredClient) => row.candidate?.nativeName || (row.candidate?.kind === 'wireguard' ? `WireGuard 客户端 · ${row.candidate.localKey?.slice(-6)}` : '未命名设备');
const sourceText = (row: DiscoveredClient) => row.candidate?.sources?.map(source => sourceNames[source] || source).join(' · ') || '未知';
const interactiveRowSelector = 'button, a, input, label, .ant-checkbox-wrapper, [role="button"], [role="checkbox"]';
export function shouldOpenDiscoveredRow(target: EventTarget | null): boolean {
  if (!target || typeof target !== 'object') return true;
  if ('closest' in target && typeof target.closest === 'function') return !target.closest(interactiveRowSelector);
  return true;
}

export function DiscoveredClients({ tenantId, nodes, onConfigurePolicy }: Props) {
  const allowed = nodes.filter(node => node.operations.includes('inventory.list-clients'));
  const [nodeId, setNodeId] = useState(() => {
    const requested = new URLSearchParams(location.search).get('nodeId');
    return allowed.find(node => node.resourceId === requested)?.resourceId || allowed[0]?.resourceId || '';
  });
  const [search, setSearch] = useState('');
  const [lookup, setLookup] = useState('');
  const [interfaceId, setInterfaceId] = useState<string>();
  const [page, setPage] = useState<Page>();
  const [selected, setSelected] = useState<DiscoveredClient>();
  const [checked, setChecked] = useState<string[]>([]);
  const [registration, setRegistration] = useState<DiscoveredClient[]>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const [clock, setClock] = useState(Date.now());
  const request = useRef<AbortController>();
  const serial = useRef(0);
  useEffect(() => {
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => { clearInterval(timer); ++serial.current; request.current?.abort(); };
  }, []);
  useEffect(() => {
    setPage(undefined); setSelected(undefined); setRegistration(undefined); setChecked([]); setInterfaceId(undefined); setProblem(undefined);
    if (nodeId && allowed.some(node => node.resourceId === nodeId)) void load();
    return () => { ++serial.current; request.current?.abort(); };
  }, [tenantId, nodeId, lookup]);
  useEffect(() => {
    const timer = setTimeout(() => setLookup(search.trim()), 275);
    return () => clearTimeout(timer);
  }, [search]);
  async function load(token?: string, previous: (string | undefined)[] = []) {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    const current = ++serial.current, previousHash = page?.data.snapshotHash;
    setPage(undefined); setSelected(undefined); setChecked([]); setBusy(true); setProblem(undefined);
    try {
      const data = await listInventory({ tenantId, nodeId, kind: 'clients', search: lookup }, controller.signal, token);
      if (current !== serial.current) return;
      if (token && data.snapshotHash !== previousHash) throw new ControlError(409);
      setPage({ data, token, previous });
    } catch (error) { if (current === serial.current) setProblem(error); }
    finally { if (current === serial.current) setBusy(false); }
  }
  const stale = (row: DiscoveredClient) => row.freshness !== 'INVENTORY_FRESHNESS_FRESH' || clock - Date.parse(row.observation?.observedAt || '') >= 120000;
  const canRegister = allowed.some(node => node.resourceId === nodeId && node.operations.includes('inventory.register-client'));
  const eligible = (row: DiscoveredClient) => canRegister && !row.registeredSubject && !stale(row) &&
    row.candidate?.visibility === 'INVENTORY_VISIBILITY_INDIVIDUAL' && row.candidate.state !== 'conflict';
  const columns: ColumnsType<DiscoveredClient> = [
    { title: '设备', key: 'name', render: (_, row) => <span className="sy-ident__alias">{deviceName(row)}</span> },
    { title: '接入接口', key: 'interface', render: (_, row) => `${row.candidate?.kind === 'wireguard' ? 'WireGuard' : 'LAN'} · ${row.interface?.nativeName}` },
    { title: '地址', key: 'address', render: (_, row) => <span title={row.candidate?.addresses?.join('\n')}>{row.candidate?.addresses?.[0]}{(row.candidate?.addresses?.length || 0) > 1 ? ` +${row.candidate!.addresses!.length - 1}` : ''}</span> },
    { title: '发现依据', key: 'source', render: (_, row) => sourceText(row) },
    { title: '状态', key: 'state', render: (_, row) => stale(row) ? <StatusBadge status="stale" label="采集已过期" /> :
      <StatusBadge status={row.registeredSubject ? 'confirmed' : row.candidate?.state === 'conflict' ? 'unknown' : 'unmanaged'} label={row.candidate?.state === 'conflict' ? '地址冲突' : row.candidate?.visibility === 'INVENTORY_VISIBILITY_AGGREGATE' ? '聚合接入' : row.registeredSubject ? '已登记' : '未接管'} /> },
    { title: '', key: 'action', width: 120, render: (_, row) => eligible(row)
      ? <Button type="link" title="登记只用于标识设备，不会改变当前网络连接" onClick={() => setRegistration([row])}>登记设备</Button>
      : <Button type="link" onClick={() => setSelected(row)}>查看</Button> },
  ];
  const interfaces = [...new Map(page?.data.clientSources?.flatMap(source => source.interfaces || []).map(row => [row.interfaceId, row])).values()];
  const rows = page?.data.items.map(item => item.discoveredClient!).filter(row => !interfaceId || row.interface?.interfaceId === interfaceId);
  const batch = rows?.filter(row => eligible(row) && checked.includes(row.candidate?.candidateId ?? '')) ?? [];
  return <>
    {problem !== undefined && <div className="policy-alert"><InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={inventoryMessage(problem)} actions={problem instanceof ControlError && problem.status === 401 ? <Button href="/login">重新登录</Button> : undefined} /></div>}
    <div className="sy-surface">
      <div className="sy-toolbar"><div className="sy-role-filters">
        <Select aria-label="设备所属节点" value={nodeId || undefined} placeholder="选择节点" options={allowed.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))}
          disabled={!!registration} onChange={value => { setSearch(''); setLookup(''); setNodeId(value); }} />
        <Select aria-label="接入接口筛选" value={interfaceId} placeholder="全部接口（本页）" allowClear options={interfaces.map(row => ({ value: row.interfaceId, label: row.nativeName }))} onChange={value => { setInterfaceId(value); setChecked([]); }} />
        <Input aria-label="搜索发现的设备" placeholder="搜索设备名称或 IP" prefix={<SearchOutlined />} allowClear value={search}
          disabled={!!registration} onChange={event => {
            const value = event.target.value;
            if (value.trim() !== lookup) { ++serial.current; request.current?.abort(); setPage(undefined); setBusy(false); }
            setSearch(value); setChecked([]); setSelected(undefined);
          }} />
        <Button loading={busy} disabled={!nodeId || busy} onClick={() => void load()}>刷新</Button>
      </div></div>
      {page && !page.data.complete && <div className="sy-install-message"><InlineStateBanner status="unknown" title="设备采集尚未完成" /></div>}
      <Table<DiscoveredClient> className="sy-table" size="small" rowKey={row => row.candidate!.candidateId!} loading={busy} dataSource={rows} columns={columns} pagination={false} scroll={{ x: 900 }}
        rowSelection={canRegister ? { selectedRowKeys: checked, onChange: keys => setChecked(keys.map(String)), getCheckboxProps: row => ({ disabled: !eligible(row) }) } : undefined}
        onRow={row => ({
          tabIndex: 0,
          style: { cursor: 'pointer' },
          onClick: event => {
            if (shouldOpenDiscoveredRow(event.target)) setSelected(row);
          },
          onKeyDown: event => {
            if (event.key === 'Enter' && shouldOpenDiscoveredRow(event.target)) {
              event.preventDefault();
              setSelected(row);
            }
          },
        })}
        locale={{ emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={
          !nodeId ? '暂无可查询的节点。请先在「节点与接口」接入节点，节点上线后将自动采集设备。'
            : page?.data.complete ? '暂未发现终端设备。请确认节点在线且局域网或 WireGuard 下有活跃设备，再点击「刷新」。'
            : '尚未收到设备采集结果。请确认节点在线并等待完成采集，再点击「刷新」。'
        }>{!nodeId ? <Button type="link" href={'/nodes?' + new URLSearchParams({ tenantId })}>前往节点与接口</Button>
          : <Button disabled={busy} onClick={() => void load()}>刷新</Button>}</Empty> }} />
      {page && <CursorPager pageSize={8} pageSizeOptions={[8]} onPageSize={() => {}} sortHint={`本页 ${page.data.items.length} 条`} hasPrev={!busy && page.previous.length > 0} hasNext={!busy && !!page.data.nextPageToken}
        onPrev={() => void load(page.previous.at(-1), page.previous.slice(0, -1))} onNext={() => void load(page.data.nextPageToken, [...page.previous, page.token])} />}
    </div>
    <FloatingBatchBar count={registration ? 0 : batch.length} onClear={() => setChecked([])}>
      <Button type="primary" title="登记只用于标识设备，不会改变当前网络连接" onClick={() => setRegistration(batch)}>登记设备</Button>
    </FloatingBatchBar>
    <SyDrawerPresence>{registration && <ClientRegistration clients={registration}
      onConfigurePolicy={onConfigurePolicy}
      onClose={refresh => { setRegistration(undefined); if (refresh) void load(); }}
      onAccessLost={error => {
        setRegistration(undefined); setPage(undefined); setChecked([]); setProblem(error);
        if (error.status === 401) location.assign('/login');
      }} />}</SyDrawerPresence>
    <SyDrawer rootClassName="sy-drawer" title="设备详情" width={560} open={!!selected} onClose={() => setSelected(undefined)}
      footer={selected && eligible(selected) ? <div className="sy-binding-footer"><Space>
        <Button onClick={() => setSelected(undefined)}>关闭</Button>
        <Button type="primary" onClick={() => { const target = selected; setSelected(undefined); setRegistration([target]); }}>登记设备</Button>
      </Space></div> : undefined}>
      {selected && <div className="sy-binding-flow"><strong>{deviceName(selected)}</strong>
        <dl className="sy-detail-list">
          <div><dt>节点</dt><dd>{nodeLabel(nodes, selected.observation?.nodeId ?? '') || '未知'}</dd></div>
          <div><dt>接入接口</dt><dd>{selected.interface?.nativeName}</dd></div>
          <div><dt>地址</dt><dd>{selected.candidate?.addresses?.map(address => <div key={address}>{address}</div>)}</dd></div>
          <div><dt>发现依据</dt><dd>{sourceText(selected)}</dd></div>
          <div><dt>活动记录</dt><dd>{selected.candidate?.state === 'recent-handshake' ? '最近有 WireGuard 握手' : selected.candidate?.kind === 'wireguard' ? '暂无近期握手记录' : '已采集到设备记录'}</dd></div>
          <div><dt>采集时间</dt><dd>{new Date(selected.observation?.observedAt || '').toLocaleString()}</dd></div>
          {selected.registeredSubject && <div><dt>已登记设备</dt><dd><a href={registeredRoleURL(selected.registeredSubject, selected.candidate?.addresses?.[0])}>
            {selected.registeredSubject.alias || '查看已登记设备'}</a></dd></div>}
        </dl>
        {eligible(selected) && <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>登记只用于标识设备，不会改变当前网络连接。登记完成后可直接进入策略配置。</span></div>}
        {selected.candidate?.visibility === 'INVENTORY_VISIBILITY_AGGREGATE' && <InlineStateBanner status="unknown" title="此接入包含一个网段，无法区分其中的单个设备" />}
        <Collapse className="sy-technical" items={[{ key: 'technical', label: '技术详情', children: <dl className="sy-detail-list">
          <div><dt>设备标识</dt><dd><HashChip label="设备标识" value={selected.candidate?.localKey || ''} /></dd></div>
          <div><dt>发现记录</dt><dd><HashChip label="发现记录" value={selected.candidate?.candidateId || ''} /></dd></div>
          <div><dt>采集校验</dt><dd><HashChip label="采集校验" value={selected.observation?.observationSha256 || ''} /></dd></div>
          <div><dt>接入点</dt><dd>{selected.observation?.ingressPointId}</dd></div>
        </dl> }]} />
      </div>}
    </SyDrawer>
  </>;
}
