import { useEffect, useState } from 'react';
import { Button, Table } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import type { components, paths } from '../api/schema.gen';
import { InlineStateBanner, StatusBadge } from './clear-track';

type Link = components['schemas']['switchyard.v1.ObservedTopologyLink'];
type Endpoint = components['schemas']['switchyard.v1.TopologyLinkEndpoint'];
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });

export function NodeTopology({ tenantId, nodes }: { tenantId: string; nodes: ConsoleResource[] }) {
  const [refresh, setRefresh] = useState(0);
  const [rows, setRows] = useState<Link[]>([]);
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState(true);
  const [clock, setClock] = useState(Date.now());
  useEffect(() => {
    const abort = new AbortController();
    setBusy(true); setProblem(undefined); setRows([]);
    void client.GET('/v1/topology-links', { params: { query: { tenantId } }, signal: abort.signal }).then(({ data, response }) => {
      if (!response.ok) throw new ControlError(response.status);
      if (data?.tenantId !== tenantId) throw new Error('Invalid topology scope');
      if (!abort.signal.aborted) setRows(data.links ?? []);
    }).catch(error => {
      if (abort.signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
      else setProblem(error);
    }).finally(() => { if (!abort.signal.aborted) setBusy(false); });
    return () => abort.abort();
  }, [tenantId, refresh]);
  useEffect(() => {
    const timer = setInterval(() => setClock(Date.now()), 5000);
    return () => clearInterval(timer);
  }, []);
  const endpoint = (entry?: Endpoint) => {
    const node = nodes.find(node => node.resourceId === entry?.nodeId);
    return <span>{node?.alias || entry?.nodeId} · {entry?.interfaceName || '接口待核对'}</span>;
  };
  return <section className="sy-surface sy-install-detail">
    <div className="sy-members-toolbar"><h2>已核对的 WireGuard 链路</h2>
      <Button loading={busy} onClick={() => setRefresh(value => value + 1)}>刷新</Button></div>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    <Table<Link> className="sy-table" rowKey={row => JSON.stringify([row.id, row.family])} size="small" loading={busy} pagination={false}
      dataSource={rows} scroll={{ x: 650 }} locale={{ emptyText: '暂无双方均已确认的链路' }}
      columns={[
        { title: '节点与接口', render: (_, row) => endpoint(row.left) },
        { title: '对端节点与接口', render: (_, row) => endpoint(row.right) },
        { title: 'IP 类型', render: (_, row) => row.family === 'ipv4' ? 'IPv4' : 'IPv6' },
        { title: '握手状态', render: (_, row) => Date.parse(row.verifiedUntil ?? '') > clock ?
          <StatusBadge status="confirmed" label="已核对" /> : <StatusBadge status="stale" label="待重新核对" /> },
      ]} />
  </section>;
}
