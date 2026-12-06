import { useEffect, useRef, useState } from 'react';
import { Button, Form, Input, Select, Table } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { domainGroupKey, readDomainGroups, type DomainGroupSummary } from '../api/domain-groups';
import { readInventoryRows, type ObservedInterface } from '../api/inventory';
import type { components, paths } from '../api/schema.gen';
import { InlineStateBanner } from './clear-track';

type Query = paths['/v1/dns-runtime']['get']['parameters']['query'];
type ResolverQuery = NonNullable<paths['/v1/dns-resolvers']['get']['parameters']['query']>;
type ResolverCatalog = components['schemas']['switchyard.v1.DnsResolverCatalog'];
type Result = components['schemas']['switchyard.v1.DnsRuntimeDiagnostic'];
type AddressFamily = components['schemas']['switchyard.v1.DnsRuntimeAddressFamily'];
const api = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const reason: Record<string, string> = {
  'no-inventory-observation': '此接入点暂无节点采集结果',
  'no-runtime-observation': '该接口尚未采集解析器状态',
  'native-binding-unavailable': '节点目前没有可核对的 DNS 配置',
  'native-runtime-unverified': '节点 DNS 地址集合暂时无法核对',
  'native-capability-unavailable': '节点解析器暂不支持此类地址集合',
  'observation-expired': '节点采集已过期，请刷新后重试',
  'group-not-reported': '解析器尚未核对此域名组版本',
  'resolver-selection-required': '请选择要核对的解析器',
};
const backendName: Record<string, string> = {
  'openwrt-mosdns': 'mosdns', 'opnsense-dnsmasq': 'Dnsmasq', 'linux-dnsmasq': 'Dnsmasq',
};
const nameLabels: Record<string, string> = {
  included: '符合此域名组的规则', excluded: '已被此域名组排除', outside: '不在此域名组内',
};
const expiryLabels: Record<string, string> = {
  ttl: '跟随 DNS TTL', fixed: '固定时长', idle: '空闲过期',
};
const dnsName = /^([\p{L}\p{N}_-]+\.)*[\p{L}\p{N}_-]+\.?$/u;
const interfaceKey = (item: ObservedInterface) => JSON.stringify([item.observation?.namespaceId,
  item.observation?.ingressPointId, item.observation?.sourceKind, item.observation?.sourceKey]);

export function DNSDiagnostic({ tenantId, resources, initialNode }: { tenantId: string; resources: ConsoleResource[]; initialNode?: string }) {
  const nodes = resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.get-observation') &&
    resource.operations.includes('inventory.list-interfaces'));
  const libraries = resources.filter(resource => resource.kind === 'object-library' && resource.libraryId &&
    resource.operations.includes('intent.get-current') && resource.availability !== 'archived');
  const [nodeId, setNodeId] = useState(nodes.find(node => node.resourceId === initialNode)?.resourceId ?? nodes[0]?.resourceId);
  const [groups, setGroups] = useState<DomainGroupSummary[]>([]);
  const [groupKey, setGroupKey] = useState<string>();
  const [interfaces, setInterfaces] = useState<ObservedInterface[]>([]);
  const [selected, setSelected] = useState<string>();
  const [resolverCatalog, setResolverCatalog] = useState<ResolverCatalog>();
  const [resolverId, setResolverId] = useState<string>();
  const [name, setName] = useState('');
  const [loading, setLoading] = useState(false);
  const [loadingResolvers, setLoadingResolvers] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>();
  const [expired, setExpired] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [resolverProblem, setResolverProblem] = useState<unknown>();
  const [refreshCount, setRefreshCount] = useState(0);
  const request = useRef<AbortController>();
  const group = groups.find(item => item.reference && domainGroupKey(item.reference) === groupKey);
  const invalidName = !!name.trim() && !dnsName.test(name.trim());
  const observation = interfaces.find(item => interfaceKey(item) === selected)?.observation;
  const resolver = resolverCatalog?.items?.find(item => item.resolverId === resolverId);
  const scope: ResolverQuery | undefined = observation?.nodeId && observation.namespaceId && observation.ingressPointId &&
    observation.sourceKind && observation.sourceKey ? { tenantId, nodeId: observation.nodeId, namespaceId: observation.namespaceId,
      ingressPointId: observation.ingressPointId, sourceKind: observation.sourceKind, sourceKey: observation.sourceKey } : undefined;

  function fail(error: unknown) {
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
    else setProblem(error);
  }

  useEffect(() => {
    const abort = new AbortController();
    void Promise.allSettled(libraries.map(library => readDomainGroups({ tenantId, libraryId: library.libraryId! }, abort.signal)))
      .then(results => {
        if (abort.signal.aborted) return;
        const visible = results.flatMap(result => result.status === 'fulfilled' ? result.value.items ?? [] : []);
        setGroups(visible);
        setGroupKey(previous => visible.some(item => item.reference && domainGroupKey(item.reference) === previous) ? previous : undefined);
      });
    return () => { abort.abort(); request.current?.abort(); };
  }, [tenantId, resources, refreshCount]);

  useEffect(() => {
    setInterfaces([]); setSelected(undefined);
    if (!nodeId) return;
    const abort = new AbortController();
    setLoading(true);
    void readInventoryRows({ kind: 'interfaces', tenantId, nodeId }, abort.signal).then(rows => {
      if (abort.signal.aborted) return;
      const available = [...new Map(rows.flatMap(({ observedInterface }) => observedInterface?.observation ?
        [[interfaceKey(observedInterface), observedInterface]] : [])).values()];
      setInterfaces(available);
      if (available.length) setSelected(interfaceKey(available[0]));
    }).catch(error => { if (!abort.signal.aborted) fail(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [tenantId, nodeId, refreshCount]);

  useEffect(() => {
    setResolverCatalog(undefined); setResolverId(undefined); setResolverProblem(undefined);
    if (!scope) { setLoadingResolvers(false); return; }
    const abort = new AbortController();
    setLoadingResolvers(true);
    void api.GET('/v1/dns-resolvers', { params: { query: scope }, signal: abort.signal }).then(({ data, response }) => {
      if (!response.ok) throw new ControlError(response.status);
      if (!data?.state) throw new Error('Missing DNS resolver status');
      if (abort.signal.aborted) return;
      setResolverCatalog(data);
      if (data.items?.length === 1) setResolverId(data.items[0].resolverId);
    }).catch(error => {
      if (abort.signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
      else setResolverProblem(error);
    }).finally(() => { if (!abort.signal.aborted) setLoadingResolvers(false); });
    return () => abort.abort();
  }, [tenantId, observation, refreshCount]);

  useEffect(() => {
    setExpired(false);
    const expiry = Date.parse(result?.freshUntil ?? '');
    if (result?.state !== 'observed' || !Number.isFinite(expiry)) return;
    const timer = setTimeout(() => setExpired(true), Math.max(0, expiry - Date.now()));
    return () => clearTimeout(timer);
  }, [result]);

  function reset() {
    request.current?.abort();
    setBusy(false); setProblem(undefined); setResult(undefined);
  }

  async function inspect() {
    const ref = group?.reference;
    if (!ref || !scope || invalidName || loadingResolvers || (resolverCatalog?.items?.length && !resolverId)) return;
    reset();
    const abort = new AbortController();
    request.current = abort;
    setBusy(true);
    const query: Query = {
      ...ref, ...scope, ...(resolverId ? { resolverId } : {}), ...(name.trim() ? { name: name.trim() } : {}),
    };
    try {
      const { data, response } = await api.GET('/v1/dns-runtime', { params: { query }, signal: abort.signal });
      if (!response.ok) throw new ControlError(response.status);
      if (!data?.state) throw new Error('Missing DNS runtime status');
      if (!abort.signal.aborted) setResult(data);
    } catch (error) { if (!abort.signal.aborted) fail(error); }
    finally { if (!abort.signal.aborted) setBusy(false); }
  }

  return <section className="sy-surface sy-install-detail">
    <div className="sy-members-toolbar"><h2>DNS 排查</h2>
      <Button loading={loading || loadingResolvers} onClick={() => { reset(); setRefreshCount(count => count + 1); }}>刷新</Button>
    </div>
    <Form layout="vertical" requiredMark={false} className="sy-dns-query" onFinish={() => void inspect()}>
      <Form.Item label="节点"><Select aria-label="节点" value={nodeId} onChange={value => { reset(); setNodeId(value); }}
        options={nodes.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))} /></Form.Item>
      <Form.Item label="接入点"><Select aria-label="接入点" value={selected} loading={loading} onChange={value => { reset(); setSelected(value); }}
        placeholder="选择接入点" notFoundContent="暂无节点采集结果" options={interfaces.map(item => ({ value: interfaceKey(item),
          label: item.observation?.ingressPointId || item.interface?.nativeName }))} /></Form.Item>
      <Form.Item label="解析器"><Select aria-label="解析器" value={resolverId} loading={loadingResolvers} onChange={value => { reset(); setResolverId(value); }}
        placeholder="选择节点采集的解析器" notFoundContent="暂无解析器采集结果" options={resolverCatalog?.items?.map(item => ({ value: item.resolverId,
          label: `${backendName[item.backend ?? ''] || '解析器'} · ${item.resolverId}`, }))} /></Form.Item>
      <Form.Item label="域名组"><Select aria-label="域名组" value={groupKey} onChange={value => { reset(); setGroupKey(value); }}
        placeholder="选择域名组" notFoundContent="暂无可访问的域名组" optionFilterProp="label" showSearch options={groups.map(item => ({
          value: domainGroupKey(item.reference!), label: item.name + ' · 版本 ' + item.reference?.revision,
        }))} /></Form.Item>
      <Form.Item label="域名（选填）" validateStatus={invalidName ? 'error' : undefined} help={invalidName ? '请输入域名，如 example.com' : undefined}>
        <Input aria-label="域名" placeholder="example.com" value={name} onChange={event => { reset(); setName(event.target.value); }} maxLength={253} /></Form.Item>
      <Form.Item><Button type="primary" htmlType="submit" disabled={!group || !scope || loading || loadingResolvers || invalidName ||
        (!!resolverCatalog?.items?.length && !resolverId)} loading={busy}>查询 DNS 状态</Button></Form.Item>
    </Form>
    {resolverProblem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(resolverProblem)} />}
    {!result && (resolver || resolverCatalog?.reason) && <InlineStateBanner
      status={resolver?.state === 'observed' ? 'confirmed' : (resolver?.state ?? resolverCatalog?.state) === 'stale' ? 'stale' : 'unknown'}
      title={resolver?.state === 'observed' ? '上次核对时解析器已采集地址集合' : reason[resolver?.reason ?? resolverCatalog?.reason ?? ''] || '当前无法核对解析器'}>
      {resolver?.observedAt && <span>采集时间 {new Date(resolver.observedAt).toLocaleString('zh-CN')}</span>}
    </InlineStateBanner>}
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    {result && <div className="sy-binding-flow">
      {result.name && <div className="sy-binding-impact">{result.name} · {nameLabels[result.nameMatch ?? ''] || '无法确认是否符合该组配置'}</div>}
      <InlineStateBanner status={expired || result.state === 'stale' ? 'stale' : result.state === 'observed' ? 'confirmed' : 'unknown'} title={
        expired || result.state === 'stale' ? '节点采集已过期' : result.state === 'observed' ? '已采集节点地址集合' :
          reason[result.reason ?? ''] || '当前无法核对节点的 DNS 配置'}>
        {result.observedAt && <span>采集时间 {new Date(result.observedAt).toLocaleString('zh-CN')}</span>}
      </InlineStateBanner>
      {result.state === 'observed' && !expired && <Table<AddressFamily> className="sy-table" rowKey={row => row.family!} size="small" pagination={false}
        dataSource={result.addressFamilies ?? []} columns={[
          { title: '地址族', render: (_, row) => row.family === 'ipv4' ? 'IPv4' : 'IPv6' },
          { title: '当前地址数', dataIndex: 'memberCount' },
          { title: '过期方式', render: (_, row) => expiryLabels[row.expiry ?? ''] || '设备未报告' },
          { title: '组内地址', render: (_, row) => (row.members ?? []).map(member => member.address).join('、') + (row.sampleTruncated ? '…' : '') || '—' },
        ]} />}
    </div>}
  </section>;
}
