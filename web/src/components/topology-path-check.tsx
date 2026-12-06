import { SyDrawer, SyDrawerPresence, SyEmptyDataSwap, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Form, Input, InputNumber, Select, Space, Steps } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage, requireSuccess } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { readInventoryRows, type CatalogItem } from '../api/inventory';
import type { components, paths } from '../api/schema.gen';
import { InlineStateBanner } from './clear-track';
import { ControlProblemBanner } from './control-problem-banner';
import { ArrowRightOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { nodeLabel } from '../api/resource-label';

type Subject = NonNullable<CatalogItem['subject']>;
type Finding = components['schemas']['switchyard.v1.ObservedTopologyPath'];
type Hop = components['schemas']['switchyard.v1.ObservedTopologyPathHop'];
type PathQuery = components['schemas']['switchyard.v1.PrepareObservedTopologyPathRequest']['path'];

const api = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const reasons: Record<string, string> = {
  'source-identity-unverified': '无法核对设备地址',
  'egress-identity-unverified': '出口接口需要重新确认',
  'forward-path-unverified': '缺少去程路由核对结果',
  'return-path-unverified': '缺少回程路由核对结果',
  'native-path-unverified': '现有路由记录不足以核对完整路径',
  'egress-path-changed': '出口路由已变化，请先核对出口',
  'native-observation-unavailable': '所选节点暂不支持此项路径核对',
};
const protocols = [{ label: 'TCP', value: 6 }, { label: 'UDP', value: 17 },
  { label: 'ICMP', value: 1 }, { label: 'ICMPv6', value: 58 }];

export function TopologyPathCheck({ tenantId, resources, initialNode, initialSubject, initialSource, initialPolicy, initialEgress }: {
  tenantId: string; resources: ConsoleResource[]; initialNode?: string; initialSubject?: string; initialSource?: string; initialPolicy?: string; initialEgress?: string;
}) {
  const nodes = resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'));
  const exits = resources.filter(resource => resource.kind === 'egress-target' && resource.availability === 'registered' &&
    resource.egressId && resource.operations.includes('intent.get-current'));
  const [nodeId, setNodeId] = useState(nodes.find(node => node.resourceId === initialNode)?.resourceId ?? nodes[0]?.resourceId);
  const [subjects, setSubjects] = useState<Subject[]>([]);
  const [subjectId, setSubjectId] = useState<string>();
  const [egressId, setEgressId] = useState(exits.find(exit => exit.egressId === initialEgress)?.egressId);
  const [source, setSource] = useState<string>();
  const [destination, setDestination] = useState('');
  const [protocol, setProtocol] = useState(6);
  const [port, setPort] = useState<number | null>(443);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [finding, setFinding] = useState<Finding>();
  const [checkedFlow, setCheckedFlow] = useState<PathQuery>();
  const [expired, setExpired] = useState(false);
  const [preparing, setPreparing] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  const subject = subjects.find(item => item.subjectId === subjectId);
  const needsPort = protocol === 6 || protocol === 17;

  function report(error: unknown) {
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
    else setProblem(error);
  }

  useEffect(() => {
    setSubjects([]); setSubjectId(undefined); setSource(undefined);
    if (!nodeId) return;
    const abort = new AbortController();
    setLoading(true);
    void readInventoryRows({ kind: 'subjects', tenantId, nodeId }, abort.signal).then(rows => {
      if (abort.signal.aborted) return;
      const found = rows.flatMap(row => row.subject?.registeredClient && row.subject.observedAddresses?.length ? [row.subject] : []);
      setSubjects(found);
      if (nodeId === initialNode && initialSubject) {
        const device = found.find(row => row.subjectId === initialSubject);
        setSubjectId(device?.subjectId);
        setSource(device?.observedAddresses?.find(address => address.split('/')[0] === initialSource) ?? device?.observedAddresses?.[0]);
      }
    }).catch(error => { if (!abort.signal.aborted) report(error); })
      .finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [tenantId, nodeId, initialNode, initialSubject, initialSource]);
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    if (finding?.state !== 'observed' && finding?.state !== 'proposed' && finding?.state !== 'preparable') return;
    const remaining = Date.parse(finding.verifiedUntil ?? '') - Date.now();
    if (!Number.isFinite(remaining) || remaining <= 0) {
      setExpired(true);
      return;
    }
    const timer = setTimeout(() => setExpired(true), remaining);
    return () => clearTimeout(timer);
  }, [finding]);

  function reset() {
    request.current?.abort();
    setFinding(undefined); setCheckedFlow(undefined); setExpired(false); setProblem(undefined); setBusy(false); setPreparing(false);
  }

  async function check() {
    if (!subjectId || !egressId || !source || !destination.trim() || (needsPort && port === null)) return;
    reset();
    const abort = new AbortController();
    request.current = abort;
    setBusy(true);
    try {
      const query: PathQuery = {
        tenantId, subjectId, egressId, source: source.split('/')[0], destination: destination.trim(), protocol,
        packetLength: 1280, ...(needsPort && port !== null ? { destinationPort: port } : {}),
      };
      const { response, data } = await api.GET('/v1/topology-path', { params: { query }, signal: abort.signal });
      if (!response.ok) throw new ControlError(response.status);
      if (!data?.state) throw new Error('Missing path state');
      if (!abort.signal.aborted) {
        setFinding(data);
        if (data.state === 'observed' || data.state === 'proposed' || data.state === 'preparable') setCheckedFlow(query);
      }
    } catch (error) { if (!abort.signal.aborted) report(error); }
    finally { if (!abort.signal.aborted) setBusy(false); }
  }

  function path(hops: Hop[] | undefined) {
    const order = [hops?.[0]?.fromNodeId, ...(hops ?? []).map(hop => hop.toNodeId)].filter(Boolean);
    return order.length ? order.map(id => resources.find(item => item.resourceId === id)?.alias || id).join(' → ') : '仅本节点';
  }

  const needsPreparation = finding?.state === 'preparable';
  const editablePolicies = resources.filter(item => item.kind === 'policy' && item.revision !== undefined &&
    (item.availability === 'ready' || item.availability === 'unpublished') && item.operations.includes('commit-intent'));
  const owner = nodeId === initialNode && subjectId === initialSubject ? editablePolicies.find(item => item.resourceId === initialPolicy) : undefined;
  const hasPath = needsPreparation || finding?.state === 'observed' || finding?.state === 'proposed';

  return <section id="device-exit-path" className="sy-surface sy-install-detail">
    <h2>核对设备出口路径</h2>
    <p className="sy-section-intro">在为设备配置跨站出口前，先通过一条示例流量向路由器核对去程与回程是否连通。</p>
    <SyEmptyDataSwap hasData={!!exits.length && !!nodes.length}>
    {!exits.length || !nodes.length ? <InlineStateBanner status="pending" title={exits.length ? '暂无可查询设备的节点' : '暂无可核对的稳定出口'} /> :
      <Form layout="vertical" requiredMark={false} className="sy-dns-query" onFinish={() => void check()}>
        <Form.Item label="接入节点" htmlFor="path-check-node"><Select id="path-check-node" value={nodeId} onChange={value => { reset(); setNodeId(value); }}
          options={nodes.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))} /></Form.Item>
        <Form.Item label="设备" htmlFor="path-check-subject"><Select id="path-check-subject" showSearch optionFilterProp="label" value={subjectId} loading={loading}
          placeholder="选择设备" notFoundContent="暂无带地址的已登记设备"
          options={subjects.map(item => ({ value: item.subjectId, label: item.alias || item.observedName || item.observedAddresses?.[0] }))}
          onChange={value => { reset(); setSubjectId(value); setSource(subjects.find(item => item.subjectId === value)?.observedAddresses?.[0]); }} /></Form.Item>
        <Form.Item label="设备地址" htmlFor="path-check-source"><Select id="path-check-source" value={source} disabled={!subject} onChange={value => { reset(); setSource(value); }}
          options={subject?.observedAddresses?.map(value => ({ value, label: value.split('/')[0] }))} /></Form.Item>
        <Form.Item label="稳定出口" htmlFor="path-check-exit"><Select id="path-check-exit" showSearch optionFilterProp="label" value={egressId} placeholder="选择出口"
          options={exits.map(exit => ({ value: exit.egressId, label: exit.alias || exit.egressId }))}
          onChange={value => { reset(); setEgressId(value); }} /></Form.Item>
        <Form.Item label="目的 IP" htmlFor="path-check-destination" extra="向路由器验证去程和回程路由是否连通，不限制设备后续实际访问的地址。"><Input id="path-check-destination" value={destination} maxLength={64} placeholder="例如 1.1.1.1" onChange={event => { reset(); setDestination(event.target.value); }} /></Form.Item>
        <Form.Item label="协议" htmlFor="path-check-protocol"><Select id="path-check-protocol" value={protocol} options={protocols} onChange={value => { reset(); setProtocol(value); }} /></Form.Item>
        {needsPort && <Form.Item label="目的端口" htmlFor="path-check-port"><InputNumber id="path-check-port" min={1} max={65535} precision={0} value={port} onChange={value => { reset(); setPort(value); }} /></Form.Item>}
        <Form.Item><Button type="primary" htmlType="submit" loading={busy}
          disabled={!subjectId || !source || !egressId || !destination.trim() || (needsPort && port === null)}>核对路径</Button></Form.Item>
      </Form>}
    </SyEmptyDataSwap>
    {problem !== undefined && <InlineStateBanner status="unknown" title={problem instanceof ControlError && problem.status === 400 ?
      '请检查目的 IP 与设备地址是否为同一 IP 类型，以及端口是否有效' : controlMessage(problem)} />}
    {finding?.state === 'unavailable' && <InlineStateBanner status="unknown" title={reasons[finding.reason ?? ''] || '暂时无法核对路径'} />}
    {hasPath && expired && <InlineStateBanner status="stale" title="路由核对已过期，请重新核对" />}
    {hasPath && !expired && <div className="sy-binding-flow">
      <InlineStateBanner status={finding.state === 'observed' ? 'confirmed' : 'pending'}
        title={needsPreparation ? '已确认隧道链路，待核对节点配置' : finding.state === 'proposed' ? '已核对拟用路径' : '已核对当前路由'}
        actions={checkedFlow && editablePolicies.length > 0 ? <Button onClick={() => setPreparing(true)}>为策略准备路径</Button> : undefined}>
        {needsPreparation && (finding.reason === 'ingress-preparation-required' ?
          '下一步会核对设备所在节点的转发和回程。' : '下一步会核对出口节点的路由配置。')}
      </InlineStateBanner>
      <dl className="sy-detail-list">
        <div><dt>去程</dt><dd>{path(finding.forward)}</dd></div>
        <div><dt>回程</dt><dd>{path(finding.reply)}</dd></div>
        {finding.verifiedUntil && <div><dt>核对有效至</dt><dd>{new Date(finding.verifiedUntil).toLocaleTimeString('zh-CN')}</dd></div>}
      </dl>
    </div>}
    <SyDrawerPresence>{preparing && checkedFlow && <TopologyPathPreparation flow={checkedFlow} expired={expired} policies={owner ? [owner] : editablePolicies}
      initialPolicy={owner?.resourceId} resources={resources} nodeId={nodeId}
      context={{ device: subject?.alias || subject?.observedName || checkedFlow.source || subjectId || '', node: nodeLabel(resources, nodeId), egress: exits.find(exit => exit.egressId === egressId)?.alias || egressId || '' }}
      forward={path(finding?.forward)} reply={path(finding?.reply)} onClose={() => setPreparing(false)}
      onRecheck={() => void check()} />}</SyDrawerPresence>
  </section>;
}

function TopologyPathPreparation({ flow, expired, policies, resources, initialPolicy, nodeId, context, forward, reply, onClose, onRecheck }: {
  flow: PathQuery; expired: boolean; policies: ConsoleResource[]; resources: ConsoleResource[]; forward: string; reply: string;
  initialPolicy?: string; nodeId?: string; context: { device: string; node: string; egress: string }; onClose: () => void; onRecheck: () => void;
}) {
  const [policyId, setPolicyId] = useState(initialPolicy);
  const [review, setReview] = useState(false);
  const [ready, setReady] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  const operation = useRef<string>();
  const replacement = useRef<string>();
  const policy = policies.find(item => item.resourceId === policyId);

  useEffect(() => () => request.current?.abort(), []);

  async function prepare(replacePath?: string) {
    if (!policy?.revision || expired || busy) return;
    const abort = new AbortController();
    request.current = abort;
    operation.current ??= crypto.randomUUID();
    replacement.current = replacePath ?? replacement.current;
    const body = { path: flow, resourceId: policy.resourceId, expectedRevision: policy.revision,
      operationId: operation.current, replacePathSha256: replacement.current };
    setBusy(true); setProblem(undefined);
    try {
      while (!abort.signal.aborted) {
        const { data, error, response } = await api.POST('/v1/topology-path:prepare', { body, signal: abort.signal });
        requireSuccess(response, error);
        if (data?.path?.state !== 'preparing') {
          if (!data?.inputGeneration || data.path?.state !== 'observed' && data.path?.state !== 'proposed') throw new Error('Missing path preparation');
          if (!abort.signal.aborted) setReady(data.inputGeneration);
          return;
        }
        const remaining = Date.parse(data.path.verifiedUntil ?? '') - Date.now();
        if (!Number.isFinite(remaining) || remaining <= 0) throw new ControlError(504);
        await new Promise(resolve => setTimeout(resolve, Math.min(remaining, 2000)));
      }
    } catch (error) {
      if (!abort.signal.aborted) {
        if (error instanceof ControlError && error.status === 401) location.replace('/login');
        else {
          if (error instanceof ControlError) operation.current = undefined;
          setProblem(error);
        }
      }
    } finally { if (!abort.signal.aborted) setBusy(false); }
  }

  const status = problem instanceof ControlError ? problem.status : undefined;
  const stale = !ready && !busy && (expired || status === 409);
  const timeout = status === 504;
  const diagnostic = problem instanceof ControlError ? problem.compilation?.code : undefined;
  const replacePath = problem instanceof ControlError && diagnostic === 'mesh-rebind-required'
    ? /^meshReplacement\.([0-9a-f]{64})$/.exec(problem.compilation?.field ?? '')?.[1] : undefined;
  const retiredPath = diagnostic === 'mesh-rebind-required' || diagnostic === 'mesh-retired-role' || diagnostic === 'mesh-retirement-unverified';
  const blockedByFirewall = diagnostic === 'openwrt-forwarding-zone-unavailable';
  const occupied = diagnostic === 'mesh-native-target-in-use';
  const missingDNSForwarding = diagnostic === 'resolver-forwarding-missing';
  const [retiredRole, setRetiredRole] = useState<{ device: string; node: string }>();
  const retiredScanned = useRef(false);
  useEffect(() => {
    if (!replacePath || retiredScanned.current) return;
    retiredScanned.current = true;
    const abort = new AbortController();
    const scanNodes = resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'));
    void Promise.allSettled(scanNodes.map(node => readInventoryRows({ kind: 'subjects', tenantId: flow.tenantId!, nodeId: node.resourceId }, abort.signal)
      .then(rows => rows.flatMap(({ subject }) => subject?.registeredClient && subject.subjectId !== flow.subjectId &&
        subject.observedAddresses?.some(address => address.split('/')[0] === flow.source) ? [subject] : []))))
      .then(results => {
        if (abort.signal.aborted) return;
        const found = results.flatMap(result => result.status === 'fulfilled' ? result.value : [])[0];
        if (found) setRetiredRole({ device: found.alias || found.observedName || flow.source!, node: nodeLabel(resources, found.nodeId!) });
      }).catch(() => undefined);
    return () => abort.abort();
  }, [replacePath]);

  return <SyDrawer rootClassName="sy-drawer" title="为策略准备路径" width={620} open onClose={onClose}
    footer={<div className="sy-binding-footer"><Space>
      {stale ? <Button type="primary" onClick={onRecheck}>返回重新核对路径</Button> : occupied ?
        <Button type="primary" onClick={onClose}>选择其他出口</Button> : <>
        <Button onClick={() => {
          if (!review || ready || busy) onClose();
          else { setReview(false); setProblem(undefined); operation.current = undefined; replacement.current = undefined; }
        }}>{review && !ready && !busy ? '返回修改' : ready ? '关闭' : '取消'}</Button>
        {ready && policy ? <Button key="preview" type="primary" href={'/policies?' + new URLSearchParams({ tenantId: flow.tenantId!, resourceId: policy.resourceId, preparedPath: ready,
          preparedNode: nodeId ?? '', preparedSubject: flow.subjectId ?? '', preparedSource: flow.source ?? '', preparedEgress: flow.egressId ?? '' })}>打开策略预览</Button> :
          <Button key="prepare" type="primary" disabled={!policy} loading={busy} onClick={() => review ? void prepare(replacePath) : setReview(true)}>
            {replacePath ? '确认替换并准备预览' : review ? timeout ? '重试核对' : problem !== undefined ? '重新核对' : '准备预览' : '下一步'}
          </Button>}
      </>}
    </Space></div>}>
    <div className="sy-binding-flow">
      {!ready && <Steps size="small" current={review ? 1 : 0} items={[{ title: '选择策略' }, { title: '确认路径' }]} />}
      {busy && <InlineStateBanner status="in_progress" title="正在向节点核对路由配置…">
        仅执行只读检查，不会改动节点配置。
      </InlineStateBanner>}
      {stale && <InlineStateBanner status="stale" title="路径核对或策略已更新，请重新核对" />}
      {!stale && problem !== undefined && <ControlProblemBanner error={problem} resources={resources} status="unknown"
        title={timeout ? '等待节点回复超时' : missingDNSForwarding ? '域名转发未通过核对' : status === 412 && !blockedByFirewall && !occupied && !retiredPath ? '节点未通过路径核对' : undefined}>
        {timeout ? '未对节点做任何修改，请检查节点连接后重试。' :
          missingDNSForwarding ? controlMessage(problem) :
          blockedByFirewall ? '请在节点防火墙中将隧道接口加入允许转发至出口的区域，再点击「重新核对」。' :
          status === 412 && !occupied && !retiredPath ? '请核对出口节点的连接和回程路由，再重试。' : undefined}
      </ControlProblemBanner>}
      <SyStepSlide step={ready ? 'ready' : review ? 'review' : 'config'} index={ready ? 2 : Number(review)}>{ready ? <InlineStateBanner status="confirmed" title="路径已准备，可以预览策略" /> : review ?
        <>
          <dl className="sy-detail-list">
            <div><dt>设备</dt><dd>{context.device}</dd></div>
            <div><dt>接入节点</dt><dd>{context.node}</dd></div>
            <div><dt>稳定出口</dt><dd>{context.egress}</dd></div>
            <div><dt>策略</dt><dd>{policy?.alias || policy?.resourceId}</dd></div>
            <div><dt>去程</dt><dd>{forward}</dd></div>
            <div><dt>回程</dt><dd>{reply}</dd></div>
          </dl>
          {replacePath && <>
            <div className="sy-binding-compare">
              <section><span>被替换的旧路径</span><strong>{retiredRole ? `${retiredRole.device} · ${retiredRole.node}` : '已停用节点上的旧角色'}</strong>
                <span>来自已停用节点的跨站路径</span></section>
              <span className="sy-binding-compare-arrow" aria-hidden="true"><ArrowRightOutlined /></span>
              <section><span>替换为</span><strong>{context.device} · {context.node}</strong><span>经 {context.egress}</span></section>
            </div>
            <div className="sy-binding-impact"><InfoCircleOutlined /><span>确认后将用当前选中的设备替换旧路径；此步仅做预检准备，尚未下发到路由器，随后需在策略包中预览并确认下发才会生效。</span></div>
          </>}
        </>
        : <Form layout="vertical" requiredMark={false}><Form.Item label="策略包" htmlFor="path-release-policy">
          <Select id="path-release-policy" value={policyId} onChange={setPolicyId} placeholder="选择已有策略"
            showSearch optionFilterProp="label" options={policies.map(item => ({ value: item.resourceId, label: item.alias || item.resourceId }))} />
        </Form.Item></Form>}</SyStepSlide>
    </div>
  </SyDrawer>;
}
