import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Descriptions, Form, Input, InputNumber, Select } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage, requireSuccess } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import type { components, paths } from '../api/schema.gen';
import { HashChip, InlineStateBanner } from './clear-track';

type Result = components['schemas']['switchyard.v1.InspectWorkTrafficResponse'];
type Source = Required<components['schemas']['switchyard.v1.WorkTrafficSource']>;
type Query = NonNullable<paths['/v1/commit-work/traffic']['get']['parameters']['query']>;
type Scope = Required<Pick<Query, 'tenantId' | 'resourceId' | 'workId' | 'nodeId' | 'namespaceId'>> & Pick<Query, 'roleId' | 'ingressPointId'>;
export type TrafficContext = Scope & { revision: string; nodeName: string; deviceName?: string };

const api = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const protocols = [{ value: '6', label: 'TCP' }, { value: '17', label: 'UDP' },
  { value: '1', label: 'ICMP' }, { value: '58', label: 'ICMPv6' }];
const why: Record<string, string> = {
  'source-not-managed': '这个版本没有可核对的设备地址。', 'destination-not-managed': '这个目的地址由设备原有规则处理。',
  'no-published-policy': '这个版本没有可用于查询的已发布策略。', 'unsupported-policy-version': '这个历史版本没有可查询的流量说明。',
  'native-conflict': '设备规则已被外部修改，请先核对安装记录。', 'dns-membership-unobserved': '此规则依赖域名解析，当前未核对到该地址归属。',
  'observation-expired': '节点核对已过期。', 'not-observed': '节点尚未核对确认此版本。',
  superseded: '设备已有更新目标，结果对应所选历史版本。',
};
function family(value: string) {
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value) && value.split('.').every(part => Number(part) < 256)) return 4;
  if (value.includes(':') && /^[a-f\d.:]+$/i.test(value)) {
    try { if (new URL(`http://[${value}]/`).hostname.startsWith('[')) return 6; } catch { return 0; }
  }
  return 0;
}
const sourceKey = (source: Source) => JSON.stringify([source.subjectId, source.ingressInterface, source.prefix]);
const hostPrefix = (source: Source) => source.prefix.endsWith('/32') && !source.prefix.includes(':') || source.prefix.endsWith('/128');

export function TrafficDiagnosticDrawer({ context, resources, onClose, onAccessLost }: {
  context: TrafficContext; resources: ConsoleResource[]; onClose: () => void; onAccessLost: (error: ControlError) => void;
}) {
  const { tenantId, resourceId, workId, nodeId, namespaceId, roleId, ingressPointId, revision } = context;
  const scope: Scope = { tenantId, resourceId, workId, nodeId, namespaceId, roleId, ingressPointId };
  const [choices, setChoices] = useState<Source[]>([]);
  const [chosen, setChosen] = useState<string>();
  const [sourceAddress, setSourceAddress] = useState('');
  const [destination, setDestination] = useState('');
  const [protocol, setProtocol] = useState('6');
  const [port, setPort] = useState<number | null>(443);
  const [loadingSources, setLoadingSources] = useState(true);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [result, setResult] = useState<Result>();
  const request = useRef<AbortController>();
  const source = choices.find(item => sourceKey(item) === chosen);
  const sourceIP = source && hostPrefix(source) ? source.prefix.split('/')[0] : sourceAddress.trim();
  const sourceFamily = family(source?.prefix.split('/')[0] ?? '');
  const destinationIP = destination.trim();
  const destinationFamily = family(destinationIP);
  const needsPort = protocol === '6' || protocol === '17';
  const destinationProblem = destinationIP && (!destinationFamily ? '请输入解析后的目的 IP。' : sourceFamily && destinationFamily !== sourceFamily ? '目的 IP 和设备地址须使用相同的地址族。' : '');
  const dnsURL = `/nodes?${new URLSearchParams({ tenantId, nodeId, view: 'dns' })}`;

  function fail(error: unknown) {
    setResult(undefined);
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
      setChoices([]); setChosen(undefined); setSourceAddress('');
      onAccessLost(error);
      if (error.status === 401) location.replace('/login');
    } else setProblem(error);
  }

  async function read(signal: AbortSignal, packet?: Partial<Query>) {
    const { data, response, error } = await api.GET('/v1/commit-work/traffic', { params: { query: { ...scope, ...packet } }, signal });
    requireSuccess(response, error);
    if (!data || data.revision !== revision) throw new Error('Unexpected traffic diagnostic');
    return data;
  }

  useEffect(() => {
    const abort = new AbortController();
    void read(abort.signal).then(data => {
      if (abort.signal.aborted) return;
      const sources = (data.sources ?? []).filter((s): s is Source => !!s.prefix && !!s.subjectId && !!s.ingressInterface);
      setChoices(sources);
      if (sources.length) setChosen(sourceKey(sources[0]));
      if (data.evidence === 'unknown') setResult(data);
    }).catch(error => { if (!abort.signal.aborted) fail(error); }).finally(() => {
      if (!abort.signal.aborted) setLoadingSources(false);
    });
    return () => { abort.abort(); request.current?.abort(); };
  }, [tenantId, resourceId, workId, nodeId, namespaceId, roleId, ingressPointId, revision]);

  function clearResult() {
    request.current?.abort();
    setBusy(false); setResult(undefined); setProblem(undefined);
  }

  async function inspect() {
    if (!source || !sourceFamily || family(sourceIP) !== sourceFamily || !destinationIP || destinationProblem || needsPort && port === null) return;
    clearResult();
    const abort = new AbortController(); request.current = abort; setBusy(true);
    try {
      const result = await read(abort.signal, { subjectId: source.subjectId, ingressInterface: source.ingressInterface,
        source: sourceIP, destination: destinationIP, ipProtocol: protocol, ...(needsPort ? { destinationPort: String(port) } : {}) });
      if (!abort.signal.aborted) setResult(result);
    } catch (error) { if (!abort.signal.aborted) fail(error); }
    finally { if (!abort.signal.aborted) setBusy(false); }
  }

  const exit = resources.find(resource => !!result?.egressId && resource.egressId === result.egressId)?.alias || result?.egressInterface;
  const outcome = result?.disposition === 'route' ? (exit ? `经「${exit}」转发` : '按策略转发') : result?.disposition === 'block' ? '阻断' : '';
  const observedAt = result?.observedAt && new Date(result.observedAt).toLocaleString('zh-CN', { hour12: false });
  const reason = result?.evidenceReason;
  const title = result?.evidence === 'verified' && outcome ? `当前设备规则一致 · ${outcome}` :
    result?.evidence === 'published' && outcome ? `按已发布策略推算 · ${outcome}` :
      reason === 'native-conflict' ? '设备存在外部修改，无法确定实际去向' : '当前无法确定实际去向';

  return <SyDrawer title="排查去向" rootClassName="sy-drawer" open width={620} onClose={onClose}
    footer={<div className="sy-binding-footer"><Button type="primary" form="traffic-query" htmlType="submit" loading={busy}
      disabled={loadingSources || !source || !destinationIP || !!destinationProblem || family(sourceIP) !== sourceFamily || needsPort && port === null}>查询去向</Button></div>}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{context.deviceName || context.nodeName}</strong><span>
        {[context.deviceName && context.nodeName, source?.ingressInterface, `版本 ${revision}`].filter(Boolean).join(' · ')}
      </span></div></div>
      {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
      <Form id="traffic-query" layout="vertical" requiredMark={false} onFinish={() => void inspect()}>
        {choices.length > 1 ? <Form.Item label="设备地址"><Select aria-label="设备地址" value={chosen} onChange={value => {
          clearResult(); setChosen(value); setSourceAddress(''); setProtocol('6');
        }} options={choices.map(item => ({ value: sourceKey(item), label: `${item.prefix.split('/')[0]} · ${item.ingressInterface}` }))} /></Form.Item> :
          source && hostPrefix(source) && <Form.Item label="设备地址"><span>{sourceIP}</span></Form.Item>}
        {source && !hostPrefix(source) && <Form.Item label="设备地址" extra={source.prefix}>
          <Input aria-label="设备地址" value={sourceAddress} onChange={event => { clearResult(); setSourceAddress(event.target.value); }} />
        </Form.Item>}
        <Form.Item label="目的 IP" validateStatus={destinationProblem ? 'error' : undefined}
          help={destinationProblem ? <>{destinationProblem} {!destinationFamily && <a href={dnsURL}>前往 DNS 排查</a>}</> : undefined}
          extra={!destinationProblem ? <>需填写目标 IP 地址。若排查域名，请先前往<a href={dnsURL}>DNS 排查</a>解析得到 IP，再填入目标 IP。</> : undefined}>
          <Input aria-label="目的 IP" placeholder="请输入目标 IPv4 或 IPv6 地址" value={destination} onChange={event => { clearResult(); setDestination(event.target.value); }} />
        </Form.Item>
        <Form.Item label="协议"><Select aria-label="协议" value={protocol} onChange={value => { clearResult(); setProtocol(value); }}
          options={protocols.filter(item => item.value !== (sourceFamily === 4 ? '58' : '1'))} /></Form.Item>
        {needsPort && <Form.Item label="目的端口"><InputNumber aria-label="目的端口" value={port} min={1} max={65535} precision={0}
          onChange={value => { clearResult(); setPort(value); }} /></Form.Item>}
      </Form>
      {result?.evidence && <>
        <InlineStateBanner status={result.evidence === 'verified' ? 'confirmed' : reason === 'observation-expired' ? 'stale' :
          result.evidence === 'published' ? 'config_only' : reason === 'native-conflict' ? 'conflict' : 'unknown'} title={title}>
          {result.evidence === 'verified' && observedAt ? `设备于 ${observedAt} 核对规则一致。` : why[reason ?? '']}
          {reason === 'dns-membership-unobserved' && <> <a href={dnsURL}>查看 DNS 排查</a></>}
        </InlineStateBanner>
        {outcome && <dl className="sy-detail-list">
          <div><dt>命中依据</dt><dd>{result.reason === 'egress-unavailable' ? '没有可用的策略出口' : result.defaultAction ? '默认动作' : '命中策略规则'}</dd></div>
          {exit && <div><dt>出口</dt><dd>{exit}</dd></div>}
        </dl>}
        {result.planHash && <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情',
          children: <Descriptions column={1} size="small" items={[
            { key: 'plan', label: 'PlanHash', children: <HashChip value={result.planHash} label="PlanHash" /> },
            ...(result.ruleId ? [{ key: 'rule', label: '规则 ID', children: <HashChip value={result.ruleId} label="规则 ID" /> }] : []),
            ...(result.egressGateway ? [{ key: 'gateway', label: '网关', children: result.egressGateway }] : []),
            ...(result.nativeRules?.map((rule, index) => ({ key: `rule-${index}`, label: '原生规则', children: <code>{rule}</code> })) ?? []),
            ...(result.inputDigests?.map((digest, index) => ({ key: `input-${index}`, label: '输入摘要', children: <HashChip value={digest} label="输入摘要" /> })) ?? []),
          ]} /> }]} />}
      </>}
    </div>
  </SyDrawer>;
}
