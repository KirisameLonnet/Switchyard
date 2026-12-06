import { SyDrawer, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Form, Select, Space, Steps, Table } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage, decodeIntent, type Scope } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { readInventoryRows, type CatalogItem } from '../api/inventory';
import { updatePolicyPackage, type DraftPackage } from '../api/policy-package';
import type { components, paths } from '../api/schema.gen';
import { InlineStateBanner } from './clear-track';
import { protocolLabel } from './policy-rule-editor';

type Schema = components['schemas'];
type ImportInput = Schema['switchyard.v1.StartNativePolicyImportRequest'];
type ImportView = Schema['switchyard.v1.NativePolicyImportView'];
type NativeSource = Schema['switchyard.v1.NativePolicyImportSource'];
type NativeRule = Schema['switchyard.v1.NativeImportSelectionRow'];
type NativeEgress = Schema['switchyard.v1.NativeImportEgressOption'];
type Node = NonNullable<CatalogItem['node']>;
type Subject = NonNullable<CatalogItem['subject']>;
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const formats: Record<string, string> = {
  'uci-network.v1': 'OpenWrt · UCI',
  'opnsense-filter.v1': 'OPNsense · PF',
  'bird-static.v1': 'BIRD',
};
const kinds: Record<string, string> = { 'policy-route': '策略路由', 'firewall-rule': '防火墙规则', 'static-route': '静态路由' };
const messages: Record<string, string> = {
  stale: '设备配置已更新，请重新读取。',
  expired: '这次读取已过期，请重新读取。',
  unsupported: '设备无法读取或转换所选规则。',
  'mapping-unavailable': '选中的设备和出口无法对应这些原有规则，请检查映射。',
};
const nodeKey = (node: Node) => JSON.stringify([node.nodeId, node.namespaceId]);

export function NativePolicyImport({ tenantId, target, resources, preferredNode, fixedNode, onClose, onAccessLost }: {
  tenantId: string; target?: { scope: Scope; saved: DraftPackage }; resources: ConsoleResource[];
  preferredNode?: string; fixedNode?: Node; onClose: (saved: boolean) => void; onAccessLost: (error: ControlError) => void;
}) {
  const [nodes, setNodes] = useState<Node[]>(fixedNode ? [fixedNode] : []);
  const [chosenNode, setChosenNode] = useState(fixedNode && nodeKey(fixedNode));
  const [sources, setSources] = useState<NativeSource[]>();
  const [sourceId, setSourceId] = useState<string>();
  const [connected, setConnected] = useState(true);
  const [catalog, setCatalog] = useState<ImportView>();
  const [selectedRules, setSelectedRules] = useState<string[]>([]);
  const [subjects, setSubjects] = useState<Subject[]>([]);
  const [egresses, setEgresses] = useState<NativeEgress[]>([]);
  const [selectedSubjects, setSelectedSubjects] = useState<string[]>([]);
  const [selectedEgresses, setSelectedEgresses] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [sourceRefresh, setSourceRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [mapping, setMapping] = useState(false);
  const [problem, setProblem] = useState<string>();
  const job = useRef<AbortController>();
  const node = nodes.find(row => nodeKey(row) === chosenNode);
  const query = node?.nodeId && node.namespaceId ? { tenantId, nodeId: node.nodeId, namespaceId: node.namespaceId } : undefined;
  const inspecting = !catalog || !mapping;
  const importable = catalog?.rows?.some(row => row.copyable);

  function failed(error: unknown) {
    if (error instanceof ControlError && error.status === 401) onAccessLost(error);
    else setProblem(error instanceof ControlError && error.status === 409 ?
      '来源或草稿已更新，请重新读取后再导入。' : controlMessage(error));
  }

  useEffect(() => {
    const abort = new AbortController();
    if (!fixedNode) {
      void readInventoryRows({ tenantId, kind: 'nodes' }, abort.signal).then(rows => {
        const visible = rows.flatMap(({ node }) => node?.nodeId && node.namespaceId && resources.some(resource =>
          resource.resourceId === node.nodeId && resource.operations.includes('inventory.get-observation')) ? [node] : []);
        setNodes(visible);
        const first = visible.find(node => node.nodeId === preferredNode) ?? visible[0];
        if (first) setChosenNode(nodeKey(first)); else setLoading(false);
      }).catch(error => { if (!abort.signal.aborted) { failed(error); setLoading(false); } });
    }
    return () => { abort.abort(); job.current?.abort(); };
  }, [tenantId]);

  useEffect(() => {
    if (!query) return;
    const abort = new AbortController();
    setSources(undefined); setSourceId(undefined); setCatalog(undefined); setMapping(false);
    setProblem(undefined); setLoading(true);
    void client.GET('/v1/native-import/sources', { params: { query }, signal: abort.signal }).then(({ data, response }) => {
      if (!response.ok) throw new ControlError(response.status);
      const reported = data?.sources ?? [];
      setSources(reported); setSourceId(reported[0]?.sourceId); setConnected(!!data?.connected);
    }).catch(error => { if (!abort.signal.aborted) failed(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [chosenNode, tenantId, sourceRefresh]);

  useEffect(() => {
    if (!query || !mapping) return;
    const abort = new AbortController();
    setSelectedSubjects([]); setSelectedEgresses([]); setSubjects([]); setEgresses([]);
    setLoading(true);
    void Promise.all([
      readInventoryRows({ kind: 'subjects', tenantId, nodeId: query.nodeId }, abort.signal),
      client.GET('/v1/native-import/egresses', { params: { query }, signal: abort.signal }),
    ]).then(([rows, { data, response }]) => {
      if (!response.ok) throw new ControlError(response.status);
      const devices = rows.flatMap(({ subject }) => subject?.subjectId && subject.ingressPointId ? [subject] : []);
      const rules = catalog?.rows?.filter(row => selectedRules.includes(row.selectionId ?? ''))
        .flatMap(row => row.rules ?? []) ?? [];
      const exactSources = new Set(rules.flatMap(rule => rule.sources ?? [])
        .filter(prefix => prefix.endsWith('/32') || prefix.endsWith('/128')));
      const matched = [...exactSources].flatMap(source => {
        const matches = devices.filter(device => device.observedAddresses?.includes(source));
        return matches.length === 1 && matches[0].subjectId ? [matches[0].subjectId] : [];
      });
      setSubjects(devices);
      setSelectedSubjects([...new Set(matched)]);
      const outlets = (data?.egresses ?? []).filter(exit => exit.id && (exit.displayName || exit.nativeInterface));
      const matchedOutlets = rules.flatMap(({ outletFingerprint }) => {
        if (!outletFingerprint) return [];
        const matches = outlets.filter(outlet => outlet.outletFingerprints?.includes(outletFingerprint));
        return matches.length === 1 ? [matches[0].id!] : [];
      });
      setEgresses(outlets);
      setSelectedEgresses([...new Set(matchedOutlets)]);
    }).catch(error => { if (!abort.signal.aborted) failed(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [mapping, chosenNode, tenantId]);

  async function run(copy: boolean) {
    if (!query || !sourceId || job.current) return;
    let body: ImportInput = { ...query, sourceId, sourceOnly: true };
    if (copy) {
      if (!target?.saved.sha256 || !catalog?.jobId || !catalog.catalogSha256 || !selectedRules.length) return;
      body = {
        ...query, sourceId, policyResourceId: target.scope.resourceId, sourceCatalogJobId: catalog.jobId,
        catalogSha256: catalog.catalogSha256, selectionIds: selectedRules,
        baseRevision: target.saved.revision, baseSha256: target.saved.sha256, egressIds: selectedEgresses,
        subjectRefs: subjects.filter(subject => selectedSubjects.includes(subject.subjectId!)).map(subject => ({
          tenantId, nodeId: query.nodeId, ingressPointId: subject.ingressPointId!, subjectId: subject.subjectId!,
        })),
      };
    }
    const abort = new AbortController();
    job.current = abort;
    setBusy(true); setProblem(undefined);
    try {
      const started = await client.POST('/v1/native-import/jobs', { body, signal: abort.signal });
      if (!started.response.ok) throw new ControlError(started.response.status);
      const id = started.data?.jobId;
      if (!id) throw new Error('Missing import job');
      let result = started.data!;
      const deadline = Date.now() + 65000;
      while (result.state === 'queued' && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 1200));
        abort.signal.throwIfAborted();
        const poll: { response: Response; data?: ImportView } = await client.GET('/v1/native-import/job', { params: { query: { tenantId, jobId: id } }, signal: abort.signal });
        if (!poll.response.ok) throw new ControlError(poll.response.status);
        if (poll.data?.jobId !== id) throw new Error('Unexpected import job');
        result = poll.data;
      }
      if (abort.signal.aborted) return;
      if (result.state !== 'ready') {
        setProblem(messages[result.state ?? ''] ?? '未能读取原有配置，请检查设备是否在线。');
        return;
      }
      if (!copy) {
        if (!result.catalogSha256) throw new Error('Missing source catalog');
        setCatalog(result); setSelectedRules([]);
      } else if (target) {
        if (!result.candidateJson || !result.candidateSha256 || (result.baseRevision ?? '0') !== target.saved.revision) throw new Error('Missing converted draft');
        await decodeIntent(tenantId, result.candidateJson, result.candidateSha256);
        await updatePolicyPackage({ ...target.scope, expectedRevision: target.saved.revision, expectedDraftSha256: target.saved.sha256, draftJson: result.candidateJson }, abort.signal);
        if (!abort.signal.aborted) onClose(true);
      }
    } catch (error) { if (!abort.signal.aborted) failed(error); }
    finally { job.current = undefined; if (!abort.signal.aborted) setBusy(false); }
  }

  return <SyDrawer rootClassName="sy-drawer" width={760} open title={target ? '从原有配置导入' : '原有配置'}
    onClose={busy ? undefined : () => onClose(false)} closable={!busy} keyboard={!busy} maskClosable={!busy}
    footer={<div className="sy-binding-footer"><Space>
      <Button disabled={busy} onClick={mapping ? () => { setMapping(false); setProblem(undefined); } : () => onClose(false)}>{mapping ? '返回原有规则' : '关闭'}</Button>
      {inspecting && <Button type={catalog ? 'default' : 'primary'} loading={busy} disabled={!sourceId || loading || !connected}
        onClick={() => void run(false)}>{catalog ? '重新读取' : '读取原有规则'}</Button>}
      {target && inspecting && importable && <Button type="primary" disabled={!selectedRules.length || busy}
        onClick={() => { setMapping(true); setProblem(undefined); }}>映射设备与出口</Button>}
      {target && mapping && <Button type="primary" loading={busy} disabled={loading || !selectedSubjects.length || !selectedEgresses.length || !target.saved.sha256}
        onClick={() => void run(true)}>复制为草稿</Button>}
      {!target && importable && query && resources.some(resource => resource.kind === 'policy' && resource.operations.includes('commit-intent') ||
        resource.resourceId === tenantId && resource.operations.includes('manage-tenant')) &&
        <Button type="primary" href={`/policies?${new URLSearchParams({ tenantId, nativeNodeId: query.nodeId })}`}>前往策略包导入</Button>}
    </Space></div>}>
    <div className="sy-binding-flow">
      {target && <Steps size="small" current={mapping ? 1 : 0} items={[{ title: '查看和选择规则' }, { title: '映射设备与出口' }]} />}
      {problem && <InlineStateBanner status="unknown" title={problem} />}
      <SyStepSlide step={inspecting ? 'config' : 'review'} index={Number(!inspecting)}>{inspecting ? <>
        {fixedNode && <div className="sy-binding-identity"><strong>{fixedNode.alias || fixedNode.nodeId}</strong></div>}
        <Form className="sy-native-source-form" layout="vertical" requiredMark={false}>
          {!fixedNode &&
            <Form.Item label="节点"><Select value={chosenNode} onChange={setChosenNode} options={nodes.map(row =>
              ({ value: nodeKey(row), label: row.alias || row.nodeId }))} loading={loading && !nodes.length} disabled={busy} placeholder="选择节点" /></Form.Item>}
          <Form.Item label="配置来源"><Select value={sourceId} onChange={id => { setSourceId(id); setCatalog(undefined); setSelectedRules([]); }}
            options={(sources ?? []).map(source => ({ value: source.sourceId, label: formats[source.format ?? ''] ?? '其他原有配置' }))}
            loading={loading} disabled={busy || !sources?.length} placeholder="选择配置来源" /></Form.Item>
        </Form>
        {!loading && sources?.length === 0 && <InlineStateBanner status={connected ? 'unsupported' : 'stale'}
          title={connected ? '该节点没有可读取的配置来源' : '暂未收到节点报告'}
          actions={<Button size="small" onClick={() => setSourceRefresh(value => value + 1)}>刷新来源</Button>} />}
        {catalog && <Table<NativeRule> className="sy-table" size="small" pagination={false} rowKey={row => row.selectionId!}
          dataSource={catalog.rows ?? []} locale={{ emptyText: '没有可显示的原有规则' }} scroll={{ x: 520 }}
          rowSelection={target ? { selectedRowKeys: selectedRules, onChange: keys => setSelectedRules(keys.map(String)),
            getCheckboxProps: row => ({ disabled: !row.copyable }) } : undefined} columns={[
            { title: '顺序', dataIndex: 'position', width: 60 },
            { title: '类型', key: 'kind', render: (_, row) => kinds[row.summaryKind ?? ''] ?? '原有规则' },
            { title: '条件', key: 'range', render: (_, row) => (row.rules ?? []).map(rule => [
              ...(rule.sources?.length ? [`来源 ${rule.sources.join('、')}`] : []),
              ...(rule.destinations?.length ? [`目的 ${rule.destinations.join('、')}`] : []),
              ...(rule.protocols ?? []).map(protocolLabel),
            ].join(' · ')).filter(Boolean).join(' / ') || '—' },
            { title: '导入', key: 'copy', render: (_, row) => row.copyable ? '可复制' : '仅查看' },
          ]} />}
        {!!catalog?.unavailableCount && <InlineStateBanner status="unsupported" title={`${catalog.unavailableCount} 条规则无法转换`} />}
      </> : <Form layout="vertical" requiredMark={false}>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>将 {selectedRules.length} 条原有规则复制到草稿，设备继续使用现有配置。</span></div>
        <Form.Item label="对应设备"><Select mode="multiple" value={selectedSubjects} onChange={setSelectedSubjects}
          aria-label="对应设备" placeholder="选择已登记设备" loading={loading} optionFilterProp="label" maxTagCount="responsive"
          disabled={loading || busy} options={subjects.map(subject => ({
            label: subject.alias || subject.observedName || subject.observedAddresses?.[0] || subject.ingressPointId, value: subject.subjectId,
          }))} notFoundContent="该节点暂无已登记设备" /></Form.Item>
        <Form.Item label="对应出口"><Select mode="multiple" value={selectedEgresses} onChange={setSelectedEgresses}
          aria-label="对应出口" placeholder="选择原有规则对应的出口" loading={loading} maxTagCount="responsive"
          optionFilterProp="label" disabled={loading || busy} options={egresses.map(egress => ({
            value: egress.id,
            label: [egress.displayName, egress.nativeInterface !== egress.displayName ? egress.nativeInterface : undefined].filter(Boolean).join(' · '),
          }))} notFoundContent="该节点暂无已核对出口" /></Form.Item>
        {!loading && !egresses.length && query && <Button type="link"
          href={`/nodes?${new URLSearchParams({ tenantId, nodeId: query.nodeId })}`}>去确认出口接口</Button>}
      </Form>}</SyStepSlide>
    </div>
  </SyDrawer>;
}
