import { SyDrawer, SyStepPanels } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { ArrowRightOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Descriptions, Form, Input, Select, Spin, Steps, Typography } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError } from '../api/control';
import { listInventory, type ObservedInterface } from '../api/inventory';
import { nodeLabel } from '../api/resource-label';
import { candidateKey, getEgress, listEgressCandidates, previewEgress, submitEgress, type EgressCatalog, type EgressConfig, type EgressCurrent, type EgressPreview, type EgressScope, type EgressSubmission } from '../api/egress-target';
import { HashChip, InlineStateBanner, PlanHashFooter, StatusBadge, VersionTruthRail, type PlanState } from './clear-track';
import { ControlProblemBanner } from './control-problem-banner';

type Fields = { alias: string; source: string; candidates: string[]; interfaceId: string };
type Props = { scope: EgressScope; resources: ConsoleResource[]; editable: boolean; onClose: () => void; onAccessLost: (error: unknown) => void; onLocked: (locked: boolean) => void };
export function EgressWorkbench({ scope, resources, editable, onClose, onAccessLost, onLocked }: Props) {
  const [form] = Form.useForm<Fields>();
  const [current, setCurrent] = useState<EgressCurrent>();
  const [catalog, setCatalog] = useState<EgressCatalog>();
  const [interfaces, setInterfaces] = useState<ObservedInterface[]>([]);
  const [step, setStep] = useState<'configure' | 'confirm'>('configure');
  const [state, setState] = useState<PlanState>('none');
  const [busy, setBusy] = useState<'load' | 'source' | 'preview' | 'submit' | undefined>('load');
  const [problem, setProblem] = useState<unknown>();
  const [reviewed, setReviewed] = useState<{ preview: EgressPreview; request: EgressSubmission }>();
  const [saved, setSaved] = useState<{ revision: string; workId: string }>();
  const lifetime = useRef(new AbortController());
  const sourceRequest = useRef<AbortController>();
  const selectedKeys = Form.useWatch('candidates', form) ?? [];
  const selectedCandidates = catalog?.candidates.filter(c => selectedKeys.includes(candidateKey(c))) ?? [];
  const locked = !!busy || state === 'ack_unknown';
  const setIdle = () => setBusy(undefined);
  useEffect(() => { onLocked(locked); }, [locked, onLocked]);
  useEffect(() => {
    const controller = new AbortController(); lifetime.current = controller;
    getEgress(scope, controller.signal).then(async value => {
      if (controller.signal.aborted) return;
      setCurrent(value); form.setFieldsValue({ alias: value.target.alias ?? '', source: value.target.input!.resourceId });
      if (editable) await readSource(value.target.input!.resourceId!, value.target);
    }).catch(error => { if (!controller.signal.aborted) fail(error); }).finally(() => { if (!controller.signal.aborted) setIdle(); });
    return () => { controller.abort(); sourceRequest.current?.abort(); };
  }, [scope.tenantId, scope.egressId]);
  function fail(error: unknown) {
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) { setCurrent(undefined); setCatalog(undefined); setInterfaces([]); setReviewed(undefined); onAccessLost(error); }
    else setProblem(error);
  }
  function expire() { setState(reviewed ? 'expired' : 'none'); setProblem(undefined); }
  async function readSource(resourceId: string, baseline?: EgressConfig) {
    sourceRequest.current?.abort(); const controller = new AbortController(); sourceRequest.current = controller;
    const signal = AbortSignal.any([controller.signal, lifetime.current.signal]);
    setBusy('source'); setCatalog(undefined); setInterfaces([]); form.setFieldsValue({ candidates: [], interfaceId: undefined }); expire();
    try {
      const next = await listEgressCandidates(scope.tenantId, resourceId, signal);
      if (signal.aborted) return;
      setCatalog(next);
      const selected = baseline ? next.candidates.filter(c => baseline.targets?.some(t => t.candidateId === c.egressId && t.leaseId === c.leaseId && t.family === c.addressFamily && (t.subjectId || '') === (c.subjectId || '') && c.nodeId === baseline.interface?.nodeId && c.namespaceId === baseline.interface?.namespaceId)) : [];
      if (selected.length) {
        form.setFieldValue('candidates', selected.map(candidateKey));
        await readInterfaces(selected[0].nodeId!, selected[0].namespaceId!, signal);
        if (!signal.aborted) form.setFieldValue('interfaceId', baseline?.interface?.interfaceId);
      }
    } catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setIdle(); }
  }
  async function readInterfaces(nodeId: string, namespaceId: string, signal: AbortSignal) {
    const rows: ObservedInterface[] = [];
    let token: string | undefined, hash: string | undefined;
    do {
      const page = await listInventory({ tenantId: scope.tenantId, nodeId, namespaceId, kind: 'interfaces' }, signal, token);
      if (hash && hash !== page.snapshotHash) throw new ControlError(409);
      hash = page.snapshotHash; rows.push(...page.items.map(item => item.observedInterface!)); token = page.nextPageToken;
    } while (token);
    if (!signal.aborted) setInterfaces(rows);
  }
  async function chooseCandidates(keys: string[]) {
    expire(); setInterfaces([]); form.setFieldValue('interfaceId', undefined);
    sourceRequest.current?.abort(); const controller = new AbortController(); sourceRequest.current = controller;
    const signal = AbortSignal.any([controller.signal, lifetime.current.signal]);
    const first = catalog?.candidates.find(c => keys.includes(candidateKey(c)));
    if (!first) return;
    setBusy('source');
    try { await readInterfaces(first.nodeId!, first.namespaceId!, signal); }
    catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setIdle(); }
  }
  function usable(row: ObservedInterface) {
    return row.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED' && row.freshness === 'INVENTORY_FRESHNESS_FRESH' &&
      Date.now() - Date.parse(row.observation?.observedAt ?? '') < 120000 && selectedCandidates.every(c => c.nodeId === row.observation?.nodeId && c.namespaceId === row.observation?.namespaceId &&
        (c.nativeInterfaceReference === row.interface?.nativeName || c.nativeConfigurationId && c.nativeConfigurationId === row.interface?.nativeConfigId));
  }
  async function preview() {
    if (!current || !catalog || locked || !editable) return;
    try {
      const values = await form.validateFields();
      const row = interfaces.find(i => i.interface?.interfaceId === values.interfaceId);
      if (!row || !usable(row) || selectedCandidates.length < 1 || selectedCandidates.length > 2 || new Set(selectedCandidates.map(c => c.addressFamily)).size !== selectedCandidates.length || new Set(selectedCandidates.map(c => c.subjectId || '')).size !== 1) throw new ControlError(412);
      const observation = row.observation!;
      const target: EgressConfig = { schemaVersion: 'switchyard.egress-target.v1', alias: values.alias, input: catalog.input,
        interface: { nodeId: observation.nodeId!, namespaceId: observation.namespaceId!, ingressPointId: observation.ingressPointId!, sourceKind: observation.sourceKind!, sourceKey: observation.sourceKey!, interfaceId: row.interface!.interfaceId! },
        confirmationRevision: row.identityResolution!.confirmation!.revision!,
        targets: selectedCandidates.map(c => ({ candidateId: c.egressId!, leaseId: c.leaseId!, family: c.addressFamily as 'ipv4' | 'ipv6', subjectId: c.subjectId })) };
      setBusy('preview'); setProblem(undefined);
      const result = await previewEgress(scope, target, current.revision, lifetime.current.signal);
      if (lifetime.current.signal.aborted) return;
      setReviewed({ preview: result, request: { tenantId: scope.tenantId, egressId: scope.egressId, expectedRevision: current.revision, target, planHash: result.planHash, requestId: crypto.randomUUID(), idempotencyKey: crypto.randomUUID() } }); setState('fresh'); setStep('confirm');
    } catch (error) { if (!(error && typeof error === 'object' && 'errorFields' in error) && !lifetime.current.signal.aborted) await failure(error); }
    finally { if (!lifetime.current.signal.aborted) setIdle(); }
  }
  async function failure(error: unknown) {
    if (error instanceof ControlError && error.status === 409) {
      setState('conflict409'); setProblem(undefined);
      try { const latest = await getEgress(scope, lifetime.current.signal); if (!lifetime.current.signal.aborted) setCurrent(latest); } catch (readError) { if (!lifetime.current.signal.aborted) fail(readError); }
    } else { setState('expired'); fail(error); }
  }
  async function submit() {
    if (!reviewed || busy || !['fresh', 'ack_unknown'].includes(state)) return;
    setBusy('submit'); setState('submitting');
    try {
      const result = await submitEgress(scope, reviewed.request, lifetime.current.signal);
      if (lifetime.current.signal.aborted) return;
      setSaved({ revision: result.revision!, workId: result.workId! });
      setCurrent(undefined);
      try {
        const next = await getEgress(scope, lifetime.current.signal);
        if (!lifetime.current.signal.aborted) setCurrent(next);
      } catch (readError) { if (!lifetime.current.signal.aborted) fail(readError); }
    } catch (error) {
      if (lifetime.current.signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) await failure(error); else setState('ack_unknown');
    } finally { if (!lifetime.current.signal.aborted) setIdle(); }
  }
  const details = <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <>
    <Descriptions column={1} size="small" items={[
      { key: 'resource', label: '资源 ID', children: <HashChip value={scope.resourceId} label="资源 ID" /> },
      ...(reviewed ? [{ key: 'plan', label: 'PlanHash', children: <HashChip value={reviewed.preview.planHash} label="PlanHash" /> }] : []),
    ]} /><Typography.Paragraph className="sy-request-json" copyable={{ text: JSON.stringify({ current, catalog, request: reviewed?.request, saved }, null, 2) }}><pre>{JSON.stringify({ current, catalog, request: reviewed?.request, saved }, null, 2)}</pre></Typography.Paragraph>
  </> }]} />;
  const facts = (target?: EgressConfig, extra?: { iface?: string; gateways?: string }) => <dl className="sy-binding-facts">
    <div><dt>名称</dt><dd>{target?.alias || scope.egressId}</dd></div>
    <div><dt>IP 类型</dt><dd>{target?.targets?.map(t => t.family === 'ipv4' ? 'IPv4' : 'IPv6').join(' / ') || '—'}</dd></div>
    {extra && <><div><dt>接口</dt><dd>{extra.iface || '—'}</dd></div><div><dt>网关</dt><dd>{extra.gateways || '无网关'}</dd></div></>}
  </dl>;
  return <SyDrawer rootClassName="sy-drawer" title={editable ? '编辑稳定出口' : '稳定出口详情'} width={720} open closable={!locked} maskClosable={!locked} keyboard={!locked} onClose={() => { if (!locked) onClose(); }}
    footer={saved || !editable ? <div className="sy-binding-footer"><span /><Button onClick={onClose}>关闭</Button></div> : <PlanHashFooter state={state} stage={step} submitLabel="确认保存" previewDisabled={locked || !catalog} previewLoading={busy === 'preview'} onPreview={() => void preview()} onSubmit={() => void submit()} onRetrySameKey={() => void submit()} onCancel={onClose} onBack={() => setStep('configure')} onAbandon={onClose} />}>
    {busy === 'load' ? <Spin><div style={{ minHeight: 160 }} /></Spin> : <div className="sy-binding-flow">
      <div className="sy-binding-identity"><strong>{current?.target.alias || scope.egressId}</strong>{saved ? <StatusBadge status="config_only" label="已保存" /> : current?.revision && current.revision !== '0' ? <StatusBadge status="config_only" label={`版本 ${current.revision}`} /> : <StatusBadge status="unbound_rev0" label="尚未保存" />}</div>
      {problem !== undefined && <ControlProblemBanner error={problem} resources={resources} />}
      {saved ? <VersionTruthRail mode="config_only" stations={[{ key: 'committed', status: 'config_only', rev: saved.revision }, { key: 'target', status: current ? 'config_only' : 'unknown', rev: current?.revision }]} links={[{ kind: current ? 'continuous' : 'broken' }]} /> : !editable ? <dl className="sy-detail-list"><div><dt>名称</dt><dd>{current?.target.alias || scope.egressId}</dd></div><div><dt>IP 类型</dt><dd>{current?.target.targets?.map(t => t.family === 'ipv4' ? 'IPv4' : 'IPv6').join(' / ') || '—'}</dd></div><div><dt>接口</dt><dd>{current?.frozenProjection?.nativeInterface || '—'}</dd></div></dl> : <>
        <Steps size="small" current={step === 'configure' ? 0 : 1} items={[{ title: '配置' }, { title: '确认变更' }]} />
        {state === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
        {state === 'conflict409' && <InlineStateBanner status="stale" title="配置已更新，请重新预览">你的修改已保留。</InlineStateBanner>}
        <SyStepPanels reviewing={step === 'confirm'} configuration={<div className="sy-binding-configure"><Form form={form} layout="vertical" requiredMark={false} disabled={locked} onValuesChange={expire}>
          <Form.Item name="alias" label="出口名称"><Input maxLength={256} /></Form.Item>
          <Form.Item name="source" label="候选来源" rules={[{ required: true }]}><Select onChange={id => void readSource(id)} options={resources.filter(r => r.operations.includes('inventory.list-egresses')).map(r => ({ value: r.resourceId, label: r.alias || `已失效出口 · …${r.resourceId.slice(-6)}` }))} /></Form.Item>
          <Form.Item name="candidates" label="可选出口接口" rules={[{ required: true, message: '选择一个或两个 IP 类型候选' }]}><Select mode="multiple" maxCount={2} onChange={keys => void chooseCandidates(keys)} options={catalog?.candidates.map(c => ({ value: candidateKey(c), label: `${nodeLabel(resources, c.nodeId ?? '')} · ${c.nativeInterfaceReference} · ${c.gateway || '无网关'} · ${c.addressFamily === 'ipv4' ? 'IPv4' : 'IPv6'}${c.platform === 'openwrt' ? ' · 不支持' : ''}`, disabled: c.platform === 'openwrt' }))} /></Form.Item>
          <div className="sy-binding-interface-row">
            <Form.Item name="interfaceId" label="接入接口" rules={[{ required: true, message: '请选择已确认的接口' }]}><Select options={interfaces.map(i => ({ value: i.interface!.interfaceId, label: `${i.interface!.nativeName} · ${usable(i) ? '已确认' : '需确认或与候选不匹配'}`, disabled: !usable(i) }))} /></Form.Item>
            <div className="sy-binding-interface-tools"><a href={`/nodes?${new URLSearchParams({ tenantId: scope.tenantId, nodeId: selectedCandidates[0]?.nodeId || '' })}`}>去确认接口 ↗</a></div>
          </div>
        </Form></div>}
        confirmation={step === 'confirm' && reviewed && <div className="sy-binding-confirmation"><div className="sy-binding-confirm-main"><div className="sy-binding-compare"><section><span>变更前</span>{facts(reviewed.preview.before)}</section><span className="sy-binding-compare-arrow"><ArrowRightOutlined /></span><section><span>变更后</span>{facts(reviewed.preview.after, { iface: reviewed.preview.frozenProjection?.nativeInterface, gateways: reviewed.preview.frozenProjection?.endpoints?.map(e => e.gateway || '无网关').join(' / ') })}</section></div><div className="sy-binding-impact"><InfoCircleOutlined /><span>仅保存出口配置，当前网络连接不会切换。</span></div></div></div>} />
      </>}
      {details}
    </div>}
  </SyDrawer>;
}
