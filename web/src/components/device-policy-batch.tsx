import { SyDrawer, SySegmented, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Form, Select, Steps, Table } from 'antd';
import { InfoCircleOutlined } from '@ant-design/icons';
import { ControlError, controlMessage, getIntent, requireSuccess } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { attachedDeviceInterface, deviceBindingConfig, devicePolicy, deviceSubject, openDevicePolicy,
  submitDevicePolicy, waitForDevicePolicyPreview, type DevicePolicyInstallation, type DevicePolicyState, type ReviewedDevicePolicy } from '../api/device-policy';
import { readInventoryRows, registeredRoleURL, type CatalogItem, type ObservedInterface } from '../api/inventory';
import { InlineStateBanner, PlanHashFooter, type PlanState } from './clear-track';
import { batchDeviceAction } from './device-policy-batch-state';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';

type Subject = NonNullable<CatalogItem['subject']>;
type Row = { device: Subject; state?: DevicePolicyState; attached?: ObservedInterface; issue?: string };
type Review = { preview: ReviewedDevicePolicy; operationId: string; changed: Set<string> };
const name = (device: Subject) => device.alias || device.observedName || device.observedAddresses?.[0]?.split('/')[0] || '未命名设备';
const policyName = (policy: ConsoleResource | undefined) => policy?.alias || '所选策略';

export function DevicePolicyBatch({ items, resources, preferredPolicy, onClose, onSubmitted }: {
  items: Subject[]; resources: ConsoleResource[]; preferredPolicy?: ConsoleResource; onClose: () => void; onSubmitted?: () => void;
}) {
  const tenantId = items[0].tenantId!, nodeId = items[0].nodeId!;
  const policies = resources.filter(resource => resource.kind === 'policy' && resource.revision && resource.revision !== '0' &&
    resource.availability === 'ready' && !resource.resourceId.startsWith('device-deployment-'));
  const [policyId, setPolicyId] = useState<string>(preferredPolicy?.resourceId ?? policies[0]?.resourceId);
  const [mode, setMode] = useState<'bind' | 'unbind'>('bind');
  const [rows, setRows] = useState<Row[]>(() => items.map(device => ({ device })));
  const [busy, setBusy] = useState<'load' | 'preview' | 'submit'>();
  const [phase, setPhase] = useState<PlanState>('none');
  const [review, setReview] = useState<Review>();
  const [installation, setInstallation] = useState<DevicePolicyInstallation>();
  const [problem, setProblem] = useState<string>();
  const request = useRef<AbortController>();
  const wanted = preferredPolicy ?? policies.find(policy => policy.resourceId === policyId);

  async function load(signal: AbortSignal) {
    setBusy('load');
    const output: Row[] = [];
    try {
      for (const device of items) {
        try {
          const state = await openDevicePolicy(deviceSubject(device), signal);
          output.push({ device, state, issue: state.preparationAvailable ? undefined : '该节点还不能下发设备策略' });
        } catch (error) {
          if (signal.aborted) return;
          if (error instanceof ControlError && error.status === 401) throw error;
          output.push({ device, issue: controlMessage(error) });
        }
      }
      const namespace = output.find(row => row.state?.preparationAvailable)?.state?.namespaceId;
      if (namespace) {
        const [interfaces, clients] = await Promise.all([
          readInventoryRows({ tenantId, nodeId, namespaceId: namespace, kind: 'interfaces' }, signal),
          readInventoryRows({ tenantId, nodeId, kind: 'clients' }, signal),
        ]);
        for (const row of output) row.attached = attachedDeviceInterface(deviceSubject(row.device), interfaces, clients);
        if (output.some(row => row.state && row.state.namespaceId !== namespace)) {
          for (const row of output) if (row.state?.namespaceId !== namespace) row.issue = '设备不在此次下发的命名空间内';
        }
      }
    } catch (error) {
      if (!signal.aborted) {
        if (error instanceof ControlError && error.status === 401) location.replace('/login');
        else setProblem(controlMessage(error));
      }
    } finally {
      if (!signal.aborted) { setRows(output); setBusy(undefined); }
    }
  }

  useEffect(() => {
    const controller = new AbortController();
    request.current = controller;
    void load(controller.signal);
    return () => controller.abort();
  }, [tenantId, nodeId]);

  const existingRevision = rows[0]?.state?.nodeRevision ?? '0';
  const sameNodeRevision = rows.every(row => (row.state?.nodeRevision ?? '0') === existingRevision);
  const meshManagedRows = mode === 'unbind' ? rows.filter(row => row.state?.meshManaged) : [];
  const changes = rows.filter(row => mode === 'unbind' ? row.state?.binding?.managed && !row.state?.meshManaged :
    wanted && (!row.state?.binding?.managed || row.state.binding.policy?.resourceId !== wanted.resourceId ||
      row.state.binding.policy?.revision !== wanted.revision));
  const canPreview = !busy && rows.length === items.length && sameNodeRevision &&
    rows.every(row => row.state?.preparationAvailable && !row.issue) && !!changes.length &&
    (mode === 'unbind' || changes.every(row => row.attached && row.state?.trafficScope?.internetDestinations?.length));

  function reset() { setPhase('none'); setReview(undefined); setProblem(undefined); }
  async function prepare() {
    const signal = request.current?.signal;
    if (!signal || !canPreview) return;
    reset(); setBusy('preview');
    try {
      const policy = mode === 'bind' && wanted ? await getIntent({ tenantId, resourceId: wanted.resourceId }, signal) : undefined;
      if (policy && policy.revision !== wanted?.revision) throw new ControlError(409);
      const operationId = crypto.randomUUID();
      const { response, data, error } = await devicePolicy.POST('/v1/device-policy:prepareBatch', {
        body: { expectedNodeRevision: existingRevision, operationId, rows: changes.map(row => ({
          subject: deviceSubject(row.device), expectedRoleRevision: row.state?.roleRevision ?? '0',
          binding: deviceBindingConfig(row.state!, policy, row.attached),
        })) }, signal,
      });
      const errorBody: unknown = error;
      const failed = errorBody && typeof errorBody === 'object' && 'metadata' in errorBody ? errorBody.metadata : undefined;
      const failedDevice = failed && typeof failed === 'object' && 'subjectId' in failed ?
        rows.find(row => row.device.subjectId === failed.subjectId)?.device : undefined;
      if (failedDevice && !response.ok) {
        setProblem(name(failedDevice) + '：' + controlMessage(new ControlError(response.status)));
        if (response.status === 409) setPhase('conflict409');
        return;
      }
      requireSuccess(response, error);
      const preview = await waitForDevicePolicyPreview(tenantId, data, signal);
      if (!signal.aborted) {
        setReview({ preview, operationId, changed: new Set(changes.map(row => row.device.subjectId!)) });
        setPhase('fresh');
      }
    } catch (error) {
      if (!signal.aborted) {
        setProblem(controlMessage(error));
        if (error instanceof ControlError && error.status === 409) setPhase('conflict409');
        if (error instanceof ControlError && error.status === 401) location.replace('/login');
      }
    } finally { if (!signal.aborted) setBusy(undefined); }
  }

  async function submit() {
    const signal = request.current?.signal;
    if (!signal || !review || busy || !['fresh', 'ack_unknown'].includes(phase)) return;
    setBusy('submit'); setPhase('submitting'); setProblem(undefined);
    try {
      const saved = await submitDevicePolicy(tenantId, review.preview, review.operationId, signal);
      if (!signal.aborted) { setInstallation(saved); setPhase('none'); onSubmitted?.(); }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setPhase(error.status === 409 ? 'conflict409' : 'expired');
        setProblem(controlMessage(error));
        if (error.status === 401) location.replace('/login');
      } else setPhase('ack_unknown');
    } finally { if (!signal.aborted) setBusy(undefined); }
  }

  const locked = !!busy || phase === 'ack_unknown';
  const nodeName = resources.find(resource => resource.resourceId === nodeId)?.alias || nodeId;
  return <SyDrawer batchSheet rootClassName="sy-drawer" open width={760} title="批量设置上网策略" onClose={locked ? undefined : onClose}
    closable={!locked} keyboard={!locked} maskClosable={!locked}
    footer={installation ? <div className="sy-binding-footer"><Button type="primary" onClick={onClose}>完成</Button></div> :
      <PlanHashFooter state={phase} stage={review ? 'confirm' : 'configure'} previewDisabled={!canPreview}
        previewLoading={busy === 'preview'} submitLabel={mode === 'unbind' ? '确认恢复直连' : '确认并下发'} onPreview={() => void prepare()} onSubmit={() => void submit()}
        onRetrySameKey={() => void submit()} onCancel={onClose} onBack={reset} onAbandon={onClose} />}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{nodeName}</strong><span>已选 {items.length} 台设备</span></div></div>
      {!installation && <Steps size="small" current={review ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />}
      {phase === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">{ACK_UNKNOWN_MESSAGE}</InlineStateBanner>}
      {meshManagedRows.length > 0 && <div className="sy-binding-impact"><InfoCircleOutlined /><span>
        以下 {meshManagedRows.length} 台设备已加入跨站策略，不能在本次批量解绑中撤下。请逐台打开「设置上网策略」，选择「恢复直连（撤下策略）」。
        <span className="sy-binding-facts">{meshManagedRows.map(row => <div key={row.device.subjectId}><dt>设备</dt><dd>
          <a href={registeredRoleURL(row.device, row.device.observedAddresses?.[0], true)}>{name(row.device)}</a>
        </dd></div>)}</span>
      </span></div>}
      {problem && <InlineStateBanner status={phase === 'conflict409' ? 'stale' : 'unknown'} title={problem}
        actions={phase === 'conflict409' && !busy ? <Button onClick={() => { reset(); if (request.current) void load(request.current.signal); }}>刷新设备策略</Button> : undefined} />}
      {!sameNodeRevision && <InlineStateBanner status="stale" title="节点配置已更新"
        actions={<Button disabled={!!busy} onClick={() => { if (request.current) void load(request.current.signal); }}>重新读取</Button>} />}
      <SyStepSlide step={installation ? "result" : review ? "review" : "config"} index={installation ? 2 : Number(!!review)}>
      {installation ? <InlineStateBanner status="pending" title={`已提交 ${review?.changed.size ?? 0} 台设备的变更`} actions={
        <Button type="link" href={`/installations?${new URLSearchParams({ tenantId, resourceId: installation.resourceId,
          workId: installation.workId, revision: installation.revision, planHash: installation.planHash })}`}>查看安装进度</Button>} /> :
        review ? <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>{mode === 'unbind' ? '恢复直连（解绑策略）' : `应用 ${policyName(wanted)} · 版本 ${wanted?.revision}`} · {review.changed.size} 台设备</span></div> :
        <Form layout="vertical" requiredMark={false} disabled={!!busy}>
          {!preferredPolicy && <Form.Item label="操作"><SySegmented<'bind' | 'unbind'> value={mode} options={[{ value: 'bind', label: '绑定策略' }, { value: 'unbind', label: '恢复直连（解绑策略）' }]}
            onChange={value => { setMode(value); reset(); }} /></Form.Item>}
          {preferredPolicy ? <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>应用 {policyName(preferredPolicy)} · 版本 {preferredPolicy.revision}</span></div> : mode === 'bind' && <Form.Item label="策略包"><Select value={policyId} onChange={value => { setPolicyId(value); reset(); }}
            options={policies.map(policy => ({ value: policy.resourceId, label: policyName(policy) }))} placeholder="选择已发布的策略" /></Form.Item>}
        </Form>}</SyStepSlide>
      <Table<Row> className="sy-table" size="small" loading={busy === 'load'} rowKey={row => row.device.subjectId!}
        pagination={false} dataSource={rows} columns={[
          { title: '设备', render: (_, row) => <div className="sy-binding-scope-copy"><strong>{name(row.device)}</strong>
            {mode === 'unbind' && row.state?.meshManaged && <span>已加入跨站策略，需单独撤下</span>}</div> },
          { title: '接入接口', render: (_, row) => row.attached?.interface?.nativeName || '—' },
          { title: '变更', render: (_, row) => row.issue ? row.issue : review ? review.changed.has(row.device.subjectId!) ? '将更新' :
            batchDeviceAction(row.state ?? {}, mode, wanted) === 'mesh-withdraw' ? '需单独撤下跨站策略' : '保持当前策略' :
            batchDeviceAction(row.state ?? {}, mode, wanted) === 'mesh-withdraw' ? '需单独撤下跨站策略' :
            batchDeviceAction(row.state ?? {}, mode, wanted) === 'update' ? mode === 'bind' && !row.attached ? '接口待确认' : '将更新' : '保持当前策略' },
        ]} />
    </div>
  </SyDrawer>;
}
