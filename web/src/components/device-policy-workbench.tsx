import { SyDrawer, SyDrawerPresence, SySegmented, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Form, Select, Space, Steps } from 'antd';
import { ArrowRightOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { ControlError, getIntent, getWork, requireSuccess, submitIntent, type VerifiedWork } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { readInventoryRows, type CatalogItem, type ObservedInterface } from '../api/inventory';
import { nodeLabel } from '../api/resource-label';
import type { components } from '../api/schema.gen';
import { attachedDeviceInterface, deviceBindingConfig, devicePolicy as client, deviceSubject, isMeshRetiredRoleError, meshPolicyFixURL, openDevicePolicy,
  previewMeshDeviceWithdrawal, publishedExitName, submitDevicePolicy, waitForDevicePolicyPreview, type DevicePolicyConfig as Config, type DevicePolicyInstallation as Installation,
  type DevicePolicyState as State, type ReviewedDevicePolicy } from '../api/device-policy';
import { HashChip, InlineStateBanner, PlanHashFooter, type PlanState } from './clear-track';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { ControlProblemBanner } from './control-problem-banner';
import { WorkRecord } from './work-record';
import { TrafficDiagnosticDrawer } from './traffic-diagnostic';

type Schema = components['schemas'];
type TargetVerification = Schema['switchyard.v1.DevicePolicyTargetRegistration'];
type Reviewed = { result: ReviewedDevicePolicy; config: Config; operationId: string };

export function DevicePolicyWorkbench({ item, resources, onClose, onAccessLost, preferredPolicyId }: {
  item: NonNullable<CatalogItem['subject']>; resources: ConsoleResource[]; preferredPolicyId?: string; onClose: () => void; onAccessLost: (error: ControlError) => void;
}) {
  const subject = deviceSubject(item);
  const [state, setState] = useState<State>();
  const [policyId, setPolicyId] = useState<string>();
  const [released, setReleased] = useState<Installation>();
  const [work, setWork] = useState<VerifiedWork>();
  const [inspectTraffic, setInspectTraffic] = useState(false);
  const [managed, setManaged] = useState(true);
  const [iface, setIface] = useState<ObservedInterface>();
  const [review, setReview] = useState<Reviewed>();
  const [withdraw, setWithdraw] = useState(false);
  const [withdrawalReview, setWithdrawalReview] = useState<Awaited<ReturnType<typeof previewMeshDeviceWithdrawal>>>();
  const [planState, setPlanState] = useState<PlanState>('none');
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState<'load' | 'preview' | 'submit'>();
  const [verifying, setVerifying] = useState(false);
  const [targetFailure, setTargetFailure] = useState<string>();
  const [crossEgressId, setCrossEgressId] = useState<string>();
  const scope = useRef<AbortController>();
  const active = useRef(false);
  const verificationOperation = useRef<string>();
  const availablePolicies = resources.filter(resource => resource.kind === 'policy' && resource.revision && resource.revision !== '0' &&
    resource.availability === 'ready' && !resource.resourceId.startsWith('device-deployment-'));
  const title = item.alias || item.observedName || item.observedAddresses?.[0] || '接入设备';
  const nodeName = nodeLabel(resources, subject.nodeId);

  function fail(error: unknown) {
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
    else setProblem(error);
  }
  async function load(signal: AbortSignal, keepChoice: boolean) {
    setBusy('load'); setProblem(undefined); setIface(undefined);
    try {
      const data = await openDevicePolicy(subject, signal);
      if (signal.aborted) return;
      setState(data);
      if (!keepChoice) {
        setManaged(true);
        setPolicyId(availablePolicies.find(policy => policy.resourceId === preferredPolicyId)?.resourceId ??
          data.binding?.policy?.resourceId ?? availablePolicies[0]?.resourceId);
      }
      if (!data.preparationAvailable) return;
      const [interfaces, clients] = await Promise.all([
        readInventoryRows({ tenantId: subject.tenantId, nodeId: subject.nodeId, namespaceId: data.namespaceId, kind: 'interfaces' }, signal),
        readInventoryRows({ tenantId: subject.tenantId, nodeId: subject.nodeId, kind: 'clients' }, signal),
      ]);
      if (signal.aborted) return;
      setIface(attachedDeviceInterface(subject, interfaces, clients));
    } catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setBusy(undefined); }
  }

  useEffect(() => {
    const controller = new AbortController();
    scope.current = controller;
    void load(controller.signal, false);
    return () => controller.abort();
  }, [subject.tenantId, subject.nodeId, subject.ingressPointId, subject.subjectId]);

  const installation = released ?? state?.installation;
  useEffect(() => {
    setWork(undefined);
    if (!installation?.workId || !installation.resourceId || !installation.revision || !installation.planHash) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      try {
        const verified = await getWork({ tenantId: subject.tenantId, resourceId: installation.resourceId! }, installation.workId!,
          { workId: installation.workId!, revision: installation.revision!, planHash: installation.planHash! }, controller.signal);
        if (!controller.signal.aborted) setWork(verified);
      } catch (error) {
        if (!controller.signal.aborted) {
          setWork(undefined);
          if (error instanceof ControlError && error.status === 401) onAccessLost(error);
        }
      }
      if (!controller.signal.aborted) timer = setTimeout(refresh, 4000);
    };
    void refresh();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [installation?.workId, installation?.resourceId, installation?.revision, installation?.planHash, subject.tenantId]);

  const wanted = availablePolicies.find(policy => policy.resourceId === policyId);
  const changed = !managed ? state?.binding?.managed === true : !!wanted &&
    (!state?.binding?.managed || wanted.resourceId !== state.binding.policy?.resourceId || wanted.revision !== state.binding.policy?.revision);
  const locked = !!busy || planState === 'ack_unknown';
  const canPreview = !!state?.preparationAvailable && changed && (!managed || !!iface && !!state.trafficScope?.internetDestinations?.length);
  const resetReview = () => { setReview(undefined); setPlanState('none'); setProblem(undefined); };

  async function verifyTarget() {
    const signal = scope.current?.signal;
    if (!signal || !state?.namespaceId || !state.targetVerificationAvailable || verifying) return;
    verificationOperation.current ??= crypto.randomUUID();
    setVerifying(true); setTargetFailure(undefined); setProblem(undefined);
    try {
      const opened = await client.POST('/v1/device-policy/target:verify', {
        body: { subject, operationId: verificationOperation.current }, signal,
      });
      if (opened.response.status === 409) {
        setTargetFailure('此节点已有策略下发记录，请先核对现有配置。');
        return;
      }
      requireSuccess(opened.response, opened.error);
      let result = opened.data;
      const registrationId = result?.registrationId;
      if (!registrationId) throw new Error('Missing target verification');
      const deadline = Date.now() + 92000;
      while (result?.state === 'pending' && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 1900));
        signal.throwIfAborted();
        const status: { response: Response; data?: TargetVerification } = await client.GET('/v1/device-policy/target', {
          params: { query: { tenantId: subject.tenantId, nodeId: subject.nodeId, namespaceId: state.namespaceId, registrationId } },
          signal,
        });
        requireSuccess(status.response);
        if (status.data?.registrationId !== registrationId) throw new Error('Unexpected target verification');
        result = status.data;
      }
      if (signal.aborted) return;
      verificationOperation.current = undefined;
      if (result?.state === 'registered') await load(signal, true);
      else setTargetFailure(result?.failureCode === 'occupied' ? '节点已有下发配置，无法从空白开始。' :
        result?.state === 'rejected' ? result.failureSummary || '节点未通过配置核对，请检查防火墙及出口。' : '节点未及时回复，请检查连接后重试。');
    } catch (error) {
      if (!signal.aborted) fail(error);
    } finally { if (!signal.aborted) setVerifying(false); }
  }

  async function prepare() {
    const signal = scope.current?.signal;
    if (!signal || !state || !canPreview || active.current) return;
    active.current = true; setBusy('preview'); setProblem(undefined);
    try {
      const policy = managed && wanted ? await getIntent({ tenantId: subject.tenantId, resourceId: wanted.resourceId }, signal) : undefined;
      if (policy && wanted?.revision !== policy.revision) throw new ControlError(409);
      const config = deviceBindingConfig(state, policy, iface);
      const operationId = crypto.randomUUID();
      const response = await client.POST('/v1/device-policy:prepare', { body: {
        subject, binding: config, expectedNodeRevision: state.nodeRevision ?? '0', expectedRoleRevision: state.roleRevision ?? '0', operationId,
      }, signal });
      requireSuccess(response.response, response.error);
      const result = await waitForDevicePolicyPreview(subject.tenantId, response.data, signal);
      if (!signal.aborted) { setReview({ result, config, operationId }); setPlanState('fresh'); }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && error.status === 409) {
        await load(signal, true);
        if (!signal.aborted) { setProblem(error); setPlanState('conflict409'); }
      } else fail(error);
    } finally { active.current = false; if (!signal.aborted) setBusy(undefined); }
  }

  async function submit() {
    const signal = scope.current?.signal;
    if (!signal || !review || active.current || !['fresh', 'ack_unknown'].includes(planState)) return;
    const { result, operationId } = review;
    active.current = true; setBusy('submit'); setProblem(undefined); setPlanState('submitting');
    try {
      const installed = await submitDevicePolicy(subject.tenantId, result, operationId, signal);
      if (!signal.aborted) { setReleased(installed); resetReview(); }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setPlanState(error.status === 409 ? 'conflict409' : 'expired');
        if (error.status === 409) await load(signal, true);
        fail(error);
      } else setPlanState('ack_unknown');
    } finally { active.current = false; if (!signal.aborted) setBusy(undefined); }
  }

  const before = availablePolicies.find(resource => resource.resourceId === state?.binding?.policy?.resourceId);
  const mesh = state?.mesh;
  const publishedPaths = mesh?.paths?.paths ?? [];
  const policyName = mesh?.name || '跨站路径策略';
  const otherDevices = mesh?.otherDevices ?? 0;
  const routeNames = (nodes: string[]) => nodes.map(node => nodeLabel(resources, node)).join(' → ');
  const meshPolicyURL = meshPolicyFixURL(subject.tenantId, mesh?.resourceId);
  const meshPathURL = mesh?.canPrepare && mesh.resourceId ? '/nodes?' + new URLSearchParams({ tenantId: subject.tenantId,
    view: 'links', nodeId: subject.nodeId, subjectId: subject.subjectId, policyId: mesh.resourceId,
    source: item.observedAddresses?.[0]?.split('/')[0] ?? '' }) + '#device-exit-path' : undefined;
  const crossEgressOptions = resources.filter(resource => resource.kind === 'egress-target' && resource.availability === 'registered' &&
    resource.egressId && resource.operations.includes('intent.get-current'))
    .map(resource => ({ value: resource.egressId!, label: resource.alias || resource.egressId! }));
  const crossSiteURL = crossEgressId ? '/nodes?' + new URLSearchParams({ tenantId: subject.tenantId,
    view: 'links', nodeId: subject.nodeId, subjectId: subject.subjectId,
    source: item.observedAddresses?.[0]?.split('/')[0] ?? '', egressId: crossEgressId }) + '#device-exit-path' : undefined;
  async function prepareWithdrawal() {
    const signal = scope.current?.signal;
    if (!signal || !mesh?.canWithdraw || !mesh.resourceId || !mesh.revision || active.current) return;
    active.current = true; setBusy('preview'); setWithdrawalReview(undefined); setProblem(undefined); setPlanState('none');
    try {
      const result = await previewMeshDeviceWithdrawal(subject, mesh.resourceId, mesh.revision, signal);
      if (!signal.aborted) { setWithdrawalReview(result); setPlanState('fresh'); }
    } catch (error) {
      if (!signal.aborted) await reportWithdrawalError(error, signal);
    } finally { active.current = false; if (!signal.aborted) setBusy(undefined); }
  }

  async function reportWithdrawalError(error: unknown, signal: AbortSignal) {
    if (error instanceof ControlError && error.status === 401) return onAccessLost(error);
    if (error instanceof ControlError && [403, 404].includes(error.status)) {
      setState(undefined); setWithdraw(false); setWithdrawalReview(undefined); setPlanState('none');
    }
    if (error instanceof ControlError && error.status === 409) {
      setWithdrawalReview(undefined);
      await load(signal, true);
      if (!signal.aborted) setPlanState('conflict409');
    } else setProblem(error);
  }

  async function submitWithdrawal() {
    const signal = scope.current?.signal;
    if (!signal || !withdrawalReview || active.current || !['fresh', 'ack_unknown'].includes(planState)) return;
    const { current, candidate, requestId, planHash } = withdrawalReview;
    active.current = true; setBusy('submit'); setPlanState('submitting'); setProblem(undefined);
    try {
      const installed = await submitIntent(current, candidate, requestId, planHash);
      if (!signal.aborted) {
        setReleased({ resourceId: current.resourceId, revision: installed.revision, workId: installed.workId, planHash });
        setWithdrawalReview(undefined); setPlanState('none');
      }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setPlanState('expired');
        await reportWithdrawalError(error, signal);
      } else setPlanState('ack_unknown');
    } finally { active.current = false; if (!signal.aborted) setBusy(undefined); }
  }

  const closeWithdrawal = () => { setWithdraw(false); setWithdrawalReview(undefined); resetReview(); };
  const footer = released ? <div className="sy-binding-footer"><Button type="primary" onClick={onClose}>完成</Button></div> :
    withdraw && planState === 'conflict409' ? <div className="sy-binding-footer">
      <Button type="primary" onClick={mesh?.canWithdraw ? () => void prepareWithdrawal() : onClose}>{mesh?.canWithdraw ? '重新预览' : '关闭'}</Button>
    </div> : withdraw ? <PlanHashFooter state={planState} stage={withdrawalReview ? 'confirm' : 'configure'} previewDisabled={locked}
      previewLoading={busy === 'preview'} submitLabel="确认恢复直连" onPreview={() => void prepareWithdrawal()} onSubmit={() => void submitWithdrawal()}
      onBack={() => { setWithdrawalReview(undefined); resetReview(); }} onCancel={closeWithdrawal}
      onRetrySameKey={() => void submitWithdrawal()} onAbandon={onClose} /> :
    state?.meshManaged ? <div className="sy-binding-footer">
      {mesh?.canWithdraw && <Button onClick={() => setWithdraw(true)}>恢复直连（撤下策略）</Button>}
      <Space size={8}>
        <Button onClick={onClose}>关闭</Button>
        {meshPathURL && <Button type="primary" href={meshPathURL}>配置跨站路径</Button>}
      </Space>
    </div> :
    <PlanHashFooter state={planState} stage={review ? 'confirm' : 'configure'} previewDisabled={locked || !canPreview}
      previewLoading={busy === 'preview'} submitLabel={managed ? '确认并下发' : '确认恢复直连'} onPreview={() => { setReview(undefined); void prepare(); }}
      onSubmit={() => void submit()} onBack={resetReview} onCancel={onClose} onRetrySameKey={() => void submit()} onAbandon={onClose} />;
  return <SyDrawer rootClassName="sy-drawer" open width={720} title="设置上网策略" footer={footer}
    onClose={locked ? undefined : onClose} closable={!locked} maskClosable={!locked} keyboard={!locked}>
    <div className="sy-binding-flow sy-device-policy-flow">
      <div className="sy-binding-identity"><div><strong>{title}</strong><span>{nodeName} · {item.observedAddresses?.[0]?.split('/')[0] || subject.ingressPointId}</span></div></div>
      {!released && !state?.meshManaged && <Steps size="small" current={review ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />}
      {planState === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">
        {ACK_UNKNOWN_MESSAGE}
      </InlineStateBanner>}
      {withdraw && planState === 'conflict409' && <InlineStateBanner status="stale" title="策略已更新，请重新预览" />}
      {problem !== undefined && <ControlProblemBanner error={problem} resources={resources}
        status={planState === 'conflict409' ? 'stale' : 'unknown'}
        title={planState === 'conflict409' ? '配置已更新，你的选择已保留。请重新预览。' : undefined}
        actions={isMeshRetiredRoleError(problem) && meshPolicyURL ? <Button href={meshPolicyURL}>前往策略包移除旧引用</Button> : undefined} />}
      <SyStepSlide step={withdraw ? (withdrawalReview ? 'withdraw-review' : 'withdraw-config') : review ? 'review' : 'config'} index={Number(!!(withdraw ? withdrawalReview : review))}>{withdraw && released ? <InlineStateBanner status={work?.installation?.phase === 'confirmed' ? 'confirmed' : 'pending'}
        title={work?.installation?.phase === 'confirmed' ? '节点已确认恢复直连' : '已提交恢复直连，等待节点确认'} /> : withdraw ? <>
        <Steps size="small" current={withdrawalReview ? 1 : 0} items={[{ title: '确认范围' }, { title: '确认变更' }]} />
        {withdrawalReview ? <div className="sy-binding-compare">
          <section><span>变更前</span><strong>{policyName} · 版本 {mesh?.revision}</strong>
            <span>{[...new Set(publishedPaths.map(path => publishedExitName(path.egressId, resources)))].join('、')}</span>
          </section>
          <span className="sy-binding-compare-arrow" aria-hidden="true"><ArrowRightOutlined /></span>
          <section><span>变更后</span><strong>设备原有规则</strong></section>
        </div> : <dl className="sy-detail-list">
          <div><dt>当前策略</dt><dd>{policyName} · 版本 {mesh?.revision}</dd></div>
          <div><dt>将撤下设备</dt><dd>{title}</dd></div>
          <div><dt>{otherDevices ? '其余设备' : '策略范围'}</dt><dd>{otherDevices ? `${otherDevices} 台设备保持现有路径` : '此策略中仅剩这 1 台设备'}</dd></div>
        </dl>}
        <div className="sy-binding-impact"><InfoCircleOutlined /><span>{otherDevices
          ? `撤下后，仅「${title}」恢复设备原有规则，其余设备继续各自现有路径。`
          : '这是当前策略最后一台设备，确认后将恢复设备原有规则并收回对应转发规则。'}</span></div>
        {busy === 'preview' && <InlineStateBanner status="in_progress" title="正在准备撤下预览…">仅执行只读核对，尚未改动节点配置。</InlineStateBanner>}
        {withdrawalReview && <Collapse className="sy-technical" items={[{ key: 'technical', label: '技术详情', children: <dl className="sy-detail-list">
          <div><dt>PlanHash</dt><dd><HashChip label="PlanHash" value={withdrawalReview.planHash} /></dd></div>
          <div><dt>策略资源</dt><dd><HashChip label="策略资源" value={withdrawalReview.current.resourceId} /></dd></div>
          <div><dt>排障请求号</dt><dd><HashChip label="排障请求号" value={withdrawalReview.requestId} /></dd></div>
          {withdrawalReview.preview.difference?.rules?.filter(rule => rule.kind !== 'unchanged' && rule.ruleId).map(rule =>
            <div key={rule.ruleId}><dt>{rule.kind === 'removed' ? '移除规则' : '调整规则'}</dt>
              <dd><HashChip label="规则 ID" value={rule.ruleId!} /></dd></div>)}
        </dl> }]} />}
      </> : state?.meshManaged ? <>
        {publishedPaths.length === 0 && <InlineStateBanner status={mesh?.paths ? 'pending' : 'unknown'}
          title={mesh?.paths ? '已提交恢复直连，等待节点确认' : '暂时无法读取这台设备的跨站路径'} />}
        {mesh && <dl className="sy-detail-list">
          <div><dt>{publishedPaths.length ? '已发布策略' : '节点策略'}</dt><dd>
            {meshPolicyURL ? <a href={meshPolicyURL}>{mesh.name || '跨站路径策略'}</a> : mesh.name || '跨站路径策略'} · 版本 {mesh.revision}
          </dd></div>
          {publishedPaths.map((path, index) => <div key={index}>
            <dt>{path.destination}</dt><dd className="sy-device-path">
              <strong>{publishedExitName(path.egressId, resources)}</strong>
              {!!path.forwardNodeIds?.length && <span>去程 · {routeNames(path.forwardNodeIds)}</span>}
              {!!path.returnNodeIds?.length && <span>回程 · {routeNames(path.returnNodeIds)}</span>}
            </dd>
          </div>)}
        </dl>}
      </> : released ? <InlineStateBanner status="pending" title="已提交下发" /> : review ? <>
        <div className="sy-binding-compare">
          <section><span>变更前</span><strong>{state?.binding?.managed ? before?.alias || '已绑定策略' : '设备原有规则'}</strong></section>
          <span className="sy-binding-compare-arrow" aria-hidden="true"><ArrowRightOutlined /></span>
          <section><span>变更后</span><strong>{review.config.managed ?
            `${wanted?.alias || '已选策略'} · 版本 ${review.config.policy?.revision}` : '设备原有规则'}</strong></section>
        </div>
        <div className="sy-binding-impact"><InfoCircleOutlined /><span>{review.config.managed ? '此次下发只更新这台设备的策略。' : '解绑后，这台设备将恢复直连（使用原有规则）。'}</span></div>
        <Collapse className="sy-technical" items={[{ key: 'technical', label: '技术详情', children: <HashChip label="PlanHash" value={review.result.planHash} /> }]} />
      </> : state && <>
        {!state.preparationAvailable && <InlineStateBanner status={verifying ? 'in_progress' : 'unsupported'}
          title={verifying ? '正在核对节点防火墙与出口配置…' : targetFailure || '首次在此节点下发策略前，需要先核对节点配置'}
          actions={state.targetVerificationAvailable && !verifying ? <Button onClick={() => void verifyTarget()}>
            {targetFailure ? '重新核对' : '核对节点配置'}
          </Button> : undefined}>
          {verifying
            ? '正在执行只读核对，不会修改节点现有规则，预计耗时约 10–30 秒，请稍候。'
            : targetFailure
              ? '此次核对为只读操作，未修改节点现有规则。请检查节点防火墙与出口配置后重新核对。'
              : state.targetVerificationAvailable
                ? '系统需先确认该节点的防火墙与出口状态。此核对为只读操作，不会修改节点现有规则，预计耗时约 10–30 秒。'
                : '系统需先确认该节点的防火墙与出口状态（只读核对，不会修改节点现有规则）。请联系有权限的管理员完成首次核对。'}
        </InlineStateBanner>}
        {state.preparationAvailable && <Form layout="vertical" requiredMark={false}>
          {state.binding?.managed && <Form.Item><SySegmented value={managed ? 'bind' : 'unbind'} onChange={value => {
            setManaged(value === 'bind'); resetReview();
          }} options={[{ value: 'bind', label: '绑定策略' }, { value: 'unbind', label: '恢复直连（解绑策略）' }]} disabled={locked} /></Form.Item>}
          {managed && <>
            <Form.Item label="策略包"><Select value={policyId} onChange={value => { setPolicyId(value); resetReview(); }}
              options={availablePolicies.map(policy => ({ value: policy.resourceId, label: policy.alias || policy.resourceId }))} disabled={locked} /></Form.Item>
            <Form.Item label="接入接口">
              {iface ? <span>{iface.interface?.nativeName} · 已确认</span> : <Button type="link"
                href={'/nodes?' + new URLSearchParams({ tenantId: subject.tenantId, nodeId: subject.nodeId })}>去确认接口</Button>}
            </Form.Item>
          </>}
        </Form>}
        <Form layout="vertical" requiredMark={false}>
          <Form.Item label="经其他站点出口" extra="让这台设备经其他站点的稳定出口上网。选择目标出口后核对跨站路径，准备完成即可回到策略包确认规则。">
            <Space.Compact block>
              <Select aria-label="跨站目标出口" value={crossEgressId} onChange={setCrossEgressId}
                options={crossEgressOptions} placeholder="选择目标出口" notFoundContent="暂无已登记的稳定出口"
                style={{ flex: 1, minWidth: 0 }} />
              <Button disabled={!crossSiteURL} href={crossSiteURL}>配置跨站出口</Button>
            </Space.Compact>
          </Form.Item>
        </Form>
      </>}</SyStepSlide>
      {(!withdraw || released) && !!installation?.workId && !!installation.resourceId && !!installation.revision && <section>
        <h3>{released ? '安装进度' : '最近一次下发'}</h3>
        <WorkRecord work={work ?? { workId: installation.workId, revision: installation.revision, planHash: installation.planHash }}
          verified={!!work} tenantId={subject.tenantId} resourceId={installation.resourceId} resources={resources} compact />
        <Button type="link" href={'/installations?' + new URLSearchParams({ tenantId: subject.tenantId, resourceId: installation.resourceId,
          workId: installation.workId, revision: installation.revision, ...(installation.planHash && { planHash: installation.planHash }) })}>查看安装记录</Button>
        {!released && (state?.binding?.managed || publishedPaths.length > 0) && state?.namespaceId && work && <Button type="link" onClick={() => setInspectTraffic(true)}>排查去向</Button>}
      </section>}
    </div>
    <SyDrawerPresence>{inspectTraffic && state?.namespaceId && installation?.resourceId && work && <TrafficDiagnosticDrawer context={{
      tenantId: subject.tenantId, nodeId: subject.nodeId, namespaceId: state.namespaceId, roleId: subject.subjectId, ingressPointId: subject.ingressPointId,
      resourceId: installation.resourceId, workId: work.workId, revision: work.revision, deviceName: title, nodeName,
    }} resources={resources} onClose={() => setInspectTraffic(false)} onAccessLost={onAccessLost} />}</SyDrawerPresence>
  </SyDrawer>;
}
