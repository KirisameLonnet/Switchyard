import { SyDrawer, SySegmented, SyStepPanels, SyTabs } from './motion-primitives';
import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { ArrowRightOutlined, InfoCircleOutlined, ReloadOutlined } from '@ant-design/icons';
import { Button, Collapse, Descriptions, Form, Input, Select, Space, Spin, Steps, Typography } from 'antd';
import { SyTooltip as Tooltip } from './popup-motion';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError, getIntent, type CurrentIntent } from '../api/control';
import { listInventory, type CatalogItem, type CatalogPage, type ObservedInterface } from '../api/inventory';
import { getBinding, previewBinding, roleSubject, subjectKey, submitBinding,
  type BindingConfig, type BindingCurrent, type BindingPreview, type BindingSubmission, type BindingSaved } from '../api/role-binding';
import { nodeLabel } from '../api/resource-label';
import { HashChip, InlineStateBanner, PlanHashFooter, StatusBadge, type PlanState } from './clear-track';
import { ControlProblemBanner } from './control-problem-banner';

type Props = { roles: CatalogItem[]; resources: ConsoleResource[]; onClose: () => void; onAccessLost: (error: unknown) => void };
type Fields = { managed: boolean; policyId?: string; interfaceId?: string; internet: string; internal: string; management: string };
type Reviewed = { preview: BindingPreview; request: BindingSubmission; at: number };
const cidrs = (value: string) => value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
const interfaceKey = (row: ObservedInterface) => JSON.stringify([row.observation?.namespaceId, row.observation?.sourceKind, row.observation?.sourceKey, row.interface?.interfaceId]);
function interfaceReason(row: ObservedInterface, now: number) {
  if (row.observation?.sourceKind !== 'INVENTORY_SOURCE_KIND_LINUX_NETLINK') return '暂不支持此平台绑定';
  if (row.freshness !== 'INVENTORY_FRESHNESS_FRESH' || now - Date.parse(row.observation?.observedAt ?? '') >= 120000) return '接口采集信息已过期，请刷新后重试';
  if (row.identityResolution?.state !== 'INVENTORY_IDENTITY_STATE_CONFIRMED') return '接口尚未确认';
  return '';
}
export function BindingWorkbench({ roles, resources, onClose, onAccessLost }: Props) {
  const [locked, setLocked] = useState<Record<string, boolean>>({});
  const [outcomes, setOutcomes] = useState<Record<string, string>>({});
  const [activeKey, setActiveKey] = useState(() => subjectKey(roleSubject(roles[0])));
  const [footerHost, setFooterHost] = useState<HTMLDivElement | null>(null);
  const anyLocked = Object.values(locked).some(Boolean);
  const items = roles.map(role => {
    const key = subjectKey(roleSubject(role));
    const outcome = outcomes[key];
    return { key, forceRender: true, label: <Space>{role.subject?.alias || role.subject?.subjectId} · {role.subject?.ingressPointId}
      {outcome && <StatusBadge size="sm" status={outcome === '结果未知' ? 'ack_unknown' : outcome === '不支持' ? 'unsupported' : 'pending'} label={outcome} />}</Space>,
      children: <BindingEditor role={role} resources={resources} onClose={() => { if (!anyLocked) onClose(); }} onAccessLost={onAccessLost}
        onAbandon={onClose} footerHost={activeKey === key ? footerHost : null}
        onState={(lock, label) => { setLocked(old => old[key] === lock ? old : { ...old, [key]: lock }); setOutcomes(old => old[key] === label ? old : { ...old, [key]: label }); }} /> };
  });
  return <SyDrawer batchSheet rootClassName="sy-drawer" width={720} open title={roles.length === 1 ? '策略绑定' : `批量绑定 · ${roles.length} 个角色`}
    footer={<div ref={setFooterHost} />} onClose={() => { if (!anyLocked) onClose(); }} closable={!anyLocked} maskClosable={!anyLocked} keyboard={!anyLocked}>
    {roles.length === 1 ? items[0].children : <><Typography.Text type="secondary">共 {roles.length} 项{['已提交', '结果未知', '不支持'].map(label => {
      const count = Object.values(outcomes).filter(value => value === label).length;
      return count ? ` · ${count} ${label}` : '';
    })}</Typography.Text><SyTabs activeKey={activeKey} onChange={setActiveKey} items={items} /></>}
  </SyDrawer>;
}

function BindingEditor({ role, resources, onClose, onAbandon, onAccessLost, onState, footerHost }: Omit<Props, 'roles'> & {
  role: CatalogItem; onState: (locked: boolean, label: string) => void; footerHost: HTMLDivElement | null; onAbandon: () => void;
}) {
  const subject = roleSubject(role);
  const key = subjectKey(subject);
  const [form] = Form.useForm<Fields>();
  const formId = useId();
  const managed = Form.useWatch('managed', form);
  const selectedInterface = Form.useWatch('interfaceId', form);
  const [current, setCurrent] = useState<BindingCurrent>();
  const [policy, setPolicy] = useState<CurrentIntent>();
  const [interfaces, setInterfaces] = useState<ObservedInterface[]>([]);
  const [interfacePage, setInterfacePage] = useState<CatalogPage>();
  const [problem, setProblem] = useState<unknown>();
  const [interfaceProblem, setInterfaceProblem] = useState<unknown>();
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [saved, setSaved] = useState<BindingSaved>();
  const [step, setStep] = useState<'configure' | 'confirm'>('configure');
  const [scopeOpen, setScopeOpen] = useState(false);
  const internet = Form.useWatch('internet', form) ?? '';
  const internal = Form.useWatch('internal', form) ?? '';
  const management = Form.useWatch('management', form) ?? '';
  const [planState, setPlanState] = useState<PlanState>('none');
  const [busy, setBusy] = useState<'load' | 'policy' | 'preview' | 'submit' | undefined>('load');
  const [loading, setLoading] = useState(true);
  const [latestRevision, setLatestRevision] = useState<string>();
  const [clock, setClock] = useState(Date.now());
  const lifetime = useRef(new AbortController());
  const policyRequest = useRef<AbortController>();
  const locked = loading || !!busy || planState === 'ack_unknown';
  const submitLocked = planState === 'ack_unknown' || busy === 'submit';
  useEffect(() => {
    const abort = new AbortController(); lifetime.current = abort;
    getBinding(subject, abort.signal).then(binding => {
      if (abort.signal.aborted) return;
      setCurrent(binding);
      void loadInterfaces(undefined, binding);
      const management = binding.binding.management ?? binding.registeredManagement, pin = binding.binding.policy;
      form.setFieldsValue({ managed: true, policyId: pin?.resourceId,
        interfaceId: management?.interface ? JSON.stringify([management.interface.namespaceId, management.interface.sourceKind, management.interface.sourceKey, management.interface.interfaceId]) : undefined,
        internet: management?.internetDestinations?.join('\n') ?? '', internal: management?.internalDestinations?.join('\n') ?? '', management: management?.managementDestinations?.join('\n') ?? '' });
      if (pin) void choosePolicy(pin.resourceId, false);
    }).catch(error => { if (!abort.signal.aborted) fail(error); }).finally(() => { if (!abort.signal.aborted) { setLoading(false); setBusy(undefined); } });
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => { abort.abort(); policyRequest.current?.abort(); clearInterval(timer); };
  }, [key]);

  function fail(error: unknown) {
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
      setCurrent(undefined); setReviewed(undefined); setInterfaces([]); setPolicy(undefined); setSaved(undefined); form.resetFields(); onAccessLost(error);
      if (error.status === 401) location.replace('/login');
    } else setProblem(error);
  }
  function changed() { setPlanState(reviewed ? 'expired' : 'none'); setProblem(undefined); setSaved(undefined); }
  async function loadInterfaces(next?: string, binding = current) {
    const signal = lifetime.current.signal;
    try {
      let page = await listInventory({ kind: 'interfaces', tenantId: subject.tenantId, nodeId: subject.nodeId }, signal, next);
      if (signal.aborted) return;
      if (next && page.snapshotHash !== interfacePage?.snapshotHash) { setInterfaces([]); setInterfacePage(undefined); throw new ControlError(409); }
      const rows = page.items.map(item => item.observedInterface!).filter(row => row.observation?.ingressPointId === subject.ingressPointId);
      const target = binding?.binding.management?.interface ?? binding?.registeredManagement?.interface;
      const targetKey = target && JSON.stringify([target.namespaceId, target.sourceKind, target.sourceKey, target.interfaceId]);
      const snapshot = page.snapshotHash;
      while (!next && targetKey && !rows.some(row => interfaceKey(row) === targetKey) && page.nextPageToken) {
        page = await listInventory({ kind: 'interfaces', tenantId: subject.tenantId, nodeId: subject.nodeId }, signal, page.nextPageToken);
        if (signal.aborted) return;
        if (page.snapshotHash !== snapshot) throw new ControlError(409);
        rows.push(...page.items.map(item => item.observedInterface!).filter(row => row.observation?.ingressPointId === subject.ingressPointId));
      }
      setInterfaces(old => next ? [...old, ...rows] : rows); setInterfacePage(page); setInterfaceProblem(undefined);
    } catch (error) {
      if (signal.aborted) return;
      setInterfaces([]); setInterfacePage(undefined); setInterfaceProblem(error);
      if (error instanceof ControlError && [401, 403, 404].includes(error.status)) fail(error);
    }
  }
  async function choosePolicy(resourceId: string, edit = true) {
    if (edit) changed();
    policyRequest.current?.abort(); const controller = new AbortController(); policyRequest.current = controller;
    setBusy('policy'); setPolicy(undefined);
    try {
      const next = await getIntent({ tenantId: subject.tenantId, resourceId }, AbortSignal.any([controller.signal, lifetime.current.signal]));
      if (!controller.signal.aborted && !lifetime.current.signal.aborted) setPolicy(next);
    } catch (error) { if (!controller.signal.aborted && !lifetime.current.signal.aborted) fail(error); }
    finally { if (!controller.signal.aborted && !lifetime.current.signal.aborted) setBusy(undefined); }
  }
  const unsupportedPolicy = !!policy && (policy.intent.defaultAction.kind !== 'block' || policy.intent.rules.some(rule => rule.action.kind !== 'block'));
  const selectedRow = interfaces.find(row => interfaceKey(row) === selectedInterface);
  const unavailableInterface = selectedRow ? interfaceReason(selectedRow, clock) : '请选择已确认的接口';
  useEffect(() => { onState(submitLocked, saved ? '已提交' : planState === 'ack_unknown' ? '结果未知' : unsupportedPolicy ? '不支持' : planState === 'fresh' ? '已预览' : ''); }, [submitLocked, saved, planState, unsupportedPolicy]);
  async function preview() {
    if (!current || locked || saved) return;
    const fields = await form.validateFields().catch(() => undefined); if (!fields) return;
    let binding: BindingConfig = { schemaVersion: 'switchyard.role-binding.v1', managed: fields.managed };
    if (fields.managed) {
      const row = interfaces.find(row => interfaceKey(row) === fields.interfaceId), observed = row?.observation;
      if (!policy || unsupportedPolicy || !row || !observed || interfaceReason(row, Date.now())) return;
      binding = { ...binding, policy: { resourceId: policy.resourceId, revision: policy.revision, digest: policy.sha256 }, management: {
        interface: { namespaceId: observed.namespaceId!, sourceKind: observed.sourceKind!, sourceKey: observed.sourceKey!, interfaceId: row.interface!.interfaceId! },
        confirmationRevision: row.identityResolution!.confirmation!.revision!, visibility: 'ROLE_BINDING_VISIBILITY_AGGREGATE',
        internetDestinations: cidrs(fields.internet), internalDestinations: cidrs(fields.internal), managementDestinations: cidrs(fields.management),
      } };
    }
    setBusy('preview'); setProblem(undefined); setReviewed(undefined);
    try {
      let baseline = current;
      if (planState === 'conflict409') { baseline = await getBinding(subject, lifetime.current.signal); setCurrent(baseline); setLatestRevision(baseline.revision); }
      const request = { ...subject, binding, ...(baseline.revision === '0' ? { createIfAbsent: true as const } : { expectedRevision: baseline.revision }) };
      const result = await previewBinding(request, lifetime.current.signal);
      if (lifetime.current.signal.aborted) return;
      if (result.resourceId !== baseline.resourceId) throw new Error('Binding scope changed');
      setReviewed({ preview: result, at: Date.now(), request: { ...request, planHash: result.planHash, requestId: crypto.randomUUID(), idempotencyKey: crypto.randomUUID() } }); setPlanState('fresh'); setStep('confirm');
    } catch (error) { if (!lifetime.current.signal.aborted) { setPlanState('none'); setStep('configure'); fail(error); } }
    finally { if (!lifetime.current.signal.aborted) setBusy(undefined); }
  }
  async function submit() {
    if (!reviewed || !current || busy || !['fresh', 'ack_unknown'].includes(planState)) return;
    setBusy('submit'); setPlanState('submitting'); setProblem(undefined);
    try {
      const result = await submitBinding(reviewed.request, current.resourceId, lifetime.current.signal);
      if (!lifetime.current.signal.aborted) { setSaved(result); setPlanState('none'); }
    } catch (error) {
      if (lifetime.current.signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setPlanState(error.status === 409 ? 'conflict409' : 'expired'); fail(error);
        if (error.status === 409) {
          try { const fresh = await getBinding(subject, lifetime.current.signal); if (!lifetime.current.signal.aborted) setLatestRevision(fresh.revision); }
          catch (readError) { if (!lifetime.current.signal.aborted) fail(readError); }
        }
      } else { setPlanState('ack_unknown'); }
    } finally { if (!lifetime.current.signal.aborted) setBusy(undefined); }
  }

  const policyName = (id?: string) => id ? resources.find(resource => resource.resourceId === id)?.alias || id : '未绑定';
  const scopeLabel = (ranges: string[]) => {
    const all = ranges.length === 2 && ranges.includes('0.0.0.0/0') && ranges.includes('::/0');
    return all ? '全部 IPv4 / IPv6 流量' : ranges.length ? `${ranges.length} 个目的地址范围` : '尚未设置流量范围';
  };
  const bindingSummary = (binding: BindingConfig) => {
    if (!binding.managed) return <><div className="sy-binding-policy-title"><strong>未绑定</strong></div><p>设备原有规则</p></>;
    const management = binding.management, target = management?.interface;
    const row = target && interfaces.find(row => row.interface?.interfaceId === target.interfaceId && row.observation?.namespaceId === target.namespaceId && row.observation?.sourceKind === target.sourceKind && row.observation?.sourceKey === target.sourceKey);
    return <>
      <div className="sy-binding-policy-title"><strong>{policyName(binding.policy?.resourceId)}</strong><span className="sy-binding-version">版本 {binding.policy?.revision}</span></div>
      <dl className="sy-binding-facts">
        <div><dt>接口</dt><dd>{row?.interface?.nativeName || '接口信息暂不可用'}{row?.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED' && <span className="sy-binding-interface-confirmed">（已确认）</span>}</dd></div>
        <div><dt>范围</dt><dd>{scopeLabel(management?.internetDestinations ?? [])}</dd></div>
        <div><dt>排除</dt><dd className="sy-binding-exclusion-summary"><span>{management?.internalDestinations?.length ?? 0} 条内网</span><span aria-hidden>·</span><span>{management?.managementDestinations?.length ?? 0} 条管理地址</span></dd></div>
      </dl>
    </>;
  };
  const technicalDetails = <Descriptions column={1} size="small" items={[
    { key: 'subject', label: '角色 ID', children: <HashChip value={subject.subjectId} label="角色 ID" /> },
    { key: 'revision', label: '绑定修订', children: <HashChip value={current?.revision ?? '0'} label="绑定修订" kind="rev" copyable /> },
    ...(latestRevision ? [{ key: 'latest', label: '最新修订', children: <HashChip value={latestRevision} label="最新修订" kind="rev" copyable /> }] : []),
    ...(policy ? [{ key: 'policy', label: '策略摘要 SHA-256', children: <HashChip value={policy.sha256} label="策略摘要" /> }] : []),
    ...(selectedRow?.identityResolution?.confirmation?.revision ? [{ key: 'interface', label: '接口确认修订', children: <HashChip value={selectedRow.identityResolution.confirmation.revision} label="接口确认修订" kind="rev" copyable /> }] : []),
    ...(reviewed ? [
      { key: 'plan', label: 'PlanHash', children: <HashChip value={reviewed.preview.planHash} label="PlanHash" /> },
      { key: 'generation', label: '输入代次', children: <HashChip value={reviewed.preview.inputGeneration!} label="输入代次" kind="rev" copyable /> },
      { key: 'retry', label: '排障请求号', children: <HashChip value={reviewed.request.idempotencyKey} label="排障请求号" /> },
      { key: 'request', label: '请求 ID', children: <HashChip value={reviewed.request.requestId} label="请求 ID" /> },
      { key: 'candidate', label: '原始请求', children: <Typography.Paragraph className="sy-request-json" copyable={{ text: JSON.stringify(reviewed.request, null, 2) }}><pre>{JSON.stringify(reviewed.request, null, 2)}</pre></Typography.Paragraph> },
      { key: 'native', label: '原生变更', children: reviewed.preview.nativeChanges?.map((change, index) => <div key={index}><strong>{change.nodeId} · {change.namespaceId}</strong><pre className="sy-request-json">{change.nativeJson ? new TextDecoder().decode(Uint8Array.from(atob(change.nativeJson), ch => ch.charCodeAt(0))) : '无变更内容'}</pre></div>) },
    ] : []),
    ...(saved ? [{ key: 'work', label: '提交编号', children: <HashChip value={saved.workId} label="提交编号" /> }] : []),
  ]} />;
  const technicalCollapse = <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: technicalDetails }]} />;

  if (loading) return <Spin><div style={{ minHeight: 160 }} /></Spin>;
  return <>
    {problem !== undefined && planState !== 'conflict409' && <ControlProblemBanner error={problem} resources={resources}
      status={problem instanceof ControlError && problem.status === 412 ? 'unsupported' : 'unknown'} />}
    {current && <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{role.subject?.alias || subject.subjectId}</strong><span>{nodeLabel(resources, subject.nodeId ?? '')} · {subject.ingressPointId}</span></div>
        <StatusBadge status={current.binding.managed ? 'pending' : 'unbound_rev0'} label={current.binding.managed ? '已绑定' : '未绑定'} /></div>
      <Steps size="small" current={step === 'configure' ? 0 : 1} items={[{ title: '配置' }, { title: '确认变更' }]} />
      <SyStepPanels reviewing={step === 'confirm'} configuration={<div className="sy-binding-configure">
        <Form name={formId} form={form} requiredMark={false} layout="vertical" disabled={locked || !!saved} onValuesChange={changed}>
          <Form.Item name="managed" getValueProps={value => ({ value: value ? 'bind' : 'unbind' })} getValueFromEvent={value => value === 'bind'}>
            <SySegmented block options={[{ label: '绑定策略', value: 'bind' }, { label: '恢复直连（解绑策略）', value: 'unbind', disabled: !current.binding.managed }]} />
          </Form.Item>
          {managed ? <>
            <Form.Item name="policyId" label="策略包" rules={[{ required: true, message: '请选择策略包' }]}>
              <Select onChange={value => void choosePolicy(value)} options={resources.filter(resource => resource.kind === 'policy').map(resource => ({
                value: resource.resourceId, label: `${resource.alias || resource.resourceId}${!resource.revision ? ' · 暂不可用' : resource.revision === '0' ? ' · 尚未发布' : ` · 版本 ${resource.revision}`}`, disabled: !resource.revision || resource.revision === '0',
              }))} />
            </Form.Item>
            {unsupportedPolicy && <StatusBadge status="unsupported" label="暂不支持路由策略绑定" />}
            {current.optionsState !== 'ready' && <StatusBadge status={current.optionsState === 'unconfigured' ? 'unsupported' : 'unknown'} label={current.optionsState === 'unconfigured' ? '尚未配置可绑定接口' : '绑定配置暂不可读取'} />}
            <div className="sy-binding-interface-row"><Form.Item name="interfaceId" label="接入接口" help={selectedRow && unavailableInterface ? unavailableInterface : undefined} validateStatus={selectedRow && unavailableInterface ? 'warning' : undefined} rules={[{ required: true, message: '请选择已确认的接口' }]}>
              <Select popupRender={menu => <>{menu}{interfacePage?.nextPageToken && <div className="sy-interface-popup-footer" onMouseDown={event => { event.preventDefault(); event.stopPropagation(); }}>
                <Button type="text" size="small" disabled={locked} onClick={() => void loadInterfaces(interfacePage.nextPageToken)}>加载更多接口</Button>
              </div>}</>} options={interfaces.map(row => {
                const registered = current.registeredManagement?.interface;
                const reason = interfaceReason(row, clock) || (registered && registered.interfaceId === row.interface?.interfaceId && registered.namespaceId === row.observation?.namespaceId && registered.sourceKey === row.observation?.sourceKey ? '' : '未配置此接口绑定');
                return { value: interfaceKey(row), disabled: !!reason, label: <Space size={6}>{row.interface?.nativeName}{reason ? <span>{reason}</span> : <Tooltip title={`接口确认版本 ${row.identityResolution?.confirmation?.revision}`}><StatusBadge status="matched" label="已确认" size="sm" /></Tooltip>}</Space> };
              })} />
            </Form.Item><div className="sy-binding-interface-tools"><Button type="text" icon={<ReloadOutlined />} aria-label="刷新接口" title="刷新接口" disabled={locked} onClick={() => void loadInterfaces()} />
              <a href={`/nodes?${new URLSearchParams({ tenantId: subject.tenantId, nodeId: subject.nodeId })}`} target="_blank" rel="noreferrer">去确认接口 ↗</a></div></div>
            {interfaceProblem !== undefined && <Typography.Text type="warning">接口加载失败，请刷新重试。</Typography.Text>}
            <Form.Item label="流量范围" className="sy-binding-scope-item">
              <div className="sy-binding-scope"><div className="sy-binding-scope-copy"><strong>{scopeLabel(cidrs(internet))}</strong><span>排除 {cidrs(internal).length} 条内网、{cidrs(management).length} 条管理地址</span></div><Button type="link" size="small" disabled={locked} onClick={() => setScopeOpen(value => !value)}>{scopeOpen ? '收起范围' : '修改范围'}</Button></div>
            </Form.Item>
            <div hidden={!scopeOpen} className="sy-binding-scope-fields">
              <Form.Item name="internet" label="目的地址范围" rules={[{ required: true, whitespace: true, message: '请输入要管理的地址范围' }]}><Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} placeholder="每行一个 IP 地址或网段，例如 192.0.2.0/24" /></Form.Item>
              <div className="sy-binding-exclusions"><Form.Item name="internal" label="排除内网"><Input.TextArea autoSize={{ minRows: 1, maxRows: 4 }} placeholder="每行一个 IP 地址或网段，例如 192.0.2.0/24" /></Form.Item>
              <Form.Item name="management" label="排除管理地址"><Input.TextArea autoSize={{ minRows: 1, maxRows: 4 }} placeholder="每行一个 IP 地址或网段，例如 192.0.2.0/24" /></Form.Item></div>
            </div>
          </> : <p className="sy-binding-unbind">解绑后，这个角色将使用设备原有规则。</p>}
        </Form>
        {technicalCollapse}
      </div>}
        confirmation={step === 'confirm' && reviewed && <>
        {planState === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
        {planState === 'conflict409' && <InlineStateBanner status="stale" title="配置已被更新，请重新预览">你的修改已保留。</InlineStateBanner>}
        <div className="sy-binding-confirmation">
          <div className="sy-binding-confirm-main">
            <div className="sy-binding-compare" aria-label="变更前后对比">
              <section><span>变更前</span>{bindingSummary(current.binding)}</section>
              <span className="sy-binding-compare-arrow" aria-hidden="true"><ArrowRightOutlined /></span>
              <section><span>变更后</span>{bindingSummary(reviewed.request.binding)}</section>
            </div>
            <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>{reviewed.preview.difference?.connectionEffect === 'ROLE_BINDING_CONNECTION_EFFECT_RETURN_TO_NATIVE' ? '解绑后，现有连接和新连接都将使用设备原有规则。' : reviewed.preview.difference?.connectionEffect === 'ROLE_BINDING_CONNECTION_EFFECT_FILTER_EXISTING_AND_NEW' ? '现有连接和新连接都会按新策略处理。' : '暂时无法判断对连接的影响。'}</span></div>
          </div>
          {technicalCollapse}
        </div>
      </>} />
      {footerHost && createPortal(saved ? <div className="sy-binding-footer"><StatusBadge status="pending" label="已提交" /><Space><Button onClick={onClose}>关闭</Button>
        <Button type="primary" href={`/installations?${new URLSearchParams({ tenantId: subject.tenantId, resourceId: saved.resourceId, workId: saved.workId, revision: saved.revision, planHash: reviewed!.preview.planHash })}`}>查看安装结果</Button></Space></div>
        : <PlanHashFooter state={planState} stage={step} previewDisabled={locked || !!managed && (!policy || unsupportedPolicy || !!unavailableInterface || current.optionsState !== 'ready')} previewLoading={busy === 'preview'}
            submitLabel="确认并下发" onPreview={() => void preview()} onSubmit={() => void submit()} onRetrySameKey={() => void submit()} onCancel={onClose} onBack={() => setStep('configure')} onAbandon={onAbandon} />, footerHost)}
    </div>}
  </>;
}
