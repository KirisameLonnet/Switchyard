import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Button, Collapse, Descriptions, Drawer, Form, Input, Popconfirm, Radio, Select, Space, Spin, Tabs, Typography } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, getIntent, type CurrentIntent } from '../api/control';
import { listInventory, type CatalogItem, type CatalogPage, type ObservedInterface } from '../api/inventory';
import { getBinding, previewBinding, roleSubject, subjectKey, submitBinding,
  type BindingConfig, type BindingCurrent, type BindingPreview, type BindingSubmission, type BindingSaved } from '../api/role-binding';
import { HashChip, InlineStateBanner, PlanHashFooter, StatusBadge, type PlanState } from './clear-track';

type Props = { roles: CatalogItem[]; resources: ConsoleResource[]; onClose: () => void; onAccessLost: (error: unknown) => void };
type Fields = { managed: boolean; policyId?: string; interfaceId?: string; internet: string; internal: string; management: string };
type Reviewed = { preview: BindingPreview; request: BindingSubmission; at: number };
const cidrs = (value: string) => value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
const interfaceKey = (row: ObservedInterface) => JSON.stringify([row.observation?.namespaceId, row.observation?.sourceKind, row.observation?.sourceKey, row.interface?.interfaceId]);
function interfaceReason(row: ObservedInterface, now: number) {
  if (row.observation?.sourceKind !== 'INVENTORY_SOURCE_KIND_LINUX_NETLINK') return '暂不支持此平台绑定';
  if (row.freshness !== 'INVENTORY_FRESHNESS_FRESH' || now - Date.parse(row.observation?.observedAt ?? '') >= 120000) return '接口观察已过期，请刷新接口';
  if (row.identityResolution?.state !== 'INVENTORY_IDENTITY_STATE_CONFIRMED') return '接口身份未确认';
  return '';
}
function Section({ number, title, children }: { number: number; title: string; children: ReactNode }) {
  return <section className="sy-section"><h3 className="sy-section__title"><span className="sy-section__step">{number}</span>{title}</h3>{children}</section>;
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
  return <Drawer rootClassName="sy-drawer" width={720} open title={roles.length === 1 ? `${roles[0].subject?.alias || roles[0].subject?.subjectId} · 绑定工作台` : `批量绑定 · ${roles.length} 个角色`}
    footer={<div ref={setFooterHost} />} onClose={() => { if (!anyLocked) onClose(); }} closable={!anyLocked} maskClosable={!anyLocked} keyboard={!anyLocked}>
    {roles.length === 1 ? items[0].children : <><Typography.Text type="secondary">共 {roles.length} 项{['已提交', '结果未知', '不支持'].map(label => {
      const count = Object.values(outcomes).filter(value => value === label).length;
      return count ? ` · ${count} ${label}` : '';
    })}</Typography.Text><Tabs activeKey={activeKey} onChange={setActiveKey} items={items} /></>}
  </Drawer>;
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
  const [planState, setPlanState] = useState<PlanState>('none');
  const [busy, setBusy] = useState<'load' | 'policy' | 'preview' | 'submit' | undefined>('load');
  const [loading, setLoading] = useState(true);
  const [latestRevision, setLatestRevision] = useState<string>();
  const [clock, setClock] = useState(Date.now());
  const lifetime = useRef(new AbortController());
  const previewSection = useRef<HTMLDivElement>(null);
  const policyRequest = useRef<AbortController>();
  const locked = loading || !!busy || planState === 'ack_unknown';
  const submitLocked = planState === 'ack_unknown' || busy === 'submit';
  useEffect(() => {
    const preview = previewSection.current, body = preview?.closest('.ant-drawer-body');
    if (reviewed && preview && body) body.scrollTop += preview.getBoundingClientRect().top - body.getBoundingClientRect().top;
  }, [reviewed]);
  useEffect(() => {
    const abort = new AbortController(); lifetime.current = abort;
    getBinding(subject, abort.signal).then(binding => {
      if (abort.signal.aborted) return;
      setCurrent(binding);
      void loadInterfaces(undefined, binding);
      const management = binding.binding.management ?? binding.registeredManagement, pin = binding.binding.policy;
      form.setFieldsValue({ managed: binding.revision === '0' || binding.binding.managed === true, policyId: pin?.resourceId,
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
      setReviewed({ preview: result, at: Date.now(), request: { ...request, planHash: result.planHash, requestId: crypto.randomUUID(), idempotencyKey: crypto.randomUUID() } }); setPlanState('fresh');
    } catch (error) { if (!lifetime.current.signal.aborted) { setPlanState('none'); fail(error); } }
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

  if (loading) return <Spin><div style={{ minHeight: 160 }} /></Spin>;
  return <>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 412 ? 'unsupported' : 'unknown'} title={controlMessage(problem)} />}
    {current && <>
      <Section number={1} title="当前绑定">
        <Space wrap><StatusBadge status={current.revision === '0' ? 'unbound_rev0' : current.binding.managed ? 'pending' : 'unmanaged'} label={current.revision !== '0' && current.binding.managed ? '已绑定' : undefined} />
          {current.revision !== '0' && <HashChip value={current.revision} kind="rev" label="绑定修订" />}
          {current.binding.policy && <span>{current.binding.policy.resourceId} · r{current.binding.policy.revision}</span>}
          <Typography.Text type="secondary">{subject.nodeId} · {subject.ingressPointId}</Typography.Text></Space>
      </Section>
      <Form name={formId} form={form} layout="vertical" disabled={locked || !!saved} onValuesChange={changed}>
        <Section number={2} title="策略版本">
          <Form.Item name="managed"><Radio.Group options={[{ label: '绑定策略', value: true }, { label: '解除托管', value: false }]} /></Form.Item>
          {managed && <>
            <Form.Item name="policyId" label="策略包" rules={[{ required: true, message: '请选择策略包' }]}>
              <Select onChange={value => void choosePolicy(value)} options={resources.filter(r => r.kind === 'policy').map(r => ({ value: r.resourceId, label: `${r.alias || r.resourceId} · ${!r.revision ? '暂不可用' : r.revision === '0' ? '尚未发布' : `r${r.revision}`}`, disabled: !r.revision || r.revision === '0' }))} />
            </Form.Item>
            {policy && <Space wrap><span>选中版本</span><HashChip value={policy.revision} kind="rev" label="策略版本" /><HashChip value={policy.sha256} label="策略摘要" /></Space>}
            {unsupportedPolicy && <StatusBadge status="unsupported" label="暂不支持路由策略绑定" />}
          </>}
        </Section>
        {managed && <Section number={3} title="接口与目的范围">
          {current.optionsState !== 'ready' && <StatusBadge status={current.optionsState === 'unconfigured' ? 'unsupported' : 'unknown'} label={current.optionsState === 'unconfigured' ? '尚未配置可绑定接口' : '绑定配置暂不可读取'} />}
          <div className="sy-binding-interface-actions"><Button size="small" onClick={() => void loadInterfaces()}>刷新接口</Button>
            {interfacePage?.nextPageToken && <Button size="small" onClick={() => void loadInterfaces(interfacePage.nextPageToken)}>加载更多接口</Button>}
            <a href={`/nodes?${new URLSearchParams({ tenantId: subject.tenantId, nodeId: subject.nodeId })}`} target="_blank" rel="noreferrer">确认接口身份 ↗</a></div>
          <Form.Item name="interfaceId" label="接入接口" help={selectedRow && unavailableInterface ? unavailableInterface : undefined} validateStatus={selectedRow && unavailableInterface ? 'warning' : undefined} rules={[{ required: true, message: '请选择已确认的接口' }]}>
            <Select options={interfaces.map(row => {
              const registered = current.registeredManagement?.interface;
              const reason = interfaceReason(row, clock) || (registered && registered.interfaceId === row.interface?.interfaceId && registered.namespaceId === row.observation?.namespaceId && registered.sourceKey === row.observation?.sourceKey ? '' : '未配置此接口绑定');
              return { value: interfaceKey(row), disabled: !!reason, label: `${row.interface?.nativeName} · ${reason || `身份已确认 r${row.identityResolution?.confirmation?.revision}`}` };
            })} />
          </Form.Item>
          {interfaceProblem !== undefined && <Typography.Text type="warning">接口加载失败，请刷新重试。</Typography.Text>}
          <Form.Item name="internet" label="Internet 范围" rules={[{ required: true, whitespace: true, message: '请输入要托管的 CIDR 范围' }]}><Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} placeholder="每行一个 CIDR" /></Form.Item>
          <div className="sy-binding-exclusions"><Form.Item name="internal" label="排除内网"><Input.TextArea autoSize={{ minRows: 1, maxRows: 4 }} placeholder="每行一个 CIDR" /></Form.Item>
          <Form.Item name="management" label="排除管理地址"><Input.TextArea autoSize={{ minRows: 1, maxRows: 4 }} placeholder="每行一个 CIDR" /></Form.Item></div>
        </Section>}
      </Form>
      {reviewed && <div ref={previewSection}><Section number={4} title="变更预览">
        <Descriptions column={1} size="small" items={[
          { key: 'change', label: '变更', children: ({ ROLE_BINDING_CHANGE_KIND_BIND: '绑定策略', ROLE_BINDING_CHANGE_KIND_REBIND: '更换策略', ROLE_BINDING_CHANGE_KIND_UNBIND: '解除托管', ROLE_BINDING_CHANGE_KIND_MANAGEMENT_SCOPE: '调整范围', ROLE_BINDING_CHANGE_KIND_UNCHANGED: '无变化' } as Record<string, string>)[reviewed.preview.difference?.kind ?? ''] ?? '未知' },
          { key: 'before', label: '原策略', children: reviewed.preview.difference?.beforePolicy ? `${reviewed.preview.difference.beforePolicy.resourceId} · r${reviewed.preview.difference.beforePolicy.revision}` : '未绑定' },
          { key: 'after', label: '新策略', children: reviewed.preview.difference?.afterPolicy ? `${reviewed.preview.difference.afterPolicy.resourceId} · r${reviewed.preview.difference.afterPolicy.revision}` : '未绑定' },
          { key: 'connections', label: '连接影响', children: reviewed.preview.difference?.connectionEffect === 'ROLE_BINDING_CONNECTION_EFFECT_RETURN_TO_NATIVE' ? '原托管范围恢复使用设备自身规则' : reviewed.preview.difference?.connectionEffect === 'ROLE_BINDING_CONNECTION_EFFECT_FILTER_EXISTING_AND_NEW' ? '已有连接和新连接都将受新规则影响' : '未知' },
          { key: 'generation', label: '输入代次', children: <HashChip value={reviewed.preview.inputGeneration!} kind="rev" label="输入代次" /> },
        ]} />
        <Collapse size="small" items={[{ key: 'native', label: '查看原生变更', children: reviewed.preview.nativeChanges?.map((change, index) => <div key={index}><strong>{change.nodeId} · {change.namespaceId}</strong><pre style={{ overflowX: 'auto' }}>{change.nativeJson ? new TextDecoder().decode(Uint8Array.from(atob(change.nativeJson), ch => ch.charCodeAt(0))) : '无变更内容'}</pre></div>) }]} />
      </Section></div>}
      {footerHost && createPortal(saved ? <Space wrap><StatusBadge status="pending" label="已提交" /><HashChip value={saved.workId} label="Work ID" /><Button onClick={onClose}>关闭</Button>
        <Button type="primary" href={`/installations?${new URLSearchParams({ tenantId: subject.tenantId, resourceId: saved.resourceId, workId: saved.workId, revision: saved.revision, planHash: reviewed!.preview.planHash })}`}>查看安装结果</Button></Space>
        : <>
          <PlanHashFooter state={planState} planHash={reviewed?.preview.planHash} idempotencyKey={reviewed?.request.idempotencyKey} baseRev={current.revision} latestRev={latestRevision}
            previewDisabled={locked || !!managed && (!policy || unsupportedPolicy || !!unavailableInterface || current.optionsState !== 'ready')} previewLoading={busy === 'preview'}
            previewAgeSec={reviewed ? Math.max(0, Math.floor((clock - reviewed.at) / 1000)) : undefined} submitLabel="确认提交" onPreview={() => void preview()} onSubmit={() => void submit()} onRetrySameKey={() => void submit()} onCancel={onClose} />
          {planState === 'ack_unknown' && <Popconfirm title="离开后将无法复用本次幂等键，请先复制保留。" description="关闭不会撤销可能已生效的提交。" okText="放弃并关闭" cancelText="继续核对" onConfirm={onAbandon}><Button type="text">放弃并关闭</Button></Popconfirm>}
        </>, footerHost)}
    </>}
  </>;
}
