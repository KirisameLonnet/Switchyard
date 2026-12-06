import { SyDrawer, SyLayoutItem, SyLayoutList, SyStepPanels } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { ArrowRightOutlined, InfoCircleOutlined, MinusCircleOutlined, PlusOutlined } from '@ant-design/icons';
import { Button, Collapse, Descriptions, Form, Input, Select, Space, Spin, Steps, Table, Typography } from 'antd';
import { ControlError } from '../api/control';
import { emptyLibrary, getLibrary, getLibrarySources, libraryAccessLost, previewLibrary, sourceKey, submitLibrary,
  type LibraryConfig, type LibraryCurrent, type LibraryPreview, type LibrarySaved, type LibraryScope, type LibrarySource, type LibrarySources, type LibrarySubmission } from '../api/object-library';
import { hasICMP, portRangeText, readServicePorts, serviceProtocols, serviceProtocolText, validServiceGroup, type ServiceGroup } from '../api/service-group';
import { HashChip, InlineStateBanner, PlanHashFooter, StatusBadge, VersionTruthRail, type PlanState } from './clear-track';
import { ControlProblemBanner } from './control-problem-banner';
import type { ConsoleResource } from '../api/console-directory';
import { roleMemberKey, roleMemberFromKey } from '../api/object-selection-group';
import { ObjectSelectionGroups, type SelectionGroupFields } from './object-selection-groups';

export type ObjectWorkbenchFocus = 'address' | 'sources' | 'roleGroups' | 'egressGroups';
export const OBJECT_LIBRARY_SECTIONS: readonly { key: ObjectWorkbenchFocus; label: string }[] = [
  { key: 'address', label: '地址组' },
  { key: 'sources', label: '外部地址源' },
  { key: 'roleGroups', label: '设备分组' },
  { key: 'egressGroups', label: '出口分组' },
];

export function normalizeObjectWorkbenchFocus(section: 'address' | 'service', focus?: string | null): ObjectWorkbenchFocus {
  if (section === 'service') return 'address';
  if (focus === 'sources' || focus === 'roleGroups' || focus === 'egressGroups') return focus;
  return 'address';
}

type Member = { id: string; kind: 'prefix' | 'group'; value: string };
type ServiceFields = { id: string; name: string; protocols: number[]; ports: string };
type Fields = { groups: { id: string; members: Member[] }[]; sources: string[]; services: ServiceFields[];
  roleGroups: SelectionGroupFields[]; egressGroups: SelectionGroupFields[] };
type Reviewed = { preview: LibraryPreview; request: LibrarySubmission };
type Props = { scope: LibraryScope; title: string; section: 'address' | 'service'; focusSection?: ObjectWorkbenchFocus; resources: ConsoleResource[]; published: boolean; editable: boolean; onClose: () => void; onAccessLost: (error: unknown) => void; onLocked: (locked: boolean) => void };
const required = [{ required: true, whitespace: true, message: '请填写此项' }];
const changes: Record<string, string> = { OBJECT_LIBRARY_CHANGE_KIND_ADDED: '新增', OBJECT_LIBRARY_CHANGE_KIND_UPDATED: '修改', OBJECT_LIBRARY_CHANGE_KIND_REMOVED: '删除' };
const newMember = (): Member => ({ id: crypto.randomUUID(), kind: 'prefix', value: '' });
const serviceSummary = (group?: ServiceGroup) => group ? <>
  {serviceProtocolText(group.protocols)}
  {!!group.destinationPorts?.length && <div>{group.destinationPorts.map(portRangeText).join('、')}</div>}
</> : '—';

export function ObjectWorkbench({ scope, title, section, focusSection, resources, published, editable, onClose, onAccessLost, onLocked }: Props) {
  const [form] = Form.useForm<Fields>();
  const [baseline, setBaseline] = useState<LibraryCurrent>();
  const [sources, setSources] = useState<LibrarySources>();
  const [step, setStep] = useState<'configure' | 'confirm'>('configure');
  const [state, setState] = useState<PlanState>('none');
  const [busy, setBusy] = useState<'load' | 'preview' | 'submit' | undefined>('load');
  const [problem, setProblem] = useState<unknown>();
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [saved, setSaved] = useState<LibrarySaved>();
  const [target, setTarget] = useState<LibraryCurrent>();
  const lifetime = useRef(new AbortController());
  const addressRef = useRef<HTMLDivElement>(null);
  const sourcesRef = useRef<HTMLDivElement>(null);
  const groupsRef = useRef<HTMLDivElement>(null);
  const appliedFocus = useRef<string>();
  const locked = !!busy || state === 'ack_unknown';
  const serviceMode = section === 'service';
  const resolvedFocus = normalizeObjectWorkbenchFocus(section, focusSection);

  function jumpToSection(targetSection: ObjectWorkbenchFocus) {
    if (serviceMode) return;
    if (targetSection === 'address') {
      addressRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      return;
    }
    if (targetSection === 'sources') {
      sourcesRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      return;
    }
    const container = groupsRef.current;
    if (!container) return;
    const panelIndex = targetSection === 'roleGroups' ? 0 : 1;
    const item = container.querySelectorAll('.ant-collapse-item')[panelIndex];
    if (item && !item.classList.contains('ant-collapse-item-active')) {
      const header = item.querySelector<HTMLElement>('.ant-collapse-header');
      header?.click();
    }
    container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  useEffect(() => {
    if (serviceMode || busy === 'load' || step !== 'configure' || resolvedFocus === 'address') return;
    const focusKey = `${scope.resourceId}:${resolvedFocus}`;
    if (appliedFocus.current === focusKey) return;
    appliedFocus.current = focusKey;
    const frame = requestAnimationFrame(() => jumpToSection(resolvedFocus));
    return () => cancelAnimationFrame(frame);
  }, [serviceMode, busy, step, resolvedFocus, scope.resourceId]);
  const references = new Map<string, LibrarySource>();
  for (const source of baseline?.library.ruleSources ?? []) references.set(sourceKey(source), source);
  for (const source of sources?.sources ?? []) references.set(sourceKey(source.reference!), source.reference!);
  useEffect(() => { onLocked(locked); }, [locked, onLocked]);
  useEffect(() => {
    const abort = new AbortController(); lifetime.current = abort;
    Promise.all([getLibrary(scope, abort.signal), serviceMode ? undefined : getLibrarySources(scope, abort.signal)]).then(([current, catalog]) => {
      if (abort.signal.aborted) return;
      if (!current && published) throw new ControlError(404);
      setBaseline(current); setSources(catalog);
      form.setFieldsValue({
        groups: (current?.library.addressGroups ?? []).map(group => ({ id: group.id!, members: (group.members ?? []).map(member => ({ id: member.id!, kind: member.prefix !== undefined ? 'prefix' : 'group', value: member.prefix ?? member.groupId ?? '' })) })),
        sources: (current?.library.ruleSources ?? []).map(sourceKey),
        services: (current?.library.serviceGroups ?? []).map(group => ({
          id: group.id, name: group.name, protocols: group.protocols, ports: (group.destinationPorts ?? []).map(portRangeText).join(', '),
        })),
        roleGroups: (current?.library.roleGroups ?? []).map(group => ({ id: group.id, name: group.name, members: group.members!.map(roleMemberKey) })),
        egressGroups: (current?.library.egressGroups ?? []).map(group => ({ id: group.id, name: group.name, members: group.egressIds! })),
      });
    }).catch(error => { if (!abort.signal.aborted) fail(error); }).finally(() => { if (!abort.signal.aborted) setBusy(undefined); });
    return () => abort.abort();
  }, [scope.tenantId, scope.libraryId, serviceMode]);
  function fail(error: unknown) {
    if (libraryAccessLost(error)) { form.resetFields(); setBaseline(undefined); setReviewed(undefined); setSources(undefined); setSaved(undefined); setTarget(undefined); onAccessLost(error); }
    else setProblem(error);
  }
  async function preview() {
    if (locked || !editable) return;
    try {
      const values = await form.validateFields();
      const library: LibraryConfig = { ...(baseline?.library ?? emptyLibrary()) };
      if (serviceMode) {
        const names = new Set<string>();
        library.serviceGroups = [];
        for (const [index, service] of (values.services ?? []).entries()) {
          const destinationPorts = readServicePorts(service.ports);
          if (!destinationPorts) return;
          const group = { id: service.id, name: service.name.trim(), protocols: service.protocols, destinationPorts };
          if (names.has(group.name.toLowerCase()) || !validServiceGroup(group)) {
            form.setFields([{ name: ['services', index, 'name'], errors: ['请输入有效且不重复的服务名称'] }]);
            return;
          }
          names.add(group.name.toLowerCase());
          library.serviceGroups.push(group);
        }
      } else {
        library.addressGroups = (values.groups ?? []).map(group => ({ id: group.id, members: group.members.map(member => ({ id: member.id, ...(member.kind === 'prefix' ? { prefix: member.value } : { groupId: member.value }) })) }));
        library.ruleSources = (values.sources ?? []).map(key => references.get(key)!);
        library.roleGroups = (values.roleGroups ?? []).map(group => ({ id: group.id, name: group.name.trim(), members: group.members.map(roleMemberFromKey) }));
        library.egressGroups = (values.egressGroups ?? []).map(group => ({ id: group.id, name: group.name.trim(), egressIds: group.members }));
      }
      setBusy('preview'); setProblem(undefined);
      const revision = baseline?.revision ?? '0';
      const result = await previewLibrary(scope, library, revision, lifetime.current.signal);
      if (lifetime.current.signal.aborted) return;
      setReviewed({ preview: result, request: { tenantId: scope.tenantId, libraryId: scope.libraryId, library, requestId: crypto.randomUUID(), idempotencyKey: crypto.randomUUID(), planHash: result.planHash, ...(revision === '0' ? { createIfAbsent: true } : { expectedRevision: revision }) } });
      setState('fresh'); setStep('confirm');
    } catch (error) {
      if (lifetime.current.signal.aborted || error && typeof error === 'object' && 'errorFields' in error) return;
      await failedOperation(error);
    } finally { if (!lifetime.current.signal.aborted) setBusy(undefined); }
  }
  async function failedOperation(error: unknown) {
    if (error instanceof ControlError && error.status === 409) {
      setState('conflict409'); setProblem(undefined);
      try {
        const [current, catalog] = await Promise.all([getLibrary(scope, lifetime.current.signal), serviceMode ? undefined : getLibrarySources(scope, lifetime.current.signal)]);
        if (lifetime.current.signal.aborted) return;
        if (!current && (published || baseline)) throw new ControlError(404);
        setBaseline(current); setSources(catalog);
      } catch (readError) { if (!lifetime.current.signal.aborted) fail(readError); }
    } else { setState('expired'); fail(error); }
  }
  async function submit() {
    if (busy || !reviewed || !['fresh', 'ack_unknown'].includes(state)) return;
    const candidate = reviewed;
    setBusy('submit'); setState('submitting'); setProblem(undefined);
    try {
      const result = await submitLibrary(scope, candidate.request, lifetime.current.signal);
      if (lifetime.current.signal.aborted) return;
      setSaved(result); setTarget(undefined);
      try { const current = await getLibrary(scope, lifetime.current.signal); if (!lifetime.current.signal.aborted) { if (!current) throw new ControlError(404); setTarget(current); } }
      catch (readError) { if (!lifetime.current.signal.aborted) fail(readError); }
    } catch (error) {
      if (lifetime.current.signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) await failedOperation(error);
      else setState('ack_unknown');
    } finally { if (!lifetime.current.signal.aborted) setBusy(undefined); }
  }
  const details = <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[
    { key: 'resource', label: '资源 ID', children: <HashChip value={scope.resourceId} label="资源 ID" /> },
    { key: 'revision', label: '基线修订', children: <HashChip value={baseline?.revision ?? '0'} kind="rev" label="基线修订" copyable /> },
    ...(reviewed ? [
      { key: 'plan', label: 'PlanHash', children: <HashChip value={reviewed.preview.planHash} label="PlanHash" /> },
      { key: 'generation', label: '来源代次', children: <HashChip value={reviewed.preview.sourceGeneration} kind="rev" label="来源代次" copyable /> },
      { key: 'candidate', label: '候选摘要', children: <HashChip value={reviewed.preview.candidateDigest!} label="候选摘要" /> },
      { key: 'sourceDigest', label: '来源摘要', children: <HashChip value={reviewed.preview.sourceSnapshotDigest!} label="来源摘要" /> },
      { key: 'request', label: '排障请求号', children: <HashChip value={reviewed.request.idempotencyKey!} label="排障请求号" /> },
      { key: 'raw', label: '原始请求', children: <Typography.Paragraph className="sy-request-json" copyable={{ text: JSON.stringify(reviewed.request, null, 2) }}><pre>{JSON.stringify(reviewed.request, null, 2)}</pre></Typography.Paragraph> },
    ] : []),
    ...(sources ? [{ key: 'sources', label: '外部地址源', children: <Typography.Paragraph className="sy-request-json" copyable={{ text: JSON.stringify(sources, null, 2) }}><pre>{JSON.stringify(sources, null, 2)}</pre></Typography.Paragraph> }] : []),
    ...(saved ? [{ key: 'work', label: '提交编号', children: <HashChip value={saved.workId} label="提交编号" /> }] : []),
  ]} /> }]} />;
  const summary = (library?: LibraryConfig) => <dl className="sy-binding-facts">{serviceMode
    ? <div><dt>服务组</dt><dd>{library?.serviceGroups?.length ?? 0} 组</dd></div>
    : <><div><dt>地址组</dt><dd>{library?.addressGroups?.length ?? 0} 组</dd></div><div><dt>来源</dt><dd>{library?.ruleSources?.length ?? 0} 项</dd></div>
      {!!library?.roleGroups?.length && <div><dt>设备分组</dt><dd>{library.roleGroups.length} 组</dd></div>}
      {!!library?.egressGroups?.length && <div><dt>出口分组</dt><dd>{library.egressGroups.length} 组</dd></div>}</>}</dl>;
  const groupSummary = (library: LibraryConfig | undefined, change: NonNullable<LibraryPreview['changes']>[number]) => {
    const role = library?.roleGroups?.find(group => group.id === change.groupId);
    if (role) return `${role.members?.length ?? 0} 台设备`;
    const egress = library?.egressGroups?.find(group => group.id === change.groupId);
    return egress ? egress.egressIds?.map((id, index) => <div key={id}>{index ? `备选 ${index}` : '主出口'} · {resources.find(row => row.egressId === id)?.alias || '不可用出口'}</div>) : '—';
  };
  return <SyDrawer rootClassName="sy-drawer" width={720} title={`${editable ? '编辑' : '查看'}${serviceMode ? '服务组' : '对象库'}`} open onClose={() => { if (!locked) onClose(); }} closable={!locked} maskClosable={!locked} keyboard={!locked}
    footer={saved || !editable ? <div className="sy-binding-footer"><span /><Button onClick={onClose}>关闭</Button></div> : <PlanHashFooter state={state} stage={step} submitLabel="确认保存" previewDisabled={locked || (!serviceMode && !sources)} previewLoading={busy === 'preview'} onPreview={() => void preview()} onSubmit={() => void submit()} onRetrySameKey={() => void submit()} onCancel={onClose} onBack={() => setStep('configure')} onAbandon={onClose} />}>
    {busy === 'load' ? <Spin><div style={{ minHeight: 160 }} /></Spin> : <div className="sy-binding-flow">
      <div className="sy-binding-identity"><strong>{title}</strong><StatusBadge status={saved || baseline ? 'config_only' : 'unbound_rev0'} label={saved ? '已保存' : baseline ? `版本 ${baseline.revision}` : '尚未保存'} /></div>
      {problem !== undefined && <ControlProblemBanner error={problem} resources={resources} />}
      {saved ? <>{<VersionTruthRail mode="config_only" stations={[{ key: 'committed', status: 'config_only', rev: saved.revision }, { key: 'target', status: target ? 'config_only' : 'unknown', rev: target?.revision }]} links={[{ kind: target ? 'continuous' : 'broken', tone: target ? 'config' : 'unknown' }]} />}{details}</> : <>
        {editable && <Steps size="small" current={step === 'configure' ? 0 : 1} items={[{ title: '配置' }, { title: '确认变更' }]} />}
        {state === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
        {state === 'conflict409' && <InlineStateBanner status="stale" title="配置或来源已更新，请重新预览">你的修改已保留。</InlineStateBanner>}
        <SyStepPanels reviewing={step === 'confirm'} configuration={<div className="sy-binding-configure">
          <Form form={form} layout="vertical" requiredMark={false} disabled={locked || !editable} onValuesChange={() => { setState(reviewed ? 'expired' : 'none'); setProblem(undefined); }}>
            {serviceMode ? <Form.List name="services">{(services, { add, remove }) => <>
              {services.map(service => <div className="sy-object-group" key={service.key}>
                <Form.Item name={[service.name, 'id']} hidden><Input /></Form.Item>
                <div className="sy-object-group-heading">
                  <Form.Item name={[service.name, 'name']} label="服务名称" rules={required}><Input placeholder="例如 HTTPS" maxLength={128} /></Form.Item>
                  {editable && <Button type="text" aria-label="删除服务组" icon={<MinusCircleOutlined />} disabled={locked} onClick={() => remove(service.name)} />}
                </div>
                <Form.Item name={[service.name, 'protocols']} label="协议" rules={[{ required: true, type: 'array', message: '请选择协议' }]}>
                  <Select mode="multiple" options={serviceProtocols} placeholder="选择协议" />
                </Form.Item>
                <Form.Item name={[service.name, 'ports']} label="目标端口" dependencies={[[ 'services', service.name, 'protocols' ]]}
                  rules={[{ validator: (_, value) => {
                    const ports = readServicePorts(value);
                    if (!ports) return Promise.reject(new Error('请输入有效端口或范围，例如 443, 8000-8080'));
                    if (ports.length && hasICMP(form.getFieldValue(['services', service.name, 'protocols']))) return Promise.reject(new Error('包含 ICMP 的服务组不能指定端口'));
                    return Promise.resolve();
                  } }]}>
                  <Input placeholder="留空匹配所选协议的所有端口" />
                </Form.Item>
              </div>)}
              {editable && <Button icon={<PlusOutlined />} disabled={locked || services.length >= 64}
                onClick={() => add({ id: crypto.randomUUID(), name: '', protocols: [], ports: '' })}>添加服务组</Button>}
            </>}</Form.List> : <>
            <div ref={addressRef} data-object-section="address">
            <Form.Item label="分区直达" style={{ marginBottom: 12 }}>
              <Space size={[8, 6]} wrap>
                {OBJECT_LIBRARY_SECTIONS.map(item => <Button key={item.key} size="small" type="default" disabled={false}
                  onClick={() => jumpToSection(item.key)}>{item.label}</Button>)}
              </Space>
            </Form.Item>
            <Form.List name="groups">{(groups, { add, remove }) => <>
              {groups.map(group => <div className="sy-object-group" key={group.key}>
                <div className="sy-object-group-heading"><Form.Item name={[group.name, 'id']} label="地址组名称" rules={required}><Input /></Form.Item><Button type="text" aria-label="删除地址组" icon={<MinusCircleOutlined />} disabled={locked || !editable} onClick={() => remove(group.name)} /></div>
                <Form.List name={[group.name, 'members']}>{(members, operations) => <>
                  <SyLayoutList>
                  {members.map(member => <SyLayoutItem className="sy-object-member" key={member.key}>
                    <Form.Item name={[member.name, 'id']} hidden><Input /></Form.Item>
                    <Form.Item className="sy-object-member-kind" name={[member.name, 'kind']} label="类型"><Select options={[{ label: '地址范围', value: 'prefix' }, { label: '引用地址组', value: 'group' }]} /></Form.Item>
                    <Form.Item name={[member.name, 'value']} label="地址范围或组名称" rules={required}><Input placeholder="例如 192.0.2.0/24 或地址组名称" /></Form.Item>
                    <Button type="text" aria-label="删除成员" icon={<MinusCircleOutlined />} disabled={locked || !editable} onClick={() => operations.remove(member.name)} />
                  </SyLayoutItem>)}
                  </SyLayoutList>
                  {editable && <Button type="text" icon={<PlusOutlined />} disabled={locked} onClick={() => operations.add(newMember())}>添加成员</Button>}
                </>}</Form.List>
              </div>)}
              {editable && <Button icon={<PlusOutlined />} disabled={locked} onClick={() => add({ id: '', members: [newMember()] })}>添加地址组</Button>}
            </>}</Form.List>
            </div>
            <div ref={sourcesRef} data-object-section="sources">
            <Form.Item name="sources" label="外部地址源" className="sy-object-sources"><Select mode="multiple" placeholder="选择外部地址源" options={[...references].map(([key, ref]) => {
              const option = sources?.sources.find(s => sourceKey(s.reference!) === key);
              return { value: key, label: `${ref.sourceId} · ${ref.groupId}${option ? ` · ${option.prefixCount} 条地址` : ' · 版本已更新'}`, disabled: !option };
            })} /></Form.Item>
            </div>
            <div ref={groupsRef} data-object-section="groups">
            <Form.Item label="设备分组与出口分组" style={{ marginBottom: 0 }}>
              <ObjectSelectionGroups tenantId={scope.tenantId} resources={resources} disabled={locked || !editable} />
            </Form.Item>
            </div>
            </>}
          </Form>
          {details}
        </div>}
        confirmation={step === 'confirm' && reviewed && <div className="sy-binding-confirmation">
          <div className="sy-binding-confirm-main"><div className="sy-binding-compare" aria-label="变更前后对比">
            <section><span>变更前</span><strong>{reviewed.preview.baselineRevision === '0' ? '尚未保存' : `版本 ${reviewed.preview.baselineRevision}`}</strong>{summary(reviewed.preview.before)}</section>
            <span className="sy-binding-compare-arrow" aria-hidden><ArrowRightOutlined /></span>
            <section><span>变更后</span><strong>修改后</strong>{summary(reviewed.preview.after)}</section>
          </div>
          <div className="sy-object-changes"><Table className="sy-table" rowKey="groupId" size="small" pagination={false} dataSource={reviewed.preview.changes}
            columns={[
              { title: serviceMode ? '服务组' : '对象', key: 'name', render: (_, change) => change.groupName || change.groupId },
              ...(serviceMode ? [
                { title: '变更前', key: 'before', render: (_: unknown, change: NonNullable<LibraryPreview['changes']>[number]) =>
                  serviceSummary(reviewed.preview.before?.serviceGroups?.find(group => group.id === change.groupId)) },
                { title: '变更后', key: 'after', render: (_: unknown, change: NonNullable<LibraryPreview['changes']>[number]) =>
                  serviceSummary(reviewed.preview.after.serviceGroups?.find(group => group.id === change.groupId)) },
              ] : reviewed.preview.changes?.some(change => change.groupKind === 'role' || change.groupKind === 'egress') ? [
                { title: '变更前', key: 'before', render: (_: unknown, change: NonNullable<LibraryPreview['changes']>[number]) => groupSummary(reviewed.preview.before, change) },
                { title: '变更后', key: 'after', render: (_: unknown, change: NonNullable<LibraryPreview['changes']>[number]) => groupSummary(reviewed.preview.after, change) },
              ] : []),
              { title: '变更', dataIndex: 'kind', render: kind => changes[kind] || '未知' },
            ]} locale={{ emptyText: '配置内容未变化' }} /></div>
          <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>仅保存对象库，正在使用的策略和网络连接不会改变。</span></div></div>
        {details}
        </div>} />
      </>}
    </div>}
  </SyDrawer>;
}
