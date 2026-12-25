import { SyDrawer, SyDrawerPresence, SyStepPanels, syMotionTable } from './motion-primitives';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { ArrowRightOutlined, InfoCircleOutlined } from '@ant-design/icons';
import { Button, Form, Input, Select, Space, Spin, Steps, Table } from 'antd';
import { addressGroupLibrary, containingLibraryGroups, libraryGroupChanges, libraryGroupValues, libraryMemberTexts, normalizePrefix, outdatedGroups,
  saveLibraryGroup, validGroupName, type AddressGroupLibrary } from '../api/address-group';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, getIntent, type Intent } from '../api/control';
import { getLibrary, getLibrarySources, libraryAccessLost, sourceKey, type LibraryConfig, type LibraryCurrent, type LibraryScope,
  type LibrarySource, type LibrarySources } from '../api/object-library';
import { registeredEgresses, roleMemberFromKey, roleMemberKey } from '../api/object-selection-group';
import { getPolicyPackage } from '../api/policy-package';
import { hasICMP, portRangeText, readServicePorts, serviceProtocols, serviceProtocolText, validServiceGroup } from '../api/service-group';
import { AddressGroupChanges } from './address-group-changes';
import { InlineStateBanner } from './clear-track';
import { LibraryChangeDetails, LibraryChangeFooter, LibraryChangeNotice, useLibraryChange } from './library-change';
import { OrderedEgresses, RoleMembers, useRoleOptions } from './object-selection-groups';
import { PolicyConditionSummary } from './policy-condition-summary';

export type LibraryObjectKind = 'address' | 'services' | 'roleGroups' | 'egressGroups';
export type LibrarySection = LibraryObjectKind | 'domains' | 'sources';
export const LIBRARY_SECTIONS: readonly { key: LibrarySection; label: string }[] = [
  { key: 'address', label: '地址组' }, { key: 'domains', label: '域名组' }, { key: 'services', label: '服务组' },
  { key: 'roleGroups', label: '设备分组' }, { key: 'egressGroups', label: '出口分组' }, { key: 'sources', label: '外部规则源' },
];
export const librarySection = (value?: string | null): LibrarySection => LIBRARY_SECTIONS.find(section => section.key === value)?.key ?? 'address';

type PolicyUse = { resourceId: string; name: string; intent: Intent };
type PolicyUses = { rows: PolicyUse[]; complete: boolean };
type Fields = { name: string; addresses?: string; groups?: string[]; protocols?: number[]; ports?: string; members?: string[] };
type Row = { id: string; name: string; values: Fields; source?: LibrarySource };
type Target = { row?: Row; remove?: boolean };

const kindName: Record<LibraryObjectKind, string> = { address: '地址组', services: '服务组', roleGroups: '设备分组', egressGroups: '出口分组' };
const entries = (value?: string) => [...new Set(value?.split(/[\s,，、;；]+/).filter(Boolean) ?? [])];

function rowsOf(kind: LibraryObjectKind, library?: LibraryConfig): Row[] {
  if (kind === 'address') return [
    ...(library?.addressGroups ?? []).map(group => {
      const values = libraryGroupValues(group);
      return { id: group.id, name: group.id, values: { name: group.id, addresses: values.addresses.join('\n'), groups: values.groups } };
    }),
    ...(library?.ruleSources ?? []).map(source => ({ id: source.groupId, name: source.groupId, values: { name: source.groupId }, source })),
  ];
  if (kind === 'services') return (library?.serviceGroups ?? []).map(group => ({ id: group.id, name: group.name, values: {
    name: group.name, protocols: group.protocols, ports: (group.destinationPorts ?? []).map(portRangeText).join(', ') } }));
  if (kind === 'roleGroups') return (library?.roleGroups ?? []).map(group => ({ id: group.id, name: group.name, values: { name: group.name, members: group.members.map(roleMemberKey) } }));
  return (library?.egressGroups ?? []).map(group => ({ id: group.id, name: group.name, values: { name: group.name, members: group.egressIds } }));
}

function replaced<T extends { id: string }>(items: T[] | undefined, id: string, next?: T) {
  const rows = items ?? [];
  if (!next) return rows.filter(item => item.id !== id);
  return rows.some(item => item.id === id) ? rows.map(item => item.id === id ? next : item) : [...rows, next];
}

/** Applies one edited, added or removed object and leaves every other object as saved. */
export function applyLibraryObject(kind: LibraryObjectKind, library: LibraryConfig, id: string, fields?: Fields, originalId?: string): LibraryConfig {
  const name = fields?.name.trim() ?? '';
  if (kind === 'address') return fields ? saveLibraryGroup(library, { id: name, addresses: [...new Set(entries(fields.addresses).map(value => normalizePrefix(value) ?? value))],
    groups: fields.groups ?? [] }, originalId) : { ...library, addressGroups: replaced(library.addressGroups, id) };
  if (kind === 'services') return { ...library, serviceGroups: replaced(library.serviceGroups, id, fields && { id, name, protocols: fields.protocols ?? [], destinationPorts: readServicePorts(fields.ports) ?? [] }) };
  if (kind === 'roleGroups') return { ...library, roleGroups: replaced(library.roleGroups, id, fields && { id, name, members: (fields.members ?? []).map(roleMemberFromKey) }) };
  return { ...library, egressGroups: replaced(library.egressGroups, id, fields && { id, name, egressIds: fields.members ?? [] }) };
}

async function readPolicyUses(tenantId: string, resources: ConsoleResource[], signal: AbortSignal): Promise<PolicyUses> {
  const missing = (error: unknown) => {
    if (error instanceof ControlError && error.status === 404) return undefined;
    throw error;
  };
  const all = resources.filter(row => row.kind === 'policy' && row.availability !== 'archived');
  const policies = all.filter(row => row.operations.includes('intent.get-current'));
  const results = await Promise.allSettled(policies.map(async policy => {
    const scope = { tenantId, resourceId: policy.resourceId };
    const saved = await getPolicyPackage(scope, signal).catch(missing);
    const intent = saved?.intent ?? (await getIntent(scope, signal).catch(missing))?.intent;
    return intent && { resourceId: policy.resourceId, name: saved?.name || policy.alias || '策略包', intent };
  }));
  return { rows: results.flatMap(result => result.status === 'fulfilled' && result.value ? [result.value] : []),
    complete: policies.length === all.length && results.every(result => result.status === 'fulfilled') };
}

const usesGroup = (use: PolicyUse, library: AddressGroupLibrary, row: Row) => use.intent.addressGroups.some(group =>
  group.id === row.id && (row.source ? !group.library : group.library?.libraryId === library.libraryId));

export function LibraryObjects({ kind, scope, name, resources, editable, onAccessLost, onLocked }: {
  kind: LibraryObjectKind; scope: LibraryScope; name: string; resources: ConsoleResource[]; editable: boolean;
  onAccessLost: (error: unknown) => void; onLocked: (locked: boolean) => void;
}) {
  const [current, setCurrent] = useState<LibraryCurrent>();
  const [sources, setSources] = useState<LibrarySources>();
  const [uses, setUses] = useState<PolicyUses>();
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<unknown>();
  const [target, setTarget] = useState<Target>();
  const [saved, setSaved] = useState('');
  const lifetime = useRef(new AbortController());
  async function load() {
    lifetime.current.abort();
    const abort = new AbortController(); lifetime.current = abort;
    setLoading(true); setProblem(undefined);
    try {
      const [library, catalog] = await Promise.all([getLibrary(scope, abort.signal), kind !== 'address' ? undefined :
        getLibrarySources(scope, abort.signal).catch(error => {
          if (error instanceof ControlError && error.status !== 401) return undefined;
          throw error;
        })]);
      if (abort.signal.aborted) return;
      setCurrent(library); setSources(catalog); setUses(undefined);
      if (kind === 'address') void readPolicyUses(scope.tenantId, resources, abort.signal).then(rows => { if (!abort.signal.aborted) setUses(rows); });
    } catch (error) {
      if (abort.signal.aborted) return;
      if (libraryAccessLost(error)) onAccessLost(error); else setProblem(error);
    } finally { if (!abort.signal.aborted) setLoading(false); }
  }
  useEffect(() => { void load(); return () => lifetime.current.abort(); }, [scope.tenantId, scope.libraryId, kind]);
  const library = current && addressGroupLibrary(current, name);
  const rows = rowsOf(kind, current?.library);
  const roles = useRoleOptions(scope.tenantId, resources, kind === 'roleGroups');
  const roleName = new Map(roles.options.flatMap(node => node.options.map(option => [option.value, option.label] as const)));
  const exits = registeredEgresses(resources).map(row => ({ value: row.egressId!, label: row.alias || '未命名稳定出口' }));
  const policiesOf = (row: Row) => library ? (uses?.rows ?? []).filter(use => usesGroup(use, library, row)) : [];
  function describe(fields?: Fields): ReactNode {
    if (!fields) return '—';
    if (kind === 'services') return <>{serviceProtocolText(fields.protocols ?? [])}{fields.ports ? ` · ${fields.ports}` : ' · 所有端口'}</>;
    const names = (fields.members ?? []).map((id, index) => kind === 'roleGroups' ? roleName.get(id) || '不可用设备' :
      `${index ? `备选 ${index}` : '主出口'} ${exits.find(exit => exit.value === id)?.label || '不可用出口'}`);
    return <PolicyConditionSummary items={names} emptyLabel="—" />;
  }
  function members(row: Row): ReactNode {
    if (kind !== 'address') return describe(row.values);
    if (row.source) {
      const count = sources?.sources.find(option => sourceKey(option.reference!) === sourceKey(row.source!))?.prefixCount;
      return count === undefined ? '外部地址源' : `${count} 条地址`;
    }
    return <PolicyConditionSummary items={libraryMemberTexts(current?.library.addressGroups?.find(group => group.id === row.id))} />;
  }
  const unchecked = kind !== 'address' || uses?.complete ? undefined : uses ? '暂时无法核对全部策略包，请刷新重试' : '正在核对使用它的策略包';
  const blocked = (row: Row) => policiesOf(row).length ? '策略包正在使用，请先从规则中移除' :
    kind === 'address' && containingLibraryGroups(current?.library.addressGroups ?? [], [row.id]).size > 1 ? '其他地址组包含此组，请先移除' : unchecked;
  const open = (next: Target) => { setSaved(''); setTarget(next); };
  const waiting = saved && library ? (uses?.rows ?? []).filter(use => outdatedGroups(use.intent, [library]).length) : [];
  return <section className="sy-surface sy-install-detail" aria-label={kindName[kind]}>
    <div className="sy-members-toolbar"><h2>{kindName[kind]}</h2><Space>
      <Button disabled={loading || !!target} onClick={() => void load()}>刷新</Button>
      {editable && problem === undefined && <Button type="primary" disabled={loading || !!target} onClick={() => open({})}>新建{kindName[kind]}</Button>}
    </Space></div>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    {roles.problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(roles.problem)} />}
    {waiting.length > 0 && <InlineStateBanner status="stale" title={`「${saved}」已保存，下列策略包更新并下发后生效`}
      actions={<Space wrap>{waiting.map(use => <Button key={use.resourceId} href={policyLink(scope.tenantId, use.resourceId)}>前往 {use.name}</Button>)}</Space>} />}
    <Table<Row> components={syMotionTable} className="sy-table" size="small" rowKey="id" loading={loading} pagination={false} dataSource={rows}
      scroll={{ x: 640 }} locale={{ emptyText: `尚无${kindName[kind]}` }} columns={[
        { title: '名称', dataIndex: 'name', width: 200 },
        { title: { address: '成员', services: '协议与端口', roleGroups: '设备', egressGroups: '出口顺序' }[kind], key: 'members', render: (_, row) => members(row) },
        ...(kind === 'address' ? [{ title: '使用它的策略包', key: 'uses', width: 220, render: (_: unknown, row: Row) => {
          const rows = policiesOf(row);
          return rows.length ? <Space size={[12, 4]} wrap>{rows.map(use => <a key={use.resourceId} href={policyLink(scope.tenantId, use.resourceId)}>
            {use.name}{library && outdatedGroups(use.intent, [library]).some(pick => pick.groupId === row.id) ? '（待更新）' : ''}</a>)}</Space> : '—';
        } }] : []),
        ...(editable ? [{ title: '操作', key: 'actions', width: 150, render: (_: unknown, row: Row) => {
          if (row.source) return '随外部地址源更新';
          const reason = blocked(row);
          return <Space size={12}><Button type="link" disabled={loading || !!target} onClick={() => open({ row })}>编辑</Button>
            <Button type="link" danger disabled={loading || !!target || !!reason} title={reason} onClick={() => open({ row, remove: true })}>删除</Button></Space>;
        } }] : []),
      ]} />
    <SyDrawerPresence>{target && <LibraryObjectEditor kind={kind} scope={scope} current={current} target={target} rows={rows} resources={resources}
      nameLock={target.row && (policiesOf(target.row).length ? '策略包正在使用，不能改名。' : unchecked && `${unchecked}，暂不能改名。`)}
      policies={target.row ? policiesOf(target.row).map(use => use.name) : []} describe={describe} roleOptions={roles.options} exits={exits}
      onLocked={onLocked} onAccessLost={onAccessLost} onClose={changed => { onLocked(false); setTarget(undefined); if (changed) void load(); }}
      onSaved={label => { onLocked(false); setTarget(undefined); setSaved(label); void load(); }} />}</SyDrawerPresence>
  </section>;
}

const policyLink = (tenantId: string, resourceId: string) => '/policies?' + new URLSearchParams({ tenantId, resourceId });

function LibraryObjectEditor({ kind, scope, current, target, rows, resources, policies, nameLock, describe, roleOptions, exits, onLocked, onAccessLost, onSaved, onClose }: {
  kind: LibraryObjectKind; scope: LibraryScope; current?: LibraryCurrent; target: Target; rows: Row[]; resources: ConsoleResource[]; policies: string[]; nameLock?: string;
  describe: (fields?: Fields) => ReactNode; roleOptions: { label: string; options: { value: string; label: string }[] }[]; exits: { value: string; label: string }[];
  onLocked: (locked: boolean) => void; onAccessLost: (error: unknown) => void; onSaved: (name: string) => void; onClose: (changed: boolean) => void;
}) {
  const [form] = Form.useForm<Fields>();
  const [candidate, setCandidate] = useState<Fields>();
  const [id] = useState(() => target.row?.id ?? crypto.randomUUID());
  const { row, remove } = target;
  const label = kindName[kind];
  const change = useLibraryChange({ scope, initial: current, onAccessLost, onSaved: () => onSaved(remove ? row!.name : candidate?.name.trim() ?? label) });
  // The list is reread after a conflict or an unconfirmed save.
  const close = () => onClose(change.baseline !== current || change.state === 'ack_unknown');
  // Compare with the latest saved object, which may be newer than the opened row.
  const before = change.reviewed && rowsOf(kind, change.reviewed.before).find(item => item.id === id);
  useEffect(() => { onLocked(change.locked); }, [change.locked]);
  useEffect(() => { if (remove) void change.preview(library => applyLibraryObject(kind, library, id)); }, []);
  const groups = change.baseline?.library.addressGroups ?? [];
  // A group cannot contain itself or any group which already contains it.
  const excluded = containingLibraryGroups(groups, row ? [row.id] : []);
  const nested = kind === 'address' ? rows.filter(item => !excluded.has(item.id)).map(item => ({ value: item.id, label: item.name })) : [];
  async function preview() {
    if (remove) return change.preview(library => applyLibraryObject(kind, library, id));
    const fields = await form.validateFields().catch(() => undefined);
    if (!fields) return;
    if (kind === 'address' && !entries(fields.addresses).length && !fields.groups?.length) {
      form.setFields([{ name: 'addresses', errors: ['请至少填写一个地址，或选择一个地址组'] }]);
      return;
    }
    if (kind === 'services' && !validServiceGroup({ id, name: fields.name.trim(), protocols: fields.protocols, destinationPorts: readServicePorts(fields.ports) })) {
      form.setFields([{ name: 'name', errors: ['请输入有效的服务组配置'] }]);
      return;
    }
    setCandidate(fields);
    await change.preview(library => applyLibraryObject(kind, library, id, fields, row?.id));
  }
  const changes = change.reviewed && kind === 'address' ? libraryGroupChanges(change.reviewed.before, change.reviewed.preview.after) : [];
  return <SyDrawer rootClassName="sy-drawer" width={680} open title={`${remove ? '删除' : row ? '编辑' : '新建'}${label}`}
    onClose={change.locked ? undefined : close} closable={!change.locked} keyboard={!change.locked} maskClosable={!change.locked}
    footer={<LibraryChangeFooter change={change} submitLabel={remove ? '确认删除' : '保存'} onPreview={() => void preview()} onClose={close} onBack={remove ? close : change.back} />}>
    <div className="sy-binding-flow">
      {!remove && <Steps size="small" current={change.reviewed ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />}
      <LibraryChangeNotice change={change} resources={resources} />
      <SyStepPanels reviewing={!!change.reviewed} configuration={remove ? change.busy ? <Spin /> : null : <Form form={form} layout="vertical" requiredMark={false}
        disabled={change.locked} initialValues={row?.values ?? { protocols: [], members: [], groups: [] }}>
        <Form.Item name="name" label={`${label}名称`} extra={nameLock}
          rules={[{ validator: (_, value?: string) => {
            const next = value?.trim() ?? '';
            if (!next) return Promise.reject(new Error(`请填写${label}名称`));
            if (!validGroupName(next)) return Promise.reject(new Error('名称过长或包含不支持的字符'));
            return rows.some(item => item.id !== row?.id && item.name.toLowerCase() === next.toLowerCase()) ? Promise.reject(new Error(`已有同名${label}`)) : Promise.resolve();
          } }]}><Input maxLength={kind === 'address' ? undefined : 120} disabled={!!nameLock || undefined}
            placeholder={{ address: '例如 游戏机', services: '例如 HTTPS', roleGroups: '', egressGroups: '' }[kind]} /></Form.Item>
        {kind === 'address' && <>
          <Form.Item name="addresses" label="地址" rules={[{ validator: (_, value?: string) => {
            const invalid = entries(value).filter(address => !normalizePrefix(address));
            return invalid.length ? Promise.reject(new Error(`无法识别：${invalid.slice(0, 3).join('、')}${invalid.length > 3 ? ` 等 ${invalid.length} 项` : ''}`)) : Promise.resolve();
          } }]}><Input.TextArea autoSize={{ minRows: 6, maxRows: 18 }} placeholder="每行一个地址或网段，例如 192.0.2.10 或 192.0.2.0/24" /></Form.Item>
          {(nested.length > 0 || !!row?.values.groups?.length) && <Form.Item name="groups" label="包含其他地址组">
            <Select mode="multiple" showSearch optionFilterProp="label" options={nested} placeholder="可选" /></Form.Item>}
        </>}
        {kind === 'services' && <>
          <Form.Item name="protocols" label="协议" rules={[{ required: true, type: 'array', message: '请选择协议' }]}><Select mode="multiple" options={serviceProtocols} placeholder="选择协议" /></Form.Item>
          <Form.Item name="ports" label="目标端口" dependencies={['protocols']} rules={[{ validator: (_, value) => {
            const ports = readServicePorts(value);
            if (!ports) return Promise.reject(new Error('请输入有效端口或范围，例如 443, 8000-8080'));
            return ports.length && hasICMP(form.getFieldValue('protocols')) ? Promise.reject(new Error('包含 ICMP 的服务组不能指定端口')) : Promise.resolve();
          } }]}><Input placeholder="留空匹配所选协议的所有端口" /></Form.Item>
        </>}
        {kind === 'roleGroups' && <Form.Item name="members" label="设备成员" rules={[{ required: true, type: 'array', min: 1, message: '至少选择一台设备' }]}><RoleMembers options={roleOptions} /></Form.Item>}
        {kind === 'egressGroups' && <Form.Item name="members" label="出口顺序" rules={[{ required: true, type: 'array', min: 1, message: '至少选择一个出口' }]}><OrderedEgresses options={exits} /></Form.Item>}
      </Form>} confirmation={change.reviewed && <div className="sy-binding-confirm-main">
        {kind === 'address' ? changes.length ? <AddressGroupChanges changes={changes} /> :
          <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>配置内容没有变化。</span></div> :
          <div className="sy-binding-compare" aria-label="变更前后对比">
            <section><span>变更前</span><strong>{before?.name ?? '尚未创建'}</strong><div>{describe(before?.values)}</div></section>
            <span className="sy-binding-compare-arrow" aria-hidden><ArrowRightOutlined /></span>
            <section><span>变更后</span><strong>{remove ? '已删除' : candidate?.name.trim()}</strong><div>{describe(remove ? undefined : candidate)}</div></section>
          </div>}
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>{kind === 'address' && policies.length ?
          `${policies.join('、')} 正在使用。保存后需在策略包中更新并下发，才会改变实际网络。` : '仅保存对象库，正在使用的策略和网络连接不会改变。'}</span></div>
        <LibraryChangeDetails change={change} />
      </div>} />
    </div>
  </SyDrawer>;
}
