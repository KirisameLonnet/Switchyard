import { SyDrawer, SySegmented, SyStepPanels } from './motion-primitives';
import { useEffect, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Checkbox, Collapse, Form, Input, Select, Space, Steps } from 'antd';
import { ControlError, controlMessage, type Rule } from '../api/control';
import { domainGroupKey, type DomainGroupReference } from '../api/domain-groups';
import { serviceGroupKey, serviceProtocolText, type ServiceGroupReference } from '../api/service-group';
import { readInventoryRows } from '../api/inventory';
import { listDevicePolicyEgresses } from '../api/device-policy';
import { egressGroupKey, type EgressGroupOption } from '../api/object-selection-group';
import { HashChip, InlineStateBanner } from './clear-track';
import { PolicyConditionSummary } from './policy-condition-summary';
export type RuleChoice = { value: string; label: string };
/** A group already in the package, or one offered by an object library. */
export type AddressGroupChoice = RuleChoice & { groupId: string; libraryId?: string; disabled?: boolean; title?: string };
export type DomainChoice = RuleChoice & { reference: DomainGroupReference };
export type ServiceChoice = RuleChoice & { reference: ServiceGroupReference };
type Fields = {
  sources: string;
  devices?: string[];
  domainGroups?: string[];
  serviceGroup?: string;
  destinations: string;
  sourceGroups: string[];
  destinationGroups: string[];
  protocols: number[];
  ports: string;
  negateSources: boolean;
  negateDestinations: boolean;
  negateProtocols: boolean;
  negateDestinationPorts: boolean;
  action: 'block' | 'route';
  egress?: string;
  egressGroup?: string;
  alternatives?: string[];
};
const entries = (v?: string) => v?.split(/[\n,]+/).map(x => x.trim()).filter(Boolean) ?? [];
const protocolNames: Record<number, string> = { 6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6', 132: 'SCTP', 47: 'GRE', 50: 'ESP', 51: 'AH' };
const protocolOrder = [6, 17, 1, 58, 132, 47, 50, 51];
export const protocolLabel = (value: number) => protocolNames[value] ?? `协议 ${value}`;
function parsePort(text: string) {
  if (!/^\d{1,5}(?:\s*-\s*\d{1,5})?$/.test(text)) return;
  const [first, last = first] = text.split('-').map(Number);
  if (first <= last && last <= 65535) return { first, last };
}
const rangeText = ({ first, last }: { first: number; last: number }) => first === last ? String(first) : `${first}–${last}`;
export function PolicyRuleEditor({ rule, defaultAction, prefill, tenantId, groups, groupsHref, domains, services, nodes, exits, egressGroups, registeredExits, onSave, onClose }: {
  rule?: Rule; defaultAction?: Rule['action']; prefill?: { nodeId?: string; subjectId?: string; egressId?: string };
  tenantId: string; groups: AddressGroupChoice[]; groupsHref: string; domains: DomainChoice[]; services: ServiceChoice[];
  nodes: RuleChoice[]; exits: RuleChoice[]; egressGroups: EgressGroupOption[]; registeredExits: RuleChoice[]; onSave: (rule: Rule, picks: { libraryId: string; groupId: string }[]) => void; onClose: () => void;
}) {
  const [form] = Form.useForm<Fields>();
  const action = Form.useWatch('action', form);
  const selectedService = Form.useWatch('serviceGroup', form);
  const selectedEgressGroup = Form.useWatch('egressGroup', form);
  const [candidate, setCandidate] = useState<Rule>();
  const prefillNodeId = prefill?.nodeId;
  const [node, setNode] = useState(prefillNodeId && nodes.some(item => item.value === prefillNodeId) ? prefillNodeId : nodes[0]?.value);
  const [devices, setDevices] = useState<(RuleChoice & { addresses: string[] })[]>([]);
  const [loading, setLoading] = useState(false);
  const [deviceProblem, setDeviceProblem] = useState<unknown>();
  const [egressNode, setEgressNode] = useState(nodes[0]?.value);
  const [nodeEgresses, setNodeEgresses] = useState<RuleChoice[]>([]);
  const [loadingEgresses, setLoadingEgresses] = useState(false);
  const [egressProblem, setEgressProblem] = useState<unknown>();
  useEffect(() => {
    if (!egressNode || action !== 'route' || selectedEgressGroup) return;
    const abort = new AbortController();
    setNodeEgresses([]); setEgressProblem(undefined); setLoadingEgresses(true);
    void readInventoryRows({ tenantId, kind: 'nodes' }, abort.signal).then(async rows => {
      const scopes = rows.flatMap(({ node }) => node?.nodeId === egressNode && node.namespaceId ? [node.namespaceId] : []);
      const byScope = await Promise.all(scopes.map(namespaceId => listDevicePolicyEgresses(tenantId, egressNode, namespaceId, abort.signal)));
      if (abort.signal.aborted) return;
      setNodeEgresses([...new Map(byScope.flat().flatMap(exit => exit.egressId && exit.name ? [[exit.egressId, {
        value: exit.egressId, label: exit.name + (exit.addressFamilies?.length ?
          ' · ' + exit.addressFamilies.map(family => family === 'ipv4' ? 'IPv4' : 'IPv6').join(' / ') : ''),
      }]] : [])).values()]);
    }).catch(error => {
      if (!abort.signal.aborted) {
        if (error instanceof ControlError && error.status === 401) location.replace('/login');
        else setEgressProblem(error);
      }
    }).finally(() => { if (!abort.signal.aborted) setLoadingEgresses(false); });
    return () => abort.abort();
  }, [tenantId, egressNode, action, selectedEgressGroup]);

  const domainChoices = [...domains, ...(rule?.match.destinationDomainGroups ?? []).flatMap(reference => {
    const value = domainGroupKey(reference);
    return domains.some(option => option.value === value) ? [] : [{ value, reference, label: `域名组 · 版本 ${reference.revision}` }];
  })];
  const originalService = rule?.match.serviceGroup;
  const originalServiceKey = originalService && serviceGroupKey(originalService);
  const serviceChoices = originalService && originalServiceKey && !services.some(choice => choice.value === originalServiceKey)
    ? [...services, { value: originalServiceKey, label: `${originalService.definition.name} · 版本 ${originalService.revision}`, reference: originalService }]
    : services;
  useEffect(() => {
    if (defaultAction || !node) return;
    const abort = new AbortController();
    setDevices([]); setDeviceProblem(undefined); setLoading(true);
    void readInventoryRows({ kind: 'subjects', tenantId, nodeId: node }, abort.signal).then(rows => {
      if (abort.signal.aborted) return;
      setDevices(rows.flatMap(({ subject }) => subject?.subjectId && subject.observedAddresses?.length ? [{
        value: subject.subjectId,
        label: subject.alias || subject.observedName || subject.observedAddresses[0].split('/')[0],
        addresses: subject.observedAddresses,
      }] : []));
    }).catch(error => {
      if (!abort.signal.aborted) {
        if (error instanceof ControlError && error.status === 401) location.replace('/login');
        else setDeviceProblem(error);
      }
    }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [node, tenantId]);
  const originalAction = defaultAction ?? rule?.action;
  const oldExit = originalAction?.egress;
  const oldExits = [oldExit, ...(originalAction?.alternatives ?? [])];
  const originalGroup = originalAction?.egressGroup;
  const originalGroupKey = originalGroup && egressGroupKey(originalGroup);
  const exitLabel = (id: string) => registeredExits.find(row => row.value === id)?.label || '不可用出口';
  const staleExitLabel = (id?: string) => id ? `已失效出口 · …${id.slice(-6)}` : undefined;
  const groupChoices = [...egressGroups];
  if (originalGroup && originalGroupKey && oldExit && !groupChoices.some(row => row.value === originalGroupKey)) {
    const egressIds = [oldExit, ...(originalAction?.alternatives ?? [])];
    groupChoices.push({ value: originalGroupKey, reference: originalGroup, label: `已选出口分组 · 版本 ${originalGroup.revision}`,
      egressIds, names: egressIds.map(exitLabel), unavailable: egressIds.filter(id => !registeredExits.some(row => row.value === id)).map(exitLabel) });
  }
  const activeGroup = groupChoices.find(row => row.value === selectedEgressGroup);
  // A draft may reference an authorized named exit. Native suitability
  // remains a condition of previewing and applying the policy.
  const availableExits = [...registeredExits, ...exits, ...nodeEgresses];
  const prefillEgressId = prefill?.egressId;
  const prefillExits = prefillEgressId && !availableExits.some(choice => choice.value === prefillEgressId) ?
    [{ value: prefillEgressId, label: registeredExits.find(exit => exit.value === prefillEgressId)?.label || `所选出口 · …${prefillEgressId.slice(-6)}` }] : [];
  const choices = [...new Map([...availableExits, ...oldExits.flatMap(id => id && !availableExits.some(c => c.value === id) ?
    [{ value: id, label: registeredExits.find(exit => exit.value === id)?.label || staleExitLabel(id) }] : []), ...prefillExits].map(row => [row.value,row])).values()];
  const pickedGroups = (fields: Pick<Fields, 'sourceGroups' | 'destinationGroups'>) =>
    groups.filter(choice => fields.sourceGroups?.includes(choice.value) || fields.destinationGroups?.includes(choice.value));
  const libraryPicks = () => pickedGroups(form.getFieldsValue(true)).flatMap(({ libraryId, groupId }) => libraryId ? [{ libraryId, groupId }] : []);
  async function next() {
    const fields = await form.validateFields().catch(() => undefined);
    if (!fields) return;
    const egressGroup = fields.action === 'route' ? groupChoices.find(row => row.value === fields.egressGroup) : undefined;
    if (fields.action === 'route' && fields.egressGroup && (!egressGroup || egressGroup.unavailable.length)) return;
    const match = { ...rule?.match };
    for (const key of ['sources', 'destinations'] as const) { const values = entries(fields[key]); if (values.length) match[key] = values; else delete match[key]; }
    const sources = [...new Set([...(match.sources ?? []), ...devices.filter(device => fields.devices?.includes(device.value)).flatMap(device => device.addresses)])];
    if (sources.length) match.sources = sources;
    const domainRefs = domainChoices.filter(choice => fields.domainGroups?.includes(choice.value)).map(choice => choice.reference);
    if (domainRefs.length) match.destinationDomainGroups = domainRefs; else delete match.destinationDomainGroups;
    for (const key of ['sourceGroups', 'destinationGroups'] as const) {
      const chosen = (fields[key] ?? []).flatMap(value => groups.find(choice => choice.value === value) ?? []);
      if (chosen.length) match[key] = chosen.map(({ groupId }) => ({ tenantId, groupId })); else delete match[key];
    }
    const picked = pickedGroups(fields);
    if (new Set(picked.map(choice => choice.groupId)).size !== picked.length) {
      form.setFields([{ name: 'sourceGroups', errors: ['不能同时选择不同对象库中的同名地址组'] }]);
      return;
    }
    const service = serviceChoices.find(choice => choice.value === fields.serviceGroup)?.reference;
    if (fields.serviceGroup && !service) return;
    if (service) match.serviceGroup = service; else delete match.serviceGroup;
    const protocols = service ? [] : [...new Set(fields.protocols ?? [])];
    const ports = service ? [] : entries(fields.ports).flatMap(value => parsePort(value) ?? []);
    if (protocols.length) match.protocols = protocols; else delete match.protocols;
    if (ports.length) match.destinationPorts = ports; else delete match.destinationPorts;
    for (const [key, hasValue] of [
      ['negateSources', !!(match.sources?.length || match.sourceGroups?.length)],
      ['negateDestinations', !!(match.destinations?.length || match.destinationGroups?.length)],
      ['negateProtocols', !!protocols.length],
      ['negateDestinationPorts', !!ports.length],
    ] as const) {
      const excluded = fields[key] && !(service && (key === 'negateProtocols' || key === 'negateDestinationPorts'));
      if (excluded && !hasValue) {
        form.setFields([{ name: key, errors: ['请先填写要排除的条件'] }]);
        return;
      }
      if (excluded) match[key] = true; else delete match[key];
    }
    if (fields.action === 'route' && fields.alternatives?.includes(fields.egress ?? '')) {
      form.setFields([{ name: 'egress', errors: ['主出口与备选出口不能相同'] }]);
      return;
    }
    const result: Rule = { ...rule, id: rule?.id || crypto.randomUUID(), order: rule?.order ?? 0, match,
      action: fields.action === 'block' ? { ...originalAction, kind: 'block' } : { ...originalAction, kind: 'route', egress: fields.egress, alternatives: fields.alternatives } };
    if (fields.action === 'block') { delete result.action.egress; delete result.action.alternatives; }
    if (egressGroup) result.action.egressGroup = egressGroup.reference;
    else delete result.action.egressGroup;
    setCandidate(result);
  }
  return <SyDrawer rootClassName="sy-drawer" title={defaultAction ? '编辑默认动作' : rule ? '编辑规则' : '添加规则'} width={680} open onClose={onClose} footer={<div className="sy-binding-footer"><span /><Space><Button onClick={candidate ? () => setCandidate(undefined) : onClose}>{candidate ? '← 返回修改' : '取消'}</Button><Button type="primary" onClick={candidate ? () => onSave(candidate, defaultAction ? [] : libraryPicks()) : () => void next()}>{candidate ? '保存到草稿' : '下一步'}</Button></Space></div>}>
    <div className="sy-binding-flow"><Steps size="small" current={candidate ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
      <SyStepPanels reviewing={!!candidate} configuration={<div><Form form={form} layout="vertical" requiredMark={false} initialValues={{
        sources: rule?.match.sources?.join('\n'), destinations: rule?.match.destinations?.join('\n'),
        sourceGroups: rule?.match.sourceGroups?.map(g => g.groupId) ?? [], destinationGroups: rule?.match.destinationGroups?.map(g => g.groupId) ?? [],
        domainGroups: rule?.match.destinationDomainGroups?.map(domainGroupKey),
        serviceGroup: originalServiceKey,
        protocols: rule?.match.protocols ?? [], ports: rule?.match.destinationPorts?.map(p => p.first === p.last ? p.first : `${p.first}-${p.last}`).join(', '),
        negateSources: rule?.match.negateSources, negateDestinations: rule?.match.negateDestinations,
        negateProtocols: rule?.match.negateProtocols, negateDestinationPorts: rule?.match.negateDestinationPorts,
        action: prefill?.egressId ? 'route' : originalAction?.kind || 'block', egress: prefill?.egressId ?? oldExit, alternatives: originalAction?.alternatives, egressGroup: originalGroupKey,
        devices: prefill?.subjectId ? [prefill.subjectId] : undefined,
      }}>
        {!defaultAction && <>
          <div className="sy-binding-impact" style={{ marginBottom: 16 }}><InfoCircleOutlined aria-hidden="true" /><span>同时填写来源、目的、协议或端口时，需所有已填条件同时满足（AND）才会命中；留空表示不限。</span></div>
          {!!nodes.length && <Form.Item label="来源设备" extra="使用所选设备当前登记的地址。">
            <Space.Compact block>
              <Select aria-label="设备所在节点" value={node} options={nodes}
                onChange={value => { form.setFieldValue('devices', []); setNode(value); }} style={{ width: 160 }} />
              <Form.Item name="devices" noStyle><Select mode="multiple" aria-label="来源设备" style={{ flex: 1, minWidth: 0 }}
                loading={loading} options={devices} optionFilterProp="label" maxTagCount="responsive" placeholder="选择已登记设备" notFoundContent="该节点暂无可选设备" /></Form.Item>
            </Space.Compact>
          </Form.Item>}
          {deviceProblem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(deviceProblem)} />}
          <Form.Item name="sourceGroups" label="来源地址组" extra={<a href={groupsHref} target="_blank" rel="noreferrer">在对象库中管理地址组</a>}>
            <Select mode="multiple" showSearch optionFilterProp="label" options={groups} placeholder="选择对象库中的地址组" notFoundContent="对象库中暂无地址组" /></Form.Item>
          <Form.Item name="sources" label="其他来源地址"><Input.TextArea rows={2} placeholder="每行一个地址或网段，留空表示不限" /></Form.Item>
          <Form.Item name="destinationGroups" label="目的地址组"><Select mode="multiple" showSearch optionFilterProp="label" options={groups}
            placeholder="选择对象库中的地址组" notFoundContent="对象库中暂无地址组" /></Form.Item>
          <Form.Item name="destinations" label="目的地址"><Input.TextArea rows={2} placeholder="每行一个地址或网段，留空表示不限" /></Form.Item>
          <Form.Item name="domainGroups" label="目的域名组"><Select mode="multiple" showSearch optionFilterProp="label" maxTagCount="responsive"
            options={domainChoices} placeholder="选择对象库中的域名组" notFoundContent="暂无可选域名组" /></Form.Item>
          <Form.Item name="serviceGroup" label="服务组"><Select allowClear showSearch optionFilterProp="label" options={serviceChoices}
            placeholder="选择对象库中的服务组" notFoundContent="暂无可选服务组" /></Form.Item>
        </>}
        <Form.Item name="action" label="处理方式"><SySegmented options={[{ value: 'block', label: '阻断' }, { value: 'route', label: '指定出口', disabled: !choices.length && !nodes.length && !groupChoices.length }]} /></Form.Item>
        {action === 'route' && <>
          {groupChoices.length > 0 && <Form.Item name="egressGroup" label="从出口分组填入">
            <Select allowClear showSearch optionFilterProp="label" placeholder="按名称选择出口分组"
              options={groupChoices.map(row => ({ value: row.value, label: row.label }))} onChange={value => {
                const group = groupChoices.find(row => row.value === value);
                if (group) form.setFieldsValue({ egress: group.egressIds[0], alternatives: group.egressIds.slice(1) });
                else if (activeGroup?.unavailable.length) form.setFieldsValue({ egress: undefined, alternatives: [] });
              }} />
          </Form.Item>}
          {activeGroup && (activeGroup.unavailable.length ? <InlineStateBanner status="unsupported" title="所选分组含不可用出口">
            {activeGroup.unavailable.join('、')}。请更新分组或改选出口。
          </InlineStateBanner> : <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>已按「{activeGroup.label}」填入主出口与备选。更新分组后，此规则继续使用该版本。</span></div>)}
          {!activeGroup && !!nodes.length && <Form.Item label="出口所在节点"><Select value={egressNode} options={nodes} onChange={value => {
            setEgressNode(value);
            form.setFieldsValue({ egress: undefined, alternatives: [] });
          }} /></Form.Item>}
          {!activeGroup && egressProblem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(egressProblem)} />}
          <Form.Item name="egress" label="稳定出口" rules={[{ required: true, message: '请选择稳定出口' }]}><Select showSearch optionFilterProp="label"
            disabled={!!activeGroup} loading={!activeGroup && loadingEgresses} options={activeGroup ? activeGroup.egressIds.map((id,index) => ({ value:id, label:activeGroup.names[index] })) : choices}
            notFoundContent="此节点暂无可用于策略的稳定出口" /></Form.Item>
        </>}
        {action === 'route' && <Form.Item name="alternatives" label="备选出口"><Select mode="multiple" disabled={!!activeGroup}
          options={activeGroup ? activeGroup.egressIds.map((id,index) => ({ value:id, label:activeGroup.names[index] })) : choices} /></Form.Item>}
        {!defaultAction && <Collapse className="sy-binding-details" size="small" items={[{ key: 'optional', label: '更多匹配条件', forceRender: true, children: <>
          <Form.Item name="negateSources" valuePropName="checked"><Checkbox>排除以上来源</Checkbox></Form.Item>
          <Form.Item name="negateDestinations" valuePropName="checked"><Checkbox>排除以上目的地址</Checkbox></Form.Item>
          <Form.Item name="protocols" label="协议">
            <Select disabled={!!selectedService} mode="multiple" placeholder="不限协议" maxTagCount="responsive" options={
              [...new Set([...protocolOrder, ...(rule?.match.protocols ?? [])])].map(value => ({ value, label: protocolLabel(value) }))
            } />
          </Form.Item>
          <Form.Item name="negateProtocols" valuePropName="checked"><Checkbox disabled={!!selectedService}>排除以上协议</Checkbox></Form.Item>
          <Form.Item name="ports" label="目的端口" rules={[{ validator: (_, value) => selectedService || entries(value).every(port => !!parsePort(port)) ? Promise.resolve() : Promise.reject(new Error('请输入端口或范围，例如 443, 8000-8080')) }]}>
            <Input disabled={!!selectedService} placeholder="例如 443, 8000-8080" />
          </Form.Item>
          <Form.Item name="negateDestinationPorts" valuePropName="checked"><Checkbox disabled={!!selectedService}>排除以上端口</Checkbox></Form.Item>
        </> }]} />}
      </Form></div>}
        confirmation={candidate && <div className="sy-binding-confirm-main"><dl className="sy-detail-list">
        {!defaultAction && <>
          <div><dt>来源</dt><dd><PolicyConditionSummary negated={!!candidate.match.negateSources} negatedPrefix="text" items={[...(candidate.match.sources ?? []), ...(candidate.match.sourceGroups ?? []).map(g => g.groupId)]} /></dd></div>
          <div><dt>目的</dt><dd><PolicyConditionSummary negated={!!candidate.match.negateDestinations} negatedPrefix="text" items={[...(candidate.match.destinations ?? []), ...(candidate.match.destinationGroups ?? []).map(g => g.groupId)]} /></dd></div>
          {!!candidate.match.destinationDomainGroups?.length && <div><dt>目的域名组</dt><dd>{candidate.match.destinationDomainGroups.map(ref =>
            domainChoices.find(choice => choice.value === domainGroupKey(ref))?.label ?? '域名组').join('、')}</dd></div>}
          {candidate.match.serviceGroup && <>
            <div><dt>服务组</dt><dd>{candidate.match.serviceGroup.definition.name} · 版本 {candidate.match.serviceGroup.revision}</dd></div>
            <div><dt>协议</dt><dd>{serviceProtocolText(candidate.match.serviceGroup.definition.protocols)}</dd></div>
            {!!candidate.match.serviceGroup.definition.destinationPorts?.length && <div><dt>目的端口</dt>
              <dd>{candidate.match.serviceGroup.definition.destinationPorts.map(rangeText).join('、')}</dd></div>}
          </>}
          {!!candidate.match.protocols?.length && <div><dt>协议</dt><dd>{candidate.match.negateProtocols ? '排除 ' : ''}{candidate.match.protocols.map(protocolLabel).join('、')}</dd></div>}
          {!!candidate.match.destinationPorts?.length && <div><dt>目的端口</dt><dd>{candidate.match.negateDestinationPorts ? '排除 ' : ''}{candidate.match.destinationPorts.map(rangeText).join('、')}</dd></div>}
        </>}
        <div><dt>处理方式</dt><dd>{candidate.action.kind === 'block' ? '阻断' : candidate.action.egressGroup ?
          groupChoices.find(row => row.value === egressGroupKey(candidate.action.egressGroup!))?.label :
          choices.find(c => c.value === candidate.action.egress)?.label || staleExitLabel(candidate.action.egress)}</dd></div>
        {!!candidate.action.alternatives?.length && <div><dt>备选出口</dt><dd>{candidate.action.alternatives.map(id => choices.find(c => c.value === id)?.label ?? staleExitLabel(id)).join(' → ')}</dd></div>}
      </dl></div>} />
      {(candidate || rule) && <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <>
        {rule && <HashChip label="规则 ID" value={rule.id} />}<pre className="sy-request-json">{JSON.stringify(candidate || rule, null, 2)}</pre></> }]} />}
    </div>
  </SyDrawer>;
}
