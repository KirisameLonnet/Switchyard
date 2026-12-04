import { SyDrawer, SySegmented } from './motion-primitives';
import { useEffect, useState } from 'react';
import { Button, Form, Select, Space, Table } from 'antd';
import { ControlError, controlMessage } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { readInventoryRows, type CatalogItem } from '../api/inventory';
import { deviceSubject, openDevicePolicy } from '../api/device-policy';
import { readRegisteredSubjects, registeredSubjectName, roleMemberKey, type RoleGroupOption, type RoleMember } from '../api/object-selection-group';
import { InlineStateBanner } from './clear-track';
import { DevicePolicyBatch } from './device-policy-batch';

type Subject = NonNullable<CatalogItem['subject']>;
type Member = { key: string; scope: RoleMember; subject?: Subject; namespace?: string; issue?: string; verify?: boolean };

export function PolicyApplyDevice({ tenantId, policy, resources, roleGroups, onClose }: {
  tenantId: string; policy: ConsoleResource; resources: ConsoleResource[]; roleGroups: RoleGroupOption[]; onClose: () => void;
}) {
  const nodes = resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'));
  const [nodeId, setNodeId] = useState(nodes[0]?.resourceId);
  const [rows, setRows] = useState<Subject[]>([]);
  const [deviceId, setDeviceId] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [mode, setMode] = useState<'single' | 'group'>('single');
  const [groupId, setGroupId] = useState<string>();
  const [members, setMembers] = useState<Member[]>([]);
  const [checked, setChecked] = useState(false);
  const [activeBatch, setActiveBatch] = useState<string>();
  const [submitted, setSubmitted] = useState<string[]>([]);
  const group = roleGroups.find(row => row.value === groupId);
  const device = rows.find(row => row.subjectId === deviceId);
  const summary = registeredSubjectName;
  const configureLink = (selected: Subject) => `/subjects?${new URLSearchParams({ tenantId, nodeId: selected.nodeId!, roleId: selected.subjectId!,
    ingressPointId: selected.ingressPointId ?? '', search: summary(selected), show: 'policy', applyPolicyId: policy.resourceId })}`;
  const link = device?.subjectId && device.nodeId ? configureLink(device) : undefined;
  const nodeName = (id: string) => nodes.find(node => node.resourceId === id)?.alias || id;
  useEffect(() => {
    setRows([]); setDeviceId(undefined); setProblem(undefined);
    if (!nodeId || mode !== 'single') return;
    const abort = new AbortController();
    setLoading(true);
    void readInventoryRows({ kind: 'subjects', tenantId, nodeId }, abort.signal).then(items => {
      if (!abort.signal.aborted) setRows(items.flatMap(({ subject }) => subject?.registeredClient ? [subject] : []));
    }).catch(error => {
      if (abort.signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
      else setProblem(error);
    }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [tenantId, nodeId, mode]);

  useEffect(() => {
    setMembers([]); setChecked(false); setSubmitted([]);
    if (!group || mode !== 'group') return;
    const abort = new AbortController();
    const allowed = new Set(nodes.map(node => node.resourceId));
    const nodeIds = [...new Set(group.members.map(member => member.nodeId).filter(id => allowed.has(id)))];
    setProblem(undefined);
    void (async () => {
      const subjects = await readRegisteredSubjects(tenantId, nodeIds, abort.signal);
      const readMember = async (scope: RoleMember): Promise<Member> => {
        const key = roleMemberKey(scope);
        const subject = subjects.get(key);
        if (!subject) return { key, scope, issue: '设备不可用或没有查看权限' };
        try {
          const opened = await openDevicePolicy(deviceSubject(subject), abort.signal);
          return opened.preparationAvailable && opened.namespaceId ? { key, scope, subject, namespace: opened.namespaceId } : {
            key, scope, subject, verify: opened.targetVerificationAvailable,
            issue: opened.targetVerificationAvailable ? '需核对节点配置' : '该节点暂不能下发设备策略',
          };
        } catch (error) {
          if (error instanceof ControlError && error.status === 401) throw error;
          return { key, scope, subject, issue: controlMessage(error) };
        }
      };
      const selected: Member[] = [];
      // The first open can publish an exact role grant for the tenant manager.
      // Open members in sequence so those grants do not race each other.
      for (const member of group.members) {
        if (abort.signal.aborted) return;
        selected.push(await readMember(member));
      }
      if (!abort.signal.aborted) { setMembers(selected); setChecked(true); }
    })().catch(error => {
      if (abort.signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
      else { setProblem(error); setChecked(true); }
    });
    return () => abort.abort();
  }, [tenantId, group, mode, resources]);

  const batches = new Map<string, Subject[]>();
  for (const row of members) {
    if (!row.subject || !row.namespace) continue;
    const key = JSON.stringify([row.scope.nodeId, row.namespace]);
    const batch = batches.get(key) ?? [];
    batch.push(row.subject);
    batches.set(key, batch);
  }
  const selected = activeBatch && batches.get(activeBatch);
  if (selected && activeBatch) return <DevicePolicyBatch key={activeBatch} items={selected} preferredPolicy={policy} resources={resources}
    onClose={() => setActiveBatch(undefined)} onSubmitted={() => setSubmitted(previous => [...previous, activeBatch])} />;

  const hasUnavailableMembers = members.some(row => !!row.issue);
  const exceedsBatchLimit = [...batches.values()].some(batch => batch.length > 64);
  const cannotApply = hasUnavailableMembers || exceedsBatchLimit;
  const firstBatch = [...batches.keys()].find(key => !submitted.includes(key));

  return <SyDrawer rootClassName="sy-drawer" title="选择要应用策略的设备" width={560} open onClose={onClose}
    footer={<div className="sy-binding-footer"><Space>
      <Button onClick={onClose}>取消</Button>
      {mode === 'single' ? <Button type="primary" disabled={!link || loading} href={link}>继续配置</Button> :
        <Button type="primary" disabled={!checked || cannotApply || !firstBatch} onClick={() => setActiveBatch(firstBatch)}>
          {batches.size > 1 ? '继续配置下一批' : '继续配置'}
        </Button>}
    </Space></div>}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{policy.alias || '策略包'}</strong><span>版本 {policy.revision}</span></div></div>
      {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
      <SySegmented<'single' | 'group'> value={mode} onChange={setMode} options={[{ value: 'single', label: '单选设备' }, { value: 'group', label: '按角色分组' }]} />
      {mode === 'group' ? <>
        <Form layout="vertical"><Form.Item label="角色分组" htmlFor="apply-role-group">
          <Select id="apply-role-group" showSearch optionFilterProp="label" value={groupId} onChange={setGroupId}
            options={roleGroups.map(row => ({ value: row.value, label: row.label }))} placeholder="选择已发布的角色分组" />
        </Form.Item></Form>
        {group && <>
          {hasUnavailableMembers && <InlineStateBanner status="unsupported" title="有设备暂不能下发，请查看下方状态" />}
          {exceedsBatchLimit && <InlineStateBanner status="unsupported" title="同一节点的单个网络范围最多支持选中 64 台设备" />}
          <Table className="sy-table" size="small" rowKey="key" dataSource={members} loading={!checked} pagination={false} columns={[
            { title: '设备', render: (_, row) => row.subject ? summary(row.subject) : '不可用成员' },
            { title: '所在节点', render: (_, row) => nodes.some(node => node.resourceId === row.scope.nodeId) ? nodeName(row.scope.nodeId) : '—' },
            { title: '状态', render: (_, row) => row.verify && row.subject ? <a href={configureLink(row.subject)}>{row.issue}</a> :
              row.issue || (submitted.includes(JSON.stringify([row.scope.nodeId, row.namespace])) ? '已提交' : '待配置') },
          ]} />
          {batches.size > 1 && <div className="sy-binding-impact">设备分属不同节点或网络范围。每批单独核对并确认下发。</div>}
        </>}
      </> :
      <Form layout="vertical" requiredMark={false}>
        <Form.Item label="所在节点"><Select value={nodeId} onChange={setNodeId} placeholder="选择节点"
          options={nodes.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))} /></Form.Item>
        <Form.Item label="设备"><Select value={deviceId} onChange={setDeviceId} loading={loading} showSearch optionFilterProp="label"
          placeholder="按名称或 IP 查找" notFoundContent="该节点没有可选择的已登记设备" options={rows.map(row => ({
            value: row.subjectId, label: [summary(row), row.observedAddresses?.[0]?.split('/')[0], row.ingressPointId]
              .filter((value, index, all) => value && all.indexOf(value) === index).join(' · '),
          }))} /></Form.Item>
      </Form>}
    </div>
  </SyDrawer>;
}
