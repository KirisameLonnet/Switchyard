import { useEffect, useState } from 'react';
import { Button, Drawer, Form, Select, Space } from 'antd';
import { ControlError, controlMessage } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { readInventoryRows, type CatalogItem } from '../api/inventory';
import { InlineStateBanner } from './clear-track';

type Subject = NonNullable<CatalogItem['subject']>;

export function PolicyApplyDevice({ tenantId, policy, resources, onClose }: {
  tenantId: string; policy: ConsoleResource; resources: ConsoleResource[]; onClose: () => void;
}) {
  const nodes = resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'));
  const [nodeId, setNodeId] = useState(nodes[0]?.resourceId);
  const [rows, setRows] = useState<Subject[]>([]);
  const [deviceId, setDeviceId] = useState<string>();
  const [loading, setLoading] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const device = rows.find(row => row.subjectId === deviceId);
  const summary = (subject: Subject) => subject.alias || subject.observedName || subject.observedAddresses?.[0]?.split('/')[0] || '未命名设备';
  const link = device?.subjectId && nodeId ? `/subjects?${new URLSearchParams({ tenantId, nodeId, roleId: device.subjectId,
    search: summary(device), show: 'policy', applyPolicyId: policy.resourceId })}` : undefined;
  useEffect(() => {
    setRows([]); setDeviceId(undefined); setProblem(undefined);
    if (!nodeId) return;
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
  }, [tenantId, nodeId]);

  return <Drawer rootClassName="sy-drawer" title="选择要应用策略的设备" width={560} open onClose={onClose}
    footer={<div className="sy-binding-footer"><Space>
      <Button onClick={onClose}>取消</Button>
      <Button type="primary" disabled={!link || loading} href={link}>继续配置</Button>
    </Space></div>}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{policy.alias || '策略包'}</strong><span>版本 {policy.revision}</span></div></div>
      {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
      <Form layout="vertical" requiredMark={false}>
        <Form.Item label="所在节点"><Select value={nodeId} onChange={setNodeId} placeholder="选择节点"
          options={nodes.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))} /></Form.Item>
        <Form.Item label="设备"><Select value={deviceId} onChange={setDeviceId} loading={loading} showSearch optionFilterProp="label"
          placeholder="按名称或 IP 查找" notFoundContent="该节点没有可选择的已登记设备" options={rows.map(row => ({
            value: row.subjectId, label: [summary(row), row.observedAddresses?.[0]?.split('/')[0], row.ingressPointId]
              .filter((value, index, all) => value && all.indexOf(value) === index).join(' · '),
          }))} /></Form.Item>
      </Form>
    </div>
  </Drawer>;
}
