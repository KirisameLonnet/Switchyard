import { SyDrawerPresence } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Form, InputNumber, Modal, Select, Space, Table, Tag, Typography } from 'antd';
import { readConsoleDirectory, type ConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import {
  ALERT_LABEL, FAILURE_LABEL, PHASE_LABEL, egressLabel, groupEgressLabel, groupTitle, issueDirective,
  listEgressHealth, phaseTone, type HealthGroup, type HealthView,
} from '../api/egress-health';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner, StatusBadge } from '../components/clear-track';

// 出口健康页取代现网 9092 面板：按节点展示每条已登记出口的实时健康、当前承载的
// 出口与最近切换，支持临时固定、设上限与解除。所有写入都是签名指令，由节点本地
// 应用并随版本失效；页面本身不写意图，也不显示选择位、摘要或内部标识。固定与解除的签名、版本与审计由控制面指令权威统一完成。
export default function EgressHealthPage() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  const [view, setView] = useState<HealthView>();
  const [selected, setSelected] = useState<{ nodeId: string; namespaceId: string; group: HealthGroup }>();
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, []);
  async function refresh() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setProblem(undefined);
    try {
      const tenant = new URLSearchParams(location.search).get('tenantId') ?? '';
      const directory = await readConsoleDirectory(tenant, abort.signal);
      if (abort.signal.aborted) return;
      setDirectory(directory);
      if (directory.tenantId) {
        const health = await listEgressHealth(directory.tenantId, abort.signal);
        if (!abort.signal.aborted) setView(health);
      } else setView({ tenantId: '', authorizationRevision: '', complete: false, nodes: [] });
    } catch (error) {
      if (abort.signal.aborted) return;
      setView(undefined);
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    }
  }
  const canManage = directory.resources.some(r => r.resourceId === directory.tenantId && r.operations.includes('manage-tenant'));
  const rows = (view?.nodes ?? []).flatMap(node => (node.namespaces ?? []).flatMap(namespace =>
    (namespace.groups ?? []).map(group => ({ node, namespace, group }))));
  return <ConsoleLayout page="egress-health" directory={directory} context={['出口健康']} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>出口健康</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={controlMessage(problem)} />}
    {view && !view.complete && <InlineStateBanner status="unknown" title="部分节点暂时无法读取，未列出的节点不代表健康。" />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters">
        <Button onClick={() => void refresh()}>刷新</Button>
      </div>
      <Table className="sy-table" size="small" rowKey={row => `${row.node.nodeId}:${row.namespace.namespaceId}:${row.group.groupKey}`} pagination={false}
        dataSource={rows} loading={directory.loading}
        locale={{ emptyText: '当前租户尚无可显示的出口分组。' }}
        columns={[
          { title: '节点', key: 'node', render: (_, row) => row.node.alias || `节点 · …${row.node.nodeId.slice(-8)}` },
          { title: '出口分组', key: 'group', render: (_, row) => groupTitle(row.group) },
          { title: '当前出口', key: 'effective', render: (_, row) => row.group.blocked
            ? <Tag color="red">已阻断</Tag>
            : <Typography.Text>{groupEgressLabel(row.group, row.group.effectiveEgressId) || '尚未上报'}</Typography.Text> },
          { title: '最近上报', key: 'observed', render: (_, row) => <Space size={4} wrap>
            <Typography.Text>{observedText(row.group.lastObservedAt)}</Typography.Text>
            {row.group.evidenceGap ? <Tag color="gold">证据不连续</Tag> : null}
          </Space> },
          { title: '健康', key: 'health', render: (_, row) => <HealthCells group={row.group} /> },
          { title: '最近切换', key: 'switch', render: (_, row) => row.group.switches?.length
            ? `${groupEgressLabel(row.group, row.group.switches[0].fromEgressId)} → ${groupEgressLabel(row.group, row.group.switches[0].toEgressId)}`
            : '无' },
          { title: '', key: 'action', render: (_, row) => <Button type="link" onClick={() => setSelected({ nodeId: row.node.nodeId, namespaceId: row.namespace.namespaceId, group: row.group })}>
            {canManage ? '管理' : '查看'}</Button> },
        ]} />
    </div>
    <SyDrawerPresence>{selected && <GroupDirectiveDrawer selected={selected} editable={canManage} onClose={() => { setSelected(undefined); void refresh(); }}
      onProblem={error => { if (error instanceof ControlError && error.status === 401) location.replace('/login'); else setProblem(error); }} />}</SyDrawerPresence>
  </ConsoleLayout>;
}

function observedText(value?: string) {
  const time = new Date(value ?? '');
  return Number.isNaN(time.getTime()) ? '尚未上报' : time.toLocaleString('zh-CN', { hour12: false });
}

function HealthCells({ group }: { group: HealthGroup }) {
  const egresses = group.egresses ?? [];
  if (!egresses.length) return <Typography.Text type="secondary">尚未上报</Typography.Text>;
  return <Space size={4} wrap>{egresses.map(egress => <Tag key={egress.egressId}
    color={phaseTone(egress.phase) === 'ok' ? 'green' : phaseTone(egress.phase) === 'warn' ? 'gold' : phaseTone(egress.phase) === 'bad' ? 'red' : 'default'}>
    {egressLabel(egress)}{egress.phase ? ` · ${PHASE_LABEL[egress.phase] ?? egress.phase}` : ' · 未上报'}
  </Tag>)}</Space>;
}

type DrawerProps = {
  selected: { nodeId: string; namespaceId: string; group: HealthGroup };
  editable: boolean;
  onClose: () => void;
  onProblem: (error: unknown) => void;
};

function GroupDirectiveDrawer({ selected, editable, onClose, onProblem }: DrawerProps) {
  const { group } = selected;
  const [pinForm] = Form.useForm<{ egressId: string }>();
  const [limitForm] = Form.useForm<{ maxSwitches: number; switchWindowSeconds: number; ceilingEgressId?: string }>();
  const [busy, setBusy] = useState<'pin' | 'release' | 'limit' | undefined>();
  const [result, setResult] = useState<string>();
  const tenantId = new URLSearchParams(location.search).get('tenantId') ?? '';
  const request = useRef<AbortController>();
  const mode = group.blocked ? '已阻断' : group.mode === 'fixed' ? '固定（故障只告警）' : '自动切换';
  useEffect(() => { pinForm.setFieldsValue({ egressId: group.effectiveEgressId || group.egresses?.[0]?.egressId }); }, [group]);
  async function issue(action: 'pin' | 'release' | 'limit') {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setBusy(action); setResult(undefined);
    try {
      const values = action === 'limit' ? limitForm.getFieldsValue() as { maxSwitches?: number; switchWindowSeconds?: number; ceilingEgressId?: string } : {};
      await issueDirective({
        action, tenantId, nodeId: selected.nodeId, namespaceId: selected.namespaceId, groupKey: group.groupKey,
        planHash: group.planHash!, egressId: action === 'pin' ? pinForm.getFieldValue('egressId') : undefined,
        maxSwitches: values.maxSwitches, switchWindowSeconds: values.switchWindowSeconds, ceilingEgressId: values.ceilingEgressId, requestId: requestId(),
      }, abort.signal);
      if (!abort.signal.aborted) setResult(action === 'pin' ? '已下发临时固定，节点应用后生效，随版本失效。'
        : action === 'release' ? '已下发解除，节点将恢复按配置的切换模式。'
        : '已下发切换上限，超出后节点保持当前出口并告警。');
    } catch (error) {
      if (!abort.signal.aborted) onProblem(error);
    } finally {
      if (!abort.signal.aborted) setBusy(undefined);
    }
  }
  return <Modal open title={`管理出口分组 · ${groupTitle(group)}`} onCancel={onClose} footer={null} width={560}>
    <Space direction="vertical" size="middle" style={{ width: '100%' }}>
      <Descriptions size="small" column={1} bordered>
        <Descriptions.Item label="当前出口">{group.blocked ? '已阻断' : groupEgressLabel(group, group.effectiveEgressId) || '尚未上报'}</Descriptions.Item>
        <Descriptions.Item label="最近上报">{observedText(group.lastObservedAt)}{group.evidenceGap ? '（证据不连续）' : ''}</Descriptions.Item>
        <Descriptions.Item label="切换方式">{mode}</Descriptions.Item>
        <Descriptions.Item label="候选出口">{group.egresses?.map(egress => egress.alias || egress.egressId).join('、') || '无'}</Descriptions.Item>
      </Descriptions>
      <Typography.Text strong>切换历史</Typography.Text>
      <Table size="small" rowKey={(_, index) => String(index)} pagination={{ pageSize: 8, hideOnSinglePage: true }}
        dataSource={group.switches ?? []} locale={{ emptyText: '暂无切换记录' }}
        columns={[
          { title: '时间', dataIndex: 'at', key: 'at' },
          { title: '原出口', key: 'from', render: (_, record) => groupEgressLabel(group, record.fromEgressId) || '—' },
          { title: '新出口', key: 'to', render: (_, record) => record.blocked ? <Tag color="red">已阻断</Tag> : groupEgressLabel(group, record.toEgressId) || '—' },
          { title: '原因', key: 'reason', render: (_, record) => record.reason || '—' },
          { title: '证据', key: 'gap', render: (_, record) => record.gap ? <Tag color="gold">证据不连续</Tag> : '连续' },
        ]} />
      {group.alerts?.length ? <Alert type="warning" showIcon message="节点告警" description={group.alerts.slice(0, 3).map(alert =>
        `${ALERT_LABEL[alert.kind ?? ''] ?? alert.kind} · ${alert.reason}`).join('；')} /> : null}
      {group.drift ? <Alert type="error" showIcon message="检测到未授权切换" description="节点上实际生效的出口与它最近授权的记录不一致，控制面已记录为外部漂移，不会据此改写策略。" /> : null}
      {editable ? <>
        <Form form={pinForm} layout="inline" onFinish={() => void issue('pin')}>
          <Form.Item name="egressId" label="临时固定"><Select style={{ width: 240 }} options={(group.egresses ?? []).map(egress => ({ value: egress.egressId, label: egressLabel(egress) }))} /></Form.Item>
          <Button htmlType="submit" loading={busy === 'pin'} disabled={!!busy}>固定</Button>
        </Form>
        <Form form={limitForm} layout="inline" initialValues={{ maxSwitches: 4, switchWindowSeconds: 600 }} onFinish={() => void issue('limit')}>
          <Form.Item name="maxSwitches" label="窗口内最多切换次数" rules={[{ required: true }]}><InputNumber min={1} max={1000} /></Form.Item>
          <Form.Item name="switchWindowSeconds" label="窗口（秒）" rules={[{ required: true }]}><InputNumber min={1} max={86400} /></Form.Item>
          <Form.Item name="ceilingEgressId" label="最高优先档"><Select allowClear placeholder="不限" style={{ width: 200 }} options={(group.egresses ?? []).map(egress => ({ value: egress.egressId, label: egressLabel(egress) }))} /></Form.Item>
          <Button htmlType="submit" loading={busy === 'limit'} disabled={!!busy}>设上限</Button>
        </Form>
        <Button danger loading={busy === 'release'} disabled={!!busy} onClick={() => void issue('release')}>解除固定与上限</Button>
      </> : <Typography.Text type="secondary">当前账户只能查看，不能下发指令。</Typography.Text>}
      {result && <Alert type="success" showIcon message={result} />}
    </Space>
  </Modal>;
}

function requestId() {
  return `req-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}
