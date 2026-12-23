import { useEffect, useRef, useState } from 'react';
import { Button, DatePicker, Select, Table } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { AUDIT_PAGE_SIZE, auditAction, auditActor, auditResult, listAudit, type AuditEvent, type AuditFilters } from '../api/audit';
import { ControlError, controlMessage, logout } from '../api/control';
import { readInventoryRows } from '../api/inventory';
import { resourceLabel } from '../api/resource-label';
import { ConsoleLayout } from '../components/console-layout';
import { SyDrawerPresence } from '../components/motion-primitives';
import { AuditDetail } from '../components/audit-detail';
import { CursorPager, InlineStateBanner, StatusBadge } from '../components/clear-track';

const resultOptions = [
  { value: 'AUDIT_RESULT_COMMITTED', label: '已提交' },
  { value: 'AUDIT_RESULT_REJECTED', label: '未通过' },
  { value: 'AUDIT_RESULT_UNKNOWN', label: '结果未知' },
];
const actorFallback = (event: AuditEvent) => event.actorId?.startsWith('mtls:') ? '节点身份' : '账户名称不可用';

export default function AuditPage() {
  const directory = useConsoleDirectory();
  const [filters, setFilters] = useState<Omit<AuditFilters, 'tenantId'>>(() => ({ resourceId: new URLSearchParams(location.search).get('resourceId') || undefined }));
  const [page, setPage] = useState<Awaited<ReturnType<typeof listAudit>>>();
  const [cursors, setCursors] = useState<(string | undefined)[]>([]);
  const [token, setToken] = useState<string>();
  const [selected, setSelected] = useState<AuditEvent>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const [devices, setDevices] = useState<{ value: string; label: string }[]>([]);
  const [actors, setActors] = useState<{ value: string; label: string }[]>([]);
  const request = useRef<AbortController>();
  const allowed = directory.resources.filter(resource => resource.operations.includes('audit.list-events'));
  const nodes = directory.resources.filter(resource => resource.operations.includes('inventory.list-subjects'));
  const policies = directory.resources.filter(resource => resource.kind === 'policy' && resource.availability !== 'archived');

  useEffect(() => {
    if (!directory.loading && !directory.problem && directory.tenantId && allowed.length) void load(filters);
    return () => request.current?.abort();
  }, [directory]);
  useEffect(() => {
    setDevices([]);
    if (!filters.nodeId || !directory.tenantId) return;
    const controller = new AbortController();
    void readInventoryRows({ kind: 'subjects', tenantId: directory.tenantId, nodeId: filters.nodeId }, controller.signal).then(rows => {
      if (controller.signal.aborted) return;
      setDevices(rows.flatMap(row => row.subject?.subjectId ? [{ value: row.subject.subjectId,
        label: row.subject.alias || row.subject.observedName || row.subject.observedAddresses?.[0]?.split('/')[0] || '未命名设备' }] : []));
    }).catch(error => { if (!controller.signal.aborted && error instanceof ControlError && error.status === 401) location.replace('/login'); });
    return () => controller.abort();
  }, [filters.nodeId, directory.tenantId]);

  function lost(error: unknown) {
    setPage(undefined); setSelected(undefined); setProblem(error);
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
  }
  function detailLost(error: unknown) {
    if (error instanceof ControlError && error.status === 401) lost(error);
    else { setSelected(undefined); setProblem(error); }
  }
  async function load(nextFilters: typeof filters, next?: string, previous: (string | undefined)[] = []) {
    request.current?.abort(); const controller = new AbortController(); request.current = controller;
    setFilters(nextFilters); setPage(undefined); setSelected(undefined); setProblem(undefined); setBusy(true); setToken(next); setCursors(previous);
    try {
      const result = await listAudit({ tenantId: directory.tenantId, ...nextFilters }, controller.signal, next);
      if (controller.signal.aborted) return;
      setPage(result);
      setActors(known => [...new Map([...known, ...result.events.flatMap(event => event.actorId && event.actorDisplayName ?
        [{ value: event.actorId, label: event.actorDisplayName }] : [])].map(actor => [actor.value, actor])).values()]);
    } catch (error) { if (!controller.signal.aborted) lost(error); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const choose = (next: Partial<typeof filters>) => void load({ ...filters, ...next });
  const resourceName = (event: AuditEvent) => {
    if (event.subjectId && event.nodeId === filters.nodeId) {
      const device = devices.find(row => row.value === event.subjectId);
      if (device) return device.label;
    }
    const resource = directory.resources.find(r => r.resourceId === event.resourceId);
    return resource ? resourceLabel(resource, directory.resources) : event.nodeId ? '节点事件' : '配置变更';
  };
  return <ConsoleLayout page="audit" directory={directory} context={[directory.tenantId]} busy={busy}
    onLogout={() => void logout().then(() => location.assign('/login')).catch(lost)}>
    <h1>审计</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'}
      title={problem instanceof ControlError && problem.status === 409 ? '查询范围已变化，请重新读取。' : controlMessage(problem)}
      actions={<Button onClick={() => void load(filters)}>重试</Button>} />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters">
        <Select aria-label="节点" placeholder="全部节点" showSearch optionFilterProp="label" allowClear value={filters.nodeId}
          options={nodes.map(node => ({ value: node.resourceId, label: node.alias || node.resourceId }))} onChange={nodeId => choose({ nodeId, subjectId: undefined })} />
        <Select aria-label="设备" placeholder={filters.nodeId ? '全部设备' : '选择节点后可筛设备'} showSearch optionFilterProp="label" allowClear value={filters.subjectId}
          disabled={!filters.nodeId} options={devices} onChange={subjectId => choose({ subjectId })} />
        <Select aria-label="策略包" placeholder="全部策略" showSearch optionFilterProp="label" allowClear value={filters.policyResourceId}
          options={policies.map(policy => ({ value: policy.resourceId, label: policy.alias || policy.resourceId }))} onChange={policyResourceId => choose({ policyResourceId })} />
        <Select aria-label="操作人" placeholder="全部操作人" showSearch optionFilterProp="label" allowClear value={filters.actorId} options={actors}
          onChange={actorId => choose({ actorId })} />
        <Select aria-label="结果" placeholder="全部结果" allowClear value={filters.result} options={resultOptions} onChange={result => choose({ result })} />
        <DatePicker.RangePicker placeholder={['开始日期', '结束日期']} onChange={dates => choose({
          from: dates?.[0]?.startOf('day').toISOString(), to: dates?.[1]?.add(1, 'day').startOf('day').toISOString(),
        })} />
        {filters.resourceId && <Button onClick={() => choose({ resourceId: undefined })}>查看全部资源</Button>}
        <Button disabled={busy || !allowed.length} onClick={() => void load(filters)}>刷新</Button>
      </div>
      <Table<AuditEvent> className="sy-table" rowKey="eventId" size="small" loading={busy} pagination={false} dataSource={page?.events ?? []}
        locale={{ emptyText: page?.nextPageToken ? '本页无匹配记录，可继续翻页' : '暂无审计记录' }} rowClassName="sy-role-row"
        onRow={event => ({ tabIndex: 0, onClick: () => setSelected(event), onKeyDown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) setSelected(event); } })}
        columns={[
          { title: '时间', key: 'time', render: (_, event) => event.occurredAt ? new Date(event.occurredAt).toLocaleString('zh-CN', { hour12: false }) : '—' },
          { title: '操作人', key: 'actor', render: (_, event) => event.actorDisplayName ? auditActor(event) : actorFallback(event) },
          { title: '动作', key: 'action', render: (_, event) => auditAction(event) },
          { title: '对象', key: 'resource', render: (_, event) => resourceName(event) },
          { title: '结果', key: 'result', render: (_, event) => <StatusBadge status={event.result === 'AUDIT_RESULT_COMMITTED' ? 'confirmed' : event.result === 'AUDIT_RESULT_REJECTED' ? 'forbidden' : 'unknown'} label={auditResult(event)} /> },
        ]} />
      {page && <CursorPager pageSize={AUDIT_PAGE_SIZE} pageSizeOptions={[AUDIT_PAGE_SIZE]} onPageSize={() => {}} sortHint={`本页 ${page.events.length} 条`}
        hasPrev={!busy && cursors.length > 0} hasNext={!busy && !!page.nextPageToken} onPrev={() => void load(filters, cursors.at(-1), cursors.slice(0, -1))}
        onNext={() => void load(filters, page.nextPageToken, [...cursors, token])} />}
    </div>
    <SyDrawerPresence>{selected?.eventId && selected.resourceId && <AuditDetail scope={{ tenantId: directory.tenantId, resourceId: selected.resourceId }}
      eventId={selected.eventId} onClose={() => setSelected(undefined)} onAccessLost={detailLost} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
