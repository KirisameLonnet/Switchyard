import { useEffect, useRef, useState } from 'react';
import { Button, Select, Table } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { auditAction, auditActor, auditResult, listAudit, type AuditEvent } from '../api/audit';
import { ControlError, controlMessage, logout } from '../api/control';
import { resourceLabel } from '../api/resource-label';
import { ConsoleLayout } from '../components/console-layout';
import { ResourceSelect } from '../components/resource-select';
import { AuditDetail } from '../components/audit-detail';
import { CursorPager, InlineStateBanner, StatusBadge } from '../components/clear-track';
export default function AuditPage() {
  const directory = useConsoleDirectory();
  const [resourceId, setResourceId] = useState(''), [action, setAction] = useState<string>();
  const [page, setPage] = useState<Awaited<ReturnType<typeof listAudit>>>();
  const [cursors, setCursors] = useState<(string | undefined)[]>([]), [token, setToken] = useState<string>();
  const [selected, setSelected] = useState<AuditEvent>(), [problem, setProblem] = useState<unknown>(), [busy, setBusy] = useState(false);
  const request = useRef<AbortController>();
  const resources = directory.resources.filter(r => r.operations.includes('audit.list-events'));
  useEffect(() => { if (directory.loading || directory.problem) return; const id = new URLSearchParams(location.search).get('resourceId') || resources[0]?.resourceId; if (id) void load(id); return () => request.current?.abort(); }, [directory]);
  function lost(error: unknown) { setPage(undefined); setSelected(undefined); setProblem(error); if (error instanceof ControlError && error.status === 401) location.replace('/login'); }
  async function load(id: string, next?: string, previous: (string | undefined)[] = []) {
    request.current?.abort(); const controller = new AbortController(); request.current = controller;
    setResourceId(id); setPage(undefined); setSelected(undefined); setProblem(undefined); setBusy(true); setToken(next); setCursors(previous);
    try { const result = await listAudit({ tenantId: directory.tenantId, resourceId: id }, controller.signal, next); if (!controller.signal.aborted) setPage(result); }
    catch (error) { if (!controller.signal.aborted) lost(error); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const objectName = resources.find(r => r.resourceId === resourceId);
  return <ConsoleLayout page="audit" directory={directory} context={[directory.tenantId]} busy={busy} onLogout={() => void logout().then(() => location.assign('/login')).catch(lost)}>
    <h1>审计</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={controlMessage(problem)} actions={<Button onClick={() => void load(resourceId)}>重试</Button>} />}
    <div className="sy-surface"><div className="sy-toolbar sy-role-filters"><ResourceSelect resources={resources} value={resourceId || undefined} onChange={id => { setAction(undefined); void load(id); }} /><Select aria-label="筛选本页动作" placeholder="筛选本页动作" allowClear value={action} onChange={setAction} options={[...new Set(page?.events.map(auditAction))].map(value => ({ value, label: value }))} /><Button disabled={busy || !resourceId} onClick={() => void load(resourceId)}>刷新</Button></div>
      <Table<AuditEvent> className="sy-table" rowKey="eventId" size="small" loading={busy} pagination={false} dataSource={page?.events.filter(e => !action || auditAction(e) === action) ?? []} locale={{ emptyText: '暂无审计记录' }} rowClassName="sy-role-row"
        onRow={event => ({ tabIndex: 0, onClick: () => setSelected(event), onKeyDown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) setSelected(event); } })}
        columns={[{ title: '操作者', key: 'actor', render: (_, e) => auditActor(e) }, { title: '动作', key: 'action', render: (_, e) => auditAction(e) }, { title: '对象', key: 'object', render: () => objectName ? resourceLabel(objectName) : '当前对象' }, { title: '结果', key: 'result', render: (_, e) => <StatusBadge status={e.result === 'AUDIT_RESULT_COMMITTED' ? 'confirmed' : e.result === 'AUDIT_RESULT_REJECTED' ? 'forbidden' : 'unknown'} label={auditResult(e)} /> }]} />
      <CursorPager pageSize={4} pageSizeOptions={[4]} onPageSize={() => {}} sortHint={`本页 ${page?.events.length ?? 0} 条`} hasPrev={!busy && cursors.length > 0} hasNext={!busy && !!page?.nextPageToken} onPrev={() => void load(resourceId, cursors.at(-1), cursors.slice(0, -1))} onNext={() => void load(resourceId, page?.nextPageToken, [...cursors, token])} />
    </div>
    {selected?.eventId && <AuditDetail scope={{ tenantId: directory.tenantId, resourceId }} eventId={selected.eventId} onClose={() => setSelected(undefined)} onAccessLost={lost} />}
  </ConsoleLayout>;
}
