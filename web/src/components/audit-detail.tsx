import { useEffect, useState } from 'react';
import { Button, Collapse, Descriptions, Drawer, Spin, Typography } from 'antd';
import { auditAction, auditActor, auditResult, getAudit, getWorkAudit, type AuditEvent } from '../api/audit';
import { ControlError, controlMessage, type Scope, type WorkSummary } from '../api/control';
import { InlineStateBanner, StatusBadge } from './clear-track';
export function AuditDetail({ scope, eventId, work, onClose, onAccessLost }: { scope: Scope; eventId: string; work?: WorkSummary; onClose: () => void; onAccessLost: (error: unknown) => void }) {
  const [event, setEvent] = useState<AuditEvent>(); const [problem, setProblem] = useState<unknown>();
  useEffect(() => {
    const abort = new AbortController(); setEvent(undefined); setProblem(undefined);
    (work ? getWorkAudit(scope, work, abort.signal) : getAudit(scope, eventId, abort.signal)).then(e => { if (!abort.signal.aborted) setEvent(e); }).catch(error => {
      if (abort.signal.aborted) return;
      setEvent(undefined); setProblem(error);
      if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
    });
    return () => abort.abort();
  }, [scope.tenantId, scope.resourceId, eventId]);
  return <Drawer rootClassName="sy-drawer" title={work ? '关联审计' : '审计详情'} width={560} open onClose={onClose}>
    {problem ? <InlineStateBanner status="unknown" title={controlMessage(problem)} /> : !event ? <Spin /> : <div className="sy-binding-flow">
      <div className="sy-work-heading"><StatusBadge status={event.result === 'AUDIT_RESULT_COMMITTED' ? 'confirmed' : event.result === 'AUDIT_RESULT_REJECTED' ? 'forbidden' : 'unknown'} label={auditResult(event)} /></div>
      <Descriptions column={1} size="small" items={[
        { key: 'actor', label: '操作者', children: auditActor(event) }, { key: 'action', label: '操作', children: auditAction(event) },
        { key: 'before', label: '变更前', children: event.baselineRevision === '0' ? '尚未配置' : event.baselineRevision ? `版本 ${event.baselineRevision}` : '未记录' },
        ...(event.result === 'AUDIT_RESULT_COMMITTED' ? [{ key: 'after', label: '变更后', children: `版本 ${event.revision}` }] : []),
      ]} />
      {!work && event.workId && <div><Button href={`/installations?${new URLSearchParams({ ...scope, workId: event.workId, revision: event.revision!, ...(event.planHash ? { planHash: event.planHash } : {}) })}`}>查看安装记录</Button></div>}
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Typography.Paragraph copyable={{ text: JSON.stringify(event, null, 2) }}><pre className="sy-request-json">{JSON.stringify(event, null, 2)}</pre></Typography.Paragraph> }]} />
    </div>}
  </Drawer>;
}
