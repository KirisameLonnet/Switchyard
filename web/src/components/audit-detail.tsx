import { SyDrawer } from './motion-primitives';
import { useEffect, useState } from 'react';
import { Button, Collapse, Space, Spin, Typography } from 'antd';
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
  return <SyDrawer rootClassName="sy-drawer" title={work ? '关联审计' : '审计详情'} width={560} open onClose={onClose}
    footer={<div className="sy-binding-footer"><span /><Space size={8}><Button onClick={onClose}>关闭</Button>{!work && event?.workId && <Button type="primary" href={`/installations?${new URLSearchParams({ ...scope, workId: event.workId, revision: event.revision!, ...(event.planHash ? { planHash: event.planHash } : {}) })}`}>查看安装记录</Button>}</Space></div>}>
    {problem ? <InlineStateBanner status="unknown" title={controlMessage(problem)} /> : !event ? <Spin /> : <div className="sy-binding-flow">
      <div className="sy-audit-head">
        <StatusBadge status={event.result === 'AUDIT_RESULT_COMMITTED' ? 'confirmed' : event.result === 'AUDIT_RESULT_REJECTED' ? 'forbidden' : 'unknown'} label={auditResult(event)} />
        <span className="sy-audit-action">{auditAction(event)}</span>
      </div>
      <dl className="sy-detail-list">
        <div><dt>操作者</dt><dd>{auditActor(event)}</dd></div>
        <div><dt>变更前</dt><dd>{event.baselineRevision === '0' ? '尚未配置' : event.baselineRevision ? `版本 ${event.baselineRevision}` : '未记录'}</dd></div>
        {event.result === 'AUDIT_RESULT_COMMITTED' && <div><dt>变更后</dt><dd>版本 {event.revision}</dd></div>}
      </dl>
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Typography.Paragraph copyable={{ text: JSON.stringify(event, null, 2) }}><pre className="sy-request-json">{JSON.stringify(event, null, 2)}</pre></Typography.Paragraph> }]} />
    </div>}
  </SyDrawer>;
}
