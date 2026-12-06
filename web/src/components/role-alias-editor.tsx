import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Form, Input, Space, Steps } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import { ControlError, controlMessage } from '../api/control';
import { updateSubjectAlias, type CatalogItem, type SubjectAliasRequest } from '../api/inventory';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { InlineStateBanner } from './clear-track';

export function RoleAliasEditor({ subject, onClose, onAccessLost }: {
  subject: NonNullable<CatalogItem['subject']>; onClose: (reload: boolean) => void; onAccessLost: (error: ControlError) => void;
}) {
  const [alias, setAlias] = useState(subject.alias ?? '');
  const [request, setRequest] = useState<SubjectAliasRequest>();
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const active = useRef<AbortController>();
  useEffect(() => () => active.current?.abort(), []);
  const valid = alias.trim() !== (subject.alias ?? '') && new TextEncoder().encode(alias.trim()).length <= 256 && !/[\p{Cc}]/u.test(alias);
  const visibleName = subject.observedName || subject.observedAddresses?.[0] || '未设置名称';

  async function save() {
    if (!request || active.current) return;
    const attempt = new AbortController();
    active.current = attempt; setBusy(true); setProblem(undefined);
    try {
      await updateSubjectAlias(request, attempt.signal);
      if (!attempt.signal.aborted) onClose(true);
    } catch (error) {
      if (attempt.signal.aborted) return;
      if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
      else {
        setProblem(error);
        setUnknown(!(error instanceof ControlError) || error.status >= 500);
      }
    } finally { active.current = undefined; if (!attempt.signal.aborted) setBusy(false); }
  }

  const stale = problem instanceof ControlError && problem.status === 409;
  return <SyDrawer rootClassName="sy-drawer" open title="修改设备名称" width={520}
    onClose={busy || unknown ? undefined : () => onClose(false)} maskClosable={!busy && !unknown} keyboard={!busy && !unknown} closable={!busy && !unknown}
    footer={<div className="sy-binding-footer"><Space>
      {unknown ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => onClose(true)}
        okText="放弃并关闭" cancelText="继续核对"><Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
        <Button disabled={busy} onClick={request && !stale ? () => { setRequest(undefined); setProblem(undefined); } : () => onClose(stale)}>
          {request && !stale ? '返回修改' : '关闭'}
        </Button>}
      <Button type="primary" loading={busy} disabled={stale || !request && !valid} onClick={() => {
        if (request) { void save(); return; }
        setRequest({ tenantId: subject.tenantId!, nodeId: subject.nodeId!, subjectId: subject.subjectId!, alias: alias.trim(),
          expectedRevision: subject.aliasRevision ?? '0', operationId: crypto.randomUUID() });
      }}>{unknown ? '重试本次提交' : request ? '保存名称' : '下一步'}</Button>
    </Space></div>}>
    <div className="sy-binding-flow">
      <Steps size="small" current={request ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
      {problem !== undefined && <InlineStateBanner status={unknown ? 'ack_unknown' : stale ? 'stale' : 'unknown'} title={unknown ?
        '未收到服务器确认' : stale ? '名称已被修改，请重新打开后再试。' : controlMessage(problem)}>
        {unknown && ACK_UNKNOWN_MESSAGE}
      </InlineStateBanner>}
      {request ? <dl className="sy-detail-list">
        <div><dt>当前名称</dt><dd>{subject.alias || visibleName}</dd></div>
        <div><dt>修改后</dt><dd>{request.alias || visibleName}</dd></div>
      </dl> : <Form layout="vertical">
        <Form.Item label="设备名称"><Input value={alias} maxLength={128} onChange={event => setAlias(event.target.value)} allowClear /></Form.Item>
      </Form>}
    </div>
  </SyDrawer>;
}
