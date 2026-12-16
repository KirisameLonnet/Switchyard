import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Collapse, Descriptions, Input, Modal, Space, Tag, Typography } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import {
  CHOICE_LABEL, ROLE_LABEL, conflictMessage, diffLines, readConflict, requestId, resolveConflict, sideLabel, vectorText,
  type ConflictChoice, type ConflictGroup, type ConflictKey,
} from '../api/site-conflict';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner } from '../components/clear-track';
import './site-conflicts.css';

const CONSEQUENCE: Record<ConflictChoice, string> = {
  'keep-local': '资源内每个冲突键都保留本站版本，并作为新版本复制到对端；对端的并发修改被取代。',
  'adopt-remote': '资源内每个冲突键都采用对端版本，并作为新版本复制到对端；本站的并发修改被取代。',
  rewrite: '只改写所选的一个键；组内其余键仍保持冲突，需要另行裁定。',
};

export default function SiteConflictPage() {
  const directory = useConsoleDirectory();
  const query = new URLSearchParams(location.search);
  const tenantId = query.get('tenantId') ?? '';
  const groupId = query.get('groupId') ?? '';
  const [detail, setDetail] = useState<{ group: ConflictGroup; keys: ConflictKey[] }>();
  const [problem, setProblem] = useState<unknown>();
  const [done, setDone] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [rewriteKey, setRewriteKey] = useState<ConflictKey>();
  const [rewriteText, setRewriteText] = useState('');
  const request = useRef<AbortController>();
  useEffect(() => { void load(); return () => request.current?.abort(); }, []);
  async function load() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setProblem(undefined);
    try {
      const next = await readConflict(tenantId, groupId, abort.signal);
      if (!abort.signal.aborted) setDetail(next);
    } catch (error) {
      if (abort.signal.aborted) return;
      setDetail(undefined); setProblem(error);
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    }
  }
  function decide(choice: ConflictChoice, key?: ConflictKey, content?: string) {
    if (!detail) return;
    Modal.confirm({
      title: CHOICE_LABEL[choice], content: CONSEQUENCE[choice], okText: '确认裁定', cancelText: '取消', okButtonProps: { danger: true },
      onOk: async () => {
        setBusy(true);
        try {
          const result = await resolveConflict({ tenantId, groupId, choice, expectedVersion: detail.group.version,
            rewriteKey: key?.key, rewriteContent: content, requestId: requestId() }, new AbortController().signal);
          setRewriteKey(undefined);
          setDone(result.remainingKeys > 0 ? `已裁定 ${result.resolvedKeys} 个键，仍有 ${result.remainingKeys} 个键待裁定。` : '已裁定，新版本将复制到对端。');
          await load();
        } catch (error) {
          setProblem(error);
          if (error instanceof ControlError && (error.status === 409 || error.status === 404)) await load();
          if (error instanceof ControlError && error.status === 401) location.replace('/login');
        } finally { setBusy(false); }
      },
    });
  }
  const keys = detail?.keys ?? [];
  return <ConsoleLayout page="site-conflicts" directory={directory} context={[tenantId, '站间冲突']}
    onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>裁定站间冲突</h1>
    <Button type="link" href={`/site-conflicts?${new URLSearchParams({ tenantId })}`}>返回冲突列表</Button>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'}
      title={conflictMessage(problem) ?? controlMessage(problem)} />}
    {done && <Alert type="success" showIcon message={done} style={{ marginBottom: 12 }} />}
    {detail && <div className="sy-surface">
      <Descriptions size="small" bordered column={{ xs: 1, md: 3 }}>
        <Descriptions.Item label="资源">{detail.group.kind === 'resource' ? detail.group.resourceId : '独立键'}</Descriptions.Item>
        <Descriptions.Item label="对端站点">{detail.group.remoteSiteId}</Descriptions.Item>
        <Descriptions.Item label="冲突键数">{detail.group.keyCount}</Descriptions.Item>
      </Descriptions>
      <Space style={{ margin: '12px 0' }} wrap>
        <Button disabled={busy || !keys.length} onClick={() => decide('keep-local')}>{CHOICE_LABEL['keep-local']}</Button>
        <Button disabled={busy || !keys.length} onClick={() => decide('adopt-remote')}>{CHOICE_LABEL['adopt-remote']}</Button>
        {keys.some(key => key.rewritable) && <Typography.Text type="secondary">改写在各键下方操作，只作用于该键。</Typography.Text>}
      </Space>
      {!keys.length && <InlineStateBanner status="pending" title="该资源已没有未决冲突。" />}
      <Collapse defaultActiveKey={keys.slice(0, 1).map(key => key.key)} items={keys.map(key => ({
        key: key.key,
        label: <Space wrap><Tag>{ROLE_LABEL[key.role ?? 'other'] ?? key.role}</Tag><Typography.Text code>{key.key.split('/').slice(4).join('/') || key.key}</Typography.Text></Space>,
        children: <KeyDiff conflictKey={key} busy={busy} onRewrite={() => { setRewriteKey(key); setRewriteText(key.local?.deleted ? '' : key.local?.content ?? ''); }} />,
      }))} />
    </div>}
    <Modal open={!!rewriteKey} title="改写为新内容" okText="下一步" cancelText="取消" onCancel={() => setRewriteKey(undefined)} width={720}
      okButtonProps={{ disabled: !rewriteText.trim() }} onOk={() => decide('rewrite', rewriteKey, rewriteText)}>
      <Typography.Paragraph type="secondary">只改写这一个键。内容必须是合法 JSON，不得包含口令、令牌等凭据字段；含凭据的键不能在控制台改写。</Typography.Paragraph>
      <Input.TextArea rows={14} value={rewriteText} onChange={event => setRewriteText(event.target.value)} spellCheck={false} />
    </Modal>
  </ConsoleLayout>;
}

function KeyDiff({ conflictKey, busy, onRewrite }: { conflictKey: ConflictKey; busy: boolean; onRewrite: () => void }) {
  const { local, remote } = conflictKey;
  const rows = diffLines(local?.deleted ? '' : local?.content ?? '', remote?.deleted ? '' : remote?.content ?? '');
  const blocked = !!(local?.redacted || remote?.redacted || local?.truncated || remote?.truncated);
  return <>
    <div className="sc-meta">
      <Typography.Text type="secondary">本站 {local?.originSiteId}：{vectorText(local?.versionVector)}</Typography.Text>
      <Typography.Text type="secondary">对端 {remote?.originSiteId}：{vectorText(remote?.versionVector)}</Typography.Text>
      {(local?.redacted || remote?.redacted) && <Tag color="gold">凭据字段已隐去</Tag>}
      {(local?.truncated || remote?.truncated) && <Tag color="gold">内容过长已截断</Tag>}
    </div>
    <table className="sc-diff" aria-label="版本差异">
      <thead><tr><th>本站版本{local?.deleted ? '（已删除）' : ''}</th><th>对端版本{remote?.deleted ? '（已删除）' : ''}</th></tr></thead>
      <tbody>{rows.length ? rows.map((row, index) => <tr key={index} className={`is-${row.kind}`}><td>{row.local ?? ''}</td><td>{row.remote ?? ''}</td></tr>)
        : <tr><td>{sideLabel(local)}</td><td>{sideLabel(remote)}</td></tr>}</tbody>
    </table>
    {conflictKey.rewritable && <Button style={{ marginTop: 8 }} disabled={busy || blocked} onClick={onRewrite}
      title={blocked ? '该键含凭据或内容过长，不能在控制台改写' : undefined}>{CHOICE_LABEL.rewrite}</Button>}
  </>;
}
