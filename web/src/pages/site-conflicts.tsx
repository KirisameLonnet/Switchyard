import { useEffect, useRef, useState } from 'react';
import { Button, Descriptions, Table, Tag, Typography } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import {
  EVENT_LABEL, conflictMessage, listConflicts, readReplicationStatus, type ConflictGroup, type ReplicationStatus,
} from '../api/site-conflict';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner } from '../components/clear-track';

// 站间冲突：两站在同一资源上并发修改后，复制器保留双方版本并显式报告。
// 本站继续使用本站版本；这里列出需要人工裁定的资源，裁定结果作为新版本复制到对端。
export default function SiteConflictsPage() {
  const directory = useConsoleDirectory();
  const [status, setStatus] = useState<ReplicationStatus>();
  const [groups, setGroups] = useState<ConflictGroup[]>([]);
  const [next, setNext] = useState<string>();
  const [hidden, setHidden] = useState(0);
  const [enabled, setEnabled] = useState(true);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  useEffect(() => { if (!directory.loading) void load(); return () => request.current?.abort(); }, [directory.loading, directory.tenantId]);
  async function load(token?: string) {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setLoading(true); setProblem(undefined);
    try {
      const current = await readReplicationStatus(abort.signal);
      if (abort.signal.aborted) return;
      setStatus(current); setEnabled(current.enabled);
      if (current.enabled && directory.tenantId) {
        const page = await listConflicts(directory.tenantId, token, abort.signal);
        if (abort.signal.aborted) return;
        setGroups(token ? previous => [...previous, ...page.groups] : page.groups);
        setNext(page.nextPageToken); setHidden(page.hiddenGroups);
      } else { setGroups([]); setNext(undefined); }
    } catch (error) {
      if (abort.signal.aborted) return;
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    } finally { if (!abort.signal.aborted) setLoading(false); }
  }
  return <ConsoleLayout page="site-conflicts" directory={directory} context={[directory.tenantId, '站间冲突']}
    onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>站间冲突</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'}
      title={conflictMessage(problem) ?? controlMessage(problem)} />}
    {status && !status.enabled && <InlineStateBanner status="pending" title="本部署未启用站间复制，没有可裁定的冲突。" />}
    {status?.enabled && <div className="sy-surface">
      <Descriptions size="small" bordered column={{ xs: 1, md: 3 }} title="复制状态" extra={<Button onClick={() => void load()}>刷新</Button>}>
        <Descriptions.Item label="本站 / 对端">{status.siteId} / {status.peerSiteId}</Descriptions.Item>
        <Descriptions.Item label="对端连接">{status.protocolRefused ? <Tag color="red">协议版本不兼容</Tag>
          : status.connected ? <Tag color="green">已连接</Tag> : <Tag color="red">未连接</Tag>}</Descriptions.Item>
        <Descriptions.Item label="最近联系">{status.lastContactAt || '尚未联系'}</Descriptions.Item>
        <Descriptions.Item label="未决冲突">{status.openConflicts > 0 ? <Tag color="gold">{status.openConflicts} 个键</Tag> : '无'}</Descriptions.Item>
        <Descriptions.Item label="待复制">{status.queuedKeys} 个键</Descriptions.Item>
        <Descriptions.Item label="最近错误">{status.lastError || '无'}</Descriptions.Item>
      </Descriptions>
      <Table className="sy-table" size="small" style={{ marginTop: 12 }} rowKey="at" pagination={false} showHeader
        dataSource={status.events.map((event, index) => ({ ...event, at: `${event.at}-${index}`, time: event.at }))}
        locale={{ emptyText: '自本进程启动以来没有复制事件。' }}
        columns={[
          { title: '最近事件', dataIndex: 'time', width: 220 },
          { title: '类型', key: 'kind', width: 200, render: (_, event) => EVENT_LABEL[event.kind ?? ''] ?? event.kind },
          { title: '说明', dataIndex: 'detail' },
        ]} />
    </div>}
    {enabled && <div className="sy-surface" style={{ marginTop: 16 }}>
      {hidden > 0 && <InlineStateBanner status="pending" title={`另有 ${hidden} 个资源的冲突需要更高权限才能查看或裁定。`} />}
      <Table className="sy-table" size="small" rowKey="groupId" pagination={false} loading={loading || directory.loading}
        dataSource={groups} locale={{ emptyText: '当前租户没有未决的站间冲突。' }}
        columns={[
          { title: '资源', key: 'resource', render: (_, group) => group.kind === 'resource' ? group.resourceId : <Typography.Text type="secondary">独立键</Typography.Text> },
          { title: '冲突键数', dataIndex: 'keyCount', width: 100 },
          { title: '对端站点', dataIndex: 'remoteSiteId', width: 140 },
          { title: '检测时间', dataIndex: 'detectedAt', width: 220 },
          { title: '', key: 'action', width: 90, render: (_, group) => <Button type="link"
            href={`/site-conflicts/detail?${new URLSearchParams({ tenantId: directory.tenantId, groupId: group.groupId })}`}>裁定</Button> },
        ]} />
      {next && <Button style={{ marginTop: 8 }} onClick={() => void load(next)}>加载更多</Button>}
    </div>}
  </ConsoleLayout>;
}
