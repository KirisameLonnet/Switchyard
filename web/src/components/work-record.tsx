import { SyDiagnosticReveal, SyPulse, syMotionTable } from './motion-primitives';
import { Button, Collapse, Descriptions, Table, Typography } from 'antd';
import { InfoCircleOutlined } from '@ant-design/icons';
import type { ConsoleResource } from '../api/console-directory';
import type { InstallationStage, VerifiedWork } from '../api/control';
import { nodeLabel } from '../api/resource-label';
import { HashChip, InlineStateBanner, StatusBadge, VersionTruthRail } from './clear-track';
import { workPresentation, type InstallationRow } from './work-status';
const stageLabel: Record<InstallationStage['stage'], string> = {
  'prepare-egress': '准备出口', 'prepare-return': '准备回程', 'protect-ingress': '保护入口', 'activate-ingress': '启用入口',
};
const stageOrder: Record<InstallationStage['stage'], number> = {
  'prepare-egress': 0, 'prepare-return': 1, 'protect-ingress': 2, 'activate-ingress': 3,
};
const stageStatus = {
  waiting: { status: 'pending', label: '待执行' },
  running: { status: 'in_progress', label: '正在执行' },
  unknown: { status: 'unknown', label: '执行结果待核对' },
  confirmed: { status: 'confirmed', label: '已确认' },
  failed: { status: 'partial_failed', label: '执行失败' },
} as const;

function stageTime(stage: InstallationStage): number {
  const time = Date.parse(stage.observedAt ?? stage.failure?.at ?? '');
  return Number.isFinite(time) ? time : Infinity;
}

export function workNodeStatusURL(nodeId: string, tenantId?: string) {
  const query = new URLSearchParams({ ...(tenantId ? { tenantId } : {}), nodeId });
  return '/nodes?' + query;
}

export function workPolicyRepublishURL(resourceId: string, resources: ConsoleResource[], tenantId?: string) {
  if (!resourceId) return undefined;
  const target = resources.find(resource => resource.resourceId === resourceId);
  if (target && target.kind !== 'policy') return undefined;
  if (!target && /^(role-binding|object-library|egress-target|device-deployment)-/.test(resourceId)) return undefined;
  const query = new URLSearchParams({ ...(tenantId ? { tenantId } : {}), resourceId });
  return '/policies?' + query;
}

export function shouldShowWorkNamespaceColumn(rows: { namespaceId?: string }[]): boolean {
  const namespaces = new Set(rows.map(row => row.namespaceId?.trim()).filter((value): value is string => !!value));
  if (namespaces.size > 1) return true;
  for (const namespace of namespaces) {
    if (namespace !== 'root') return true;
  }
  return false;
}

function Diagnostic({ row, work, nodeURL, policyURL }: { row: InstallationRow; work: VerifiedWork; nodeURL: string; policyURL?: string }) {
  const commands = row.conflictReason?.startsWith('nftables-') ? 'nft -j list ruleset\nip -j -4 rule show\nip -j -6 rule show' : row.conflictReason === 'opnsense-owned-gateway-changed' ? "pfctl -a '*' -sr\npfctl -s Tables" : undefined;
  return <div className="sy-native-detail">
    {row.status === 'partial_failed' && row.failure ? <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>原因：{row.failure.summary.split(' info=', 1)[0]} 建议：前往 <a href={nodeURL}>节点与接口</a> 确认该节点在线且配置一致{policyURL ? <>，再 <a href={policyURL}>前往策略包重新发布</a>。</> : '，再返回策略包重新发布。'}</span></div> : row.status === 'conflict' ? <><div className="sy-conflict-compare"><section><span>平台预期</span><strong>版本 {work.revision}</strong></section><section><span>节点当前</span><strong>{row.label}</strong><p>{row.confirmedRevision ? `已生效版本：${row.confirmedRevision}` : '尚未同步'}</p></section></div><div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>核实节点端外部改动后，通过新的策略提交恢复一致。{policyURL && <> <a href={policyURL}>前往策略包重新发布</a></>}{' '}<a href={nodeURL}>查看节点状态</a></span></div></> : <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>{row.label}。可先 <a href={nodeURL}>查看节点状态</a>{policyURL && <>，必要时 <a href={policyURL}>前往策略包重新发布</a></>}。</span></div>}
    {commands && <Collapse className="sy-binding-details" size="small" items={[{ key: 'commands', label: '排查命令', children: <div className="sy-cmd-inline"><div className="sy-cmd-inline__head"><span>仅查看节点当前规则，不会修改配置</span><Typography.Paragraph className="sy-cmd-inline__copy" copyable={{ text: commands }}>复制</Typography.Paragraph></div><pre>{commands}</pre></div> }]} />}
  </div>;
}
export function WorkRecord({ work, verified, stale, tenantId, resourceId = '', configurationOnly, resources, onInspectTraffic, compact = false }: {
  work: VerifiedWork; verified: boolean; stale?: boolean; tenantId?: string; resourceId?: string; configurationOnly?: boolean; resources: ConsoleResource[];
  onInspectTraffic?: (nodeId: string, namespaceId: string, nodeName: string) => void;
  compact?: boolean;
}) {
  const view = workPresentation(work, resourceId, stale);
  const resolvedTenantId = tenantId || resources.find(resource => resource.roleSubject?.tenantId)?.roleSubject?.tenantId ||
    (typeof location !== 'undefined' ? new URLSearchParams(location.search).get('tenantId') || undefined : undefined);
  const policyURL = workPolicyRepublishURL(resourceId, resources, resolvedTenantId);
  const nodeName = (id: string) => nodeLabel(resources, id);
  const showNamespaceColumn = shouldShowWorkNamespaceColumn(view.rows);
  const rowNamespaces = [...new Set(view.rows.map(row => row.namespaceId?.trim()).filter((value): value is string => !!value))];
  const stages = [...(work.installation?.stages ?? [])].sort((a, b) => {
    const aTime = stageTime(a);
    const bTime = stageTime(b);
    if (aTime !== bTime) return aTime - bTime;
    return stageOrder[a.stage] - stageOrder[b.stage] || nodeName(a.nodeId).localeCompare(nodeName(b.nodeId), 'zh-CN') ||
      a.namespaceId.localeCompare(b.namespaceId);
  });
  return <section aria-label="提交记录" className="sy-work-record" data-compact={compact || undefined}>
    {stale && <InlineStateBanner status="stale" title="刷新失败，显示上次查询结果" />}
    <div className="sy-work-heading"><StatusBadge status={view.status} label={`${view.label}${stale ? '（上次查询）' : ''}`}
      count={view.failureCount ? { failed: view.failureCount, total: view.rows.length } : undefined} />{!verified && <StatusBadge status="unknown" label="记录待核对" />}</div>
    <div className="sy-truth-container"><VersionTruthRail stations={view.stations} links={view.links} mode={configurationOnly || view.configOnly ? 'config_only' : 'network'} /></div>
    {view.rows.length > 0 && <Table<InstallationRow> className="sy-table" aria-label="逐节点生效状态" rowKey={row => JSON.stringify([row.nodeId, row.namespaceId])} dataSource={view.rows} size="small" pagination={false}
      scroll={{ x: compact ? 552 : 760 }} tableLayout={compact ? 'fixed' : undefined}
      expandable={{ expandedRowRender: (row, _, __, expanded) => <SyDiagnosticReveal expanded={expanded}><Diagnostic row={row} work={work} nodeURL={workNodeStatusURL(row.nodeId, resolvedTenantId)} policyURL={policyURL} /></SyDiagnosticReveal>, rowExpandable: row => row.status === 'conflict' || row.status === 'partial_failed' || !!row.conflictReason }}
      columns={[
        { title: '节点', key: 'node', width: compact ? undefined : 140, render: (_, row) => <a href={workNodeStatusURL(row.nodeId, resolvedTenantId)}>{nodeName(row.nodeId)}</a> },
        ...(showNamespaceColumn ? [{ title: '命名空间', dataIndex: 'namespaceId', width: compact ? undefined : 150 }] : []),
        { title: '生效状态', key: 'state', width: compact ? undefined : 200, render: (_, row) => <StatusBadge status={row.status} label={`${row.label}${stale ? '（上次查询）' : ''}`} /> },
        { title: '已生效版本', key: 'revision', width: compact ? undefined : 150, render: (_, row) => row.confirmedRevision ? <span aria-label={`历史确认版本：${row.confirmedRevision}`}>版本 {row.confirmedRevision}{row.confirmedRevision !== work.revision ? ' · 历史确认' : ''}</span> : '尚未确认' },
        ...(view.rows.some(row => row.nativeHealth) ? [{
          title: '设备核对', key: 'nativeHealth', width: compact ? undefined : 130, render: (_: unknown, row: InstallationRow) =>
            row.nativeHealth === 'fresh' ? (stale ? '上次核对一致' : '规则一致') : row.nativeHealth === 'stale' ? '核对已过期' :
              row.nativeHealth === 'unknown' ? '暂无法核对' : '暂未核对',
        }] : []),
        ...(onInspectTraffic ? [{ key: 'traffic', width: 132, render: (_: unknown, row: InstallationRow) =>
          <Button type="link" onClick={() => onInspectTraffic(row.nodeId, row.namespaceId, nodeName(row.nodeId))}>排查此版本去向</Button>,
        }] : []),
      ]} />}
    <Collapse className="sy-binding-details" size="small" items={[
      ...(stages.length > 0 ? [{ key: 'stages', label: '阶段明细', children: <Table<InstallationStage> components={syMotionTable} className="sy-table" size="small" pagination={false} scroll={{ x: compact ? 480 : 600 }} tableLayout={compact ? 'fixed' : undefined}
        rowKey={row => JSON.stringify([row.nodeId, row.namespaceId, row.stage])} dataSource={stages}
        columns={[
          { title: '步骤', render: (_, row) => stageLabel[row.stage] },
          { title: '节点', render: (_, row) => <a href={workNodeStatusURL(row.nodeId, resolvedTenantId)}>{nodeName(row.nodeId)}</a> },
          { title: '进度', render: (_, row) => <div>
            <SyPulse className="sy-stage-status" kind="confirmation" signal={row.state} active={row.state === 'confirmed'}><StatusBadge {...stageStatus[row.state]} /></SyPulse>
            {row.failure && <div>{row.state !== 'failed' && '上次失败：'}{row.failure.summary.split(' info=', 1)[0]}</div>}
            {row.waiting && <div>{row.waiting}</div>}
          </div> },
          { title: '时间', render: (_, row) => {
            const time = stageTime(row);
            return <span className="sy-work-stage-time">{Number.isFinite(time) ? new Date(time).toLocaleTimeString('zh-CN') : '—'}</span>;
          } },
        ]} /> }] : []),
      { key: 'technical', label: '技术详情', children: <>
        <Descriptions size="small" column={1} items={[
          { key: 'id', label: '提交编号', children: <HashChip value={work.workId} label="提交编号" /> },
          { key: 'revision', label: '提交版本', children: work.revision },
          ...(!showNamespaceColumn && rowNamespaces.length > 0 ? [{ key: 'namespace', label: '命名空间', children: rowNamespaces.join('、') }] : []),
          ...(resourceId ? [{ key: 'resource', label: '资源 ID', children: <HashChip value={resourceId} label="资源 ID" /> }] : []),
          ...(work.planHash ? [{ key: 'plan', label: 'PlanHash', children: <HashChip value={work.planHash} label="PlanHash" /> }] : []),
          ...(work.artifactDigest ? [{ key: 'artifact', label: '制品摘要', children: <HashChip value={work.artifactDigest} label="制品摘要" /> }] : []),
        ]} />
        <Typography.Paragraph copyable={{ text: JSON.stringify(work, null, 2) }}><pre className="sy-request-json">{JSON.stringify(work, null, 2)}</pre></Typography.Paragraph>
      </> },
    ]} />
  </section>;
}
