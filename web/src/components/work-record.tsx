import { Collapse, Descriptions, Table, Typography } from 'antd';
import { InfoCircleOutlined } from '@ant-design/icons';
import type { VerifiedWork } from '../api/control';
import { HashChip, InlineStateBanner, StatusBadge, VersionTruthRail } from './clear-track';
import { workPresentation, type InstallationRow } from './work-status';
function Diagnostic({ row, work }: { row: InstallationRow; work: VerifiedWork }) {
  const commands = row.conflictReason?.startsWith('nftables-') ? 'nft -j list ruleset\nip -j -4 rule show\nip -j -6 rule show' : row.conflictReason === 'opnsense-owned-gateway-changed' ? "pfctl -a '*' -sr\npfctl -s Tables" : undefined;
  return <div className="sy-native-detail">
    {row.status === 'conflict' ? <><div className="sy-conflict-compare"><section><span>平台预期</span><strong>版本 {work.revision}</strong></section><section><span>设备当前</span><strong>{row.label}</strong><p>{row.confirmedRevision ? `已生效版本：${row.confirmedRevision}` : '尚未同步'}</p></section></div><div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>核实设备端外部改动后，通过新的策略提交恢复一致。</span></div></> : <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>{row.label}</span></div>}
    {commands && <Collapse className="sy-binding-details" size="small" items={[{ key: 'commands', label: '排查命令', children: <div className="sy-cmd-inline"><div className="sy-cmd-inline__head"><span>仅查看设备当前规则，不会修改配置</span><Typography.Paragraph className="sy-cmd-inline__copy" copyable={{ text: commands }}>复制</Typography.Paragraph></div><pre>{commands}</pre></div> }]} />}
  </div>;
}
export function WorkRecord({ work, verified, stale, resourceId = '', configurationOnly }: { work: VerifiedWork; verified: boolean; stale?: boolean; resourceId?: string; configurationOnly?: boolean }) {
  const view = workPresentation(work, resourceId);
  return <section aria-label="提交记录">
    {stale && <InlineStateBanner status="stale" title="刷新失败，显示上次查询结果" />}
    <div className="sy-work-heading"><StatusBadge status={view.status} label={`${view.label}${stale ? '（上次查询）' : ''}`} />{!verified && <StatusBadge status="unknown" label="记录待核对" />}</div>
    <div className="sy-truth-container"><VersionTruthRail stations={view.stations} links={view.links} mode={configurationOnly || view.configOnly ? 'config_only' : 'network'} /></div>
    {view.rows.length > 0 && <Table<InstallationRow> className="sy-table" aria-label="逐节点生效状态" rowKey={row => JSON.stringify([row.nodeId, row.namespaceId])} dataSource={view.rows} size="small" pagination={false} scroll={{ x: 760 }}
      expandable={{ expandedRowRender: row => <Diagnostic row={row} work={work} />, rowExpandable: row => row.status === 'conflict' || !!row.conflictReason }}
      columns={[
        { title: '节点', dataIndex: 'nodeId', width: 140 }, { title: '命名空间', dataIndex: 'namespaceId', width: 150 },
        { title: '生效状态', key: 'state', width: 200, render: (_, row) => <StatusBadge status={row.status} label={`${row.label}${stale ? '（上次查询）' : ''}`} /> },
        { title: '已生效版本', key: 'revision', width: 150, render: (_, row) => row.confirmedRevision ? <span aria-label={`历史确认版本：${row.confirmedRevision}`}>版本 {row.confirmedRevision}{row.confirmedRevision !== work.revision ? ' · 历史确认' : ''}</span> : '尚未确认' },
      ]} />}
    <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <>
      <Descriptions size="small" column={1} items={[
        { key: 'id', label: '提交编号', children: <HashChip value={work.workId} label="提交编号" /> },
        { key: 'revision', label: '提交版本', children: work.revision },
        ...(resourceId ? [{ key: 'resource', label: '资源 ID', children: <HashChip value={resourceId} label="资源 ID" /> }] : []),
        ...(work.planHash ? [{ key: 'plan', label: 'PlanHash', children: <HashChip value={work.planHash} label="PlanHash" /> }] : []),
        ...(work.artifactDigest ? [{ key: 'artifact', label: '制品摘要', children: <HashChip value={work.artifactDigest} label="制品摘要" /> }] : []),
      ]} />
      <Typography.Paragraph copyable={{ text: JSON.stringify(work, null, 2) }}><pre className="sy-request-json">{JSON.stringify(work, null, 2)}</pre></Typography.Paragraph>
    </> }]} />
  </section>;
}
