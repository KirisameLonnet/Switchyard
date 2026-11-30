import { Alert, Descriptions, Space, Table, Tag, Typography } from 'antd';
import type { Installation, NodeConflictReason, NodeInstallation, VerifiedWork } from '../api/control';
import type { BindingNativeHealth } from '../api/binding-installation';

const phases: Record<Installation['phase'], { text: string; color?: string }> = {
  awaiting: { text: '待节点确认', color: 'blue' },
  partial: { text: '部分节点已确认', color: 'gold' },
  confirmed: { text: '已确认', color: 'green' },
  superseded: { text: '已被更新版本替换' },
  unknown: { text: '状态未知', color: 'orange' },
  conflicted: { text: '受管资源冲突', color: 'red' },
};

const conflictReasons: Record<NodeConflictReason, string> = {
  'nftables-attachment-changed': 'nftables 链挂接已变化',
  'nftables-owned-chain-changed': 'nftables 受管链已变化',
  'routed-dependency-held': '下游冲突，入口已暂停',
  'opnsense-owned-gateway-changed': 'OPNsense 受管 PF 规则已变化',
};

const bindingHealth: Record<BindingNativeHealth, { text: string; color?: string }> = {
  unobserved: { text: '尚无原生观察' }, fresh: { text: '观察新鲜且匹配', color: 'green' },
  stale: { text: '观察已过期', color: 'orange' }, conflicted: { text: '原生状态冲突', color: 'red' }, unknown: { text: '原生状态未知', color: 'orange' },
};

function Phase({ phase, stale }: { phase: Installation['phase']; stale?: boolean }) {
  const { text, color } = phases[phase];
  return <Tag color={stale ? undefined : color}>{stale ? `${text}（上次查询）` : text}</Tag>;
}

export function WorkRecord({ work, verified, stale }: { work: VerifiedWork; verified: boolean; stale?: boolean }) {
  const installation = work.installation;
  const binding = work.bindingInstallation;
  return (
    <>
      {stale && <Alert className="policy-alert" type="warning" showIcon message="安装数据已过期，以下为上次查询结果。" />}
      <Descriptions column={1} size="small" items={[
        { key: 'id', label: '工作 ID', children: <Typography.Text copyable>{work.workId}</Typography.Text> },
        { key: 'revision', label: '提交版本', children: work.revision },
        { key: 'result', label: '工作状态', children: verified ? '意图提交已核对' : '工作记录待核对' },
        ...(work.planHash ? [{ key: 'plan', label: '计划摘要', children: <Typography.Text code copyable>{work.planHash}</Typography.Text> }] : []),
        { key: 'desired', label: '查询时目标版本', children: binding?.desiredRevision ?? installation?.desiredRevision ?? '未知' },
        { key: 'install', label: '节点安装状态', children: binding ? <Phase phase={binding.phase} stale={stale} /> : installation ? <Phase phase={installation.phase} stale={stale} /> : '安装未确认' },
      ]} />
      {binding && <Descriptions column={1} size="small" items={[
        { key: 'node', label: '节点 / 命名空间', children: binding.nodeId ? `${binding.nodeId} / ${binding.namespaceId}` : '未知' },
        { key: 'assigned', label: '分配版本', children: binding.assignedRevision ?? (binding.phase === 'unknown' ? '未知' : '尚未分配') },
        { key: 'confirmed', label: '最近确认版本', children: binding.confirmedRevision ?? (binding.phase === 'unknown' ? '未知' : '尚未确认') },
        { key: 'health', label: '查询时原生状态', children: <Tag color={stale ? undefined : bindingHealth[binding.nativeHealth].color}>{bindingHealth[binding.nativeHealth].text}{stale ? '（上次查询）' : ''}</Tag> },
        { key: 'time', label: '最近原生观察', children: binding.nativeObservedAt ? new Date(binding.nativeObservedAt).toLocaleString('zh-CN', { hour12: false }) : '—' },
        ...(binding.receiptDigest ? [{ key: 'receipt', label: '签名回执摘要', children: <Typography.Text code copyable>{binding.receiptDigest}</Typography.Text> }] : []),
        ...(binding.nativeDigest ? [{ key: 'native', label: '原生观察摘要', children: <Typography.Text code copyable>{binding.nativeDigest}</Typography.Text> }] : []),
      ]} />}
      {installation && installation.nodes.length > 0 && (
        <Table<NodeInstallation>
          aria-label="逐节点安装观察"
          rowKey={node => JSON.stringify([node.nodeId, node.namespaceId])}
          dataSource={installation.nodes} pagination={false} size="small" scroll={{ x: 820 }}
          columns={[
            { title: '节点', dataIndex: 'nodeId', width: 145 },
            { title: '命名空间', dataIndex: 'namespaceId', width: 160 },
            { title: '安装状态', key: 'phase', width: 155, render: (_, node) => (
              <Space direction="vertical" size={2}>
                <Phase phase={node.phase} stale={stale} />
                {node.conflictReason && <Typography.Text type="secondary">{conflictReasons[node.conflictReason]}</Typography.Text>}
              </Space>
            ) },
            { title: '最近确认版本', key: 'revision', width: 104, render: (_, node) => node.confirmedRevision ?? '—' },
            { title: '签名观察摘要', key: 'digest', render: (_, node) => node.observedDigest
              ? <Typography.Text code copyable>{node.observedDigest}</Typography.Text> : '—' },
          ]}
        />
      )}
    </>
  );
}
