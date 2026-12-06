import type { InstallationStage, NodeInstallation, VerifiedWork } from '../api/control';
import type { RailLink, RailStation, SyStatus } from './clear-track';

export type InstallationRow = NodeInstallation & {
  status: SyStatus; label: string; nativeDigest?: string; nativeObservedAt?: string;
  failure?: InstallationStage['failure'];
};
const reasons = {
  'nftables-attachment-changed': '防火墙挂载位置被外部改动',
  'nftables-owned-chain-changed': '防火墙规则被外部改动',
  'routed-dependency-held': '等待下游恢复',
  'opnsense-owned-gateway-changed': 'OPNsense 防火墙规则被外部改动',
};
export function nodeStatus(node: NodeInstallation): { status: SyStatus; label: string } {
  if (node.conflictReason === 'routed-dependency-held') return { status: 'pending', label: reasons[node.conflictReason] };
  if (node.phase === 'conflicted') return { status: 'conflict', label: node.conflictReason ? reasons[node.conflictReason] : '设备规则被外部改动' };
  if (node.phase === 'confirmed') return { status: 'confirmed', label: '已确认' };
  if (node.phase === 'superseded') return { status: 'confirmed', label: '已确认后续版本' };
  if (node.phase === 'awaiting') return { status: 'pending', label: '等待节点生效' };
  return { status: 'unknown', label: '状态未知' };
}
const severity: Partial<Record<SyStatus, number>> = { partial_failed: 0, conflict: 1, unknown: 2, stale: 3, pending: 4, confirmed: 5 };

export function workPresentation(work: VerifiedWork, resourceId: string, stale = false) {
  const configOnly = /^(object-library|egress-target)-[a-f0-9]{64}$/.test(resourceId) || !work.planHash;
  const binding = work.bindingInstallation, routed = work.installation;
  const desired = configOnly ? work.configurationRevision : binding?.desiredRevision ?? routed?.desiredRevision;
  const failedStages = new Map<string, InstallationStage['failure']>();
  for (const stage of routed?.phase === 'superseded' ? [] : routed?.stages ?? [])
    if (stage.state === 'failed' && stage.failure) failedStages.set(JSON.stringify([stage.nodeId, stage.namespaceId]), stage.failure);
  let rows: InstallationRow[] = (routed?.nodes ?? []).map(node => {
    const failure = failedStages.get(JSON.stringify([node.nodeId, node.namespaceId]));
    return failure ? { ...node, status: 'partial_failed' as SyStatus, label: '下发失败', failure } : { ...node, ...nodeStatus(node) };
  });
  const failureCount = rows.filter(row => row.status === 'partial_failed').length;
  if (binding?.nodeId && binding.namespaceId) {
    const status: SyStatus = binding.nativeHealth === 'conflicted' ? 'conflict' : binding.nativeHealth === 'unknown' || binding.phase === 'unknown' ? 'unknown' : binding.nativeHealth === 'stale' ? 'stale' : binding.phase === 'confirmed' ? 'confirmed' : 'pending';
    rows = [{ nodeId: binding.nodeId, namespaceId: binding.namespaceId, phase: binding.phase,
      confirmedRevision: binding.confirmedRevision, observedDigest: binding.observedDigest,
      nativeDigest: binding.nativeDigest, nativeObservedAt: binding.nativeObservedAt, status,
      label: status === 'conflict' ? '设备规则被外部改动' : status === 'stale' ? '核对信息已过期' : status === 'unknown' ? '状态未知' : status === 'confirmed' ? '已确认' : '等待节点生效' }];
  }
  rows.sort((a, b) => (severity[a.status] ?? 1) - (severity[b.status] ?? 1));
  const ackCount = rows.filter(row => row.confirmedRevision && BigInt(row.confirmedRevision) >= BigInt(work.revision)).length;
  const confirmedRevisions = [...new Set(rows.map(row => row.confirmedRevision).filter((v): v is string => !!v))];
  const ackStatus: SyStatus = failureCount ? 'partial_failed' : routed?.phase === 'unknown' ? 'unknown' : rows.length && ackCount === rows.length ? 'confirmed' : rows.some(row => row.phase === 'unknown') || !rows.length ? 'unknown' : 'pending';
  const lastObservationStatus: SyStatus = binding
    ? ({ fresh: 'matched', stale: 'stale', conflicted: 'conflict', unknown: 'unknown', unobserved: 'unknown' } as const)[binding.nativeHealth]
    : routed?.phase === 'unknown' ? 'unknown'
    : rows.some(row => row.status === 'conflict') ? 'conflict'
    : rows.some(row => !row.nativeHealth || row.nativeHealth === 'unobserved' || row.nativeHealth === 'unknown') ? 'unknown'
    : rows.some(row => row.nativeHealth === 'stale') ? 'stale'
    : rows.length ? 'matched' : 'unknown';
  const observationStatus = stale && lastObservationStatus === 'matched' ? 'stale' : lastObservationStatus;
  const observedAt = binding?.nativeObservedAt ?? (rows.length === 1 ? rows[0].nativeObservedAt : undefined);
  const status: SyStatus = configOnly ? 'config_only' : failureCount ? 'partial_failed' : routed?.phase === 'unknown' ? 'unknown' : rows[0]?.status ?? 'unknown';
  const label = configOnly ? '仅保存配置' : failureCount ? '下发失败' : status === 'conflict' ? '设备规则被外部改动' : status === 'stale' ? '核对信息已过期' : status === 'unknown' ? '状态未知' : ackCount && ackCount < rows.length ? `${ackCount}/${rows.length} 个节点已生效` : status === 'confirmed' ? '已确认' : '等待节点生效';
  const ahead = desired && BigInt(desired) > BigInt(work.revision);
  const ackLabel = ackStatus === 'confirmed' ? '已同步' : ackStatus === 'pending' ? '等待同步' : ackStatus === 'partial_failed' ? '下发失败' : '状态未知';
  const observedLabel = observationStatus === 'matched' ? '规则一致' : observationStatus === 'conflict' ? '外部已改动' : observationStatus === 'stale' ? '核对已过期' : '暂未核对';
  const stations: RailStation[] = [
    { key: 'committed', status: configOnly ? 'config_only' : 'confirmed', rev: work.revision },
    { key: 'target', status: desired ? configOnly ? 'config_only' : 'confirmed' : 'unknown', rev: desired, stateLabel: desired ? undefined : '状态未知' },
    { key: 'acked', status: ackStatus, rev: confirmedRevisions.length === 1 ? confirmedRevisions[0] : undefined, stateLabel: ackLabel, caption: rows.length ? `${ackCount}/${rows.length} 个节点已同步` : undefined },
    { key: 'observed', status: observationStatus, stateLabel: observedLabel, caption: observedAt ? new Date(observedAt).toLocaleString('zh-CN', { hour12: false }) : undefined },
  ];
  const links: RailLink[] = [
    { kind: ahead ? 'offset' : 'continuous', note: ahead ? `目标已推进 +${BigInt(desired!) - BigInt(work.revision)}` : undefined },
    { kind: ackStatus === 'confirmed' ? 'continuous' : 'broken', tone: ackStatus === 'confirmed' ? 'ok' : 'unknown' },
    { kind: observationStatus === 'matched' ? 'continuous' : 'broken', tone: observationStatus === 'stale' ? 'stale' : observationStatus === 'conflict' ? 'conflict' : 'unknown' },
  ];
  return { configOnly, rows, status, label, stations, links, failureCount };
}
