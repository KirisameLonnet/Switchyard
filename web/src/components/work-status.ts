import type { NodeInstallation, VerifiedWork } from '../api/control';
import type { RailLink, RailStation, SyStatus } from './clear-track';

export type InstallationRow = NodeInstallation & {
  status: SyStatus; label: string; nativeDigest?: string; nativeObservedAt?: string;
};
const reasons = {
  'nftables-attachment-changed': 'nftables 链挂接已变化',
  'nftables-owned-chain-changed': 'nftables 受管链已变化',
  'routed-dependency-held': '依赖保护 · 等待下游',
  'opnsense-owned-gateway-changed': 'OPNsense 受管 PF 规则已变化',
};
export function nodeStatus(node: NodeInstallation): { status: SyStatus; label: string } {
  if (node.conflictReason === 'routed-dependency-held') return { status: 'pending', label: reasons[node.conflictReason] };
  if (node.phase === 'conflicted') return { status: 'conflict', label: node.conflictReason ? reasons[node.conflictReason] : '原生配置冲突' };
  if (node.phase === 'confirmed') return { status: 'confirmed', label: '已确认' };
  if (node.phase === 'superseded') return { status: 'confirmed', label: '已确认后续版本' };
  if (node.phase === 'awaiting') return { status: 'pending', label: '待节点确认' };
  return { status: 'unknown', label: '状态未知' };
}
const severity: Partial<Record<SyStatus, number>> = { conflict: 0, unknown: 1, stale: 2, pending: 3, confirmed: 4 };

export function workPresentation(work: VerifiedWork, resourceId: string) {
  const configOnly = /^(object-library|egress-target)-[a-f0-9]{64}$/.test(resourceId) || !work.planHash;
  const binding = work.bindingInstallation, routed = work.installation;
  const desired = configOnly ? work.configurationRevision : binding?.desiredRevision ?? routed?.desiredRevision;
  let rows: InstallationRow[] = (routed?.nodes ?? []).map(node => ({ ...node, ...nodeStatus(node) }));
  if (binding?.nodeId && binding.namespaceId) {
    const status: SyStatus = binding.nativeHealth === 'conflicted' ? 'conflict' : binding.nativeHealth === 'unknown' || binding.phase === 'unknown' ? 'unknown' : binding.nativeHealth === 'stale' ? 'stale' : binding.phase === 'confirmed' ? 'confirmed' : 'pending';
    rows = [{ nodeId: binding.nodeId, namespaceId: binding.namespaceId, phase: binding.phase,
      confirmedRevision: binding.confirmedRevision, observedDigest: binding.observedDigest,
      nativeDigest: binding.nativeDigest, nativeObservedAt: binding.nativeObservedAt, status,
      label: status === 'conflict' ? '原生状态冲突' : status === 'stale' ? '观察已过期' : status === 'unknown' ? '状态未知' : status === 'confirmed' ? '已确认' : '待节点确认' }];
  }
  rows.sort((a, b) => (severity[a.status] ?? 1) - (severity[b.status] ?? 1));
  const ackCount = rows.filter(row => row.confirmedRevision && BigInt(row.confirmedRevision) >= BigInt(work.revision)).length;
  const confirmedRevisions = [...new Set(rows.map(row => row.confirmedRevision).filter((v): v is string => !!v))];
  const ackStatus: SyStatus = routed?.phase === 'unknown' ? 'unknown' : rows.length && ackCount === rows.length ? 'confirmed' : rows.some(row => row.phase === 'unknown') || !rows.length ? 'unknown' : 'pending';
  const observationStatus: SyStatus = binding ? ({ fresh: 'matched', stale: 'stale', conflicted: 'conflict', unknown: 'unknown', unobserved: 'unknown' } as const)[binding.nativeHealth] : rows.some(row => row.status === 'conflict') ? 'conflict' : 'unknown';
  const status: SyStatus = configOnly ? 'config_only' : routed?.phase === 'unknown' ? 'unknown' : rows[0]?.status ?? 'unknown';
  const label = configOnly ? '仅保存配置 · 不安装' : status === 'conflict' ? '原生配置冲突' : status === 'stale' ? '观察已过期' : status === 'unknown' ? '状态未知' : ackCount && ackCount < rows.length ? `${ackCount}/${rows.length} 个节点已确认` : status === 'confirmed' ? '已确认' : '待节点确认';
  const ahead = desired && BigInt(desired) > BigInt(work.revision);
  const stations: RailStation[] = [
    { key: 'committed', status: configOnly ? 'config_only' : 'confirmed', rev: work.revision },
    { key: 'target', status: desired ? configOnly ? 'config_only' : 'confirmed' : 'unknown', rev: desired },
    { key: 'acked', status: ackStatus, rev: confirmedRevisions.length === 1 ? confirmedRevisions[0] : undefined, caption: rows.length ? `${ackCount}/${rows.length} 个节点确认本次或后续版本` : undefined },
    { key: 'observed', status: observationStatus, caption: binding?.nativeObservedAt ? new Date(binding.nativeObservedAt).toLocaleString('zh-CN', { hour12: false }) : undefined },
  ];
  const links: RailLink[] = [
    { kind: ahead ? 'offset' : 'continuous', note: ahead ? `目标已推进 +${BigInt(desired!) - BigInt(work.revision)}` : undefined },
    { kind: ackStatus === 'confirmed' ? 'continuous' : 'broken', tone: ackStatus === 'confirmed' ? 'ok' : 'unknown' },
    { kind: observationStatus === 'matched' ? 'continuous' : 'broken', tone: observationStatus === 'stale' ? 'stale' : observationStatus === 'conflict' ? 'conflict' : 'unknown' },
  ];
  return { configOnly, rows, status, label, stations, links };
}
