import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { ControlError, requireSuccess } from './control';

type S = components['schemas'];
export type ConflictChoice = 'keep-local' | 'adopt-remote' | 'rewrite';
export type ReplicationStatus = {
  enabled: boolean; siteId?: string; peerSiteId?: string; connected: boolean; lastContactAt?: string;
  lastError?: string; protocolRefused: boolean; openConflicts: number; queuedKeys: number;
  events: { at?: string; kind?: string; detail?: string }[];
};
export type ConflictGroup = S['switchyard.v1.SiteConflictGroup'] & { groupId: string; version: string };
export type ConflictSide = S['switchyard.v1.SiteConflictSide'];
export type ConflictKey = S['switchyard.v1.SiteConflictKey'] & { key: string };
export type ConflictList = { enabled: boolean; groups: ConflictGroup[]; nextPageToken?: string; hiddenGroups: number };

const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });

const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) ? value : 0;

export const EVENT_LABEL: Record<string, string> = {
  peer_connected: '对端已连接', peer_unreachable: '对端不可达', replication_interrupted: '复制中断',
  protocol_incompatible: '协议版本不兼容', conflict_detected: '发现冲突', conflict_resolved: '冲突已裁定',
  unclassified_key: '发现未分类键', undecided_key: '发现未决定归类的键', reconciled: '全量对账完成',
};
export const ROLE_LABEL: Record<string, string> = {
  current: '当前版本指针', version: '版本内容', identity: '资源标识', 'work-index': '工作索引', other: '其他',
};
export const CHOICE_LABEL: Record<ConflictChoice, string> = {
  'keep-local': '保留本站版本', 'adopt-remote': '采用对端版本', rewrite: '改写为新内容',
};

export async function readReplicationStatus(signal: AbortSignal): Promise<ReplicationStatus> {
  const { data, response, error } = await client.GET('/v1/site-replication/status', { signal });
  requireSuccess(response, error);
  if (!data || typeof data.enabled !== 'boolean' && data.enabled !== undefined) throw new Error('Invalid replication status');
  return {
    enabled: data.enabled === true, siteId: data.siteId, peerSiteId: data.peerSiteId, connected: data.connected === true,
    lastContactAt: data.lastContactAt, lastError: data.lastError, protocolRefused: data.protocolRefused === true,
    openConflicts: number(data.openConflicts), queuedKeys: number(data.queuedKeys), events: data.recentEvents ?? [],
  };
}

export async function listConflicts(tenantId: string, pageToken: string | undefined, signal: AbortSignal): Promise<ConflictList> {
  const { data, response, error } = await client.GET('/v1/site-replication/conflicts', { signal,
    params: { query: { tenantId, pageSize: 50, pageToken } } });
  requireSuccess(response, error);
  if (!data || !Array.isArray(data.groups)) throw new Error('Invalid conflict list');
  return {
    enabled: data.enabled === true, nextPageToken: data.nextPageToken || undefined, hiddenGroups: number(data.hiddenGroups),
    groups: data.groups.filter((group): group is ConflictGroup => !!group.groupId && /^[a-f0-9]{64}$/.test(group.version ?? '')),
  };
}

export async function readConflict(tenantId: string, groupId: string, signal: AbortSignal) {
  const { data, response, error } = await client.GET('/v1/site-replication/conflict', { signal, params: { query: { tenantId, groupId } } });
  requireSuccess(response, error);
  if (!data || data.groupId !== groupId || !/^[a-f0-9]{64}$/.test(data.version ?? '')) throw new Error('Invalid conflict');
  return { group: data as ConflictGroup, keys: (data.keys ?? []).filter((key): key is ConflictKey => !!key.key) };
}

const CHOICE_ENUM = {
  'keep-local': 'SITE_CONFLICT_CHOICE_KEEP_LOCAL', 'adopt-remote': 'SITE_CONFLICT_CHOICE_ADOPT_REMOTE', rewrite: 'SITE_CONFLICT_CHOICE_REWRITE',
} as const;

export async function resolveConflict(input: {
  tenantId: string; groupId: string; choice: ConflictChoice; expectedVersion: string; rewriteKey?: string; rewriteContent?: string; requestId: string;
}, signal: AbortSignal) {
  const { data, response, error } = await client.POST('/v1/site-replication/conflict:resolve', { signal, body: {
    tenantId: input.tenantId, groupId: input.groupId, choice: CHOICE_ENUM[input.choice], expectedVersion: input.expectedVersion,
    rewriteKey: input.choice === 'rewrite' ? input.rewriteKey : undefined,
    rewriteContent: input.choice === 'rewrite' ? input.rewriteContent : undefined, requestId: input.requestId,
  } });
  requireSuccess(response, error);
  if (!data || data.groupId !== input.groupId) throw new Error('Invalid resolution');
  return { resolvedKeys: number(data.resolvedKeys), remainingKeys: number(data.remainingKeys), auditEventId: data.auditEventId };
}

// 冲突页自己的错误文案：通用文案对 409/412 说的是策略与编译，这里不适用。
export function conflictMessage(error: unknown): string | undefined {
  if (!(error instanceof ControlError)) return undefined;
  switch (error.status) {
    case 409: return '冲突已变化：对端或本站又有新写入。请重新读取后再裁定。';
    case 412: return '本部署未启用站间复制。';
    case 404: return '该冲突已不存在，可能已被裁定。';
    case 400: return '请求被拒绝：改写内容不符合规则，或包含凭据字段。';
    case 503: return '服务暂不可用，裁定结果未知，请刷新后确认。';
    default: return undefined;
  }
}

export type DiffRow = { kind: 'same' | 'changed' | 'local-only' | 'remote-only'; local?: string; remote?: string };

// 逐行对比两侧内容，按行对齐：相同行并排，只在一侧存在的行标出。
// 最长公共子序列保证行序不变；内容已是排序后的 JSON，同一字段落在同一行。
export function diffLines(local: string, remote: string): DiffRow[] {
  const a = local === '' ? [] : local.split('\n');
  const b = remote === '' ? [] : remote.split('\n');
  const table: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--)
    table[i][j] = a[i] === b[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
  const rows: DiffRow[] = [];
  let i = 0, j = 0;
  const pendingLocal: string[] = [], pendingRemote: string[] = [];
  const flush = () => {
    const paired = Math.min(pendingLocal.length, pendingRemote.length);
    for (let k = 0; k < paired; k++) rows.push({ kind: 'changed', local: pendingLocal[k], remote: pendingRemote[k] });
    for (const line of pendingLocal.slice(paired)) rows.push({ kind: 'local-only', local: line });
    for (const line of pendingRemote.slice(paired)) rows.push({ kind: 'remote-only', remote: line });
    pendingLocal.length = 0; pendingRemote.length = 0;
  };
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) { flush(); rows.push({ kind: 'same', local: a[i], remote: b[j] }); i++; j++; }
    else if (j >= b.length || (i < a.length && table[i + 1][j] >= table[i][j + 1])) pendingLocal.push(a[i++]);
    else pendingRemote.push(b[j++]);
  }
  flush();
  return rows;
}

export function sideLabel(side: ConflictSide | undefined): string {
  if (!side) return '无内容';
  return side.deleted ? '已删除' : side.content || '空内容';
}

export function vectorText(vector: Record<string, string> | undefined): string {
  return Object.entries(vector ?? {}).sort(([x], [y]) => x < y ? -1 : 1).map(([site, n]) => `${site}:${n}`).join('  ') || '—';
}

export function requestId(): string {
  return `req-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}
