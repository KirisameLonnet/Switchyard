import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { ControlError, requireSuccess } from './control';

type S = components['schemas'];
export type HealthEgress = {
  egressId: string; alias?: string; phase?: string; latencyMillis?: string; observedAt?: string;
  failure?: string; position?: number; carrierUp?: boolean;
};
export type HealthSwitch = {
  at?: string; fromEgressId?: string; fromAlias?: string; toEgressId?: string; toAlias?: string;
  reason?: string; mode?: string; evidence?: string; blocked?: boolean; gap?: boolean;
};
export type HealthAlert = { at?: string; kind?: string; egressId?: string; alias?: string; reason?: string };
export type HealthDrift = { observedAt?: string; expectedEgressId?: string; expectedAlias?: string; observedEgressId?: string; observedAlias?: string };
export type HealthGroup = {
  groupKey: string; title?: string; egresses?: HealthEgress[]; effectiveEgressId?: string; mode?: string;
  blocked?: boolean; switches?: HealthSwitch[]; drift?: HealthDrift; planHash?: string; alerts?: HealthAlert[];
  lastObservedAt?: string; evidenceGap?: boolean;
};
export type HealthNamespace = { namespaceId: string; alias?: string; groups?: HealthGroup[] };
export type HealthNode = { nodeId: string; alias?: string; namespaces?: HealthNamespace[] };
export type HealthView = {
  tenantId: string;
  authorizationRevision: string;
  complete: boolean;
  nodes: HealthNode[];
};

const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const revision = (value?: string): value is string => /^(0|[1-9][0-9]{0,19})$/.test(value ?? '') && BigInt(value!) < (1n << 64n);
const digest = (value?: string): value is string => /^[a-f0-9]{64}$/.test(value ?? '');
const id = (value?: string): value is string => typeof value === 'string' && value.length > 0 && value.length <= 256;

export const PHASE_LABEL: Record<string, string> = {
  healthy: '正常', suspect: '间断', down: '故障', recovering: '恢复中',
};
export const FAILURE_LABEL: Record<string, string> = {
  'timed-out': '超时', unreachable: '不可达', 'unexpected-status': '响应异常',
  'carrier-down': '网卡断开', 'carrier-unknown': '网卡状态未知',
};
export const ALERT_LABEL: Record<string, string> = {
  'suspect-stalled': '持续间断', 'fixed-fault': '固定出口故障', 'pinned-fault': '临时固定出口故障',
  'switch-rate-limited': '切换次数达到上限', 'all-candidates-faulted': '全部出口故障', 'ceiling-rejected': '最高优先档不在当前版本内',
};

export function phaseTone(phase?: string): 'ok' | 'warn' | 'bad' | 'none' {
  switch (phase) {
    case 'healthy': return 'ok';
    case 'suspect': case 'recovering': return 'warn';
    case 'down': return 'bad';
    default: return 'none';
  }
}

export async function listEgressHealth(tenantId: string, signal: AbortSignal): Promise<HealthView> {
  const { data, response, error } = await client.GET('/v1/egress-health', { signal, params: { query: { tenantId } } });
  requireSuccess(response, error);
  if (!data || data.tenantId !== tenantId || !revision(data.authorizationRevision) || !Array.isArray(data.nodes)) throw new Error('Invalid egress health view');
  return {
    tenantId: data.tenantId,
    authorizationRevision: data.authorizationRevision,
    complete: data.complete === true,
    nodes: (data.nodes as S['switchyard.v1.EgressHealthNode'][]).map(node => ({
      nodeId: node.nodeId ?? '',
      alias: node.alias,
      namespaces: (node.namespaces ?? []).map(namespace => ({
        namespaceId: namespace.namespaceId ?? '',
        alias: namespace.alias,
        groups: (namespace.groups ?? []).map(group => ({
          groupKey: group.groupKey ?? '',
          title: group.title,
          egresses: (group.egresses ?? []).map(egress => ({ ...egress, egressId: egress.egressId ?? '' })),
          effectiveEgressId: group.effectiveEgressId,
          mode: group.mode,
          blocked: group.blocked,
          switches: group.switches,
          drift: group.drift,
          planHash: group.planHash,
          alerts: group.alerts,
          lastObservedAt: group.lastObservedAt,
          evidenceGap: group.evidenceGap,
        })),
      })),
    })).filter(node => node.nodeId),
  };
}

export type DirectiveAction = 'pin' | 'release' | 'limit';

export async function issueDirective(input: {
  action: DirectiveAction; tenantId: string; nodeId: string; namespaceId: string; groupKey: string; planHash: string;
  egressId?: string; ceilingEgressId?: string; maxSwitches?: number; switchWindowSeconds?: number; cooldownSeconds?: number; requestId: string;
}, signal: AbortSignal) {
  const requestId = input.requestId;
  if (input.action === 'pin') {
    const { data, response, error } = await client.POST('/v1/egress-health:pin', { signal, body: {
      tenantId: input.tenantId, nodeId: input.nodeId, namespaceId: input.namespaceId, groupKey: input.groupKey,
      planHash: input.planHash, egressId: input.egressId!, requestId,
    } });
    requireSuccess(response, error);
    if (!data || !id(data.operationId) || !data.planHash) throw new Error('Invalid directive');
    return data;
  }
  if (input.action === 'release') {
    const { data, response, error } = await client.POST('/v1/egress-health:release', { signal, body: {
      tenantId: input.tenantId, nodeId: input.nodeId, namespaceId: input.namespaceId, groupKey: input.groupKey,
      planHash: input.planHash, requestId,
    } });
    requireSuccess(response, error);
    if (!data || !id(data.operationId)) throw new Error('Invalid directive');
    return data;
  }
  const { data, response, error } = await client.POST('/v1/egress-health:limit', { signal, body: {
    tenantId: input.tenantId, nodeId: input.nodeId, namespaceId: input.namespaceId, groupKey: input.groupKey,
    planHash: input.planHash, maxSwitches: input.maxSwitches!, switchWindowSeconds: String(input.switchWindowSeconds!),
    cooldownSeconds: input.cooldownSeconds ? String(input.cooldownSeconds) : undefined,
    ceilingEgressId: input.ceilingEgressId || undefined, requestId,
  } });
  requireSuccess(response, error);
  if (!data || !id(data.operationId)) throw new Error('Invalid directive');
  return data;
}

export function groupTitle(group: HealthGroup) {
  return group.title || '出口分组';
}

export function egressLabel(egress: HealthEgress | undefined) {
  if (!egress) return '';
  return egress.alias || `出口 · …${egress.egressId.slice(-6)}`;
}

export function groupEgressLabel(group: HealthGroup, egressId?: string) {
  if (!egressId) return '';
  return egressLabel(group.egresses?.find(item => item.egressId === egressId));
}

export { ControlError };
