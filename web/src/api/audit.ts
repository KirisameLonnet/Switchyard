import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { requireSuccess, type Scope, type WorkSummary } from './control';
export type AuditEvent = components['schemas']['switchyard.v1.AuditEvent'];
export type AuditFilters = {
  tenantId: string; resourceId?: string; nodeId?: string; subjectId?: string; policyResourceId?: string; actorId?: string;
  result?: 'AUDIT_RESULT_COMMITTED' | 'AUDIT_RESULT_REJECTED' | 'AUDIT_RESULT_UNKNOWN'; from?: string; to?: string;
};
// Server ceiling: controller.MaxAuditPageSize. Larger requests are rejected.
export const AUDIT_PAGE_SIZE = 4;
const client = createClient<paths>({ fetch: request => fetch(request, { credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]) }) });

export async function getWorkAudit(scope: Scope, work: WorkSummary, signal: AbortSignal): Promise<AuditEvent> {
  const { data, response } = await client.GET('/v1/audit/event', { params: { query: { tenantId: scope.tenantId, resourceId: scope.resourceId, eventId: work.workId } }, signal });
  requireSuccess(response);
  const event = data?.event;
  if (!event || event.tenantId !== scope.tenantId || event.resourceId !== scope.resourceId || event.eventId !== work.workId || event.workId !== work.workId || event.revision !== work.revision || event.result !== 'AUDIT_RESULT_COMMITTED' || (event.planHash || undefined) !== work.planHash) throw new Error('Invalid scoped audit response');
  return event;
}

export async function listAudit(scope: AuditFilters, signal: AbortSignal, pageToken?: string) {
  const { data, response } = await client.GET('/v1/audit/events', { signal, params: { query: { ...scope, pageSize: AUDIT_PAGE_SIZE, pageToken } } });
  requireSuccess(response);
  if (!data || data.events?.some(e => e.tenantId !== scope.tenantId || scope.resourceId && e.resourceId !== scope.resourceId || !e.resourceId || !e.eventId)) throw new Error('Invalid audit scope');
  return { events: data.events ?? [], nextPageToken: data.nextPageToken || undefined };
}
export async function getAudit(scope: Scope, eventId: string, signal: AbortSignal) {
  const { data, response } = await client.GET('/v1/audit/event', { signal, params: { query: { ...scope, eventId } } });
  requireSuccess(response);
  if (!data?.event || data.event.tenantId !== scope.tenantId || data.event.resourceId !== scope.resourceId || data.event.eventId !== eventId) throw new Error('Invalid audit detail');
  return data.event;
}
export const auditAction = (event: AuditEvent) => ({ AUDIT_MUTATION_INTENT: '修改策略', AUDIT_MUTATION_ROLE_BINDING: '修改策略绑定', AUDIT_MUTATION_OBJECT_LIBRARY: '更新对象库', AUDIT_MUTATION_EGRESS_TARGET: '更新稳定出口', AUDIT_MUTATION_CLIENT_REGISTRATION: '登记设备', AUDIT_MUTATION_CONFLICT_RESOLUTION: '裁定站间冲突' } as Record<string, string>)[event.mutation ?? ''] ?? '提交变更';
export const auditResult = (event: AuditEvent) => event.result === 'AUDIT_RESULT_COMMITTED' ? '已提交' : event.result === 'AUDIT_RESULT_REJECTED' ? '未通过' : '结果未知';
export const auditActor = (event: AuditEvent) => {
  if (event.actorDisplayName) return event.actorDisplayName;
  const value = event.actorId || '';
  return value.length > 32 ? `${value.startsWith('mtls:') ? '节点身份' : '账户'}（…${value.slice(-6)}）` : value || '未记录';
};
