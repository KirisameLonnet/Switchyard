import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { requireSuccess, readVerifiedWork, type VerifiedWork } from './control';
import type { CatalogItem } from './inventory';
import type { SyStatus } from '../components/clear-track';

type Schema = components['schemas'];
export type BindingSubject = Required<Schema['switchyard.v1.RoleBindingSubject']>;
export type BindingConfig = Schema['switchyard.v1.RoleBindingConfig'];
export type BindingCurrent = Schema['switchyard.v1.GetRoleBindingResponse'] & { resourceId: string; revision: string; binding: BindingConfig };
export type BindingPreview = Schema['switchyard.v1.PreviewRoleBindingResponse'] & { planHash: string; resourceId: string; expectedRevision: string; candidateDigest: string };
export type BindingPreviewRequest = Schema['switchyard.v1.PreviewRoleBindingRequest'];
export type BindingSubmission = Schema['switchyard.v1.SubmitRoleBindingRequest'];
export type BindingSaved = Schema['switchyard.v1.SubmitRoleBindingResponse'] & { resourceId: string; workId: string; revision: string };
type RegisteredDevicePolicy = Schema['switchyard.v1.RegisteredDevicePolicySummary'];
export type BindingSummary = {
  subject: BindingSubject; state: SyStatus; current?: BindingCurrent; work?: VerifiedWork; workState?: SyStatus;
  devicePolicy?: RegisteredDevicePolicy;
};
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const fields = ['tenantId', 'nodeId', 'ingressPointId', 'subjectId'] as const;
export function subjectKey(subject: BindingSubject) { return JSON.stringify(fields.map(field => subject[field])); }
export function roleSubject(item: CatalogItem): BindingSubject {
  return Object.fromEntries(fields.map(field => [field, item.subject?.[field] ?? ''])) as BindingSubject;
}
const uint = (value: unknown): value is string => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) < 1n << 64n;
const hash = (value?: string) => /^[a-f0-9]{64}$/.test(value ?? '');
const same = (a: Schema['switchyard.v1.RoleBindingSubject'] | undefined, b: BindingSubject) => a && fields.every(field => a[field] === b[field]);
function invalid(): never { throw new Error('Invalid role binding response'); }
function readCurrent(value: Schema['switchyard.v1.GetRoleBindingResponse'] | undefined, subject: BindingSubject): BindingCurrent {
  if (!value || !same(value.subject, subject) || !/^role-binding-[a-f0-9]{64}$/.test(value.resourceId ?? '') || !uint(value.revision) ||
      value.binding?.schemaVersion !== 'switchyard.role-binding.v1' || typeof value.binding.managed !== 'boolean' ||
      (value.revision === '0' ? value.binding.managed || !!value.contentDigest || !!value.workId : !hash(value.contentDigest))) invalid();
  if (value.binding.managed && (!value.binding.policy || !uint(value.binding.policy.revision) || value.binding.policy.revision === '0' || !hash(value.binding.policy.digest) || !value.binding.management)) invalid();
  return value as BindingCurrent;
}
const readState = (state?: string): SyStatus => ({
  ROLE_BINDING_READ_STATE_AVAILABLE: 'matched', ROLE_BINDING_READ_STATE_FORBIDDEN: 'forbidden',
  ROLE_BINDING_READ_STATE_NOT_FOUND: 'not_found', ROLE_BINDING_READ_STATE_UNKNOWN: 'unknown',
}[state ?? ''] as SyStatus | undefined) ?? 'unknown';
export async function getBindings(subjects: BindingSubject[], signal: AbortSignal, includeDevicePolicy = false): Promise<BindingSummary[]> {
  if (!subjects.length) return [];
  const { data, response, error } = await client.POST('/v1/role-bindings:batchGet', {
    body: { subjects, ...(includeDevicePolicy ? { includeDevicePolicy } : {}) }, signal,
  });
  requireSuccess(response, error);
  if (!Array.isArray(data?.items) || data.items.length !== subjects.length) invalid();
  return data!.items!.map((item, index) => {
    const subject = subjects[index];
    if (!same(item.subject, subject)) invalid();
    const state = readState(item.state), workState = readState(item.workState);
    if (state !== 'matched') {
      if (item.current || item.work || item.devicePolicy) invalid();
      return { subject, state };
    }
    if (item.devicePolicy) {
      const devicePolicy = item.devicePolicy;
      if (!includeDevicePolicy || item.current || item.work || typeof devicePolicy.managed !== 'boolean' ||
          (devicePolicy.managed ? !devicePolicy.policyResourceId || !uint(devicePolicy.policyRevision) || devicePolicy.policyRevision === '0' :
            !!devicePolicy.policyResourceId || !!devicePolicy.policyRevision && devicePolicy.policyRevision !== '0')) invalid();
      return { subject, state, devicePolicy };
    }
    const current = readCurrent(item.current, subject);
    const work = item.work && workState === 'matched'
      ? readVerifiedWork(item.work, { tenantId: subject.tenantId, resourceId: current.resourceId }, current.workId ?? '') : undefined;
    if (work && work.revision !== current.revision || item.work && !work) invalid();
    return { subject, state, current, work, workState };
  });
}
export async function getBinding(subject: BindingSubject, signal: AbortSignal): Promise<BindingCurrent> {
  const { data, response, error } = await client.GET('/v1/role-binding', { params: { query: subject }, signal });
  requireSuccess(response, error); return readCurrent(data, subject);
}
export async function previewBinding(request: BindingPreviewRequest, signal: AbortSignal): Promise<BindingPreview> {
  const { data, response, error } = await client.POST('/v1/role-binding:preview', { body: request, signal });
  requireSuccess(response, error);
  if (!data || !same(data.subject, request as BindingSubject) || !hash(data.planHash) || !hash(data.candidateDigest) || !hash(data.inputDigest) ||
      !uint(data.inputGeneration) || data.inputGeneration === '0' || data.expectedRevision !== (request.expectedRevision ?? '0') ||
      !/^role-binding-[a-f0-9]{64}$/.test(data.resourceId ?? '') || !data.difference || !Array.isArray(data.nativeChanges)) invalid();
  return data as BindingPreview;
}
export async function submitBinding(request: BindingSubmission, resourceId: string, signal: AbortSignal): Promise<BindingSaved> {
  const { data, response, error } = await client.POST('/v1/role-binding:submit', { body: request, signal });
  requireSuccess(response, error);
  if (!data || data.resourceId !== resourceId || !uint(data.revision) || BigInt(data.revision) !== BigInt(request.expectedRevision ?? '0') + 1n || !/^work-[a-f0-9]{64}$/.test(data.workId ?? '')) invalid();
  return data as BindingSaved;
}
export function bindingStatus(summary?: BindingSummary): { status: SyStatus; label?: string } {
  if (!summary) return { status: 'unknown', label: '绑定状态未知' };
  if (summary.devicePolicy) {
    const { managed, installationPhase, meshManaged, meshPaths } = summary.devicePolicy;
    if (meshManaged && !meshPaths) return { status: 'unknown', label: '路径状态未知' };
    if (meshManaged && !managed) return { status: 'unbound_rev0', label: '未指定跨站出口' };
    if (meshManaged && installationPhase === 'ROUTED_INSTALLATION_PHASE_CONFIRMED') {
      switch (summary.devicePolicy.meshNativeHealth) {
        case 'ROLE_BINDING_NATIVE_HEALTH_CONFLICTED': return { status: 'conflict' };
        case 'ROLE_BINDING_NATIVE_HEALTH_STALE': return { status: 'stale' };
        case 'ROLE_BINDING_NATIVE_HEALTH_FRESH': return { status: 'confirmed', label: '已确认' };
        default: return { status: 'unknown', label: '暂未核对' };
      }
    }
    switch (installationPhase) {
      case 'ROUTED_INSTALLATION_PHASE_CONFIRMED': return { status: 'confirmed', label: managed ? '已确认' : '已解绑' };
      case 'ROUTED_INSTALLATION_PHASE_CONFLICTED': return { status: 'conflict' };
      case 'ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION': return { status: 'pending', label: '待确认' };
      case 'ROUTED_INSTALLATION_PHASE_PARTIAL': return { status: 'pending', label: '部分已确认' };
      case 'ROUTED_INSTALLATION_PHASE_SUPERSEDED': return { status: 'pending', label: '当前目标已推进' };
      case 'ROUTED_INSTALLATION_PHASE_UNKNOWN': return { status: 'unknown', label: '安装状态未知' };
      default: return managed ? { status: 'unknown', label: '安装状态未知' } : { status: 'unbound_rev0' };
    }
  }
  if (!summary.current) return { status: summary.state, label: summary.state === 'forbidden' ? '无绑定读取权限' : undefined };
  if (summary.current.revision === '0') return { status: 'unbound_rev0' };
  if (!summary.work) return { status: summary.workState ?? 'unknown', label: summary.workState === 'forbidden' ? '无安装读取权限' : '安装状态未知' };
  const install = summary.work.bindingInstallation;
  if (!install) return { status: 'unknown', label: '安装状态未知' };
  if (install.nativeHealth === 'conflicted') return { status: 'conflict' };
  if (install.nativeHealth === 'unknown' || install.phase === 'unknown') return { status: 'unknown' };
  if (install.nativeHealth === 'stale') return { status: 'stale' };
  if (install.phase === 'superseded') return { status: 'pending', label: '当前目标已推进' };
  if (install.phase === 'confirmed') return { status: 'confirmed', label: summary.current.binding.managed ? '已确认' : '已解绑' };
  return { status: 'pending' };
}
