import createClient from 'openapi-fetch';
import { ControlError, decodeIntent, getIntent, previewIntent, requireSuccess, type CurrentIntent } from './control';
import type { CatalogItem, ObservedInterface } from './inventory';
import type { components, paths } from './schema.gen';

type Schema = components['schemas'];
export type DevicePolicyState = Schema['switchyard.v1.DevicePolicyState'];
export type DevicePolicySubject = Required<Schema['switchyard.v1.RoleBindingSubject']>;
export type DevicePolicyConfig = Schema['switchyard.v1.RoleBindingConfig'];
export type DevicePolicyPreview = Schema['switchyard.v1.DevicePolicyPreview'];
export type DevicePolicyInstallation = Required<Schema['switchyard.v1.DevicePolicyInstallation']>;
export type ReviewedDevicePolicy = DevicePolicyPreview & { planHash: string; targetResourceId: string; preparationId: string };
export const devicePolicy = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
export const deviceSubject = (item: NonNullable<CatalogItem['subject']>): DevicePolicySubject => ({
  tenantId: item.tenantId!, nodeId: item.nodeId!, ingressPointId: item.ingressPointId!, subjectId: item.subjectId!,
});

export function publishedExitName(id: string | undefined, resources: { egressId?: string; alias?: string }[]) {
  return resources.find(resource => resource.egressId === id && id)?.alias || '已选出口';
}

export function isMeshRetiredRoleError(error: unknown): boolean {
  return error instanceof ControlError && error.compilation?.code === 'mesh-retired-role';
}

export function meshPolicyFixURL(tenantId: string, resourceId?: string): string | undefined {
  if (!tenantId || !resourceId) return undefined;
  return '/policies?' + new URLSearchParams({ tenantId, resourceId });
}

export async function openDevicePolicy(subject: DevicePolicySubject, signal: AbortSignal) {
  const { data, response, error } = await devicePolicy.POST('/v1/device-policy:open', { body: { subject }, signal });
  requireSuccess(response, error);
  if (!data?.namespaceId || !data.binding || Object.entries(subject).some(([key, value]) => data.subject?.[key as keyof typeof subject] !== value)) {
    throw new Error('Unexpected device policy scope');
  }
  return data;
}

export async function previewMeshDeviceWithdrawal(subject: DevicePolicySubject, resourceId: string, expectedRevision: string, signal: AbortSignal) {
  const body = { subject, resourceId, expectedRevision, operationId: crypto.randomUUID() };
  const current = await getIntent({ tenantId: subject.tenantId, resourceId }, signal);
  if (current.revision !== expectedRevision) throw new ControlError(409);
  for (;;) {
    signal.throwIfAborted();
    const { data, response, error } = await devicePolicy.POST('/v1/topology-path:prepareWithdrawal', { body, signal });
    requireSuccess(response, error);
    if (data?.path?.state === 'withdrawn' && data.retirementWorkId) {
      throw new ControlError(412, { code: 'mesh-retired-role', nodeId: subject.nodeId });
    }
    if (data?.path?.state === 'preparing') {
      const remaining = Date.parse(data.path.verifiedUntil ?? '') - Date.now();
      if (!(remaining > 0)) throw new ControlError(504);
      await new Promise(resolve => setTimeout(resolve, Math.min(remaining, 1600)));
      continue;
    }
    if (data?.path?.state !== 'proposed' || !data.candidate || !data.candidateDigest || !data.inputGeneration) {
      throw new Error('Invalid withdrawal preparation');
    }
    const candidate = { encoded: data.candidate, digest: data.candidateDigest };
    await decodeIntent(subject.tenantId, candidate.encoded, candidate.digest);
    const preview = await previewIntent(current, candidate, data.inputGeneration);
    if (!preview.planHash) throw new ControlError(409);
    return { current, candidate, preview, planHash: preview.planHash, requestId: body.operationId };
  }
}

export async function listDevicePolicyEgresses(tenantId: string, nodeId: string, namespaceId: string, signal: AbortSignal) {
  const { data, response } = await devicePolicy.GET('/v1/device-policy/egresses', {
    params: { query: { tenantId, nodeId, namespaceId } }, signal,
  });
  requireSuccess(response);
  if (data?.tenantId !== tenantId || data.nodeId !== nodeId) throw new Error('Unexpected egress catalogue');
  return data.egresses ?? [];
}

export function attachedDeviceInterface(subject: DevicePolicySubject, interfaces: CatalogItem[], clients: CatalogItem[]) {
  const device = clients.find(item => item.discoveredClient?.registeredSubject?.subjectId === subject.subjectId)?.discoveredClient;
  if (!device?.candidate?.interfaceId) return;
  return interfaces.map(row => row.observedInterface).find(row =>
    row?.interface?.interfaceId === device.candidate?.interfaceId && row?.observation?.ingressPointId === subject.ingressPointId &&
    row?.observation?.sourceKey === device.observation?.sourceKey &&
    row?.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED' && row.freshness === 'INVENTORY_FRESHNESS_FRESH');
}

export function deviceBindingConfig(state: DevicePolicyState, policy?: CurrentIntent, iface?: ObservedInterface): DevicePolicyConfig {
  const schemaVersion = 'switchyard.role-binding.v1';
  if (!policy) return { schemaVersion, managed: false };
  const observation = iface?.observation, confirmation = iface?.identityResolution?.confirmation;
  if (!observation?.namespaceId || !observation.sourceKind || !observation.sourceKey || !iface?.interface?.interfaceId ||
      !confirmation?.revision || !state.trafficScope?.internetDestinations?.length) throw new ControlError(412);
  return { schemaVersion, managed: true,
    policy: { resourceId: policy.resourceId, revision: policy.revision, digest: policy.sha256 },
    management: {
      interface: { namespaceId: observation.namespaceId, sourceKind: observation.sourceKind, sourceKey: observation.sourceKey, interfaceId: iface.interface.interfaceId },
      confirmationRevision: confirmation.revision, visibility: 'ROLE_BINDING_VISIBILITY_INDIVIDUAL',
      internetDestinations: state.trafficScope.internetDestinations,
      internalDestinations: state.trafficScope.internalDestinations ?? [],
      managementDestinations: state.trafficScope.managementDestinations ?? [],
    },
  };
}

export async function waitForDevicePolicyPreview(tenantId: string, initial: DevicePolicyPreview | undefined, signal: AbortSignal): Promise<ReviewedDevicePolicy> {
  const preparationId = initial?.preparationId;
  const targetResourceId = initial?.targetResourceId;
  const expires = Date.parse(initial?.expiresAt ?? '');
  if (!preparationId || !targetResourceId || !Number.isFinite(expires)) throw new Error('Invalid native preparation');
  for (;;) {
    const status: { response: Response; data?: DevicePolicyPreview; error?: unknown } = await devicePolicy.GET('/v1/device-policy/preview', {
      params: { query: { tenantId, preparationId, targetResourceId } }, signal,
    });
    requireSuccess(status.response, status.error);
    if (status.data?.preparationId !== preparationId || status.data.targetResourceId !== targetResourceId) throw new Error('Unexpected native preparation');
    if (status.data.state === 'ready' && status.data.planHash) {
      return { ...status.data, planHash: status.data.planHash, preparationId, targetResourceId };
    }
    if (status.data.state === 'expired' || Date.now() >= expires) throw new ControlError(409);
    if (status.data.state === 'failed') throw new ControlError(412, { code: status.data.failureCode ?? 'native-preflight-failed' });
    await new Promise(resolve => setTimeout(resolve, 1500));
    signal.throwIfAborted();
  }
}

export async function submitDevicePolicy(tenantId: string, reviewed: ReviewedDevicePolicy, operationId: string, signal: AbortSignal) {
  const { preparationId, targetResourceId, planHash } = reviewed;
  const { response, data, error } = await devicePolicy.POST('/v1/device-policy:submit', { body: {
    tenantId, preparationId, targetResourceId, planHash, operationId,
  }, signal });
  requireSuccess(response, error);
  if (data?.resourceId !== targetResourceId || data.planHash !== planHash || !data.workId || !data.revision) throw new Error('Unexpected installation reference');
  return data as DevicePolicyInstallation;
}
