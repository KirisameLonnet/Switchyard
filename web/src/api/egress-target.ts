import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { ControlError, requireSuccess } from './control';
type S = components['schemas'];
export type EgressConfig = S['switchyard.v1.EgressTargetConfig'];
export type EgressScope = { tenantId: string; resourceId: string; egressId: string };
export type EgressCurrent = S['switchyard.v1.GetEgressTargetResponse'] & { target: EgressConfig; revision: string };
export type EgressPreview = S['switchyard.v1.PreviewEgressTargetResponse'] & { planHash: string; after: EgressConfig };
export type EgressSubmission = S['switchyard.v1.SubmitEgressTargetRequest'];
export type EgressCandidate = S['switchyard.v1.InventoryEgressCandidate'];
export type EgressCatalog = { candidates: EgressCandidate[]; input: NonNullable<EgressConfig['input']>; snapshotHash: string };
const client = createClient<paths>({ fetch: request => fetch(request, { cache: 'no-store', credentials: 'same-origin', redirect: 'error', signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]) }) });
const hash = (v?: string) => /^[a-f0-9]{64}$/.test(v ?? '');
const revision = (v?: string): v is string => /^(0|[1-9][0-9]{0,19})$/.test(v ?? '') && BigInt(v!) < (1n << 64n);
export const candidateKey = (c: EgressCandidate) => JSON.stringify([c.egressId, c.nodeId, c.namespaceId, c.subjectId || '', c.addressFamily, c.leaseId]);
export async function getEgress(scope: EgressScope, signal: AbortSignal): Promise<EgressCurrent> {
  const { data, response, error } = await client.GET('/v1/egress-target', { signal, params: { query: { tenantId: scope.tenantId, egressId: scope.egressId } } });
  requireSuccess(response, error);
  if (!data || data.tenantId !== scope.tenantId || data.egressId !== scope.egressId || data.resourceId !== scope.resourceId || !revision(data.revision) || data.revision === '0' || !hash(data.contentDigest) || data.target?.schemaVersion !== 'switchyard.egress-target.v1' || !data.target.input || !data.target.interface || !data.target.targets?.length) throw new Error('Invalid egress target');
  return data as EgressCurrent;
}
export async function listEgressCandidates(tenantId: string, resourceId: string, signal: AbortSignal): Promise<EgressCatalog> {
  const candidates: EgressCandidate[] = [], tokens = new Set<string>();
  let token: string | undefined, snapshotHash: string | undefined, input: EgressCatalog['input'] | undefined;
  do {
    const { data, response } = await client.GET('/v1/inventory', { signal, params: { query: { tenantId, resourceId, kind: 'INVENTORY_CATALOG_KIND_EGRESSES', pageSize: 8, pageToken: token } } });
    requireSuccess(response);
    if (!data?.complete || !hash(data.snapshotHash) || !hash(data.inputDigest) || !revision(data.inputGeneration) || data.inputGeneration === '0' || !Array.isArray(data.items)) throw new Error('Invalid egress source');
    if (snapshotHash && (snapshotHash !== data.snapshotHash || input?.generation !== data.inputGeneration || input?.digest !== data.inputDigest)) throw new ControlError(409);
    snapshotHash = data.snapshotHash!; input = { resourceId, generation: data.inputGeneration, digest: data.inputDigest! };
    for (const item of data.items) {
      const c = item.egress;
      if (!c?.egressId || !c.nodeId || !c.namespaceId || !c.leaseId || !['ipv4', 'ipv6'].includes(c.addressFamily ?? '') || !c.nativeInterfaceReference) throw new Error('Invalid egress candidate');
      candidates.push(c);
    }
    token = data.nextPageToken || undefined;
    if (token && tokens.has(token)) throw new Error('Repeated catalog cursor');
    if (token) tokens.add(token);
  } while (token);
  return { candidates, input: input!, snapshotHash: snapshotHash! };
}
export async function previewEgress(scope: EgressScope, target: EgressConfig, expectedRevision: string, signal: AbortSignal): Promise<EgressPreview> {
  const { data, response, error } = await client.POST('/v1/egress-target:preview', { signal, body: { tenantId: scope.tenantId, egressId: scope.egressId, target, expectedRevision } });
  requireSuccess(response, error);
  if (!data || data.resourceId !== scope.resourceId || data.baselineRevision !== expectedRevision || !hash(data.planHash) || !hash(data.candidateDigest) || !data.after || data.effect !== 'configuration-only-no-native-change') throw new Error('Invalid egress preview');
  return data as EgressPreview;
}
export async function submitEgress(scope: EgressScope, request: EgressSubmission, signal: AbortSignal) {
  const { data, response, error } = await client.POST('/v1/egress-target:submit', { signal, body: request });
  requireSuccess(response, error);
  if (!data || data.resourceId !== scope.resourceId || !revision(data.revision) || BigInt(data.revision) !== BigInt(request.expectedRevision!) + 1n || !/^work-[a-f0-9]{64}$/.test(data.workId ?? '')) throw new Error('Invalid egress submission');
  return data;
}
