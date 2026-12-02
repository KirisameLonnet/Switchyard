import createClient from 'openapi-fetch';
import { ControlError } from './control';
import type { components, paths } from './schema.gen';

type Schema = components['schemas'];
export type DomainGroupReference = Schema['switchyard.v1.DnsDomainGroupReference'];
export type DomainGroupSummary = Schema['switchyard.v1.DnsDomainGroupSummary'];
export type DomainGroup = Schema['switchyard.v1.DnsDomainGroup'];
export type DomainGroupRequest = Schema['switchyard.v1.SaveDnsDomainGroupRequest'];
type GroupScope = { tenantId: string; libraryId: string };
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
export const domainGroupKey = (ref: DomainGroupReference) => JSON.stringify([ref.libraryId, ref.groupId, ref.revision, ref.sha256]);

export async function readDomainGroups(scope: GroupScope, signal: AbortSignal, ref?: DomainGroupReference) {
  const query = { ...scope, ...(ref ? { groupId: ref.groupId, revision: ref.revision } : {}) };
  const { data, response } = await client.GET('/v1/object-library/domain-groups', { params: { query }, signal });
  if (!response.ok) throw new ControlError(response.status);
  if (!data) throw new Error('Missing domain groups');
  const items = data.items ?? [];
  for (const item of [...items, ...(data.detail?.summary ? [data.detail.summary] : [])]) {
    if (item.reference?.tenantId !== scope.tenantId || item.reference?.libraryId !== scope.libraryId ||
      !item.reference?.groupId || !item.reference.revision || !item.name) throw new Error('Invalid domain group');
  }
  if (ref && (!data.detail?.summary?.reference || domainGroupKey(ref) !== domainGroupKey(data.detail.summary.reference))) throw new Error('Unexpected domain group version');
  return data;
}

export async function saveDomainGroup(body: DomainGroupRequest, signal: AbortSignal) {
  const { data, response } = await client.POST('/v1/object-library/domain-groups:save', { body, signal });
  if (!response.ok) throw new ControlError(response.status);
  const ref = data?.summary?.reference;
  if (!data || !ref || ref.tenantId !== body.tenantId || ref.libraryId !== body.libraryId ||
      (body.groupId && ref.groupId !== body.groupId) || data.summary?.name !== body.name) throw new Error('Invalid saved domain group');
  return data;
}

export async function readDomainSources(scope: GroupScope, signal: AbortSignal) {
  const { data, response } = await client.GET('/v1/object-library/dns-sources', { params: { query: scope }, signal });
  if (!response.ok) throw new ControlError(response.status);
  if (!data) throw new Error('Missing domain sources');
  return data;
}
