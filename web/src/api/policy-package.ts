import createClient from 'openapi-fetch';
import { ControlError, decodeIntent, requireSuccess, type Scope } from './control';
import type { components, paths } from './schema.gen';

type Schema = components['schemas'];
type Package = Schema['switchyard.v1.PolicyPackage'];
type Create = Schema['switchyard.v1.CreatePolicyPackageRequest'];
type Update = Schema['switchyard.v1.UpdatePolicyPackageRequest'];
type DraftPackage = Awaited<ReturnType<typeof readPackage>>;
export type { DraftPackage };

const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });

async function readPackage(data: Package | undefined, tenantId: string, resourceId?: string) {
  if (!data?.resourceId || data.tenantId !== tenantId || resourceId && data.resourceId !== resourceId) {
    throw new Error('Invalid policy package scope');
  }
  const revision = data.revision ?? '0';
  const publishedRevision = data.publishedRevision ?? '0';
  if (![revision, publishedRevision].every(value => /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) < 1n << 64n)) {
    throw new Error('Invalid policy package version');
  }
  const intent = data.draftJson && data.draftSha256 ? await decodeIntent(tenantId, data.draftJson, data.draftSha256) : undefined;
  if (revision !== '0' && !intent) throw new Error('Missing saved draft');
  return { resourceId: data.resourceId, name: data.name ?? '', revision, publishedRevision, archived: data.archived === true,
    intent, sha256: data.draftSha256, followObjectLibrary: data.followObjectLibrary || undefined };
}

export async function getPolicyPackage(scope: Scope, signal?: AbortSignal) {
  const result = await client.GET('/v1/policy-package', { params: { query: scope }, signal });
  requireSuccess(result.response, result.error);
  return readPackage(result.data, scope.tenantId, scope.resourceId);
}

export async function createPolicyPackage(body: Create, signal?: AbortSignal) {
  const result = await client.POST('/v1/policy-packages', { body, signal });
  requireSuccess(result.response, result.error);
  return readPackage(result.data, body.tenantId);
}

export async function updatePolicyPackage(body: Update, signal?: AbortSignal) {
  const { data, response, error }: { data?: Package; response: Response; error?: unknown } =
    await client.POST('/v1/policy-package:update', { body, signal });
  if (response.status === 409) {
    const reason = typeof error === 'object' && error && 'reason' in error ? error.reason : undefined;
    throw Object.assign(new ControlError(409), { reason });
  }
  requireSuccess(response, error);
  return readPackage(data, body.tenantId, body.resourceId);
}
