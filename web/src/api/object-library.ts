import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { ControlError, requireSuccess } from './control';
import { validServiceGroup } from './service-group';

type S = components['schemas'];
export type LibraryConfig = S['switchyard.v1.ObjectLibraryConfig'];
export type LibraryGroup = S['switchyard.v1.ObjectLibraryAddressGroup'];
export type LibrarySource = S['switchyard.v1.ObjectLibraryRuleSource'];
export type LibraryScope = { tenantId: string; libraryId: string; resourceId: string };
export type LibraryCurrent = S['switchyard.v1.GetObjectLibraryResponse'] & { revision: string; contentDigest: string; library: LibraryConfig };
export type LibrarySources = S['switchyard.v1.GetObjectLibrarySourcesResponse'] & { sourceGeneration: string; sources: S['switchyard.v1.ObjectLibrarySourceOption'][] };
export type LibraryPreview = S['switchyard.v1.PreviewObjectLibraryResponse'] & { planHash: string; after: LibraryConfig; sourceGeneration: string };
export type LibrarySubmission = S['switchyard.v1.SubmitObjectLibraryRequest'];
export type LibrarySaved = S['switchyard.v1.SubmitObjectLibraryResponse'] & { workId: string; revision: string };
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const uint = (value: unknown): value is string => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) < 1n << 64n;
const hash = (value?: string) => /^[a-f0-9]{64}$/.test(value ?? '');
const query = (scope: LibraryScope) => ({ tenantId: scope.tenantId, libraryId: scope.libraryId });
const validConfig = (value?: LibraryConfig) => value?.schemaVersion === 'switchyard.object-library.v1' &&
  Array.isArray(value.addressGroups) && Array.isArray(value.ruleSources) &&
  (value.serviceGroups === undefined || Array.isArray(value.serviceGroups) && value.serviceGroups.every(validServiceGroup)) &&
  (value.roleGroups === undefined || Array.isArray(value.roleGroups) && value.roleGroups.every(group => !!group?.id && !!group.name &&
    Array.isArray(group.members) && group.members.length > 0 && group.members.every(member => !!member?.nodeId && !!member.ingressPointId && !!member.subjectId))) &&
  (value.egressGroups === undefined || Array.isArray(value.egressGroups) && value.egressGroups.every(group => !!group?.id && !!group.name &&
    Array.isArray(group.egressIds) && group.egressIds.length > 0 && group.egressIds.every(id => /^registered-[a-f0-9]{64}$/.test(id))));
export const emptyLibrary = (): LibraryConfig => ({ schemaVersion: 'switchyard.object-library.v1', addressGroups: [], ruleSources: [] });
export const sourceKey = (source: LibrarySource) => JSON.stringify([source.sourceId, source.groupId, source.upstreamVersion, source.upstreamSha256]);

export async function getLibrary(scope: LibraryScope, signal: AbortSignal): Promise<LibraryCurrent | undefined> {
  const { data, response, error } = await client.GET('/v1/object-library', { params: { query: query(scope) }, signal });
  if (response.status === 404) return undefined;
  requireSuccess(response, error);
  if (!data || data.tenantId !== scope.tenantId || data.libraryId !== scope.libraryId || data.resourceId !== scope.resourceId || !uint(data.revision) || data.revision === '0' || !hash(data.contentDigest) || !validConfig(data.library)) throw new Error('Invalid object library');
  return data as LibraryCurrent;
}
export async function getLibrarySources(scope: LibraryScope, signal: AbortSignal): Promise<LibrarySources> {
  const { data, response, error } = await client.GET('/v1/object-library/sources', { params: { query: query(scope) }, signal });
  requireSuccess(response, error);
  if (!data || data.tenantId !== scope.tenantId || data.libraryId !== scope.libraryId || data.resourceId !== scope.resourceId || !uint(data.sourceGeneration) || data.sourceGeneration === '0' || !Array.isArray(data.sources) || data.sources.some(s => !s.reference?.sourceId || !s.reference.groupId || !s.reference.upstreamVersion || !hash(s.reference.upstreamSha256))) throw new Error('Invalid library source directory');
  return data as LibrarySources;
}
export async function previewLibrary(scope: LibraryScope, library: LibraryConfig, revision: string, signal: AbortSignal): Promise<LibraryPreview> {
  const { data, response, error } = await client.POST('/v1/object-library:preview', { body: { ...query(scope), library, ...(revision === '0' ? { createIfAbsent: true } : { expectedRevision: revision }) }, signal });
  requireSuccess(response, error);
  if (!data || data.resourceId !== scope.resourceId || data.baselineRevision !== revision || !hash(data.planHash) || !hash(data.candidateDigest) || !hash(data.sourceSnapshotDigest) || !uint(data.sourceGeneration) || !validConfig(data.after) || data.effect !== 'OBJECT_LIBRARY_EFFECT_CONFIGURATION_ONLY' || !Array.isArray(data.changes)) throw new Error('Invalid library preview');
  return data as LibraryPreview;
}
export async function submitLibrary(scope: LibraryScope, request: LibrarySubmission, signal: AbortSignal): Promise<LibrarySaved> {
  const { data, response, error } = await client.POST('/v1/object-library:submit', { body: request, signal });
  requireSuccess(response, error);
  if (!data || data.resourceId !== scope.resourceId || !uint(data.revision) || BigInt(data.revision) !== BigInt(request.expectedRevision ?? '0') + 1n || !/^work-[a-f0-9]{64}$/.test(data.workId ?? '')) throw new Error('Invalid library submission');
  return data as LibrarySaved;
}
export const libraryAccessLost = (error: unknown) => error instanceof ControlError && [401, 403, 404].includes(error.status);
