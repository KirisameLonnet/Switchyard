import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { ControlError } from './control';

type Schema = components['schemas'];
export type CatalogKind = 'nodes' | 'interfaces' | 'subjects' | 'clients';
export type InventoryQuery = { tenantId: string; nodeId?: string; namespaceId?: string; ingressPointId?: string; search?: string; kind: CatalogKind };
export type CatalogItem = Schema['switchyard.v1.InventoryCatalogItem'];
export type IngressSubject = Schema['switchyard.v1.IngressSubject'];
export type ObservedInterface = Schema['switchyard.v1.InventoryObservedInterface'];
export type Confirmation = Schema['switchyard.v1.InventoryInterfaceConfirmation'];
export type ConfirmationRequest = Schema['switchyard.v1.ConfirmInterfaceIdentityRequest'];
export type DiscoveredClient = Schema['switchyard.v1.InventoryDiscoveredClient'];
export type RegisterClientRequest = Schema['switchyard.v1.RegisterDiscoveredClientRequest'];
export type SubjectAliasRequest = Schema['switchyard.v1.UpdateIngressSubjectAliasRequest'];
export type ClientSource = Schema['switchyard.v1.InventoryClientSource'];
export type CatalogPage = { items: CatalogItem[]; snapshotHash: string; nextPageToken?: string; complete: boolean; fetchedAt: number; clientSources?: ClientSource[] };
export const inventoryPageSize = 8;

const kinds = { nodes: 'INVENTORY_CATALOG_KIND_NODES', interfaces: 'INVENTORY_CATALOG_KIND_INTERFACES', subjects: 'INVENTORY_CATALOG_KIND_SUBJECTS', clients: 'INVENTORY_CATALOG_KIND_CLIENTS' } as const;
const digest = /^[a-f0-9]{64}$/;
const identifier = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && value.length <= 1024 && !/[\u0000-\u001f\u007f]/.test(value);
const optionalText = (value: unknown) => value === undefined || typeof value === 'string' && value.length <= 4096;
const counter = (value: unknown, zero = false): value is string => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= (1n << 64n) - 1n && (zero || value !== '0');
function invalid(): never { throw new Error('Invalid inventory response'); }
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });

// Validate the response's scope before displaying protected data. Each page
// replaces its predecessor; callers never merge different snapshot hashes.
export function validateCatalog(value: Schema['switchyard.v1.ListInventoryResponse'], query: InventoryQuery): CatalogPage {
  if (!value || !digest.test(value.snapshotHash ?? '') || !identifier(value.authorityEpoch) || !counter(value.authorityGeneration) ||
      typeof value.complete !== 'boolean' || !Array.isArray(value.items) || value.items.length > inventoryPageSize ||
      (value.nextPageToken !== undefined && (typeof value.nextPageToken !== 'string' || value.nextPageToken.length > 4096))) invalid();
  const seen = new Set<string>();
  for (const item of value.items!) {
    if (!identifier(item.id) || seen.has(item.id) || [item.node, item.observedInterface, item.subject, item.egress, item.discoveredClient].filter(v => v !== undefined).length !== 1) invalid();
    seen.add(item.id!);
    if (query.kind === 'nodes') {
      const row = item.node;
      if (!row || row.tenantId !== query.tenantId || !identifier(row.nodeId) || !identifier(row.namespaceId)) invalid();
    } else if (query.kind === 'subjects') {
      const row = item.subject;
      if (!row || row.tenantId !== query.tenantId || row.nodeId !== query.nodeId || !identifier(row.subjectId) || !identifier(row.ingressPointId) ||
          (query.ingressPointId && row.ingressPointId !== query.ingressPointId) || !optionalText(row.alias) || !optionalText(row.managementState) ||
          row.aliasRevision !== undefined && !counter(row.aliasRevision, true) || !optionalText(row.observedName) ||
          row.observedAddresses?.some(address => !identifier(address))) invalid();
    } else if (query.kind === 'clients') {
      const row = item.discoveredClient, observation = row?.observation, candidate = row?.candidate;
      if (!row || !observation || !candidate || observation.tenantId !== query.tenantId || observation.nodeId !== query.nodeId ||
          !identifier(observation.namespaceId) || !identifier(observation.ingressPointId) || !digest.test(observation.observationSha256 ?? '') ||
          !counter(observation.sequence) || !Number.isFinite(Date.parse(observation.observedAt ?? '')) ||
          !digest.test(candidate.candidateId ?? '') || candidate.interfaceId !== row.interface?.interfaceId || !identifier(row.interface?.nativeName) ||
          !identifier(candidate.localKey) || !['lan', 'wireguard'].includes(candidate.kind ?? '') || !Array.isArray(candidate.addresses) ||
          !candidate.addresses.length || candidate.addresses.length > 256 || candidate.addresses.some(address => !identifier(address))) invalid();
      if (row.registeredSubject && (row.registeredSubject.tenantId !== query.tenantId || row.registeredSubject.nodeId !== query.nodeId ||
          row.registeredSubject.ingressPointId !== observation.ingressPointId || !identifier(row.registeredSubject.subjectId))) invalid();
    } else {
      const row = item.observedInterface, observation = row?.observation, native = row?.interface;
      if (!row || !observation || !native || observation.tenantId !== query.tenantId || observation.nodeId !== query.nodeId ||
          !identifier(observation.namespaceId) || !identifier(observation.ingressPointId) || !identifier(observation.sourceKey) ||
          (query.namespaceId && observation.namespaceId !== query.namespaceId) || !identifier(native.interfaceId) || !identifier(native.nativeName) ||
          !digest.test(observation.observationSha256 ?? '') || !counter(observation.sequence) || !Number.isFinite(Date.parse(observation.observedAt ?? '')) ||
          !optionalText(native.nativeDescription) || !optionalText(native.nativeConfigId) || !optionalText(native.link) || !optionalText(native.managementState) ||
          !optionalText(observation.nativeVersion) || !optionalText(observation.visibility) || !optionalText(observation.sourceKind) ||
          !optionalText(row.freshness) || !optionalText(row.identityResolution?.state) ||
          (native.mtu !== undefined && (!Number.isInteger(native.mtu) || native.mtu < 0 || native.mtu > 0xffffffff)) ||
          (native.addressFamilies !== undefined && (!Array.isArray(native.addressFamilies) || native.addressFamilies.length > 2 || native.addressFamilies.some(family => family !== 'ipv4' && family !== 'ipv6')))) invalid();
      const confirmation = row.identityResolution?.confirmation;
      if (confirmation && (!counter(confirmation.revision) || confirmation.tenantId !== query.tenantId || confirmation.nodeId !== query.nodeId ||
          confirmation.namespaceId !== observation.namespaceId || confirmation.ingressPointId !== observation.ingressPointId ||
          confirmation.sourceKind !== observation.sourceKind || confirmation.sourceKey !== observation.sourceKey || confirmation.interfaceId !== native.interfaceId)) invalid();
    }
  }
  if (query.kind === 'clients' && value.clientSources?.some(source => source.observation?.tenantId !== query.tenantId || source.observation?.nodeId !== query.nodeId)) invalid();
  return { items: value.items!, snapshotHash: value.snapshotHash!, nextPageToken: value.nextPageToken || undefined, complete: value.complete!, fetchedAt: Date.now(), clientSources: value.clientSources };
}

export async function listInventory(query: InventoryQuery, signal: AbortSignal, pageToken?: string): Promise<CatalogPage> {
  const { data, response } = await client.GET('/v1/inventory', { params: { query: {
    tenantId: query.tenantId, kind: kinds[query.kind], pageSize: inventoryPageSize,
    ...(query.kind !== 'nodes' ? { nodeId: query.nodeId } : {}),
    ...(query.kind === 'interfaces' && query.namespaceId ? { namespaceId: query.namespaceId } : {}),
    ...(query.kind === 'subjects' && query.ingressPointId ? { ingressPointId: query.ingressPointId } : {}),
    ...((query.kind === 'subjects' || query.kind === 'clients') && query.search ? { search: query.search } : {}),
    ...(pageToken ? { pageToken } : {}),
  } }, signal });
  if (!response.ok) throw new ControlError(response.status);
  return validateCatalog(data!, query);
}

export async function readInventoryRows(query: InventoryQuery, signal: AbortSignal) {
  const rows: CatalogItem[] = [];
  let token: string | undefined;
  let snapshot: string | undefined;
  do {
    const page = await listInventory(query, signal, token);
    if (snapshot && snapshot !== page.snapshotHash) throw new ControlError(409);
    snapshot = page.snapshotHash;
    rows.push(...page.items);
    token = page.nextPageToken;
  } while (token && rows.length < 4096);
  return rows;
}

export async function updateSubjectAlias(body: SubjectAliasRequest, signal: AbortSignal) {
  const { data, response } = await client.POST('/v1/inventory/subject:rename', { body, signal });
  if (!response.ok) throw new ControlError(response.status);
  if (data?.subject?.tenantId !== body.tenantId || data.subject.nodeId !== body.nodeId || data.subject.subjectId !== body.subjectId ||
      !counter(data.subject.aliasRevision) || BigInt(data.subject.aliasRevision) !== BigInt(body.expectedRevision) + 1n ||
      (data.subject.alias ?? '') !== (body.alias ?? '')) invalid();
  return data.subject;
}

export function confirmationRequest(row: ObservedInterface, operationId: string): ConfirmationRequest {
  const observation = row.observation, native = row.interface;
  const source = observation?.sourceKind;
  if (!observation || !native || row.freshness !== 'INVENTORY_FRESHNESS_FRESH' || !observation.nativeVersion ||
      !['INVENTORY_SOURCE_KIND_LINUX_NETLINK', 'INVENTORY_SOURCE_KIND_OPENWRT_NETIFD', 'INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD'].includes(source ?? '') ||
      !digest.test(observation.observationSha256 ?? '') || !counter(row.identityResolution?.confirmation?.revision ?? '0', true)) invalid();
  return {
    tenantId: observation!.tenantId!, nodeId: observation!.nodeId!, namespaceId: observation!.namespaceId!, ingressPointId: observation!.ingressPointId!,
    sourceKind: source!, sourceKey: observation!.sourceKey!, interfaceId: native!.interfaceId!, operationId,
    expectedRevision: row.identityResolution?.confirmation?.revision ?? '0', observationSha256: observation!.observationSha256!,
  };
}

export async function confirmInterface(request: ConfirmationRequest, signal: AbortSignal): Promise<Confirmation> {
  const { data, response } = await client.POST('/v1/inventory/interface:confirm', { body: request, signal });
  if (!response.ok) throw new ControlError(response.status);
  const result = data?.confirmation;
  if (!result || !counter(result.revision) || BigInt(result.revision!) !== BigInt(request.expectedRevision ?? '0') + 1n ||
      result.operationId !== request.operationId || result.observationSha256 !== request.observationSha256 || !identifier(result.actorId) ||
      (['tenantId', 'nodeId', 'namespaceId', 'ingressPointId', 'sourceKind', 'sourceKey', 'interfaceId'] as const).some(key => result[key] !== request[key])) invalid();
  return result!;
}

export function clientRegistrationRequest(row: DiscoveredClient, alias: string): RegisterClientRequest {
  const o = row.observation;
  const device = row.candidate;
  const name = alias.trim();
  if (!o?.tenantId || !o.nodeId || !o.namespaceId || !o.ingressPointId || !o.sourceKind || !o.sourceKey ||
      !o.observationSha256 || !device?.candidateId || !name) invalid();
  return {
    tenantId: o.tenantId, nodeId: o.nodeId, namespaceId: o.namespaceId, ingressPointId: o.ingressPointId,
    sourceKind: o.sourceKind, sourceKey: o.sourceKey, observationSha256: o.observationSha256,
    candidateId: device.candidateId, alias: name, operationId: crypto.randomUUID(),
  };
}

export async function registerDiscoveredClient(request: RegisterClientRequest, signal: AbortSignal) {
  const { data, response } = await client.POST('/v1/inventory/client:register', { body: request, signal });
  if (!response.ok) throw new ControlError(response.status);
  const subject = data?.subject;
  if (!subject || data?.operationId !== request.operationId ||
      subject.tenantId !== request.tenantId || subject.nodeId !== request.nodeId ||
      subject.ingressPointId !== request.ingressPointId || subject.alias !== request.alias ||
      !identifier(subject.subjectId) || subject.managementState !== 'MANAGEMENT_STATE_UNMANAGED') invalid();
  return subject;
}

export function registeredRoleURL(subject: IngressSubject, address?: string, configure = false) {
  const query = new URLSearchParams({
    tenantId: subject.tenantId ?? '', nodeId: subject.nodeId ?? '', roleId: subject.subjectId ?? '',
    ...(address || subject.alias ? { search: address?.split('/')[0] || subject.alias! } : {}),
    ...(configure && { show: 'policy' }),
  });
  return '/subjects?' + query;
}

export function inventoryMessage(error: unknown): string {
  if (error instanceof ControlError) {
    const messages: Record<number, string> = {
      400: '查询范围或确认内容无效，请检查字段。', 401: '登录已失效，请重新登录。', 403: '当前账户没有此范围的查询或确认权限。',
      409: '列表数据已更新，请返回第一页重新查看后再操作。', 412: '接口采集已过期或当前节点暂不支持此操作，请刷新后重试。', 429: '请求过多，请稍后重试。',
    };
    return messages[error.status] ?? '列表或操作结果暂时无法确认，请稍后重试。';
  }
  return '连接中断或响应无法核验，请稍后重试。';
}
