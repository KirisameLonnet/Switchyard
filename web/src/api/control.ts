import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { readBindingInstallation } from './binding-installation';
import type { BindingInstallation } from './binding-installation';
import type { DomainGroupReference } from './domain-groups';
import { validServiceGroup, type ServiceGroupReference } from './service-group';
import type { EgressGroupReference } from './object-selection-group';

export type Scope = { tenantId: string; resourceId: string };
type Selection = { tenantId: string; groupId: string };
export type Rule = {
  id: string;
  order: number;
  match: {
    sources?: string[];
    destinations?: string[];
    sourceGroups?: Selection[];
    destinationGroups?: Selection[];
    destinationDomainGroups?: DomainGroupReference[];
    serviceGroup?: ServiceGroupReference;
    protocols?: number[];
    destinationPorts?: { first: number; last: number }[];
    [key: string]: unknown;
  };
  action: { kind: 'block' | 'route'; egress?: string; alternatives?: string[]; egressGroup?: EgressGroupReference };
};
export type AddressGroup = {
  tenantId: string;
  id: string;
  library?: { tenantId: string; libraryId: string; revision: string; sha256: string };
  members: { id: string; prefix?: string; group?: { tenantId: string; groupId: string } }[];
};
export type Intent = {
  schemaVersion: 'switchyard.intent.v1';
  tenantId: string;
  defaultAction: Rule['action'];
  rules: Rule[];
  addressGroups: AddressGroup[];
  openWrtDnsWithdrawn?: boolean;
};
export type CurrentIntent = Scope & {
  revision: string;
  sha256: string;
  intent: Intent;
};
export type Preview = components['schemas']['switchyard.v1.PreviewIntentResponse'];
export type Work = { revision: string; workId: string; planHash?: string };
export type WorkSummary = Work & { artifactDigest?: string };
export type WorkHistoryPage = { items: WorkSummary[]; nextBeforeRevision?: string };
export type NodeInstallationPhase = 'awaiting' | 'confirmed' | 'superseded' | 'unknown' | 'conflicted';
export type NodeConflictReason = 'nftables-attachment-changed' | 'nftables-owned-chain-changed' | 'routed-dependency-held' | 'opnsense-owned-gateway-changed';
export type NodeInstallation = {
  nodeId: string;
  namespaceId: string;
  phase: NodeInstallationPhase;
  confirmedRevision?: string;
  observedDigest?: string;
  conflictReason?: NodeConflictReason;
  nativeHealth?: 'unobserved' | 'fresh' | 'stale' | 'unknown';
  nativeObservedAt?: string;
};
export type InstallationStage = {
  nodeId: string;
  namespaceId: string;
  stage: 'prepare-egress' | 'prepare-return' | 'protect-ingress' | 'activate-ingress';
  state: 'waiting' | 'running' | 'unknown' | 'confirmed' | 'failed';
  observedAt?: string;
  failure?: { code: string; summary: string; at: string };
  waiting?: string;
};
export type Installation = {
  phase: NodeInstallationPhase | 'partial';
  desiredRevision?: string;
  nodes: NodeInstallation[];
  stages?: InstallationStage[];
};
export type VerifiedWork = WorkSummary & { configurationRevision?: string; installation?: Installation; bindingInstallation?: BindingInstallation };
export type Candidate = { encoded: string; digest: string };
type CompilationFailure = { code: string; field?: string; nodeId?: string; missingSuffixes?: string; nativeSummary?: string };
const resolverForwardingMissing = 'resolver-forwarding-missing';
const maxIntentBytes = 512 * 1024;
const workID = /^work-[a-f0-9]{64}$/;
const digest = /^[a-f0-9]{64}$/;
const revision = /^[1-9][0-9]{0,19}$/;
const maxRevision = (1n << 64n) - 1n;
const workPageSize = 4;
const pfContinuationMessages = new Map([
  ['pf-continuation-capability-required', 'OPNsense 节点版本过旧，请先升级节点代理，再重新预览。'],
  ['pf-continuation-retained-mesh-changed', '无法确认跨站路径可以原样保留，请刷新策略后重新预览。'],
  ['pf-continuation-predecessor-inactive', '请等待 OPNsense 确认当前跨站配置，再重试。'],
  ['pf-continuation-scope-retired', '这台 OPNsense 节点已停用。请先接入新节点，再重新绑定并发布。'],
  ['pf-continuation-retained-peer-not-ready', '请等待跨站对端重新确认转发状态，再重试。'],
  ['pf-continuation-peer-refresh-timeout', '跨站对端未及时确认转发状态，请检查 OpenWrt 节点连接。'],
]);
const compileMessages = new Map([
  ...pfContinuationMessages,
  ['invalid-intent', '规则配置有误，无法生成下发方案，请检查规则字段。'],
  ['unsupported-capability', '节点缺少这条策略所需的能力。'],
  ['ambiguous-identity', '同一入口存在无法区分的源身份。'],
  ['unreachable-path', '缺少完整的去程或回程路径信息，请核对链路后重试。'],
  ['ownership-conflict', '节点上的接口或出口配置已被其他策略占用，请检查冲突后重试。'],
  ['stale-input', '策略依赖的节点或对象信息已过期，请刷新后重新预览。'],
  ['native-preparation-required', '需要重新核对节点配置。'],
  ['native-preflight-failed', '节点未通过变更预检，请检查接口和出口状态。'],
  ['mesh-native-target-in-use', '出口节点已由其他策略管理'],
  ['mesh-device-withdrawal-unavailable', '暂时无法单独撤下这台设备。'],
  ['mesh-retired-role', '策略仍引用已停用节点上的设备。请移除旧引用并选择新节点上已登记的设备。'],
  ['mesh-rebind-required', '这条策略包含已随节点停用撤下的路径。请显式确认用当前设备替换旧路径。'],
  ['mesh-retirement-unverified', '旧节点停用收尾尚未完成，请等待对端路由器完成清理后再试。'],
  ['openwrt-forwarding-zone-unavailable', '节点防火墙未放行此隧道的转发流量'],
  [resolverForwardingMissing, '请在 OPNsense 的 Unbound 中将托管域名转发到接入接口的 Dnsmasq。'],
  ['opnsense-dns-alias-expiry-unsupported', '请将 OPNsense DNS 别名的空闲清理时限设为至少 3600 秒，再重新预览。'],
  ['device-source-unverified', '无法核对设备当前的接入接口或地址，请检查设备连接后重新预览。'],
  ['unknown-egress', '出口状态无法确认。'],
  ['compile-limit-exceeded', '策略的流量分类超出编译上限。'],
]);

const client = createClient<paths>({
  fetch: request => fetch(request, {
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
    signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
  }),
});

export class ControlError extends Error {
  constructor(readonly status: number, readonly compilation?: CompilationFailure) {
    super(String(status));
  }
}

function compilationFailure(value: unknown): CompilationFailure | undefined {
  if (!record(value) || value.reason !== 'PLAN_REJECTED' || !record(value.metadata)) return undefined;
  const { compileCode, compileField, compileNodeId, missingSuffixes, nativeCode, nativeSummary } = value.metadata;
  if (typeof compileCode !== 'string' || !compileMessages.has(compileCode)) return undefined;
  const location = (entry: unknown) =>
    typeof entry === 'string' && /^[a-zA-Z0-9_.-]{1,160}$/.test(entry) ? entry : undefined;
  return { code: compileCode, field: location(compileField), nodeId: location(compileNodeId),
    nativeSummary: compileCode === 'native-preparation-required' && /^openwrt-terminal-[a-z-]+$/.test(location(nativeCode) ?? '') &&
      typeof nativeSummary === 'string' && nativeSummary.length <= 160 ? nativeSummary : undefined,
    missingSuffixes: compileCode === resolverForwardingMissing ? forwardingSuffixes(missingSuffixes) : undefined };
}

function forwardingSuffixes(value: unknown): string | undefined {
  return typeof value === 'string' && value.length <= 2048 && /^[a-z0-9.-]+(,[a-z0-9.-]+)*$/.test(value)
    ? value.split(',').join('、') : undefined;
}

export function requireSuccess(response: Response, body?: unknown): void {
  if (!response.ok) throw new ControlError(response.status, response.status === 412 ? compilationFailure(body) : undefined);
}

function invalidResult(): never {
  throw new Error('Invalid control plane response');
}

export function controlMessage(error: unknown): string {
  if (error instanceof ControlError) {
    switch (error.status) {
      case 400: return '请求或规则无效，请检查资源和规则字段。';
      case 401: return '登录已失效，请重新登录。';
      case 403: return '当前账户没有访问此资源的权限。';
      case 404: return '未找到该资源。';
      case 409: return '当前版本已变化。请重新读取策略后再预览。';
      case 412: {
        const diagnostic = error.compilation;
        const message = diagnostic && compileMessages.get(diagnostic.code);
        if (!diagnostic || !message) return '无法根据当前配置生成下发方案，请刷新后重新预览。';
        if (diagnostic.nativeSummary) return diagnostic.nativeSummary;
        if (diagnostic.code === resolverForwardingMissing && diagnostic.missingSuffixes) return `${message}未核实的域名后缀包括 ${diagnostic.missingSuffixes}。`;
        if (diagnostic.code === 'stale-input' && diagnostic.field === 'serviceGroup') return '无法核对所选服务组，请重新选择版本。';
        if (diagnostic.code === 'stale-input' && diagnostic.field === 'libraryGroup') return '无法核对所选对象分组，请重新选择版本。';
        if (diagnostic.code === 'stale-input' && diagnostic.field === 'roleGroup') return '所选设备已不可用，请重新选择分组成员。';
        if (diagnostic.code === 'stale-input' && diagnostic.field === 'egressGroup') return '所选出口已不可用，请重新选择分组成员。';
        return message;
      }
      case 429: return '请求过多，请稍后重试。';
      case 504: return '节点未在预检期限内响应，请检查节点连接后重试。';
    }
  }
  return '结果暂时无法确认，请稍后重试。';
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function intentShape(value: unknown, tenant: string): value is Intent {
  if (!record(value) || value.schemaVersion !== 'switchyard.intent.v1' || value.tenantId !== tenant ||
      !Array.isArray(value.rules) || !Array.isArray(value.addressGroups) || !validAction(value.defaultAction)) return false;
  if (value.openWrtDnsWithdrawn !== undefined && typeof value.openWrtDnsWithdrawn !== 'boolean') return false;
  if (value.openWrtDnsWithdrawn && (value.rules.length || value.addressGroups.length || value.defaultAction.kind !== 'block')) return false;
  if (value.addressGroups.some(group => !record(group) || group.tenantId !== tenant || typeof group.id !== 'string' || !group.id ||
      group.library !== undefined && (!record(group.library) || group.library.tenantId !== tenant || typeof group.library.libraryId !== 'string' ||
        typeof group.library.revision !== 'string' || !revision.test(group.library.revision) || typeof group.library.sha256 !== 'string' || !digest.test(group.library.sha256)) ||
      !Array.isArray(group.members) || group.members.some(member => !record(member) || typeof member.id !== 'string' ||
        (typeof member.prefix === 'string') === (record(member.group) && typeof member.group.groupId === 'string')))) return false;
  const ids = new Set<string>();
  const orders = new Set<number>();
  for (const item of value.rules) {
    if (!record(item) || typeof item.id !== 'string' || item.id.length === 0 || ids.has(item.id) ||
        typeof item.order !== 'number' || !Number.isSafeInteger(item.order) || orders.has(item.order) ||
        !record(item.match) || !validAction(item.action)) return false;
    for (const field of ['sources', 'destinations']) {
      const addresses = item.match[field];
      if (addresses !== undefined && (!Array.isArray(addresses) || addresses.some(value => typeof value !== 'string'))) return false;
    }
    for (const field of ['sourceGroups', 'destinationGroups']) {
      const groups = item.match[field];
      if (groups !== undefined && (!Array.isArray(groups) ||
          groups.some(group => !record(group) || group.tenantId !== tenant || typeof group.groupId !== 'string'))) return false;
    }
    const domains = item.match.destinationDomainGroups;
    if (domains !== undefined && (!Array.isArray(domains) || domains.some(ref => !record(ref) ||
      ref.tenantId !== tenant || typeof ref.libraryId !== 'string' || typeof ref.groupId !== 'string' ||
      typeof ref.revision !== 'string' || !revision.test(ref.revision) || typeof ref.sha256 !== 'string' || !digest.test(ref.sha256)))) return false;
    const service = item.match.serviceGroup;
    if (service !== undefined && (!record(service) || service.tenantId !== tenant || typeof service.libraryId !== 'string' || !service.libraryId ||
      typeof service.revision !== 'string' || service.revision === '0' || !revision.test(service.revision) || BigInt(service.revision) >= 1n << 64n ||
      typeof service.sha256 !== 'string' || !digest.test(service.sha256) || !validServiceGroup(service.definition))) return false;
    ids.add(item.id);
    orders.add(item.order);
  }
  return true;
}

function validAction(value: unknown): value is Rule['action'] {
  if (!record(value)) return false;
  const group = value.egressGroup;
  if (value.kind === 'block') return group === undefined;
  return value.kind === 'route' && typeof value.egress === 'string' && (group === undefined || record(group) &&
    typeof group.tenantId === 'string' && typeof group.libraryId === 'string' && typeof group.groupId === 'string' &&
    typeof group.revision === 'string' && revision.test(group.revision) && group.revision !== '0' && typeof group.sha256 === 'string' && digest.test(group.sha256));
}

async function hash(bytes: Uint8Array<ArrayBuffer>) {
  const sum = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(sum, byte => byte.toString(16).padStart(2, '0')).join('');
}

export async function encodeCandidate(intent: Intent): Promise<Candidate> {
  const bytes = new TextEncoder().encode(JSON.stringify(intent));
  if (bytes.length > maxIntentBytes) throw new ControlError(400);
  let binary = '';
  for (let index = 0; index < bytes.length; index += 16384) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 16384));
  }
  return { encoded: btoa(binary), digest: await hash(bytes) };
}

export async function getIntent(scope: Scope, signal?: AbortSignal, publishedRevision?: string): Promise<CurrentIntent> {
  if (publishedRevision !== undefined && (!revision.test(publishedRevision) || BigInt(publishedRevision) > maxRevision)) throw new ControlError(400);
  const query = { ...scope, ...(publishedRevision !== undefined ? { revision: publishedRevision } : {}) };
  const { data, response } = await client.GET('/v1/current-intent', { params: { query }, signal });
  requireSuccess(response);
  if (!data?.revision || !revision.test(data.revision) || !data.sha256 || !digest.test(data.sha256) ||
      BigInt(data.revision) > maxRevision || publishedRevision !== undefined && data.revision !== publishedRevision ||
      !data.intentJson ||
      data.tenantId !== scope.tenantId || data.resourceId !== scope.resourceId) invalidResult();
  return { ...scope, revision: data.revision, sha256: data.sha256, intent: await decodeIntent(scope.tenantId, data.intentJson, data.sha256) };
}

export async function decodeIntent(tenantId: string, encoded: string, sha256: string): Promise<Intent> {
  if (!digest.test(sha256) || encoded.length > Math.ceil(maxIntentBytes / 3) * 4) invalidResult();
  const bytes = Uint8Array.from(atob(encoded), value => value.charCodeAt(0));
  if (bytes.length > maxIntentBytes || await hash(bytes) !== sha256) invalidResult();
  const intent: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!intentShape(intent, tenantId)) invalidResult();
  return intent;
}

export async function previewIntent(current: CurrentIntent, candidate: Candidate, expectedInputGeneration?: string): Promise<Preview> {
  const { data, error, response } = await client.POST('/v1/intent:preview', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId, candidate: candidate.encoded,
      ...(expectedInputGeneration && { expectedInputGeneration }),
      ...(current.revision === '0' ? { createIfAbsent: true } : { expectedRevision: current.revision }),
    },
  });
  requireSuccess(response, error);
  if (!data || current.revision !== '0' && !data.difference || data.tenantId !== current.tenantId || data.resourceId !== current.resourceId ||
      (data.baselineRevision ?? '0') !== current.revision || (data.baselineDigest ?? '') !== current.sha256 ||
      data.candidateDigest !== candidate.digest || (data.planHash && !digest.test(data.planHash))) invalidResult();
  return data;
}

export async function preparePolicy(current: CurrentIntent, candidate: Candidate, signal: AbortSignal): Promise<void> {
  const scope = { tenantId: current.tenantId, resourceId: current.resourceId };
  const request = { ...scope, expectedRevision: current.revision, candidate: candidate.encoded, operationId: crypto.randomUUID() };
  let start;
  try {
    start = await client.POST('/v1/intent:prepare', { body: request, signal });
  } catch (error) {
    if (signal.aborted) throw error;
    start = await client.POST('/v1/intent:prepare', { body: request, signal });
  }
  requireSuccess(start.response, start.error);
  const id = start.data?.preparationId;
  if (!id || !digest.test(id)) invalidResult();
  let state = start.data;
  const expires = Date.parse(state?.expiresAt ?? '');
  if (!Number.isFinite(expires)) invalidResult();
  while (state?.state === 'pending' && Date.now() < expires) {
    signal.throwIfAborted();
    await new Promise(resolve => setTimeout(resolve, 1500));
    signal.throwIfAborted();
    const { response, error, data }: {
      response: Response; error?: unknown; data?: components['schemas']['switchyard.v1.PolicyPreparationView'];
    } = await client.GET('/v1/intent/preparation', { params: { query: { ...scope, preparationId: id } }, signal });
    requireSuccess(response, error);
    if (data?.preparationId !== id) invalidResult();
    state = data;
  }
  if (state?.state === 'ready') return;
  if (state?.state === 'expired') throw new ControlError(409);
  if (state?.state === 'failed') {
    const failure = state.failureCode || 'unsupported-capability';
    const prefix = resolverForwardingMissing + ':';
    if (failure.startsWith(prefix)) {
      throw new ControlError(412, { code: resolverForwardingMissing, missingSuffixes: forwardingSuffixes(failure.slice(prefix.length)) });
    }
    throw new ControlError(412, { code: failure });
  }
  throw new ControlError(504);
}

export async function submitIntent(current: CurrentIntent, candidate: Candidate, requestId: string, planHash?: string): Promise<Work> {
  const { data, error, response } = await client.POST('/v1/intent:submit', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId,
      requestId, idempotencyKey: requestId, intentJson: candidate.encoded, planHash: planHash || undefined,
      ...(current.revision === '0' ? { createIfAbsent: true } : { expectedRevision: current.revision }),
    },
  });
  requireSuccess(response, error);
  if (!data?.revision || !revision.test(data.revision) || BigInt(data.revision) !== BigInt(current.revision) + 1n ||
      !data.workId || !workID.test(data.workId)) invalidResult();
  return { revision: data.revision, workId: data.workId, planHash };
}

function isRevision(value: unknown): value is string {
  return typeof value === 'string' && revision.test(value) && BigInt(value) <= maxRevision;
}

function readWorkSummary(value: unknown): WorkSummary {
  if (!record(value) || typeof value.workId !== 'string' || !workID.test(value.workId) || !isRevision(value.revision)) invalidResult();
  const planHash = value.planHash === '' ? undefined : value.planHash;
  const artifactDigest = value.artifactDigest === '' ? undefined : value.artifactDigest;
  if (planHash === undefined && artifactDigest === undefined) return { workId: value.workId, revision: value.revision };
  if (typeof planHash !== 'string' || !digest.test(planHash) || typeof artifactDigest !== 'string' || !digest.test(artifactDigest)) invalidResult();
  return { workId: value.workId, revision: value.revision, planHash, artifactDigest };
}

export async function listWork(scope: Scope, beforeRevision?: string, signal?: AbortSignal): Promise<WorkHistoryPage> {
  if (beforeRevision !== undefined && !isRevision(beforeRevision)) throw new ControlError(400);
  const { data, response } = await client.GET('/v1/commit-works', {
    signal,
    params: { query: { tenantId: scope.tenantId, resourceId: scope.resourceId, beforeRevision, pageSize: workPageSize } },
  });
  requireSuccess(response);
  if (data?.tenantId !== scope.tenantId || data.resourceId !== scope.resourceId) invalidResult();
  const rows = data.items === undefined ? [] : data.items;
  if (!Array.isArray(rows) || rows.length > workPageSize) invalidResult();
  const items = rows.map(readWorkSummary);
  const top = beforeRevision === undefined ? BigInt(items[0]?.revision ?? '0') : BigInt(beforeRevision) - 1n;
  const nextBeforeRevision = data.nextBeforeRevision === '0' ? undefined : data.nextBeforeRevision;
  const last = items.at(-1)?.revision;
  const expectedNext = last && BigInt(last) > 1n ? last : undefined;
  if (items.length !== Number(top < BigInt(workPageSize) ? top : BigInt(workPageSize)) ||
      items.some((row, index) => BigInt(row.revision) !== top - BigInt(index)) ||
      new Set(items.map(row => row.workId)).size !== items.length || nextBeforeRevision !== expectedNext) invalidResult();
  return { items, nextBeforeRevision };
}

export async function getWork(scope: Scope, workId: string, expected?: WorkSummary, signal?: AbortSignal): Promise<VerifiedWork> {
  if (!workID.test(workId)) throw new ControlError(400);
  const { data, response } = await client.GET('/v1/commit-work', {
    signal,
    params: { query: { tenantId: scope.tenantId, resourceId: scope.resourceId, workId } },
  });
  requireSuccess(response);
  return readVerifiedWork(data, scope, workId, expected);
}

export function readVerifiedWork(data: components['schemas']['switchyard.v1.GetCommitWorkResponse'] | undefined, scope: Scope, workId: string, expected?: WorkSummary): VerifiedWork {
  if (data?.tenantId !== scope.tenantId || data.resourceId !== scope.resourceId) invalidResult();
  const summary = readWorkSummary(data);
  const observation = data.routedInstallation ?? undefined;
  const binding = data.roleBindingInstallation ?? undefined;
  if (summary.workId !== workId || summary.planHash === undefined && (observation !== undefined || binding !== undefined) ||
      observation !== undefined && binding !== undefined || binding !== undefined && !/^role-binding-[a-f0-9]{64}$/.test(scope.resourceId) ||
      expected && (summary.workId !== expected.workId || summary.revision !== expected.revision ||
        summary.planHash !== expected.planHash || expected.artifactDigest !== undefined && summary.artifactDigest !== expected.artifactDigest)) invalidResult();
  return {
    ...summary,
    installation: observation === undefined ? undefined : readInstallation(observation, summary.revision),
    bindingInstallation: binding === undefined ? undefined : readBindingInstallation(binding, summary.revision),
  };
}

type WireInstallation = components['schemas']['switchyard.v1.RoutedInstallationStatus'];

function installationPhase(phase: WireInstallation['phase']): Installation['phase'] {
  switch (phase) {
    case 'ROUTED_INSTALLATION_PHASE_AWAITING_CONFIRMATION': return 'awaiting';
    case 'ROUTED_INSTALLATION_PHASE_PARTIAL': return 'partial';
    case 'ROUTED_INSTALLATION_PHASE_CONFIRMED': return 'confirmed';
    case 'ROUTED_INSTALLATION_PHASE_SUPERSEDED': return 'superseded';
    case 'ROUTED_INSTALLATION_PHASE_CONFLICTED': return 'conflicted';
    default: return 'unknown';
  }
}

function readInstallation(value: WireInstallation, submitted: string): Installation {
  const unknown: Installation = { phase: 'unknown', nodes: [] };
  if (!record(value) || typeof value.desiredRevision !== 'string' || !revision.test(value.desiredRevision) ||
      BigInt(value.desiredRevision) < BigInt(submitted) || !Array.isArray(value.nodes) ||
      value.nodes.length === 0 || value.nodes.length > 32) return unknown;
  const desired = value.desiredRevision;
  const nodes: NodeInstallation[] = [];
  const seen = new Set<string>();
  for (const node of value.nodes) {
    if (!record(node) || typeof node.nodeId !== 'string' || !node.nodeId || typeof node.namespaceId !== 'string' ||
        !node.namespaceId) return { ...unknown, desiredRevision: desired };
    const key = JSON.stringify([node.nodeId, node.namespaceId]);
    if (seen.has(key)) return { ...unknown, desiredRevision: desired };
    seen.add(key);
    const phase = installationPhase(node.phase);
    const scope = { nodeId: node.nodeId, namespaceId: node.namespaceId };
    const observed = node.confirmedRevision === '0' ? undefined : node.confirmedRevision;
    const observedDigest = node.observedDigest === '' ? undefined : node.observedDigest;
    const reason = node.conflictReason === '' ? undefined : node.conflictReason;
    const hasObservation = typeof observed === 'string' && revision.test(observed) &&
      BigInt(observed) <= BigInt(desired) && typeof observedDigest === 'string' && digest.test(observedDigest);
    if (hasObservation && phase === 'conflicted' && (reason === 'nftables-attachment-changed' ||
      reason === 'nftables-owned-chain-changed' || reason === 'routed-dependency-held' || reason === 'opnsense-owned-gateway-changed')) {
      nodes.push({ ...scope, phase, confirmedRevision: observed, observedDigest, conflictReason: reason });
    } else if (hasObservation && reason === undefined && (
      phase === 'confirmed' && observed === submitted ||
      phase === 'superseded' && BigInt(observed) > BigInt(submitted) ||
      phase === 'awaiting' && BigInt(observed) < BigInt(submitted)
    )) {
      const at = node.nativeObservedAt;
      const timestamp = typeof at === 'string' && Number.isFinite(Date.parse(at)) ? at : undefined;
      let nativeHealth: NodeInstallation['nativeHealth'];
      if (phase === 'confirmed') {
        switch (node.nativeHealth) {
          case 'ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED': nativeHealth = 'unobserved'; break;
          case 'ROLE_BINDING_NATIVE_HEALTH_FRESH': nativeHealth = timestamp ? 'fresh' : 'unknown'; break;
          case 'ROLE_BINDING_NATIVE_HEALTH_STALE': nativeHealth = timestamp ? 'stale' : 'unknown'; break;
          case 'ROLE_BINDING_NATIVE_HEALTH_UNKNOWN': nativeHealth = 'unknown'; break;
        }
      }
      nodes.push({ ...scope, phase, confirmedRevision: observed, observedDigest, nativeHealth,
        nativeObservedAt: nativeHealth && nativeHealth !== 'unobserved' ? timestamp : undefined });
    } else {
      nodes.push({ ...scope, phase: phase === 'awaiting' && observed === undefined && observedDigest === undefined && reason === undefined ? 'awaiting' : 'unknown' });
    }
  }
  const confirmed = nodes.filter(node => node.phase === 'confirmed').length;
  const aggregate = desired !== submitted ? 'superseded' : nodes.some(node => node.phase === 'conflicted') ? 'conflicted' :
    nodes.some(node => node.phase === 'unknown') ? 'unknown' :
    confirmed === nodes.length ? 'confirmed' : confirmed > 0 ? 'partial' : 'awaiting';
  const stages = readInstallationStages(value.stages, seen);
  return { phase: installationPhase(value.phase) === aggregate ? aggregate : 'unknown', desiredRevision: desired, nodes, stages };
}

function readInstallationStages(input: WireInstallation['stages'], nodes: Set<string>): InstallationStage[] | undefined {
  if (!Array.isArray(input) || !input.length || input.length > 128) return;
  const output: InstallationStage[] = [];
  const stages = new Set<string>();
  for (const item of input) {
    if (!record(item)) return;
    const { nodeId, namespaceId, stage, state, observedAt, failureCode, failureSummary, failureAt, waitingCode, waitingSummary } = item;
    const key = JSON.stringify([nodeId, namespaceId, stage]);
    if (!nodeId || !namespaceId || !nodes.has(JSON.stringify([nodeId, namespaceId])) || stages.has(key) ||
      (stage !== 'prepare-egress' && stage !== 'prepare-return' && stage !== 'protect-ingress' && stage !== 'activate-ingress') ||
      (state !== 'waiting' && state !== 'running' && state !== 'unknown' && state !== 'confirmed' && state !== 'failed') ||
      (state === 'confirmed' ? !observedAt || !Number.isFinite(Date.parse(observedAt)) : !!observedAt)) return;
    let failure: InstallationStage['failure'];
    if (failureCode || failureSummary || failureAt || state === 'failed') {
      if (stage !== 'activate-ingress' || state === 'confirmed' || !failureCode || !/^(opnsense|openwrt)-activation-[a-z-]+$/.test(failureCode) ||
        !failureSummary || failureSummary.length > 350 || !failureAt || !Number.isFinite(Date.parse(failureAt))) return;
      failure = { code: failureCode, summary: failureSummary, at: failureAt };
    }
    if (waitingCode !== undefined || waitingSummary !== undefined) {
      if (stage !== 'activate-ingress' || (state !== 'waiting' && state !== 'failed') ||
        (waitingCode !== 'route-stage-local-observation-window-insufficient' &&
          waitingCode !== 'route-stage-native-protection-window-insufficient' &&
          (!waitingCode || !pfContinuationMessages.has(waitingCode))) || !waitingSummary || waitingSummary.length > 120) return;
    }
    stages.add(key);
    output.push({ nodeId, namespaceId, stage, state, observedAt: observedAt || undefined, failure, waiting: (waitingCode && pfContinuationMessages.get(waitingCode)) || waitingSummary });
  }
  return output;
}

export async function logout(): Promise<void> {
  const response = await fetch('/self-service/logout', {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  requireSuccess(response);
  if (response.status !== 204) invalidResult();
}
