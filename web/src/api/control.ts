import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';
import { readBindingInstallation } from './binding-installation';
import type { BindingInstallation } from './binding-installation';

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
    protocols?: number[];
    destinationPorts?: { first: number; last: number }[];
    [key: string]: unknown;
  };
  action: { kind: 'block' | 'route'; egress?: string; alternatives?: string[] };
};
export type Intent = {
  schemaVersion: 'switchyard.intent.v1';
  tenantId: string;
  defaultAction: Rule['action'];
  rules: Rule[];
  addressGroups: unknown[];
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
};
export type Installation = {
  phase: NodeInstallationPhase | 'partial';
  desiredRevision?: string;
  nodes: NodeInstallation[];
};
export type VerifiedWork = WorkSummary & { configurationRevision?: string; installation?: Installation; bindingInstallation?: BindingInstallation };
export type Candidate = { encoded: string; digest: string };
type CompilationFailure = { code: string; field?: string; nodeId?: string };
const maxIntentBytes = 512 * 1024;
const workID = /^work-[a-f0-9]{64}$/;
const digest = /^[a-f0-9]{64}$/;
const revision = /^[1-9][0-9]{0,19}$/;
const maxRevision = (1n << 64n) - 1n;
const workPageSize = 4;
const compileMessages = new Map([
  ['invalid-intent', '候选规则无法编译。'],
  ['unsupported-capability', '节点缺少这条策略所需的能力。'],
  ['ambiguous-identity', '同一入口存在无法区分的源身份。'],
  ['unreachable-path', '缺少完整的转发或回程证明。'],
  ['ownership-conflict', '原生资源的归属或租约冲突。'],
  ['stale-input', '编译依据无效或不完整。'],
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
  const { compileCode, compileField, compileNodeId } = value.metadata;
  if (typeof compileCode !== 'string' || !compileMessages.has(compileCode)) return undefined;
  const location = (entry: unknown) =>
    typeof entry === 'string' && /^[a-zA-Z0-9_.-]{1,160}$/.test(entry) ? entry : undefined;
  return { code: compileCode, field: location(compileField), nodeId: location(compileNodeId) };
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
        if (!diagnostic || !message) return '候选策略无法使用当前编译依据生成计划。';
        const fields = [diagnostic.nodeId && `节点 ${diagnostic.nodeId}`, diagnostic.field].filter(Boolean);
        return fields.length ? `${message}（${fields.join('，')}）` : message;
      }
      case 429: return '请求过多，请稍后重试。';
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
    ids.add(item.id);
    orders.add(item.order);
  }
  return true;
}

function validAction(value: unknown): value is Rule['action'] {
  return record(value) && (value.kind === 'block' || (value.kind === 'route' && typeof value.egress === 'string'));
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

export async function getIntent(scope: Scope, signal?: AbortSignal): Promise<CurrentIntent> {
  const { data, response } = await client.GET('/v1/current-intent', { params: { query: scope }, signal });
  requireSuccess(response);
  if (!data?.revision || !revision.test(data.revision) || !data.sha256 || !digest.test(data.sha256) ||
      !data.intentJson || data.intentJson.length > Math.ceil(maxIntentBytes / 3) * 4 ||
      data.tenantId !== scope.tenantId || data.resourceId !== scope.resourceId) invalidResult();
  const bytes = Uint8Array.from(atob(data.intentJson), value => value.charCodeAt(0));
  if (bytes.length > maxIntentBytes || await hash(bytes) !== data.sha256) invalidResult();
  const intent: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!intentShape(intent, scope.tenantId)) invalidResult();
  return { ...scope, revision: data.revision, sha256: data.sha256, intent };
}

export async function previewIntent(current: CurrentIntent, candidate: Candidate): Promise<Preview> {
  const { data, error, response } = await client.POST('/v1/intent:preview', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId, expectedRevision: current.revision,
      candidate: candidate.encoded,
    },
  });
  requireSuccess(response, error);
  if (!data?.difference || data.tenantId !== current.tenantId || data.resourceId !== current.resourceId ||
      data.baselineRevision !== current.revision || data.baselineDigest !== current.sha256 ||
      data.candidateDigest !== candidate.digest || (data.planHash && !digest.test(data.planHash))) invalidResult();
  return data;
}

export async function submitIntent(current: CurrentIntent, candidate: Candidate, requestId: string, planHash?: string): Promise<Work> {
  const { data, error, response } = await client.POST('/v1/intent:submit', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId, expectedRevision: current.revision,
      requestId, idempotencyKey: requestId, intentJson: candidate.encoded, planHash: planHash || undefined,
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
      nodes.push({ ...scope, phase, confirmedRevision: observed, observedDigest });
    } else {
      nodes.push({ ...scope, phase: phase === 'awaiting' && observed === undefined && observedDigest === undefined && reason === undefined ? 'awaiting' : 'unknown' });
    }
  }
  const confirmed = nodes.filter(node => node.phase === 'confirmed').length;
  const aggregate = desired !== submitted ? 'superseded' : nodes.some(node => node.phase === 'conflicted') ? 'conflicted' :
    nodes.some(node => node.phase === 'unknown') ? 'unknown' :
    confirmed === nodes.length ? 'confirmed' : confirmed > 0 ? 'partial' : 'awaiting';
  return { phase: installationPhase(value.phase) === aggregate ? aggregate : 'unknown', desiredRevision: desired, nodes };
}

export async function logout(): Promise<void> {
  const response = await fetch('/self-service/logout', {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  requireSuccess(response);
  if (response.status !== 204) invalidResult();
}
