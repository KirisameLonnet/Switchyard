import createClient from 'openapi-fetch';
import type { components, paths } from './schema.gen';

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
export type Candidate = { encoded: string; digest: string };
const maxIntentBytes = 512 * 1024;
const workID = /^work-[a-f0-9]{64}$/;
const digest = /^[a-f0-9]{64}$/;
const revision = /^[1-9][0-9]{0,19}$/;

const client = createClient<paths>({
  fetch: request => fetch(request, {
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
    signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
  }),
});

export class ControlError extends Error {
  constructor(readonly status: number) {
    super(String(status));
  }
}

function requireSuccess(response: Response): void {
  if (!response.ok) throw new ControlError(response.status);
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
      case 412: return '候选策略无法使用当前编译依据生成计划。';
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

export async function getIntent(scope: Scope): Promise<CurrentIntent> {
  const { data, response } = await client.GET('/v1/current-intent', { params: { query: scope } });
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
  const { data, response } = await client.POST('/v1/intent:preview', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId, expectedRevision: current.revision,
      candidate: candidate.encoded,
    },
  });
  requireSuccess(response);
  if (!data?.difference || data.tenantId !== current.tenantId || data.resourceId !== current.resourceId ||
      data.baselineRevision !== current.revision || data.baselineDigest !== current.sha256 ||
      data.candidateDigest !== candidate.digest || (data.planHash && !digest.test(data.planHash))) invalidResult();
  return data;
}

export async function submitIntent(current: CurrentIntent, candidate: Candidate, requestId: string, planHash?: string): Promise<Work> {
  const { data, response } = await client.POST('/v1/intent:submit', {
    body: {
      tenantId: current.tenantId, resourceId: current.resourceId, expectedRevision: current.revision,
      requestId, idempotencyKey: requestId, intentJson: candidate.encoded, planHash: planHash || undefined,
    },
  });
  requireSuccess(response);
  if (!data?.revision || !revision.test(data.revision) || BigInt(data.revision) !== BigInt(current.revision) + 1n ||
      !data.workId || !workID.test(data.workId)) invalidResult();
  return { revision: data.revision, workId: data.workId, planHash };
}

export async function getWork(scope: Scope, work: Work): Promise<Work> {
  const { data, response } = await client.GET('/v1/commit-work', {
    params: { query: { tenantId: scope.tenantId, resourceId: scope.resourceId, workId: work.workId } },
  });
  requireSuccess(response);
  if (data?.workId !== work.workId || data.revision !== work.revision ||
      data.tenantId !== scope.tenantId || data.resourceId !== scope.resourceId || (data.planHash || '') !== (work.planHash || '') ||
      (work.planHash ? !data.artifactDigest || !digest.test(data.artifactDigest) : !!data.artifactDigest)) invalidResult();
  return work;
}

export async function logout(): Promise<void> {
  const response = await fetch('/self-service/logout', {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  requireSuccess(response);
  if (response.status !== 204) invalidResult();
}
