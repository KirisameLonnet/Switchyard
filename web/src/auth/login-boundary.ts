// The proxy and Kratos remain trusted authorities. This boundary confines the
// deliberately narrow password-only browser flow to their shared origin.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LIMIT = 128 * 1024;
const ERROR = '登录服务不可用，请稍后重试。';
const REQUEST_TIMEOUT_MS = 15000;

type Node = { type?: unknown; group?: unknown; attributes?: Record<string, unknown>; messages?: unknown; meta?: unknown };
type Flow = { id?: unknown; type?: unknown; return_to?: unknown; request_url?: unknown; ui?: { action?: unknown; method?: unknown; nodes?: unknown } };

export function flowID(search: string): string | null {
  const params = new URLSearchParams(search);
  if ([...params.keys()].some(key => key !== 'flow') || params.getAll('flow').length > 1) throw new Error(ERROR);
  const id = params.get('flow');
  if (id !== null && !UUID.test(id)) throw new Error(ERROR);
  return id;
}

function sameURL(value: unknown, origin: string, path: string, query: [string, string] | null): boolean {
  if (typeof value !== 'string' || value.length > 4096) return false;
  try {
    const u = new URL(value, origin);
    const params = [...u.searchParams.entries()];
    return u.origin === origin && !u.username && !u.password && !u.hash && u.pathname === path &&
      (query ? params.length === 1 && params[0][0] === query[0] && params[0][1] === query[1] : params.length === 0);
  } catch { return false; }
}

function validMessage(value: unknown): boolean {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const m = value as Record<string, unknown>;
  return typeof m.id === 'number' && Number.isSafeInteger(m.id) && typeof m.text === 'string' && m.text.length <= 4096 &&
    (m.type === 'info' || m.type === 'error' || m.type === 'success');
}

export function validateFlow(value: unknown, id: string, origin: string): boolean {
  if (!value || typeof value !== 'object') return false;
  const flow = value as Flow;
  const flowKeys = new Set(['id', 'organization_id', 'type', 'expires_at', 'issued_at', 'request_url', 'ui', 'created_at', 'updated_at', 'refresh', 'requested_aal', 'state']);
  if (Object.keys(flow).some(key => !flowKeys.has(key))) return false;
  if (!UUID.test(id) || flow.id !== id || flow.type !== 'browser' || flow.return_to != null ||
      !sameURL(flow.request_url, origin, '/self-service/login/browser', null) || !flow.ui ||
      flow.ui.method !== 'POST' || !sameURL(flow.ui.action, origin, '/self-service/login', ['flow', id]) ||
      !Array.isArray(flow.ui.nodes) || flow.ui.nodes.length !== 4) return false;
  const expected: Record<string, [string, string]> = {
    csrf_token: ['default', 'hidden'], identifier: ['default', 'text'],
    password: ['password', 'password'], method: ['password', 'submit'],
  };
  const seen = new Set<string>();
  for (const node of flow.ui.nodes as Node[]) {
    const a = node?.attributes;
    if (!Array.isArray(node?.messages) || !node.messages.every(validMessage) || !node.meta || typeof node.meta !== 'object' || Array.isArray(node.meta)) return false;
    const label = (node.meta as Record<string, unknown>).label;
    if (label != null && !validMessage(label)) return false;
    if (node?.type !== 'input' || !a || typeof a.name !== 'string' || !Object.hasOwn(expected, a.name) || seen.has(a.name)) return false;
    const allowed = new Set(['name', 'type', 'value', 'required', 'disabled', 'node_type', 'autocomplete']);
    if (Object.keys(a).some(key => !allowed.has(key))) return false;
    if (a.required != null && typeof a.required !== 'boolean') return false;
    if (a.autocomplete != null && (a.name !== 'password' || a.autocomplete !== 'current-password')) return false;
    if (a.name === 'identifier' && a.value != null && (typeof a.value !== 'string' || a.value.length > 1024)) return false;
    if (a.name === 'password' && a.value != null) return false;
    const [group, type] = expected[a.name];
    if (node.group !== group || a.type !== type || a.node_type !== 'input' || a.disabled !== false) return false;
    if (a.name === 'csrf_token' && (typeof a.value !== 'string' || !a.value || a.value.length > 4096)) return false;
    if (a.name === 'method' && a.value !== 'password') return false;
    seen.add(a.name);
  }
  return seen.size === 4;
}

async function boundedJSON(response: Response, signal: AbortSignal): Promise<unknown> {
  if (!response.headers.get('content-type')?.toLowerCase().startsWith('application/json') || !response.body) throw new Error(ERROR);
  const reader = response.body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener('abort', cancel, { once: true });
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    if (signal.aborted) throw new Error(ERROR);
    while (true) {
      const part = await reader.read();
      if (signal.aborted) throw new Error(ERROR);
      if (part.done) break;
      size += part.value.length;
      if (size > LIMIT) throw new Error(ERROR);
      chunks.push(part.value);
    }
  } finally { signal.removeEventListener('abort', cancel); cancel(); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

// A hostile or broken stream may never finish cancelling. Start cleanup but
// do not wait for it; request completion and the deadline stay bounded.
function cancelBody(response: Response): void {
  try { void response.body?.cancel().catch(() => {}); } catch { /* cleanup only */ }
}

// Bound the entire operation, including response streaming and a fetcher that
// does not promptly honor abort. The caller's and Request's signals are both
// honored, and neither signal can replace our own deadline.
async function requestJSON(input: RequestInfo | URL, init: RequestInit, fetcher: typeof fetch, accept: (response: Response) => boolean, signals: (AbortSignal | null | undefined)[]): Promise<{ response: Response; body: unknown }> {
  const controller = new AbortController();
  const abort = () => controller.abort();
  const unique = [...new Set(signals.filter((signal): signal is AbortSignal => signal != null))];
  const aborted = new Promise<never>((_resolve, reject) => controller.signal.addEventListener('abort', () => reject(new Error(ERROR)), { once: true }));
  for (const signal of unique) {
    if (signal.aborted) abort();
    else signal.addEventListener('abort', abort, { once: true });
  }
  const timer = setTimeout(abort, REQUEST_TIMEOUT_MS);
  try {
    const work = (async () => {
      if (controller.signal.aborted) throw new Error(ERROR);
      const response = await fetcher(input, { ...init, signal: controller.signal });
      if (controller.signal.aborted || !accept(response)) {
        cancelBody(response);
        throw new Error(ERROR);
      }
      try {
        return { response, body: await boundedJSON(response, controller.signal) };
      } catch (error) {
        cancelBody(response);
        throw error;
      }
    })();
    return await Promise.race([work, aborted]);
  } finally {
    clearTimeout(timer);
    for (const signal of unique) signal.removeEventListener('abort', abort);
    abort();
  }
}

export async function startFlow(origin: string, fetcher: typeof fetch = fetch, signal?: AbortSignal): Promise<unknown> {
  const { body: flow } = await requestJSON(new URL('/self-service/login/browser', origin), { method: 'GET', credentials: 'same-origin', redirect: 'error', headers: { Accept: 'application/json' }, cache: 'no-store' }, fetcher, response => response.ok, [signal]);
  const id = (flow as Flow | null)?.id;
  if (typeof id !== 'string' || !validateFlow(flow, id, origin)) throw new Error(ERROR);
  return flow;
}

export async function readFlow(id: string, origin: string, fetcher: typeof fetch = fetch, signal?: AbortSignal): Promise<unknown> {
  const url = new URL('/self-service/login/flows', origin);
  url.searchParams.set('id', id);
  const { body: flow } = await requestJSON(url, { method: 'GET', credentials: 'same-origin', redirect: 'error', headers: { Accept: 'application/json' }, cache: 'no-store' }, fetcher, response => response.ok, [signal]);
  if (!validateFlow(flow, id, origin)) throw new Error(ERROR);
  return flow;
}

// Elements can navigate directly from success or error JSON, and can replace
// its flow on 400. Only allow an exact login submission, validate replacement
// flows, and convert successful navigation to the fixed same-origin page.
export function loginFetch(id: string, origin: string, fetcher: typeof fetch = fetch, signal?: AbortSignal): typeof fetch {
  return async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!sameURL(url, origin, '/self-service/login', ['flow', id]) || init?.method !== 'POST') throw new Error(ERROR);
    const requestSignal = input instanceof Request ? input.signal : undefined;
    const { response, body } = await requestJSON(input, { ...init, credentials: 'same-origin', redirect: 'error', cache: 'no-store' }, fetcher, response => response.status === 200 || response.status === 400, [signal, init?.signal, requestSignal]);
    if (response.status === 400) {
      if (!validateFlow(body, id, origin)) throw new Error(ERROR);
    } else {
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error(ERROR);
      const result = body as Record<string, unknown>;
      const session = result.session as { active?: unknown; identity?: { id?: unknown } } | undefined;
      if (!session || session.active !== true || typeof session.identity?.id !== 'string' || !UUID.test(session.identity.id)) throw new Error(ERROR);
      if (result.continue_with != null) {
        if (!Array.isArray(result.continue_with) || result.continue_with.length > 1) throw new Error(ERROR);
        if (result.continue_with.length === 1) {
          const action: unknown = result.continue_with[0];
          if (!action || typeof action !== 'object' || Array.isArray(action)) throw new Error(ERROR);
          const item = action as Record<string, unknown>;
          if (Object.keys(item).length !== 2 || item.action !== 'redirect_browser_to' || item.redirect_browser_to !== `${origin}/done`) throw new Error(ERROR);
        }
      }
      // This controls navigation only; the application has not authenticated
      // or authorized the session. No upstream redirect is followed.
      result.continue_with = [{ action: 'redirect_browser_to', redirect_browser_to: `${origin}/login?completed=1` }];
    }
    return new Response(JSON.stringify(body), { status: response.status, headers: { 'Content-Type': 'application/json' } });
  };
}
