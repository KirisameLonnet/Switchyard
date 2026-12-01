import createClient from 'openapi-fetch';
import { useEffect, useState } from 'react';
import type { components, paths } from './schema.gen';
import { ControlError } from './control';

type Schema = components['schemas'];
export type ConsoleTenant = Schema['switchyard.v1.ConsoleTenant'] & { tenantId: string; authorizationRevision: string };
export type ConsoleResource = Schema['switchyard.v1.ConsoleResource'] & { resourceId: string; operations: string[] };
export type ConsoleDirectory = {
  tenantId: string; displayName?: string; tenants: ConsoleTenant[]; resources: ConsoleResource[];
  loading: boolean; complete: boolean; problem?: unknown;
};
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(12000)]),
}) });
const id = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && value.length <= 1024;
const revision = (value: unknown): value is string => typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) < (1n << 64n);

export async function readConsoleDirectory(requestedTenant: string, signal: AbortSignal): Promise<ConsoleDirectory> {
  const tenants = await client.GET('/v1/console/tenants', { signal });
  if (!tenants.response.ok) throw new ControlError(tenants.response.status);
  if (!Array.isArray(tenants.data?.tenants) || typeof tenants.data.complete !== 'boolean' ||
      tenants.data.tenants.some(t => !id(t.tenantId) || !revision(t.authorizationRevision))) throw new Error('Invalid tenant directory');
  const tenantId = requestedTenant || tenants.data.tenants[0]?.tenantId || '';
  const base: ConsoleDirectory = { tenantId, tenants: tenants.data.tenants as ConsoleTenant[], resources: [], loading: false, displayName: tenants.data.displayName, complete: tenants.data.complete };
  if (!tenantId) return base;
  const resources = await client.GET('/v1/console/resources', { params: { query: { tenantId } }, signal });
  if (!resources.response.ok) throw new ControlError(resources.response.status);
  if (resources.data?.tenantId !== tenantId || !revision(resources.data.authorizationRevision) || !Array.isArray(resources.data.resources) ||
      resources.data.resources.some(r => !id(r.resourceId) || !Array.isArray(r.operations) || r.operations.some(op => !id(op)) ||
        (r.revision !== undefined && !revision(r.revision)))) throw new Error('Invalid resource directory');
  return { ...base, resources: resources.data.resources as ConsoleResource[] };
}

export function useConsoleDirectory() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  useEffect(() => {
    const controller = new AbortController();
    const tenantId = new URLSearchParams(location.search).get('tenantId') ?? '';
    readConsoleDirectory(tenantId, controller.signal).then(next => {
      if (!controller.signal.aborted) setDirectory(next);
    }).catch(problem => {
      if (controller.signal.aborted) return;
      setDirectory({ tenantId, tenants: [], resources: [], loading: false, complete: false, problem });
      if (problem instanceof ControlError && problem.status === 401) location.replace('/login');
    });
    return () => controller.abort();
  }, []);
  return directory;
}
