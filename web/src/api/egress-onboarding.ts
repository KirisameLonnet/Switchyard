export const MAX_QUERY_PARAM_LENGTH = 1024;

export type EgressPageIntent = {
  egressId?: string;
  create?: { nodeId?: string };
};

export function egressCreateURL(tenantId: string, nodeId: string): string {
  return `/egresses?${new URLSearchParams({ tenantId, nodeId, create: '1' })}`;
}

export function parseEgressPageIntent(search: string): EgressPageIntent {
  const params = new URLSearchParams(search);
  const egressId = params.get('egressId')?.trim().slice(0, MAX_QUERY_PARAM_LENGTH) ?? '';
  if (egressId) return { egressId };
  const nodeId = params.get('nodeId')?.trim().slice(0, MAX_QUERY_PARAM_LENGTH) ?? '';
  if (params.get('create') === '1' || nodeId) {
    return { create: { ...(nodeId ? { nodeId } : {}) } };
  }
  return {};
}

export function resolveInitialEgressNodeId(
  nodes: readonly { resourceId: string }[],
  initialNodeId?: string,
): string {
  const preferred = initialNodeId?.trim();
  if (preferred && nodes.some(resource => resource.resourceId === preferred)) {
    return preferred;
  }
  return nodes[0]?.resourceId ?? '';
}

export function egressUnavailableTargets(tenantId: string, nodeId?: string, egressId?: string): {
  nodeCheckURL: string;
  crossSiteURL: string;
} {
  return {
    nodeCheckURL: `/subjects?${new URLSearchParams({ tenantId, ...(nodeId ? { nodeId } : {}) })}`,
    crossSiteURL: `/nodes?${new URLSearchParams({ tenantId, view: 'links', ...(egressId ? { egressId } : {}) })}#device-exit-path`,
  };
}
