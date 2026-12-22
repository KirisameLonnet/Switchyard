import type { ObservedInterface } from '../api/inventory';

function normalizedFamilies(families?: string[]): string[] {
  return [...(families ?? [])].sort();
}

function sameObservationScope(previous: ObservedInterface, fresh: ObservedInterface): boolean {
  const prevObs = previous.observation;
  const nextObs = fresh.observation;
  if (!prevObs || !nextObs) return false;
  if (!nextObs.observationSha256 || nextObs.observationSha256 === prevObs.observationSha256) return false;
  if (prevObs.tenantId !== nextObs.tenantId || prevObs.nodeId !== nextObs.nodeId ||
      prevObs.namespaceId !== nextObs.namespaceId || prevObs.ingressPointId !== nextObs.ingressPointId ||
      prevObs.sourceKind !== nextObs.sourceKind || prevObs.sourceKey !== nextObs.sourceKey) {
    return false;
  }
  if (!prevObs.authorityId || prevObs.authorityId !== nextObs.authorityId ||
      !prevObs.authorityEpoch || prevObs.authorityEpoch !== nextObs.authorityEpoch ||
      !prevObs.authorityGeneration || prevObs.authorityGeneration !== nextObs.authorityGeneration ||
      !prevObs.bootId || prevObs.bootId !== nextObs.bootId ||
      !prevObs.nativeVersion || prevObs.nativeVersion !== nextObs.nativeVersion) {
    return false;
  }
  return true;
}

/**
 * Checks whether a refreshed interface row represents the exact same observed
 * interface identity under a newer observation digest, so routine snapshot
 * churn (e.g. WireGuard handshake timestamps) does not break confirmation while
 * any reboot, version, config, name, link, MTU, address-family or revision
 * change still conflicts.
 */
export function sameObservedInterfaceIdentity(previous: ObservedInterface, fresh: ObservedInterface): boolean {
  const prevIface = previous.interface;
  const nextIface = fresh.interface;
  if (!prevIface || !nextIface) return false;
  if (fresh.freshness !== 'INVENTORY_FRESHNESS_FRESH') return false;
  if (!['INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION', 'INVENTORY_IDENTITY_STATE_STALE'].includes(fresh.identityResolution?.state ?? '')) {
    return false;
  }
  if (!sameObservationScope(previous, fresh)) return false;
  const prevRevision = previous.identityResolution?.confirmation?.revision ?? '0';
  const nextRevision = fresh.identityResolution?.confirmation?.revision ?? '0';
  if (prevRevision !== nextRevision) return false;
  if (prevIface.interfaceId !== nextIface.interfaceId ||
      prevIface.identity !== nextIface.identity ||
      (prevIface.nativeConfigId ?? '') !== (nextIface.nativeConfigId ?? '') ||
      prevIface.nativeName !== nextIface.nativeName ||
      (prevIface.nativeDescription ?? '') !== (nextIface.nativeDescription ?? '') ||
      (prevIface.link ?? '') !== (nextIface.link ?? '') ||
      (prevIface.mtu ?? 0) !== (nextIface.mtu ?? 0)) {
    return false;
  }
  const prevFamilies = normalizedFamilies(prevIface.addressFamilies);
  const nextFamilies = normalizedFamilies(nextIface.addressFamilies);
  return prevFamilies.length === nextFamilies.length && prevFamilies.every((family, idx) => family === nextFamilies[idx]);
}

/**
 * Checks whether a refreshed confirmed interface row keeps the exact same
 * selected egress paths and confirmation revision under a newer observation
 * digest, so routine snapshot churn does not fail egress registration while any
 * real interface, confirmation or path change still conflicts.
 */
export function sameConfirmedEgressInterfaceEvidence(previous: ObservedInterface, fresh: ObservedInterface, pathIds: string[]): boolean {
  if (!pathIds.length) return false;
  const prevIface = previous.interface;
  const nextIface = fresh.interface;
  const prevRevision = previous.identityResolution?.confirmation?.revision;
  const nextRevision = fresh.identityResolution?.confirmation?.revision;
  if (!prevIface || !nextIface || !prevRevision || !nextRevision) return false;
  if (fresh.freshness !== 'INVENTORY_FRESHNESS_FRESH' ||
      fresh.identityResolution?.state !== 'INVENTORY_IDENTITY_STATE_CONFIRMED') {
    return false;
  }
  if (!sameObservationScope(previous, fresh)) return false;
  if (prevRevision !== nextRevision) return false;
  if (prevIface.interfaceId !== nextIface.interfaceId ||
      (prevIface.nativeConfigId ?? '') !== (nextIface.nativeConfigId ?? '') ||
      prevIface.nativeName !== nextIface.nativeName) {
    return false;
  }
  const prevPaths = previous.egressPaths ?? [];
  const nextPaths = fresh.egressPaths ?? [];
  return pathIds.every(id => {
    const prevPath = prevPaths.find(path => path.observationId === id);
    const nextPath = nextPaths.find(path => path.observationId === id);
    if (!prevPath || !nextPath) return false;
    return prevPath.family === nextPath.family &&
      prevPath.nativeDevice === nextPath.nativeDevice &&
      prevPath.routingTable === nextPath.routingTable &&
      (prevPath.gateway ?? '') === (nextPath.gateway ?? '') &&
      (prevPath.metric ?? 0) === (nextPath.metric ?? 0);
  });
}
