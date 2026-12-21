import type { DiscoveredClient } from '../api/inventory';

function normalizedAddresses(addresses?: string[]): string[] {
  return [...(addresses ?? [])].sort();
}

/**
 * Checks whether a refreshed discovery row represents the exact same observed
 * device evidence (same scope, interface, local key and addresses) under a
 * newer observation digest, so a routine node heartbeat refresh does not fail
 * operator registration while any real device/address change still conflicts.
 */
export function sameDiscoveredClientEvidence(previous: DiscoveredClient, fresh: DiscoveredClient): boolean {
  const prevObs = previous.observation;
  const nextObs = fresh.observation;
  const prevCand = previous.candidate;
  const nextCand = fresh.candidate;
  if (!prevObs || !nextObs || !prevCand || !nextCand) return false;
  if (fresh.freshness !== 'INVENTORY_FRESHNESS_FRESH' || fresh.registeredSubject) return false;
  if (nextCand.visibility !== 'INVENTORY_VISIBILITY_INDIVIDUAL' || nextCand.state === 'conflict') return false;
  if (!nextObs.observationSha256 || nextObs.observationSha256 === prevObs.observationSha256) return false;
  if (prevObs.tenantId !== nextObs.tenantId || prevObs.nodeId !== nextObs.nodeId ||
      prevObs.namespaceId !== nextObs.namespaceId || prevObs.ingressPointId !== nextObs.ingressPointId ||
      prevObs.sourceKind !== nextObs.sourceKind || prevObs.sourceKey !== nextObs.sourceKey) {
    return false;
  }
  if (prevCand.candidateId !== nextCand.candidateId || prevCand.kind !== nextCand.kind ||
      prevCand.localKey !== nextCand.localKey || previous.interface?.interfaceId !== fresh.interface?.interfaceId) {
    return false;
  }
  const prevAddrs = normalizedAddresses(prevCand.addresses);
  const nextAddrs = normalizedAddresses(nextCand.addresses);
  return prevAddrs.length === nextAddrs.length && prevAddrs.every((addr, idx) => addr === nextAddrs[idx]);
}
