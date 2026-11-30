export type BindingNativeHealth = 'unobserved' | 'fresh' | 'stale' | 'conflicted' | 'unknown';
export type BindingInstallation = {
  phase: 'awaiting' | 'confirmed' | 'superseded' | 'unknown';
  desiredRevision?: string;
  assignedRevision?: string;
  confirmedRevision?: string;
  nodeId?: string;
  namespaceId?: string;
  observedDigest?: string;
  receiptDigest?: string;
  nativeHealth: BindingNativeHealth;
  nativeObservedAt?: string;
  nativeDigest?: string;
};

const maximum = (1n << 64n) - 1n;
const sha = /^[a-f0-9]{64}$/;
function uint(value: unknown): string | undefined {
  if (value === undefined) return '0';
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= maximum ? value : undefined;
}
function id(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= 1024 && value.trim() === value && !/[\u0000-\u001f\u007f]/.test(value);
}

export function readBindingInstallation(value: unknown, submitted: string): BindingInstallation {
  const unknown: BindingInstallation = { phase: 'unknown', nativeHealth: 'unknown' };
  if (!uint(submitted) || submitted === '0') return unknown;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return unknown;
  const v = value as Record<string, unknown>;
  const desired = uint(v.desiredRevision), assigned = uint(v.assignedRevision), confirmed = uint(v.confirmedRevision);
  if (!desired || desired === '0' || !assigned || !confirmed || !id(v.nodeId) || !id(v.namespaceId) ||
      BigInt(desired) < BigInt(submitted) || BigInt(assigned) > BigInt(desired) || BigInt(confirmed) > BigInt(assigned)) return unknown;
  const phase = BigInt(desired) > BigInt(submitted) ? 'superseded' : confirmed === submitted ? 'confirmed' : 'awaiting';
  const wirePhase = { awaiting: 'ROLE_BINDING_INSTALLATION_PHASE_AWAITING_CONFIRMATION', confirmed: 'ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED', superseded: 'ROLE_BINDING_INSTALLATION_PHASE_SUPERSEDED' }[phase];
  if (v.phase !== wirePhase) return unknown;
  const observed = v.observedDigest === '' ? undefined : v.observedDigest;
  const receipt = v.receiptDigest === '' ? undefined : v.receiptDigest;
  if (confirmed === '0' ? observed !== undefined || receipt !== undefined : typeof observed !== 'string' || !sha.test(observed) || typeof receipt !== 'string' || !sha.test(receipt)) return unknown;
  const health: Record<string, BindingNativeHealth> = {
    ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED: 'unobserved', ROLE_BINDING_NATIVE_HEALTH_FRESH: 'fresh',
    ROLE_BINDING_NATIVE_HEALTH_STALE: 'stale', ROLE_BINDING_NATIVE_HEALTH_CONFLICTED: 'conflicted', ROLE_BINDING_NATIVE_HEALTH_UNKNOWN: 'unknown',
  };
  const nativeHealth = typeof v.nativeHealth === 'string' && Object.hasOwn(health, v.nativeHealth) ? health[v.nativeHealth] : undefined;
  if (!nativeHealth || confirmed === '0' && nativeHealth !== 'unobserved') return unknown;
  const at = v.nativeObservedAt === '' ? undefined : v.nativeObservedAt;
  const native = v.nativeDigest === '' ? undefined : v.nativeDigest;
  if (nativeHealth === 'unobserved') {
    if (at !== undefined || native !== undefined) return unknown;
  } else {
    if (typeof at !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(at) || !Number.isFinite(Date.parse(at)) ||
        new Date(at).toISOString().slice(0, 19) !== at.slice(0, 19)) return unknown;
    if (nativeHealth === 'unknown' ? native !== undefined : typeof native !== 'string' || !sha.test(native) || (nativeHealth === 'conflicted') === (native === observed)) return unknown;
  }
  return { phase, desiredRevision: desired, assignedRevision: assigned === '0' ? undefined : assigned,
    confirmedRevision: confirmed === '0' ? undefined : confirmed, nodeId: v.nodeId, namespaceId: v.namespaceId,
    observedDigest: observed as string | undefined, receiptDigest: receipt as string | undefined,
    nativeHealth, nativeObservedAt: at as string | undefined, nativeDigest: native as string | undefined };
}
