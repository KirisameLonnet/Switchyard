import type { ConsoleResource } from './console-directory';
import { ControlError } from './control';
import { readInventoryRows, type CatalogItem } from './inventory';
import type { components } from './schema.gen';

type Schema = components['schemas'];
export type RoleMember = Schema['switchyard.v1.ObjectLibraryRoleMember'];
export type RoleGroup = Schema['switchyard.v1.ObjectLibraryRoleGroup'];
export type EgressGroup = Schema['switchyard.v1.ObjectLibraryEgressGroup'];
export type RegisteredSubject = NonNullable<CatalogItem['subject']>;
export type EgressGroupReference = { tenantId: string; libraryId: string; revision: string; sha256: string; groupId: string };
export type EgressGroupOption = { value: string; label: string; reference: EgressGroupReference; egressIds: string[]; names: string[]; unavailable: string[] };
export type RoleGroupOption = { value: string; label: string; members: RoleMember[] };

export const roleMemberKey = (member: Pick<RoleMember, 'nodeId' | 'ingressPointId' | 'subjectId'>) =>
  JSON.stringify([member.nodeId, member.ingressPointId, member.subjectId]);
export const roleMemberFromKey = (key: string): RoleMember => {
  const [nodeId, ingressPointId, subjectId] = JSON.parse(key) as [string, string, string];
  return {nodeId, ingressPointId, subjectId};
};
export const egressGroupKey = (ref: EgressGroupReference) => JSON.stringify([ref.libraryId, ref.groupId, ref.revision, ref.sha256]);
export const registeredSubjectName = (row: RegisteredSubject) => row.alias || row.observedName || row.observedAddresses?.[0]?.split('/')[0] || '未命名设备';
export const registeredEgresses = (resources: ConsoleResource[]) => resources.filter(row => row.kind === 'egress-target' && row.availability === 'registered' && !!row.egressId);

export async function readRegisteredSubjects(tenantId: string, nodes: string[], signal: AbortSignal) {
  const results = await Promise.allSettled(nodes.map(nodeId => readInventoryRows({ kind: 'subjects', tenantId, nodeId }, signal)));
  const out = new Map<string, RegisteredSubject>();
  for (const result of results) {
    if (result.status === 'rejected') {
      if (!(result.reason instanceof ControlError) || ![403, 404].includes(result.reason.status)) throw result.reason;
      continue;
    }
    for (const { subject } of result.value) {
      if (subject?.registeredClient && subject.nodeId && subject.ingressPointId && subject.subjectId) {
        out.set(roleMemberKey({nodeId:subject.nodeId, ingressPointId:subject.ingressPointId, subjectId:subject.subjectId}), subject);
      }
    }
  }
  return out;
}
