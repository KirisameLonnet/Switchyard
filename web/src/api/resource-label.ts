import type { ConsoleResource } from './console-directory';

export function nodeLabel(resources: ConsoleResource[], nodeId: string) {
  if (!nodeId) return '';
  return resources.find(resource => resource.resourceId === nodeId)?.alias || `节点 · …${nodeId.slice(-8)}`;
}

export function resourceGroup(resource: ConsoleResource) {
  if (resource.kind === 'role-binding') return '角色绑定';
  if (resource.kind === 'device-deployment') return '设备安装';
  if (resource.kind === 'object-library') return '对象库';
  if (resource.kind === 'egress-target') return '稳定出口';
  return '策略包';
}

export function resourceLabel(resource: ConsoleResource, resources: ConsoleResource[] = []) {
  const role = resource.roleSubject;
  if (resource.kind === 'role-binding') return role
    ? `${resource.alias || role.subjectId} · ${nodeLabel(resources, role.nodeId ?? '')} / ${role.ingressPointId}`
    : `角色绑定（未匹配角色名 · …${resource.resourceId.slice(-6)}）`;
  return resource.alias || resource.libraryId || resource.egressId || (resource.kind === 'policy' ? resource.resourceId : `${resourceGroup(resource)} · …${resource.resourceId.slice(-6)}`);
}
