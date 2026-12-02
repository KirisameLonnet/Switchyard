import type { components } from './schema.gen';

export type ServiceGroup = components['schemas']['switchyard.v1.ObjectLibraryServiceGroup'];
type PortRange = components['schemas']['switchyard.v1.ObjectLibraryServicePort'];
export type ServiceGroupReference = {
  tenantId: string;
  libraryId: string;
  revision: string;
  sha256: string;
  definition: ServiceGroup;
};

export const serviceProtocols = [
  { value: 6, label: 'TCP' }, { value: 17, label: 'UDP' },
  { value: 1, label: 'ICMP' }, { value: 58, label: 'ICMPv6' },
];
export const serviceGroupKey = (ref: ServiceGroupReference) =>
  JSON.stringify([ref.tenantId, ref.libraryId, ref.revision, ref.sha256, ref.definition.id]);
export const portRangeText = ({ first, last }: PortRange) => first === last ? String(first) : `${first}-${last}`;
export const serviceProtocolText = (protocols: number[]) =>
  protocols.map(protocol => serviceProtocols.find(option => option.value === protocol)?.label ?? protocol).join(' / ');

const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const isPort = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535;
const name = (value: unknown): value is string => typeof value === 'string' && !!value && value.trim() === value && !/[\u0000-\u001f\u007f-\u009f]/.test(value) && new TextEncoder().encode(value).length <= 256;
export const hasICMP = (protocols?: number[]) => !!protocols?.some(protocol => protocol === 1 || protocol === 58);

export function validServiceGroup(value: unknown): value is ServiceGroup {
  if (!record(value) || !name(value.id) || !name(value.name) || !Array.isArray(value.protocols) ||
      !value.protocols.length || new Set(value.protocols).size !== value.protocols.length ||
      value.protocols.some(protocol => !serviceProtocols.some(option => option.value === protocol))) return false;
  return value.destinationPorts === undefined || Array.isArray(value.destinationPorts) && value.destinationPorts.length <= 64 &&
    (!hasICMP(value.protocols) || !value.destinationPorts.length) && value.destinationPorts.every(port =>
      record(port) && isPort(port.first) && isPort(port.last) && port.first <= port.last);
}

export function readServicePorts(value = ''): PortRange[] | undefined {
  const tokens = value.split(/[,，\n]/).map(token => token.trim()).filter(Boolean);
  if (tokens.length > 64) return;
  const ranges: PortRange[] = [];
  for (const token of tokens) {
    if (!/^\d{1,5}(?:\s*-\s*\d{1,5})?$/.test(token)) return;
    const [first, last = first] = token.split('-').map(Number);
    if (!isPort(first) || !isPort(last) || first > last) return;
    ranges.push({ first, last });
  }
  return ranges;
}
