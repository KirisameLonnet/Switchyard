import type { AddressGroup, Intent, Rule } from './control';
import type { LibraryConfig, LibraryCurrent, LibraryGroup } from './object-library';

export type AddressGroupValues = { id: string; addresses: string[]; groups: string[] };
export type AddressGroupChange = { id: string; kind: 'added' | 'removed' | 'changed'; added: string[]; removed: string[] };
/** The current version of one object library, as offered to a policy package. */
export type AddressGroupLibrary = { libraryId: string; name: string; revision: string; sha256: string; groups: LibraryGroup[]; sources: ReadonlySet<string> };
type Pick = { libraryId: string; groupId: string };

const ipv4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/;

function ipv6Value(host: string) {
  const [head, tail] = host.split('::').map(part => part ? part.split(':') : []);
  const words = tail ? [...head, ...Array<string>(8 - head.length - tail.length).fill('0'), ...tail] : head;
  return words.reduce((value, word) => value << 16n | BigInt('0x' + word), 0n);
}

/**
 * Returns the canonical masked prefix which the object library stores, or
 * undefined. A zone and an IPv4-mapped IPv6 address are not accepted.
 */
export function normalizePrefix(text: string): string | undefined {
  const [address, bits, extra] = text.split('/');
  const v6 = address.includes(':'), width = v6 ? 128 : 32;
  if (extra !== undefined || bits !== undefined && (!/^(?:0|[1-9]\d{0,2})$/.test(bits) || Number(bits) > width)) return;
  const length = bits === undefined ? width : Number(bits);
  const host = BigInt(width - length);
  if (!v6) {
    if (!ipv4.test(address)) return;
    const value = address.split('.').reduce((sum, part) => sum << 8n | BigInt(part), 0n) >> host << host;
    return [24n, 16n, 8n, 0n].map(shift => value >> shift & 255n).join('.') + '/' + length;
  }
  if (!/^[\da-f:.]+$/i.test(address)) return;
  try {
    const compress = (value: string) => new URL(`http://[${value}]/`).hostname.slice(1, -1);
    const full = ipv6Value(compress(address));
    if (full >> 32n === 0xffffn) return;
    const masked = (full >> host << host).toString(16).padStart(32, '0');
    return compress(masked.match(/.{4}/g)!.join(':')) + '/' + length;
  } catch { return; }
}

export function validGroupName(value: string) {
  return !!value && value === value.trim() && new TextEncoder().encode(value).length <= 256 && !/\p{Cc}/u.test(value);
}

const nestedText = (id: string) => `地址组「${id}」`;
export const libraryMemberTexts = (group?: LibraryGroup) =>
  (group?.members ?? []).map(member => member.prefix ?? nestedText(member.groupId ?? ''));
const memberTexts = (group?: AddressGroup) => (group?.members ?? []).map(member => member.prefix === undefined ? nestedText(member.group?.groupId ?? '') :
  member.prefix.includes('/') ? member.prefix : normalizePrefix(member.prefix) ?? member.prefix);

export function libraryGroupValues(group: LibraryGroup): AddressGroupValues {
  return { id: group.id, addresses: group.members.flatMap(member => member.prefix ?? []), groups: group.members.flatMap(member => member.groupId ?? []) };
}

/** The named library groups together with every group which contains one. */
export function containingLibraryGroups(groups: LibraryGroup[], ids: Iterable<string>) {
  const found = new Set(ids);
  for (let size = -1; size !== found.size;) {
    size = found.size;
    for (const group of groups) if (group.members.some(member => member.groupId && found.has(member.groupId))) found.add(group.id);
  }
  return found;
}

/** Adds or replaces one group. Kept members retain their stable IDs; a rename follows into containing groups. */
export function saveLibraryGroup(library: LibraryConfig, values: AddressGroupValues, originalId?: string): LibraryConfig {
  const groups = library.addressGroups ?? [];
  const original = groups.find(group => group.id === originalId);
  const wanted = new Map<string, { prefix?: string; groupId?: string }>();
  for (const prefix of values.addresses) wanted.set(prefix, { prefix });
  for (const groupId of values.groups) wanted.set(nestedText(groupId), { groupId });
  const kept = (original?.members ?? []).filter(member => wanted.delete(member.prefix ?? nestedText(member.groupId ?? '')));
  const saved: LibraryGroup = { id: values.id, members: [...kept, ...[...wanted.values()].map(value => ({ id: crypto.randomUUID(), ...value }))] };
  if (!original) return { ...library, addressGroups: [...groups, saved] };
  return { ...library, addressGroups: groups.map(group => group === original ? saved : {
    ...group, members: group.members.map(member => member.groupId === original.id ? { ...member, groupId: saved.id } : member) }) };
}

function changes<G extends { id: string }>(before: G[], after: G[], texts: (group?: G) => string[]): AddressGroupChange[] {
  const previous = new Map(before.map(group => [group.id, group])), next = new Set(after.map(group => group.id));
  return [
    ...after.flatMap(group => {
      const old = previous.get(group.id);
      if (old === group) return [];
      const was = new Set(texts(old)), now = new Set(texts(group));
      const added = [...now].filter(text => !was.has(text)), removed = [...was].filter(text => !now.has(text));
      return old && !added.length && !removed.length ? [] : [{ id: group.id, kind: old ? 'changed' as const : 'added' as const, added, removed }];
    }),
    ...before.filter(group => !next.has(group.id)).map(group => ({ id: group.id, kind: 'removed' as const, added: [], removed: texts(group) })),
  ];
}
export const libraryGroupChanges = (before: LibraryConfig | undefined, after: LibraryConfig) =>
  changes(before?.addressGroups ?? [], after.addressGroups ?? [], libraryMemberTexts);
export const addressGroupChanges = (before: Intent | undefined, after: Intent) =>
  before?.addressGroups === after.addressGroups ? [] : changes(before?.addressGroups ?? [], after.addressGroups, memberTexts);

export const addressGroupLibrary = (current: LibraryCurrent, name: string): AddressGroupLibrary => ({
  libraryId: current.libraryId!, name, revision: current.revision, sha256: current.contentDigest,
  groups: current.library.addressGroups ?? [], sources: new Set((current.library.ruleSources ?? []).map(source => source.groupId)),
});

/**
 * A group which a rule source keeps up to date carries the name of a library
 * source. When the followed library cannot be read, the member IDs which a
 * source refresh writes identify it instead.
 */
export function isSourceGroup(group: AddressGroup, libraries: readonly AddressGroupLibrary[], followed?: string) {
  if (group.library) return false;
  return libraries.some(library => library.sources.has(group.id)) || !!followed && !libraries.some(library => library.libraryId === followed) &&
    group.members.every(member => !!member.prefix && member.id === `prefix:${member.prefix}`);
}

/** Groups which exist only inside this package and cannot be edited in a library. */
export const localGroups = (intent: Intent, libraries: readonly AddressGroupLibrary[], followed?: string) =>
  intent.addressGroups.filter(group => !group.library && !isSourceGroup(group, libraries, followed));

function definition(tenantId: string, library: AddressGroupLibrary, group: LibraryGroup): AddressGroup {
  return { tenantId, id: group.id, library: { tenantId, libraryId: library.libraryId, revision: library.revision, sha256: library.sha256 },
    members: group.members.map(member => member.prefix !== undefined ? { id: member.id, prefix: member.prefix } :
      { id: member.id, group: { tenantId, groupId: member.groupId! } }) };
}

function sameDefinition(group: AddressGroup, current: LibraryGroup) {
  const texts = new Map(group.members.map(member => [member.id, member.prefix ?? nestedText(member.group?.groupId ?? '')]));
  return texts.size === current.members.length &&
    current.members.every(member => texts.get(member.id) === (member.prefix ?? nestedText(member.groupId ?? '')));
}

/** The group and every library group it contains, or the source groups the package does not have. */
function closure(intent: Intent, library: AddressGroupLibrary, id: string) {
  const found = new Map<string, LibraryGroup>(), missing: string[] = [];
  const visit = (groupId: string) => {
    if (found.has(groupId)) return;
    const group = library.groups.find(item => item.id === groupId);
    if (!group) { if (!intent.addressGroups.some(item => item.id === groupId && !item.library)) missing.push(groupId); return; }
    found.set(groupId, group);
    for (const member of group.members) if (member.groupId) visit(member.groupId);
  };
  visit(id);
  return { groups: [...found.values()], missing };
}

/** Why a library group cannot be added to this package, if it cannot. */
export function pickProblem(intent: Intent, library: AddressGroupLibrary, id: string): string | undefined {
  const { groups, missing } = closure(intent, library, id);
  if (missing.length) return `包含的外部来源「${missing[0]}」尚未用于此策略包`;
  const taken = groups.find(group => intent.addressGroups.some(item => item.id === group.id && item.library?.libraryId !== library.libraryId));
  return taken && `策略包中已有同名地址组「${taken.id}」`;
}

/**
 * Copies the current library version of each group, with its contained groups,
 * into the package. Unchanged groups of that library move to the same version,
 * so one package does not accumulate references to many versions.
 */
export function linkGroups(intent: Intent, libraries: readonly AddressGroupLibrary[], picks: readonly Pick[]): Intent {
  const linked = new Map<string, AddressGroup>();
  for (const pick of picks) {
    const library = libraries.find(item => item.libraryId === pick.libraryId);
    if (library) for (const group of closure(intent, library, pick.groupId).groups) linked.set(group.id, definition(intent.tenantId, library, group));
  }
  if (!linked.size) return intent;
  for (const group of intent.addressGroups) {
    const library = libraries.find(item => item.libraryId === group.library?.libraryId && picks.some(pick => pick.libraryId === item.libraryId));
    const current = library?.groups.find(item => item.id === group.id);
    if (library && current && !linked.has(group.id) && sameDefinition(group, current)) linked.set(group.id, definition(intent.tenantId, library, current));
  }
  const existing = intent.addressGroups.map(group => {
    const next = linked.get(group.id);
    linked.delete(group.id);
    return next ?? group;
  });
  return { ...intent, addressGroups: [...existing, ...linked.values()] };
}

/** Linked groups whose current library definition differs from the copy in this package. */
export function outdatedGroups(intent: Intent, libraries: readonly AddressGroupLibrary[]): Pick[] {
  return intent.addressGroups.flatMap(group => {
    const library = libraries.find(item => item.libraryId === group.library?.libraryId);
    const current = library?.groups.find(item => item.id === group.id);
    return library && current && !sameDefinition(group, current) ? [{ libraryId: library.libraryId, groupId: group.id }] : [];
  });
}

export const ruleGroupIds = (rule: Rule) => [...(rule.match.sourceGroups ?? []), ...(rule.match.destinationGroups ?? [])].map(group => group.groupId);

/** Drops linked copies which no rule reaches any more. Package-only and source groups stay. */
export function pruneLinkedGroups(intent: Intent): Intent {
  const groups = new Map(intent.addressGroups.map(group => [group.id, group])), used = new Set<string>();
  const visit = (id: string) => {
    if (used.has(id)) return;
    used.add(id);
    for (const member of groups.get(id)?.members ?? []) if (member.group) visit(member.group.groupId);
  };
  intent.rules.flatMap(ruleGroupIds).forEach(visit);
  intent.addressGroups.filter(group => !group.library).forEach(group => visit(group.id));
  const kept = intent.addressGroups.filter(group => used.has(group.id));
  return kept.length === intent.addressGroups.length ? intent : { ...intent, addressGroups: kept };
}

/** The named package groups together with every group which contains one. */
export function containingGroups(intent: Intent, ids: Iterable<string>) {
  return containingLibraryGroups(intent.addressGroups.map(group => ({ id: group.id,
    members: group.members.map(member => ({ id: member.id, groupId: member.group?.groupId })) })), ids);
}

/** The named groups and the other package-only groups they contain. */
export function withContained(groups: readonly AddressGroup[], ids: readonly string[]) {
  const found = new Set<string>();
  const visit = (id: string) => {
    const group = groups.find(item => item.id === id);
    if (!group || found.has(id)) return;
    found.add(id);
    for (const member of group.members) if (member.group) visit(member.group.groupId);
  };
  ids.forEach(visit);
  return groups.filter(group => found.has(group.id));
}

/** Library configuration with the package's own groups added. A name already in the library keeps its library content. */
export function transferGroups(library: LibraryConfig, groups: readonly AddressGroup[]): LibraryConfig {
  const names = new Set([...(library.addressGroups ?? []).map(group => group.id), ...(library.ruleSources ?? []).map(source => source.groupId)]);
  return { ...library, addressGroups: [...(library.addressGroups ?? []), ...groups.filter(group => !names.has(group.id)).map(group => ({
    id: group.id, members: group.members.map(member => member.group ? { id: member.id, groupId: member.group.groupId } :
      { id: member.id, prefix: normalizePrefix(member.prefix ?? '') ?? member.prefix }),
  }))] };
}
