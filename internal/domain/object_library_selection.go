package domain

import (
	"slices"
	"strings"
)

type LibraryRoleGroup struct {
	ID      string              `json:"id"`
	Name    string              `json:"name"`
	Members []LibraryRoleMember `json:"members"`
}

type LibraryRoleMember struct {
	NodeID         string `json:"nodeId"`
	IngressPointID string `json:"ingressPointId"`
	SubjectID      string `json:"subjectId"`
}

func (m LibraryRoleMember) Subject(tenant string) RoleBindingSubject {
	return RoleBindingSubject{TenantID: tenant, NodeID: m.NodeID, IngressPointID: m.IngressPointID, SubjectID: m.SubjectID}
}

type LibraryEgressGroup struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	EgressIDs []string `json:"egressIds"`
}

// PolicyEgressGroup pins why an otherwise ordinary action has this exact
// primary and fallback list. Packet evaluation uses the action's frozen IDs.
type PolicyEgressGroup struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	Revision  uint64 `json:"revision,string"`
	Digest    string `json:"sha256"`
	GroupID   string `json:"groupId"`
}

func (r PolicyEgressGroup) Reference() ObjectLibraryReference {
	return ObjectLibraryReference{TenantID: r.TenantID, LibraryID: r.LibraryID, Revision: r.Revision, Digest: r.Digest}
}

func (r PolicyEgressGroup) Valid() bool { return r.Reference().Valid() && inventoryID(r.GroupID) }

// PolicyLibraryPin names the library version an embedded address group was
// copied from.
type PolicyLibraryPin struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	Revision  uint64 `json:"revision,string"`
	Digest    string `json:"sha256"`
}

func (r PolicyLibraryPin) Reference() ObjectLibraryReference {
	return ObjectLibraryReference{TenantID: r.TenantID, LibraryID: r.LibraryID, Revision: r.Revision, Digest: r.Digest}
}

func (l *ObjectLibraryIntent) canonicalSelectionGroups(ids map[string][]string, total int) bool {
	valid := func(id, name string, size int, names map[string]bool) bool {
		_, used := ids[id]
		key := strings.ToLower(name)
		if used || names[key] || !inventoryID(id) || !inventoryID(name) || size == 0 || size > MaxObjectLibraryMembers-total {
			return false
		}
		ids[id], names[key] = nil, true
		total += size
		return true
	}
	roleNames, egressNames := map[string]bool{}, map[string]bool{}
	l.RoleGroups = slices.Clone(l.RoleGroups)
	for i := range l.RoleGroups {
		group := &l.RoleGroups[i]
		if !valid(group.ID, group.Name, len(group.Members), roleNames) {
			return false
		}
		group.Members = slices.Clone(group.Members)
		seen := map[LibraryRoleMember]bool{}
		for _, member := range group.Members {
			if seen[member] || !member.Subject(l.TenantID).Valid() {
				return false
			}
			seen[member] = true
		}
		slices.SortFunc(group.Members, func(a, b LibraryRoleMember) int {
			if a.NodeID != b.NodeID {
				return strings.Compare(a.NodeID, b.NodeID)
			}
			if a.IngressPointID != b.IngressPointID {
				return strings.Compare(a.IngressPointID, b.IngressPointID)
			}
			return strings.Compare(a.SubjectID, b.SubjectID)
		})
	}
	l.EgressGroups = slices.Clone(l.EgressGroups)
	for i := range l.EgressGroups {
		group := &l.EgressGroups[i]
		if !valid(group.ID, group.Name, len(group.EgressIDs), egressNames) {
			return false
		}
		group.EgressIDs = slices.Clone(group.EgressIDs)
		seen := map[string]bool{}
		for _, id := range group.EgressIDs {
			if seen[id] || !IsRegisteredEgressID(id) {
				return false
			}
			seen[id] = true
		}
	}
	slices.SortFunc(l.RoleGroups, func(a, b LibraryRoleGroup) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(l.EgressGroups, func(a, b LibraryEgressGroup) int { return strings.Compare(a.ID, b.ID) })
	return true
}
