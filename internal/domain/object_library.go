package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

const ObjectLibraryIntentVersion = "switchyard.object-library.v1"
const MaxObjectLibraryGroups = 256
const MaxObjectLibraryMembers = 4096
const MaxObjectLibrarySources = 64
const MaxObjectLibraryDepth = 128
const ObjectLibrarySourcesVersion = "switchyard.object-library-sources.v1"

var ErrObjectLibrary = errors.New("invalid object library")

type ObjectLibraryScope struct {
	TenantID  string
	LibraryID string
}

func (s ObjectLibraryScope) Valid() bool { return inventoryID(s.TenantID) && inventoryID(s.LibraryID) }

// A deployment-supplied generation is independent of an object's revision.
// An explicit empty source snapshot supports manually authored address groups.
type ObjectLibrarySourcesRegistration struct {
	SchemaVersion string               `json:"schemaVersion"`
	TenantID      string               `json:"tenantId"`
	LibraryID     string               `json:"libraryId"`
	Generation    uint64               `json:"generation"`
	Sources       IPRuleSourceSnapshot `json:"sources"`
}

// A library has its own revision. Publishing it does not change policies
// which pinned an earlier revision, nor authorize native execution.
type ObjectLibraryIntent struct {
	SchemaVersion string                `json:"schemaVersion"`
	TenantID      string                `json:"tenantId"`
	LibraryID     string                `json:"libraryId"`
	AddressGroups []LibraryAddressGroup `json:"addressGroups"`
	RuleSources   []LibraryRuleSource   `json:"ruleSources"`
	ServiceGroups []LibraryServiceGroup `json:"serviceGroups,omitempty"`
	RoleGroups    []LibraryRoleGroup    `json:"roleGroups,omitempty"`
	EgressGroups  []LibraryEgressGroup  `json:"egressGroups,omitempty"`
}

type LibraryAddressGroup struct {
	ID      string                 `json:"id"`
	Members []LibraryAddressMember `json:"members"`
}

// Exactly one prefix or groupId is required. References are local to this
// library, including the groups supplied by pinned rule-source versions.
type LibraryAddressMember struct {
	ID      string        `json:"id"`
	Prefix  *netip.Prefix `json:"prefix,omitempty"`
	GroupID *string       `json:"groupId,omitempty"`
}

// Prefixes are supplied by the trusted importer, never by this reference.
type LibraryRuleSource struct {
	SourceID        string `json:"sourceId"`
	GroupID         string `json:"groupId"`
	UpstreamVersion string `json:"upstreamVersion"`
	UpstreamDigest  string `json:"upstreamSha256"`
}

type ObjectLibraryReference struct {
	TenantID  string `json:"tenantId"`
	LibraryID string `json:"libraryId"`
	Revision  uint64 `json:"revision"`
	Digest    string `json:"digest"`
}

func (r ObjectLibraryReference) Valid() bool {
	return inventoryID(r.TenantID) && inventoryID(r.LibraryID) && r.Revision > 0 && inventoryDigest(r.Digest)
}

func ObjectLibraryResourceID(tenant, library string) string {
	raw, _ := json.Marshal([2]string{tenant, library})
	sum := sha256.Sum256(raw)
	return "object-library-" + hex.EncodeToString(sum[:])
}

func IsObjectLibraryResourceID(resource string) bool {
	return strings.HasPrefix(resource, "object-library-") && inventoryDigest(strings.TrimPrefix(resource, "object-library-"))
}

// Canonical validates the complete graph and freezes all caller-owned data.
// Collections are sets keyed by stable IDs; a policy's rule order is separate.
func (l ObjectLibraryIntent) Canonical() (ObjectLibraryIntent, error) {
	var empty ObjectLibraryIntent
	if l.SchemaVersion != ObjectLibraryIntentVersion || !inventoryID(l.TenantID) || !inventoryID(l.LibraryID) ||
		l.AddressGroups == nil || l.RuleSources == nil || len(l.AddressGroups)+len(l.RuleSources)+len(l.ServiceGroups)+len(l.RoleGroups)+len(l.EgressGroups) > MaxObjectLibraryGroups ||
		len(l.RuleSources) > MaxObjectLibrarySources || len(l.ServiceGroups) > MaxObjectLibraryServiceGroups {
		return empty, ErrObjectLibrary
	}
	l.AddressGroups = slices.Clone(l.AddressGroups)
	l.RuleSources = slices.Clone(l.RuleSources)
	groups := make(map[string][]string, len(l.AddressGroups)+len(l.RuleSources))
	sources := make(map[string]bool, len(l.RuleSources))
	for _, source := range l.RuleSources {
		if !inventoryID(source.SourceID) || !inventoryID(source.GroupID) || !inventoryID(source.UpstreamVersion) || !inventoryDigest(source.UpstreamDigest) || sources[source.SourceID] {
			return empty, ErrObjectLibrary
		}
		if _, exists := groups[source.GroupID]; exists {
			return empty, ErrObjectLibrary
		}
		sources[source.SourceID] = true
		groups[source.GroupID] = nil
	}
	total := 0
	for index := range l.AddressGroups {
		group := &l.AddressGroups[index]
		if !inventoryID(group.ID) || len(group.Members) == 0 || len(group.Members) > MaxObjectLibraryMembers-total {
			return empty, ErrObjectLibrary
		}
		if _, exists := groups[group.ID]; exists {
			return empty, ErrObjectLibrary
		}
		total += len(group.Members)
		group.Members = slices.Clone(group.Members)
		ids := make(map[string]bool, len(group.Members))
		var children []string
		for index := range group.Members {
			member := &group.Members[index]
			if !inventoryID(member.ID) || ids[member.ID] || (member.Prefix == nil) == (member.GroupID == nil) {
				return empty, ErrObjectLibrary
			}
			ids[member.ID] = true
			if member.Prefix != nil {
				prefix := *member.Prefix
				if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
					return empty, ErrObjectLibrary
				}
				member.Prefix = &prefix
			} else {
				if !inventoryID(*member.GroupID) {
					return empty, ErrObjectLibrary
				}
				child := *member.GroupID
				member.GroupID = &child
				children = append(children, child)
			}
		}
		slices.SortFunc(group.Members, func(a, b LibraryAddressMember) int { return strings.Compare(a.ID, b.ID) })
		groups[group.ID] = children
	}
	// Memoize path height, rather than treating a previously visited group as
	// shallow when a later parent reaches it along a longer path.
	state, height := map[string]uint8{}, map[string]int{}
	var visit func(string) (int, bool)
	visit = func(id string) (int, bool) {
		children, exists := groups[id]
		if !exists || state[id] == 1 {
			return 0, false
		}
		if state[id] == 2 {
			return height[id], true
		}
		state[id] = 1
		depth := 1
		for _, child := range children {
			childDepth, valid := visit(child)
			if !valid || childDepth >= MaxObjectLibraryDepth {
				return 0, false
			}
			depth = max(depth, childDepth+1)
		}
		state[id], height[id] = 2, depth
		return depth, true
	}
	for id := range groups {
		if _, valid := visit(id); !valid {
			return empty, ErrObjectLibrary
		}
	}
	slices.SortFunc(l.AddressGroups, func(a, b LibraryAddressGroup) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(l.RuleSources, func(a, b LibraryRuleSource) int { return strings.Compare(a.SourceID, b.SourceID) })
	serviceNames := make(map[string]bool)
	libraries := make([]LibraryServiceGroup, 0, len(l.ServiceGroups))
	for _, raw := range l.ServiceGroups {
		group, err := raw.Canonical()
		if err != nil || serviceNames[strings.ToLower(group.Name)] {
			return empty, ErrObjectLibrary
		}
		if _, used := groups[group.ID]; used {
			return empty, ErrObjectLibrary
		}
		groups[group.ID], serviceNames[strings.ToLower(group.Name)] = nil, true
		libraries = append(libraries, group)
	}
	slices.SortFunc(libraries, func(a, b LibraryServiceGroup) int { return strings.Compare(a.ID, b.ID) })
	l.ServiceGroups = nil
	if len(libraries) != 0 {
		l.ServiceGroups = libraries
	}
	if !l.canonicalSelectionGroups(groups, total) {
		return empty, ErrObjectLibrary
	}
	return l, nil
}
