package objects

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"

	v1 "switchyard/api/switchyard/v1"
	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func configDomain(tenant, library string, config *v1.ObjectLibraryConfig) (domain.ObjectLibraryIntent, []byte, error) {
	var empty domain.ObjectLibraryIntent
	if config == nil || !knownMessage(config.ProtoReflect()) || len(config.AddressGroups)+len(config.RuleSources) > domain.MaxObjectLibraryGroups || len(config.RuleSources) > domain.MaxObjectLibrarySources {
		return empty, nil, invalid()
	}
	result := domain.ObjectLibraryIntent{SchemaVersion: config.SchemaVersion, TenantID: tenant, LibraryID: library,
		AddressGroups: []domain.LibraryAddressGroup{}, RuleSources: []domain.LibraryRuleSource{}}
	total := 0
	for _, group := range config.AddressGroups {
		if group == nil || len(group.Members) == 0 || len(group.Members) > domain.MaxObjectLibraryMembers-total {
			return empty, nil, invalid()
		}
		total += len(group.Members)
		mapped := domain.LibraryAddressGroup{ID: group.Id, Members: []domain.LibraryAddressMember{}}
		for _, member := range group.Members {
			if member == nil {
				return empty, nil, invalid()
			}
			value := domain.LibraryAddressMember{ID: member.Id}
			switch selected := member.Value.(type) {
			case *v1.ObjectLibraryAddressMember_Prefix:
				if selected == nil {
					return empty, nil, invalid()
				}
				prefix, err := netip.ParsePrefix(selected.Prefix)
				if err != nil {
					return empty, nil, invalid()
				}
				value.Prefix = &prefix
			case *v1.ObjectLibraryAddressMember_GroupId:
				if selected == nil {
					return empty, nil, invalid()
				}
				id := selected.GroupId
				value.GroupID = &id
			default:
				return empty, nil, invalid()
			}
			mapped.Members = append(mapped.Members, value)
		}
		result.AddressGroups = append(result.AddressGroups, mapped)
	}
	for _, source := range config.RuleSources {
		if source == nil {
			return empty, nil, invalid()
		}
		result.RuleSources = append(result.RuleSources, domain.LibraryRuleSource{SourceID: source.SourceId, GroupID: source.GroupId, UpstreamVersion: source.UpstreamVersion, UpstreamDigest: source.UpstreamSha256})
	}
	canonical, err := result.Canonical()
	if err != nil {
		return empty, nil, invalid()
	}
	raw, err := json.Marshal(canonical)
	if err != nil || len(raw) > compiler.MaxObjectLibraryIntentBytes {
		return empty, nil, invalid()
	}
	return canonical, raw, nil
}

func configProto(library domain.ObjectLibraryIntent) *v1.ObjectLibraryConfig {
	result := &v1.ObjectLibraryConfig{SchemaVersion: library.SchemaVersion, AddressGroups: []*v1.ObjectLibraryAddressGroup{}, RuleSources: []*v1.ObjectLibraryRuleSource{}}
	for _, group := range library.AddressGroups {
		mapped := &v1.ObjectLibraryAddressGroup{Id: group.ID, Members: []*v1.ObjectLibraryAddressMember{}}
		for _, member := range group.Members {
			value := &v1.ObjectLibraryAddressMember{Id: member.ID}
			if member.Prefix != nil {
				value.Value = &v1.ObjectLibraryAddressMember_Prefix{Prefix: member.Prefix.String()}
			} else {
				value.Value = &v1.ObjectLibraryAddressMember_GroupId{GroupId: *member.GroupID}
			}
			mapped.Members = append(mapped.Members, value)
		}
		result.AddressGroups = append(result.AddressGroups, mapped)
	}
	for _, source := range library.RuleSources {
		result.RuleSources = append(result.RuleSources, &v1.ObjectLibraryRuleSource{SourceId: source.SourceID, GroupId: source.GroupID, UpstreamVersion: source.UpstreamVersion, UpstreamSha256: source.UpstreamDigest})
	}
	return result
}

func groupChanges(before *domain.ObjectLibraryIntent, after domain.ObjectLibraryIntent) []*v1.ObjectLibraryGroupChange {
	index := func(library domain.ObjectLibraryIntent) map[string][]byte {
		values := map[string][]byte{}
		for _, group := range library.AddressGroups {
			raw, _ := json.Marshal(group)
			values[group.ID] = append([]byte("address\x00"), raw...)
		}
		for _, source := range library.RuleSources {
			raw, _ := json.Marshal(source)
			values[source.GroupID] = append([]byte("source\x00"), raw...)
		}
		return values
	}
	previous := map[string][]byte{}
	if before != nil {
		previous = index(*before)
	}
	next := index(after)
	changes := []*v1.ObjectLibraryGroupChange{}
	for id, content := range next {
		kind := v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_ADDED
		if old, exists := previous[id]; exists {
			if bytes.Equal(old, content) {
				continue
			}
			kind = v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_UPDATED
		}
		changes = append(changes, &v1.ObjectLibraryGroupChange{GroupId: id, Kind: kind})
	}
	for id := range previous {
		if _, exists := next[id]; !exists {
			changes = append(changes, &v1.ObjectLibraryGroupChange{GroupId: id, Kind: v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_REMOVED})
		}
	}
	slices.SortFunc(changes, func(a, b *v1.ObjectLibraryGroupChange) int { return strings.Compare(a.GroupId, b.GroupId) })
	return changes
}
