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
	if config == nil || !knownMessage(config.ProtoReflect()) || len(config.AddressGroups)+len(config.RuleSources)+len(config.ServiceGroups)+len(config.RoleGroups)+len(config.EgressGroups) > domain.MaxObjectLibraryGroups ||
		len(config.RuleSources) > domain.MaxObjectLibrarySources || len(config.ServiceGroups) > domain.MaxObjectLibraryServiceGroups {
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
	for _, group := range config.ServiceGroups {
		if group == nil || len(group.Protocols) > 4 || len(group.DestinationPorts) > domain.MaxLibraryServicePorts {
			return empty, nil, invalid()
		}
		mapped := domain.LibraryServiceGroup{ID: group.Id, Name: group.Name}
		for _, protocol := range group.Protocols {
			if protocol > 255 {
				return empty, nil, invalid()
			}
			mapped.Protocols = append(mapped.Protocols, uint16(protocol))
		}
		for _, port := range group.DestinationPorts {
			if port == nil || port.First > 65535 || port.Last > 65535 {
				return empty, nil, invalid()
			}
			mapped.DestinationPorts = append(mapped.DestinationPorts, domain.LibraryServicePort{First: uint16(port.First), Last: uint16(port.Last)})
		}
		result.ServiceGroups = append(result.ServiceGroups, mapped)
	}
	for _, group := range config.RoleGroups {
		if group == nil || len(group.Members) > domain.MaxObjectLibraryMembers-total {
			return empty, nil, invalid()
		}
		total += len(group.Members)
		mapped := domain.LibraryRoleGroup{ID: group.Id, Name: group.Name}
		for _, member := range group.Members {
			if member == nil {
				return empty, nil, invalid()
			}
			mapped.Members = append(mapped.Members, domain.LibraryRoleMember{NodeID: member.NodeId, IngressPointID: member.IngressPointId, SubjectID: member.SubjectId})
		}
		result.RoleGroups = append(result.RoleGroups, mapped)
	}
	for _, group := range config.EgressGroups {
		if group == nil || len(group.EgressIds) > domain.MaxObjectLibraryMembers-total {
			return empty, nil, invalid()
		}
		total += len(group.EgressIds)
		result.EgressGroups = append(result.EgressGroups, domain.LibraryEgressGroup{ID: group.Id, Name: group.Name, EgressIDs: group.EgressIds})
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
	for _, group := range library.ServiceGroups {
		value := &v1.ObjectLibraryServiceGroup{Id: group.ID, Name: group.Name}
		for _, protocol := range group.Protocols {
			value.Protocols = append(value.Protocols, uint32(protocol))
		}
		for _, port := range group.DestinationPorts {
			value.DestinationPorts = append(value.DestinationPorts, &v1.ObjectLibraryServicePort{First: uint32(port.First), Last: uint32(port.Last)})
		}
		result.ServiceGroups = append(result.ServiceGroups, value)
	}
	for _, group := range library.RoleGroups {
		value := &v1.ObjectLibraryRoleGroup{Id: group.ID, Name: group.Name}
		for _, member := range group.Members {
			value.Members = append(value.Members, &v1.ObjectLibraryRoleMember{NodeId: member.NodeID, IngressPointId: member.IngressPointID, SubjectId: member.SubjectID})
		}
		result.RoleGroups = append(result.RoleGroups, value)
	}
	for _, group := range library.EgressGroups {
		result.EgressGroups = append(result.EgressGroups, &v1.ObjectLibraryEgressGroup{Id: group.ID, Name: group.Name, EgressIds: group.EgressIDs})
	}
	return result
}

func groupChanges(before *domain.ObjectLibraryIntent, after domain.ObjectLibraryIntent) []*v1.ObjectLibraryGroupChange {
	type groupValue struct {
		raw        []byte
		kind, name string
	}
	index := func(library domain.ObjectLibraryIntent) map[string]groupValue {
		values := map[string]groupValue{}
		for _, group := range library.AddressGroups {
			raw, _ := json.Marshal(group)
			values[group.ID] = groupValue{raw: append([]byte("address\x00"), raw...)}
		}
		for _, source := range library.RuleSources {
			raw, _ := json.Marshal(source)
			values[source.GroupID] = groupValue{raw: append([]byte("source\x00"), raw...)}
		}
		for _, group := range library.ServiceGroups {
			raw, _ := json.Marshal(group)
			values[group.ID] = groupValue{raw: append([]byte("service\x00"), raw...), kind: "service", name: group.Name}
		}
		for _, group := range library.RoleGroups {
			raw, _ := json.Marshal(group)
			values[group.ID] = groupValue{raw: append([]byte("role\x00"), raw...), kind: "role", name: group.Name}
		}
		for _, group := range library.EgressGroups {
			raw, _ := json.Marshal(group)
			values[group.ID] = groupValue{raw: append([]byte("egress\x00"), raw...), kind: "egress", name: group.Name}
		}
		return values
	}
	previous := map[string]groupValue{}
	if before != nil {
		previous = index(*before)
	}
	next := index(after)
	changes := []*v1.ObjectLibraryGroupChange{}
	for id, content := range next {
		kind := v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_ADDED
		if old, exists := previous[id]; exists {
			if bytes.Equal(old.raw, content.raw) {
				continue
			}
			kind = v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_UPDATED
		}
		changes = append(changes, &v1.ObjectLibraryGroupChange{GroupId: id, Kind: kind, GroupKind: content.kind, GroupName: content.name})
	}
	for id, content := range previous {
		if _, exists := next[id]; !exists {
			changes = append(changes, &v1.ObjectLibraryGroupChange{GroupId: id, Kind: v1.ObjectLibraryChangeKind_OBJECT_LIBRARY_CHANGE_KIND_REMOVED,
				GroupKind: content.kind, GroupName: content.name})
		}
	}
	slices.SortFunc(changes, func(a, b *v1.ObjectLibraryGroupChange) int { return strings.Compare(a.GroupId, b.GroupId) })
	return changes
}
