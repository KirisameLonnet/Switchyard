package compiler

import (
	"encoding/json"
	"fmt"
	"slices"

	"switchyard/internal/domain"
)

// IntentObjectLibraryIDs reads the library references without resolving sources.
func IntentObjectLibraryIDs(tenant string, raw []byte) ([]string, error) {
	var doc intentDocument
	if len(raw) > MaxIntentSnapshotBytes || json.Unmarshal(raw, &doc) != nil {
		return nil, domain.ErrObjectLibrary
	}
	if doc.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	if doc.TenantID != tenant {
		return nil, domain.ErrObjectLibrary
	}
	var ids []string
	for _, group := range doc.Groups {
		if pin := group.Library; pin != nil {
			if pin.TenantID != tenant || !pin.Reference().Valid() {
				return nil, domain.ErrObjectLibrary
			}
			ids = append(ids, pin.LibraryID)
		}
	}
	if group := doc.Default.EgressGroup; group != nil {
		if group.TenantID != tenant || !group.Valid() {
			return nil, domain.ErrObjectLibrary
		}
		ids = append(ids, group.LibraryID)
	}
	for _, rule := range doc.Rules {
		if group := rule.Action.EgressGroup; group != nil {
			if group.TenantID != tenant || !group.Valid() {
				return nil, domain.ErrObjectLibrary
			}
			ids = append(ids, group.LibraryID)
		}
		if service := rule.Match.ServiceGroup; service != nil {
			if service.TenantID != tenant || !service.Reference().Valid() {
				return nil, domain.ErrObjectLibrary
			}
			ids = append(ids, service.LibraryID)
		}
		for _, group := range rule.Match.DestinationDomainGroups {
			if group.TenantID != tenant || !validDNSGroupVersion(group) {
				return nil, domain.ErrObjectLibrary
			}
			ids = append(ids, group.LibraryID)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// IntentAddressGroupIDs lists the address-group IDs a draft defines. A
// following policy mirrors its library's rule-source groups under these IDs.
func IntentAddressGroupIDs(tenant string, raw []byte) ([]string, error) {
	var doc intentDocument
	if len(raw) > MaxIntentSnapshotBytes || json.Unmarshal(raw, &doc) != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if doc.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	if doc.TenantID != tenant {
		return nil, domain.ErrPolicyPackageInvalid
	}
	ids := make([]string, 0, len(doc.Groups))
	for _, group := range doc.Groups {
		if !validPlanID(group.ID) {
			return nil, domain.ErrPolicyPackageInvalid
		}
		ids = append(ids, group.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func serviceGroupSchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	number := &intentJSONSchema{kind: intentNumber}
	port := intentObjectSchema(map[string]intentJSONField{"first": required(number), "last": required(number)})
	return intentObjectSchema(map[string]intentJSONField{
		"id": required(text), "name": required(text), "protocols": required(arrayOf(number)),
		"destinationPorts": optional(arrayOf(port)),
	})
}

func canonicalIntentServiceGroup(tenant string, match intentMatch) (domain.PolicyServiceGroup, error) {
	var empty domain.PolicyServiceGroup
	if match.ServiceGroup == nil || match.ServiceGroup.TenantID != tenant || !match.ServiceGroup.Reference().Valid() ||
		match.Protocols != nil || match.DestinationPorts != nil || match.NegateProtocols || match.NegateDestinationPorts {
		return empty, fmt.Errorf("service group must use one scoped library version and cannot share manual protocol conditions")
	}
	group := *match.ServiceGroup
	definition, err := group.Definition.Canonical()
	if err != nil {
		return empty, err
	}
	group.Definition = definition
	return group, nil
}

// PolicyServiceGroupUses extracts definitions from an intent without resolving
// its other objects. The controller checks those definitions against the
// authorized immutable library history before publishing the policy.
func PolicyServiceGroupUses(tenant string, raw []byte) ([]domain.PolicyServiceGroup, error) {
	var header struct {
		SchemaVersion string
		Rules         []struct{ Match map[string]json.RawMessage }
	}
	if json.Unmarshal(raw, &header) != nil || header.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	found := false
	for _, rule := range header.Rules {
		if _, present := rule.Match["serviceGroup"]; present {
			found = true
			break
		}
	}
	if !found {
		return nil, nil
	}
	if validateIntentJSON(raw) != nil {
		return nil, domain.ErrObjectLibrary
	}
	var doc intentDocument
	if json.Unmarshal(raw, &doc) != nil || doc.TenantID != tenant {
		return nil, domain.ErrObjectLibrary
	}
	var groups []domain.PolicyServiceGroup
	for _, rule := range doc.Rules {
		if rule.Match.ServiceGroup != nil {
			group, err := canonicalIntentServiceGroup(tenant, rule.Match)
			if err != nil {
				return nil, err
			}
			groups = append(groups, group)
		}
	}
	return groups, nil
}
