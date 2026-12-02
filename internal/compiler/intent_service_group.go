package compiler

import (
	"encoding/json"
	"fmt"

	"switchyard/internal/domain"
)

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
