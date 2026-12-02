package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

type PolicyEgressGroupUse struct {
	Group     domain.PolicyEgressGroup
	EgressIDs []string
}

// PolicyEgressGroupUses extracts the pinned group and the exact flattened
// choice from the default action and every rule that selected a group.
func PolicyEgressGroupUses(tenant string, raw []byte) ([]PolicyEgressGroupUse, error) {
	var doc intentDocument
	if len(raw) > MaxIntentSnapshotBytes || json.Unmarshal(raw, &doc) != nil || doc.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	var uses []PolicyEgressGroupUse
	add := func(action intentAction) error {
		if action.EgressGroup == nil {
			return nil
		}
		value, err := action.domainValue()
		if err != nil || action.EgressGroup.TenantID != tenant || doc.TenantID != tenant {
			return domain.ErrObjectLibrary
		}
		uses = append(uses, PolicyEgressGroupUse{Group: *action.EgressGroup, EgressIDs: append([]string{value.Egress}, value.Alternatives...)})
		return nil
	}
	if err := add(doc.Default); err != nil {
		return nil, err
	}
	for _, rule := range doc.Rules {
		if err := add(rule.Action); err != nil {
			return nil, err
		}
	}
	return uses, nil
}
