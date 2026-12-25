package compiler

import (
	"encoding/json"

	"switchyard/internal/domain"
)

type PolicyAddressGroupUse struct {
	Library domain.ObjectLibraryReference
	Group   domain.AddressGroup
	// UnlinkedNested lists member groups without their own library pin; the
	// pinned library version must supply each of them from a rule source.
	UnlinkedNested []string
}

// PolicyAddressGroupUses extracts the library-linked address groups. Every
// nested member must be defined in the intent, and a linked member must come
// from the same library as its parent.
func PolicyAddressGroupUses(tenant string, raw []byte) ([]PolicyAddressGroupUse, error) {
	var header struct {
		SchemaVersion string
		AddressGroups []map[string]json.RawMessage
	}
	if json.Unmarshal(raw, &header) != nil || header.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	found := false
	for _, group := range header.AddressGroups {
		if _, present := group["library"]; present {
			found = true
			break
		}
	}
	if !found {
		return nil, nil
	}
	if len(raw) > MaxIntentSnapshotBytes || validateIntentJSON(raw) != nil {
		return nil, domain.ErrObjectLibrary
	}
	var doc intentDocument
	if json.Unmarshal(raw, &doc) != nil || doc.TenantID != tenant {
		return nil, domain.ErrObjectLibrary
	}
	_, groups, err := doc.domainValues()
	if err != nil {
		return nil, domain.ErrObjectLibrary
	}
	pins := make(map[string]*domain.PolicyLibraryPin, len(doc.Groups))
	for _, group := range doc.Groups {
		if _, duplicate := pins[group.ID]; duplicate {
			return nil, domain.ErrObjectLibrary
		}
		pins[group.ID] = group.Library
	}
	var uses []PolicyAddressGroupUse
	for index, group := range doc.Groups {
		if group.Library == nil {
			continue
		}
		use := PolicyAddressGroupUse{Library: group.Library.Reference(), Group: groups[index]}
		for _, member := range use.Group.Members {
			if member.Group == nil {
				continue
			}
			nested, exists := pins[member.Group.GroupID]
			if !exists || member.Group.TenantID != tenant || (nested != nil && nested.LibraryID != group.Library.LibraryID) {
				return nil, domain.ErrObjectLibrary
			}
			if nested == nil {
				use.UnlinkedNested = append(use.UnlinkedNested, member.Group.GroupID)
			}
		}
		uses = append(uses, use)
	}
	return uses, nil
}
