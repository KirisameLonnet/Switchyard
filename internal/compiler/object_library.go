package compiler

import (
	"encoding/json"
	"slices"
	"unicode/utf8"

	"switchyard/internal/domain"
)

const MaxObjectLibraryIntentBytes = 256 << 10

// ParseObjectLibraryIntent validates desired configuration only. Imported
// source contents and their authority must be verified separately.
func ParseObjectLibraryIntent(tenant string, raw []byte) (domain.ObjectLibraryIntent, error) {
	var empty domain.ObjectLibraryIntent
	if len(raw) == 0 || len(raw) > MaxObjectLibraryIntentBytes || !utf8.Valid(raw) || !validJSONStringUnicode(raw) || validateSnapshotJSON(raw, objectLibrarySchema()) != nil {
		return empty, domain.ErrObjectLibrary
	}
	var library domain.ObjectLibraryIntent
	if json.Unmarshal(raw, &library) != nil || library.TenantID != tenant {
		return empty, domain.ErrObjectLibrary
	}
	return library.Canonical()
}

type ResolvedObjectLibrary struct {
	Library domain.ObjectLibraryIntent   `json:"library"`
	Groups  []domain.AddressGroup        `json:"groups"`
	Sources []domain.IPRuleSourceVersion `json:"sources"`
}

// ResolveObjectLibrary accepts an already scoped source snapshot. Digest and
// attestation validation do not establish authority; the caller must pin its
// immutable generation in the transaction which publishes this library.
func ResolveObjectLibrary(library domain.ObjectLibraryIntent, source *domain.Snapshot) (ResolvedObjectLibrary, error) {
	var empty ResolvedObjectLibrary
	library, err := library.Canonical()
	if err != nil {
		return empty, err
	}
	var available []domain.IPRuleSourceVersion
	if source != nil {
		if source.Kind != domain.SnapshotSources || !validPlanID(source.Version) || len(source.Content) == 0 || len(source.Content) > MaxIPRuleSourceBytes || !utf8.Valid(source.Content) || source.Digest != objectLibraryDigest(source.Content) {
			return empty, domain.ErrObjectLibrary
		}
		available, err = readCompileRuleSources(library.TenantID, *source)
		if err != nil {
			return empty, err
		}
	}
	result := ResolvedObjectLibrary{Library: library, Groups: []domain.AddressGroup{}, Sources: []domain.IPRuleSourceVersion{}}
	for _, group := range library.AddressGroups {
		resolved := domain.AddressGroup{TenantID: library.TenantID, ID: group.ID, Members: make([]domain.AddressGroupMember, 0, len(group.Members))}
		for _, member := range group.Members {
			value := domain.AddressGroupMember{ID: member.ID}
			if member.Prefix != nil {
				value.Prefix = *member.Prefix
			} else {
				value.Group = &domain.AddressGroupRef{TenantID: library.TenantID, GroupID: *member.GroupID}
			}
			resolved.Members = append(resolved.Members, value)
		}
		result.Groups = append(result.Groups, resolved)
	}
	for _, reference := range library.RuleSources {
		index := slices.IndexFunc(available, func(candidate domain.IPRuleSourceVersion) bool {
			return candidate.SourceID == reference.SourceID && candidate.GroupID == reference.GroupID && candidate.UpstreamVersion == reference.UpstreamVersion && candidate.UpstreamDigest == reference.UpstreamDigest
		})
		if index < 0 {
			return empty, CompileDiagnostic{Code: "stale-input", Field: "library.ruleSources", Details: "the exact scoped imported rule-source version is unavailable"}
		}
		pin := available[index]
		pin.Prefixes = slices.Clone(pin.Prefixes)
		group := domain.AddressGroup{TenantID: library.TenantID, ID: reference.GroupID, Members: make([]domain.AddressGroupMember, 0, len(pin.Prefixes))}
		for _, prefix := range pin.Prefixes {
			group.Members = append(group.Members, domain.AddressGroupMember{ID: "prefix:" + prefix.String(), Prefix: prefix})
		}
		result.Groups = append(result.Groups, group)
		result.Sources = append(result.Sources, pin)
	}
	// Use the existing complete expansion budget, including repeated paths.
	// An exponential graph must not escape the bound through memoization.
	if len(result.Groups) > 0 {
		refs := make([]domain.AddressGroupRef, 0, len(result.Groups))
		for _, group := range result.Groups {
			refs = append(refs, domain.AddressGroupRef{TenantID: library.TenantID, GroupID: group.ID})
		}
		if _, err := ExpandAddressGroups(library.TenantID, result.Groups, refs); err != nil {
			return empty, err
		}
	}
	return result, nil
}

func objectLibrarySchema() *intentJSONSchema {
	text := &intentJSONSchema{kind: intentString}
	member := intentObjectSchema(map[string]intentJSONField{"id": required(text), "prefix": optional(text), "groupId": optional(text)})
	group := intentObjectSchema(map[string]intentJSONField{"id": required(text), "members": required(arrayOf(member))})
	source := intentObjectSchema(map[string]intentJSONField{"sourceId": required(text), "groupId": required(text), "upstreamVersion": required(text), "upstreamSha256": required(text)})
	roleMember := intentObjectSchema(map[string]intentJSONField{"nodeId": required(text), "ingressPointId": required(text), "subjectId": required(text)})
	roleGroup := intentObjectSchema(map[string]intentJSONField{"id": required(text), "name": required(text), "members": required(arrayOf(roleMember))})
	egressGroup := intentObjectSchema(map[string]intentJSONField{"id": required(text), "name": required(text), "egressIds": required(arrayOf(text))})
	return intentObjectSchema(map[string]intentJSONField{
		"schemaVersion": required(text), "tenantId": required(text), "libraryId": required(text), "addressGroups": required(arrayOf(group)), "ruleSources": required(arrayOf(source)),
		"serviceGroups": optional(arrayOf(serviceGroupSchema())), "roleGroups": optional(arrayOf(roleGroup)), "egressGroups": optional(arrayOf(egressGroup)),
	})
}

func ParseObjectLibrarySources(raw []byte) (domain.ObjectLibrarySourcesRegistration, error) {
	var result domain.ObjectLibrarySourcesRegistration
	text := &intentJSONSchema{kind: intentString}
	schema := intentObjectSchema(map[string]intentJSONField{"schemaVersion": required(text), "tenantId": required(text), "libraryId": required(text), "generation": required(&intentJSONSchema{kind: intentNumber}), "sources": required(ipRuleSourcesSchema())})
	if len(raw) == 0 || len(raw) > MaxObjectLibraryIntentBytes || !utf8.Valid(raw) || !validJSONStringUnicode(raw) || validateSnapshotJSON(raw, schema) != nil || json.Unmarshal(raw, &result) != nil ||
		result.SchemaVersion != domain.ObjectLibrarySourcesVersion || !validPlanID(result.TenantID) || !validPlanID(result.LibraryID) || result.Generation == 0 || !VerifyIPRuleSourceSnapshot(result.TenantID, result.Sources) {
		return domain.ObjectLibrarySourcesRegistration{}, domain.ErrObjectLibrary
	}
	return result, nil
}
