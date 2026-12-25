package compiler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"switchyard/internal/domain"
)

// ErrFollowingPolicyUnaffected reports a valid following policy which uses the
// library only through content that carries its own pins (DNS domain groups and
// linked address groups) or through another rule source's mirrored group, so
// there is nothing to rewrite.
var ErrFollowingPolicyUnaffected = errors.New("following policy needs no re-pin")

// RepinFollowingPolicy rewrites a saved policy draft so every reference to the
// advanced library carries its new revision and digest, and every address
// group mirrored from a library rule source carries the refreshed prefixes.
// Rule order, matches and actions keep their exact values. The rewrite works on
// the generic JSON document so no absence marker (such as an explicit null
// alternative) is introduced; the caller publishes the result through the
// ordinary preview and commit path.
func RepinFollowingPolicy(tenant, library string, revision uint64, digest string, libraryIntent *domain.ObjectLibraryIntent, mirrored map[string][]netip.Prefix, draft []byte) ([]byte, error) {
	if revision == 0 || !validPathDigest(digest) || len(draft) == 0 || len(draft) > MaxIntentSnapshotBytes {
		return nil, domain.ErrPolicyPackageInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(draft))
	decoder.UseNumber()
	var document map[string]any
	if decoder.Decode(&document) != nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if _, err := decoder.Token(); err == nil {
		return nil, domain.ErrPolicyPackageInvalid
	}
	if document["schemaVersion"] != IntentSnapshotSchemaVersion || document["tenantId"] != tenant {
		return nil, domain.ErrPolicyPackageInvalid
	}
	changed := false
	repin := func(value any) error {
		reference, ok := value.(map[string]any)
		if !ok || reference["tenantId"] != tenant || reference["libraryId"] != library {
			return nil
		}
		reference["revision"], reference["sha256"] = strconv.FormatUint(revision, 10), digest
		changed = true
		return nil
	}
	if action, ok := document["defaultAction"].(map[string]any); ok {
		if err := repin(action["egressGroup"]); err != nil {
			return nil, err
		}
	}
	rules, ok := document["rules"].([]any)
	if !ok {
		return nil, domain.ErrPolicyPackageInvalid
	}
	// unaffected marks a use of the library which this rewrite leaves as is.
	unaffected := false
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			return nil, domain.ErrPolicyPackageInvalid
		}
		action, ok := rule["action"].(map[string]any)
		if !ok {
			return nil, domain.ErrPolicyPackageInvalid
		}
		if err := repin(action["egressGroup"]); err != nil {
			return nil, err
		}
		match, ok := rule["match"].(map[string]any)
		if !ok {
			return nil, domain.ErrPolicyPackageInvalid
		}
		if service, ok := match["serviceGroup"].(map[string]any); ok && service["tenantId"] == tenant && service["libraryId"] == library {
			if libraryIntent != nil {
				definition, err := libraryServiceDefinition(*libraryIntent, service["definition"])
				if err != nil {
					return nil, err
				}
				service["definition"] = definition
			}
			service["revision"], service["sha256"] = strconv.FormatUint(revision, 10), digest
			changed = true
		}
		// DNS domain groups carry their own per-group revision and digest,
		// independent of ObjectLibraryIntent revisions, so leave them pinned
		// as authored.
		domains, _ := match["destinationDomainGroups"].([]any)
		for _, value := range domains {
			if group, ok := value.(map[string]any); ok && group["tenantId"] == tenant && group["libraryId"] == library {
				unaffected = true
			}
		}
	}
	groups, ok := document["addressGroups"].([]any)
	if !ok {
		return nil, domain.ErrPolicyPackageInvalid
	}
	mirroredGroups := 0
	for index, raw := range groups {
		group, ok := raw.(map[string]any)
		if !ok {
			return nil, domain.ErrPolicyPackageInvalid
		}
		// A group linked to a library stays pinned as authored.
		if pin, linked := group["library"].(map[string]any); linked {
			if pin["tenantId"] == tenant && pin["libraryId"] == library {
				unaffected = true
			}
			continue
		}
		id, _ := group["id"].(string)
		prefixes, found := mirrored[id]
		if !found {
			if libraryIntent != nil && slices.ContainsFunc(libraryIntent.RuleSources, func(row domain.LibraryRuleSource) bool { return row.GroupID == id }) {
				unaffected = true
			}
			continue
		}
		members := make([]any, 0, len(prefixes))
		for _, prefix := range prefixes {
			value := prefix.Masked().String()
			members = append(members, map[string]any{"id": "prefix:" + value, "prefix": value})
		}
		group["members"] = members
		groups[index] = group
		mirroredGroups++
	}
	document["addressGroups"] = groups
	if !changed && mirroredGroups == 0 {
		if unaffected {
			return nil, ErrFollowingPolicyUnaffected
		}
		return nil, domain.ErrPolicyPackageInvalid
	}
	raw, err := json.Marshal(document)
	if err != nil || len(raw) > MaxIntentSnapshotBytes {
		return nil, domain.ErrPolicyPackageInvalid
	}
	return raw, nil
}

// libraryServiceDefinition returns the canonical definition of the referenced
// library service group, rejecting a group that no longer exists.
func libraryServiceDefinition(library domain.ObjectLibraryIntent, current any) (any, error) {
	reference, ok := current.(map[string]any)
	if !ok {
		return nil, domain.ErrPolicyPackageInvalid
	}
	id, _ := reference["id"].(string)
	for _, group := range library.ServiceGroups {
		if group.ID != id {
			continue
		}
		definition, err := group.Canonical()
		if err != nil {
			return nil, domain.ErrPolicyPackageInvalid
		}
		raw, err := json.Marshal(definition)
		if err != nil {
			return nil, domain.ErrPolicyPackageInvalid
		}
		var value map[string]any
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if decoder.Decode(&value) != nil {
			return nil, domain.ErrPolicyPackageInvalid
		}
		return value, nil
	}
	return nil, domain.ErrPolicyPackageInvalid
}

// CanonicalObjectLibrary returns the exact candidate bytes an operator edit
// would produce, so a refresh uses the same parse, canonical ordering and
// digest as the ordinary object-library path.
func CanonicalObjectLibrary(library domain.ObjectLibraryIntent) ([]byte, error) {
	raw, err := json.Marshal(library)
	if err != nil {
		return nil, domain.ErrObjectLibrary
	}
	parsed, err := ParseObjectLibraryIntent(library.TenantID, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(parsed)
}
