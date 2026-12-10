package compiler

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"switchyard/internal/domain"
)

// Address group expansion limits apply per call. Work counts each visited group
// and member, including repeated visits through distinct paths. Exceeding
// either limit is an error, never a partially expanded address set. Group
// indexing counts only groups belonging to the requested tenant.
const (
	MaxAddressGroupDepth = 128
	// MaxAddressGroupWork bounds the total visited groups and members. A
	// single snapshot may pin MaxIPRuleSourceTotalPrefixes prefixes, so the
	// budget must admit the direct prefix list plus its resolved copy.
	MaxAddressGroupWork = 4 * MaxIPRuleSourceTotalPrefixes
)

// ExpandAddressGroups expands the referenced groups for one tenant into
// canonical CIDRs. The library is a frozen caller-provided snapshot. All
// reachable groups must be nonempty, acyclic and valid; an error never returns
// a partial result. Unreferenced group contents are not validated.
//
// Prefixes and their source paths are sorted deterministically. Identical CIDRs
// are merged while retaining every distinct source path. The caller associates
// the result with its rule and field; this function does not construct policy
// rules or establish that the addresses are reachable.
func ExpandAddressGroups(tenantID string, library []domain.AddressGroup, refs []domain.AddressGroupRef) ([]domain.ResolvedAddress, error) {
	return expandAddressGroups(tenantID, library, refs, nil)
}

// A shared budget also accounts for repeatedly scanning the library and
// references when multiple fields are resolved as part of one policy.
func expandAddressGroups(tenantID string, library []domain.AddressGroup, refs []domain.AddressGroupRef, budget *int) ([]domain.ResolvedAddress, error) {
	if budget != nil {
		if err := chargeAddressWork(budget, len(library)); err != nil {
			return nil, err
		}
		if err := chargeAddressWork(budget, len(refs)); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("tenant ID is required")
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("at least one address group reference is required")
	}
	if len(refs) > MaxAddressGroupWork {
		return nil, fmt.Errorf("address group input exceeds maximum work %d", MaxAddressGroupWork)
	}
	groups := make(map[domain.AddressGroupRef]domain.AddressGroup)
	for _, group := range library {
		// Other tenants' malformed or duplicate data must not affect this tenant.
		if group.TenantID != tenantID {
			continue
		}
		if strings.TrimSpace(group.ID) == "" {
			return nil, fmt.Errorf("address group requires a group ID")
		}
		if len(groups) >= MaxAddressGroupWork {
			return nil, fmt.Errorf("address group input exceeds maximum work %d", MaxAddressGroupWork)
		}
		ref := domain.AddressGroupRef{TenantID: group.TenantID, GroupID: group.ID}
		if _, exists := groups[ref]; exists {
			return nil, fmt.Errorf("duplicate address group %q in tenant %q", group.ID, group.TenantID)
		}
		groups[ref] = group
	}
	resolved := make(map[netip.Prefix][]domain.AddressGroupSource)
	visiting := make(map[domain.AddressGroupRef]bool)
	work := 0
	consume := func() error {
		work++
		if work > MaxAddressGroupWork {
			return fmt.Errorf("address group expansion exceeds maximum work %d", MaxAddressGroupWork)
		}
		if budget != nil {
			return chargeAddressWork(budget, 1)
		}
		return nil
	}
	var visit func(domain.AddressGroupRef, []domain.AddressGroupStep) error
	visit = func(ref domain.AddressGroupRef, path []domain.AddressGroupStep) error {
		if len(path) >= MaxAddressGroupDepth {
			return fmt.Errorf("address group expansion exceeds maximum depth %d", MaxAddressGroupDepth)
		}
		if err := consume(); err != nil {
			return err
		}
		if ref.TenantID != tenantID {
			return fmt.Errorf("address group %q refers to a different tenant", ref.GroupID)
		}
		if strings.TrimSpace(ref.GroupID) == "" {
			return fmt.Errorf("address group reference requires a group ID")
		}
		if visiting[ref] {
			return fmt.Errorf("address group cycle through %q", ref.GroupID)
		}
		group, exists := groups[ref]
		if !exists {
			return fmt.Errorf("address group %q not found", ref.GroupID)
		}
		if len(group.Members) == 0 {
			return fmt.Errorf("address group %q is empty", ref.GroupID)
		}
		visiting[ref] = true
		defer delete(visiting, ref)
		memberIDs := make(map[string]bool, min(len(group.Members), MaxAddressGroupWork-work))
		for _, member := range group.Members {
			if err := consume(); err != nil {
				return err
			}
			if strings.TrimSpace(member.ID) == "" || memberIDs[member.ID] {
				return fmt.Errorf("address group %q requires unique nonempty member IDs", group.ID)
			}
			memberIDs[member.ID] = true
			step := domain.AddressGroupStep{GroupID: group.ID, MemberID: member.ID}
			next := append(append([]domain.AddressGroupStep(nil), path...), step)
			if member.Group != nil {
				if member.Prefix != (netip.Prefix{}) {
					return fmt.Errorf("member %q in group %q has both a prefix and group reference", member.ID, group.ID)
				}
				if err := visit(*member.Group, next); err != nil {
					return err
				}
				continue
			}
			if !member.Prefix.IsValid() || member.Prefix.Addr().Is4In6() || member.Prefix.Addr().Zone() != "" {
				return fmt.Errorf("member %q in group %q has an invalid prefix", member.ID, group.ID)
			}
			prefix := member.Prefix.Masked()
			resolved[prefix] = append(resolved[prefix], domain.AddressGroupSource{TenantID: tenantID, Path: next})
		}
		return nil
	}
	for _, ref := range refs {
		if err := visit(ref, nil); err != nil {
			return nil, err
		}
	}
	result := make([]domain.ResolvedAddress, 0, len(resolved))
	for prefix, sources := range resolved {
		sort.Slice(sources, func(i, j int) bool { return compareAddressPath(sources[i].Path, sources[j].Path) < 0 })
		unique := sources[:0]
		for _, source := range sources {
			if len(unique) == 0 || compareAddressPath(unique[len(unique)-1].Path, source.Path) != 0 {
				unique = append(unique, source)
			}
		}
		result = append(result, domain.ResolvedAddress{Prefix: prefix, Sources: unique})
	}
	sort.Slice(result, func(i, j int) bool {
		if cmp := result[i].Prefix.Addr().Compare(result[j].Prefix.Addr()); cmp != 0 {
			return cmp < 0
		}
		return result[i].Prefix.Bits() < result[j].Prefix.Bits()
	})
	return result, nil
}

func compareAddressPath(a, b []domain.AddressGroupStep) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if cmp := strings.Compare(a[i].GroupID, b[i].GroupID); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a[i].MemberID, b[i].MemberID); cmp != 0 {
			return cmp
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}
