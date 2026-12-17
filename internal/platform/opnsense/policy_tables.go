package opnsense

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ownedPolicyTableName = regexp.MustCompile(`^` + compiler.OPNsensePolicyTablePrefix + `[a-f0-9]{16}$`)

// obsoletePolicyTables names the owned PF tables that can be killed: the table
// is content-addressed and owned, is not part of the program being installed,
// and no loaded rule refers to it. A persistent PF table outlives the reload
// that stops declaring it, so without this each replacement leaves the
// previous version's tables behind. A table a rule still refers to is never
// listed, so a kill cannot empty a live reference.
func obsoletePolicyTables(listing, rules string, keep map[string]bool) []string {
	var result []string
	for _, name := range strings.Fields(listing) {
		if !ownedPolicyTableName.MatchString(name) || keep[name] || strings.Contains(rules, "<"+name+">") {
			continue
		}
		result = append(result, name)
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// tablePrefixSet parses a PF table listing or a member list into a set. PF
// prints a host entry without a prefix length.
func tablePrefixSet(listing string) map[netip.Prefix]bool {
	set := map[netip.Prefix]bool{}
	for _, field := range strings.Fields(listing) {
		if prefix, err := netip.ParsePrefix(field); err == nil {
			set[prefix.Masked()] = true
		} else if addr, err := netip.ParseAddr(field); err == nil {
			set[netip.PrefixFrom(addr, addr.BitLen())] = true
		}
	}
	return set
}

// changedTablePrefixes is the symmetric difference of two member sets in
// address order: the destinations whose routing a members swap changes.
func changedTablePrefixes(before, after map[netip.Prefix]bool) []netip.Prefix {
	var changed []netip.Prefix
	for prefix := range after {
		if !before[prefix] {
			changed = append(changed, prefix)
		}
	}
	for prefix := range before {
		if !after[prefix] {
			changed = append(changed, prefix)
		}
	}
	slices.SortFunc(changed, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return changed
}

// TableOnlyUpdate reports whether the preparation changes nothing but the
// members of the owned PF tables: the rows the native model holds already equal
// the candidate rows, and no removal, resolver, withdrawal or mesh transition is
// involved. Table names are stable per rule source, so a daily list refresh is
// such an update. The agent then needs no protection window and no state wipe.
func TableOnlyUpdate(p domain.OPNsensePolicyPreparation) bool {
	return p.Removal == nil && p.DNS == nil && p.WithdrawFrom == nil && p.ContinuationProtection == nil &&
		p.MeshLocal == nil && p.StagedLocal == nil && p.GroupBeforeDigest == p.CandidateGroupDigest &&
		len(compiler.OPNsensePolicyTables(p.Program)) != 0
}
