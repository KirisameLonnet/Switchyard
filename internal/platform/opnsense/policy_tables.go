package opnsense

import (
	"regexp"
	"slices"
	"strings"

	"switchyard/internal/compiler"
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
