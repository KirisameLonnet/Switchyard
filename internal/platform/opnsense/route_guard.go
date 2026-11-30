package opnsense

import (
	"strings"

	"switchyard/internal/domain"
)

// RouteGuardReadback describes the enabled bit separately from the frozen
// pass predicate. It is not an installation receipt or a pass-rule proof.
type RouteGuardReadback struct {
	Protected       bool   `json:"protected"`
	ModelDigest     string `json:"modelSha256"`
	PFDigest        string `json:"pfSha256"`
	UnmanagedDigest string `json:"unmanagedSha256"`
}

// RouteGuardTransition keeps native model persistence and active PF distinct
// across a process crash between configd save and filter reload.
type RouteGuardTransition struct {
	ModelProtected bool               `json:"modelProtected"`
	Native         RouteGuardReadback `json:"native"`
}

func routeGuardUnmanaged(rules string, owned []domain.OPNsenseRuleEvidence, protected bool) (string, bool) {
	seen := make(map[string]bool, len(owned))
	selected := make(map[string]domain.OPNsenseFilterRule, len(owned))
	for _, entry := range owned {
		if !entry.Valid() || selected[entry.Rule.UUID].UUID != "" {
			return "", false
		}
		model := entry.Rule
		model.CurrentGateway = model.TargetGateway
		selected[model.UUID] = model
	}
	var independent strings.Builder
	for line := range strings.SplitSeq(rules, "\n") {
		matched := false
		for uuid, model := range selected {
			if !strings.Contains(line, `label "`+uuid+`"`) {
				continue
			}
			if protected || seen[uuid] || !matchActiveRule(line, model) {
				return "", false
			}
			seen[uuid], matched = true, true
			break
		}
		if !matched {
			independent.WriteString(line)
			independent.WriteByte('\n')
		}
	}
	if !protected && len(seen) != len(selected) {
		return "", false
	}
	return hashObservation(independent.String()), true
}
