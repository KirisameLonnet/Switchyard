package compiler

import (
	"encoding/json"
	"net/netip"

	"switchyard/internal/domain"
)

// ProjectDevicePolicyIntent encodes one composed node's policy for legacy v2
// preparation and release. The returned version binds the original manifests,
// including the individually pinned snapshot and resource references. Its
// bytes contain expanded address groups and apply only to unique source
// addresses. The caller must still freeze the corresponding native deployment
// classifiers and ownership boundary in the separate native inputs.
func ProjectDevicePolicyIntent(deployment DevicePolicyDeployment) (domain.Snapshot, error) {
	var empty domain.Snapshot
	if deployment.policies == nil {
		return empty, domain.ErrRoleBindingFacts
	}
	if len(deployment.manifest.Roles) == 0 {
		return empty, ErrDevicePolicyRemovalRequired
	}
	if err := deployment.checkSharedEgressVersions(); err != nil {
		return empty, err
	}
	doc := intentDocument{
		SchemaVersion: IntentSnapshotSchemaVersion,
		TenantID:      deployment.manifest.Scope.TenantID,
		Default:       intentAction{Kind: string(domain.ActionBlock)},
		Rules:         []intentRule{},
		Groups:        []intentGroup{},
	}
	seen := make(map[netip.Prefix]struct{})
	for _, role := range deployment.manifest.Roles {
		for _, source := range role.Sources {
			if _, exists := seen[source]; exists {
				return empty, devicePolicyAmbiguous("inventory.ingress.sources", "legacy policy cannot distinguish one source address across ingress interfaces")
			}
			seen[source] = struct{}{}
		}
		roleID := domain.RoleBindingResourceID(role.Version.Intent.Subject)
		policy := deployment.policies[roleID]
		// Resolved rules are in their original first-match order.
		for _, rule := range policy.Rules {
			sources, err := projectedDeviceSources(role.Sources, rule.Match)
			if err != nil {
				return empty, err
			}
			if len(sources) != 0 {
				doc.Rules = append(doc.Rules, projectDeviceRule(roleID, rule, sources, len(doc.Rules)+1))
			}
		}
		doc.Rules = append(doc.Rules, projectDeviceRule(roleID, domain.Rule{Action: *policy.Default}, role.Sources, len(doc.Rules)+1))
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return empty, err
	}
	snapshot := domain.Snapshot{Kind: domain.SnapshotIntent, Version: "device-policy-" + deployment.Digest(), Digest: policyDigest(raw), Content: raw}
	if _, err := AnalyzeIntentSnapshot(doc.TenantID, snapshot); err != nil {
		return empty, err
	}
	return snapshot, nil
}

func projectedDeviceSources(sources []netip.Prefix, match domain.Match) ([]netip.Prefix, error) {
	if len(match.Sources) == 0 {
		return sources, nil
	}
	var selected []netip.Prefix
	for _, source := range sources {
		if match.NegateSources && !hasFamily(match.Sources, source.Addr()) {
			return nil, hostRouteUnsupported("intent.rules.sources", "negated source rule has no prefix in an assigned device's address family")
		}
		if containsIP(match.Sources, source.Addr()) != match.NegateSources {
			selected = append(selected, source)
		}
	}
	return selected, nil
}

func projectDeviceRule(roleID string, rule domain.Rule, sources []netip.Prefix, order int) intentRule {
	identity, _ := json.Marshal([2]string{roleID, rule.ID})
	match := intentMatch{
		Sources:                policyPrefixStrings(sources),
		Destinations:           policyPrefixStrings(rule.Match.Destinations),
		NegateDestinations:     rule.Match.NegateDestinations,
		NegateProtocols:        rule.Match.NegateProtocols,
		NegateDestinationPorts: rule.Match.NegateDestinationPorts,
	}
	for _, protocol := range rule.Match.Protocols {
		match.Protocols = append(match.Protocols, uint16(protocol))
	}
	for _, port := range rule.Match.DestinationPorts {
		match.DestinationPorts = append(match.DestinationPorts, intentPort{First: port.First, Last: port.Last})
	}
	action := intentAction{Kind: string(rule.Action.Kind)}
	if rule.Action.Kind == domain.ActionRoute {
		action.Egress = &rule.Action.Egress
		if len(rule.Action.Alternatives) != 0 {
			action.Alternatives = &rule.Action.Alternatives
		}
	}
	return intentRule{ID: "device-rule-" + policyDigest(identity), Order: int64(order), Match: match, Action: action}
}

func policyPrefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, prefix := range prefixes {
		out[i] = prefix.String()
	}
	return out
}
