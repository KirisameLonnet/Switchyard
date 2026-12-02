package compiler

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	"switchyard/internal/domain"
)

// IntentRegisteredEgressIDs reads the action references of an authoritative
// saved policy. The action fields can be inspected without expanding any IP
// rule-source or DNS group pins.
func IntentRegisteredEgressIDs(tenant string, content []byte) ([]string, error) {
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if len(content) == 0 || len(content) > MaxIntentSnapshotBytes || json.Unmarshal(content, &header) != nil {
		return nil, errors.New("invalid policy document")
	}
	if header.SchemaVersion != IntentSnapshotSchemaVersion {
		return nil, nil
	}
	var doc intentDocument
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil, err
	}
	if doc.TenantID != tenant {
		return nil, errors.New("policy does not belong to the expected tenant")
	}
	def, err := doc.Default.domainValue()
	if err != nil {
		return nil, err
	}
	policy := domain.Policy{Default: &def}
	for _, row := range doc.Rules {
		action, err := row.Action.domainValue()
		if err != nil {
			return nil, err
		}
		policy.Rules = append(policy.Rules, domain.Rule{Action: action})
	}
	return DevicePolicyRegisteredEgressIDs(policy), nil
}

func DevicePolicyRegisteredEgressIDs(policy domain.Policy) []string {
	seen := map[string]bool{}
	var ids []string
	add := func(action domain.Action) {
		for _, id := range append([]string{action.Egress}, action.Alternatives...) {
			if domain.IsRegisteredEgressID(id) && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if policy.Default != nil {
		add(*policy.Default)
	}
	for _, rule := range policy.Rules {
		add(rule.Action)
	}
	slices.Sort(ids)
	return ids
}

func verifyDevicePolicyRegisteredEndpoints(deployment DevicePolicyDeployment, allowed func(domain.EgressCandidateReference) bool) error {
	for _, role := range deployment.manifest.Roles {
		for _, resolved := range role.RegisteredEgresses {
			for _, endpoint := range resolved.Endpoints {
				if !allowed(endpoint) {
					return CompileDiagnostic{Code: "stale-input", Field: "binding.egressTargets", Details: "the selected registration does not match the node template's exact egress lease"}
				}
			}
		}
	}
	return nil
}

func nativeEgressFamily(gateway netip.Addr) string {
	if gateway.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func resolveDevicePolicyEgressIDs(scope domain.NodeRecoveryScope, policy domain.Policy, resolved []domain.DevicePolicyEgressResolution) (domain.Policy, error) {
	invalid := CompileDiagnostic{Code: "stale-input", Field: "binding.egressTargets", Details: "the policy's registered egress has no unique frozen native lease"}
	ids := DevicePolicyRegisteredEgressIDs(policy)
	if len(resolved) != len(ids) || policy.Default == nil {
		return domain.Policy{}, invalid
	}
	if len(ids) == 0 {
		return policy, nil
	}
	mapped := make(map[string]string, len(resolved))
	for i, exit := range resolved {
		if !exit.Valid(scope) || exit.Registration.EgressID != ids[i] {
			return domain.Policy{}, invalid
		}
		mapped[ids[i]] = exit.Endpoints[0].CandidateID
	}
	selectID := func(id string) string {
		if native, ok := mapped[id]; ok {
			return native
		}
		return id
	}
	translate := func(action domain.Action) domain.Action {
		action.Egress = selectID(action.Egress)
		action.Alternatives = slices.Clone(action.Alternatives)
		for i, id := range action.Alternatives {
			action.Alternatives[i] = selectID(id)
		}
		return action
	}
	policy.Rules = slices.Clone(policy.Rules)
	for i := range policy.Rules {
		policy.Rules[i].Action = translate(policy.Rules[i].Action)
	}
	def := translate(*policy.Default)
	policy.Default = &def
	return policy, nil
}
