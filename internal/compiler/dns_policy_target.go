package compiler

import (
	"errors"
	"fmt"
	"reflect"

	"switchyard/internal/domain"
)

const dnsPolicyTargetField = "rules.match.destinationDomainGroups"

func IsDNSPolicyCapabilityRejection(err error) bool {
	var diagnostic CompileDiagnostic
	return errors.As(err, &diagnostic) && diagnostic.Code == "unsupported-capability" && diagnostic.Field == dnsPolicyTargetField
}

// ValidateDNSPolicyTarget guards the current native policy compilers. The
// existence of a native resolver or address-set collector does not supply the
// dynamic destination predicate, authorization and freshness contract needed
// when publishing the corresponding rule.
func ValidateDNSPolicyTarget(analysis domain.IntentAnalysis, backend, nodeID string) error {
	if analysis.OpenWrtDNSWithdrawn {
		return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, NodeID: nodeID,
			Details: "withdrawal requires an installed OpenWrt DNS policy and native preparation"}
	}
	if len(analysis.DNSConditions) == 0 {
		return nil
	}
	if backend == "" {
		backend = "current native policy backend"
	}
	return CompileDiagnostic{Code: "unsupported-capability", Field: dnsPolicyTargetField, NodeID: nodeID,
		Details: fmt.Sprintf("%s cannot publish destination domain-group predicates for rule %q", backend, analysis.DNSConditions[0].RuleID)}
}

func validateDNSForRelease(analysis domain.IntentAnalysis, version string, capabilities domain.Snapshot) error {
	if version == MixedRouteReleaseCompilerV3 && !analysis.OpenWrtDNSWithdrawn {
		// The staged mesh lowerer verifies every predicate against the frozen
		// groups, the configured resolver and the verified ingress path.
		return nil
	}
	if version == OPNsensePolicyReleaseCompiler && !analysis.OpenWrtDNSWithdrawn {
		var c OPNsensePolicyCapabilities
		if decodeCanonicalArtifact(capabilities.Content, &c) && c.SchemaVersion == OPNsensePolicyCapabilitiesSchema && ValidOPNsenseDNSResolver(c.Preparation.Program.Model) {
			p := c.Preparation
			if p.Program.DNS != nil && p.DNS != nil && reflect.DeepEqual(analysis.DNSConditions, p.Program.DNS.Conditions) {
				return nil
			}
			if len(analysis.DNSConditions) != 0 || p.Program.DNS != nil {
				return CompileDiagnostic{Code: "native-preparation-required", Field: dnsPolicyTargetField, NodeID: p.Program.Model.NodeID,
					Details: "the verified OPNsense DNS resolver requires a native preflight for this change"}
			}
		}
	}
	if version == OpenWrtPolicyReleaseCompiler {
		var c OpenWrtPolicyCapabilities
		if decodeCanonicalArtifact(capabilities.Content, &c) && c.SchemaVersion == OpenWrtPolicyCapabilitiesSchema {
			profile := effectiveOpenWrtDNSResolverProfile(c)
			mixed := profile != nil && profile.Gate != nil && addressClassSetRequired(analysis.Resolved.Policy, len(c.Model.Sources))
			if analysis.OpenWrtDNSWithdrawn {
				if c.Model.RemovalOf != "" && c.Model.DNS == nil && c.Preparation.Candidate.PreviousDNS != nil {
					return nil
				}
				if c.Model.DNS != nil && profile != nil {
					return requireOpenWrtDNSPreparation(c.Model.NodeID)
				}
			}
			if c.Model.DNS != nil {
				validation := ValidateOpenWrtDNSIntent(analysis, c.Model)
				if validation != nil && profile != nil {
					if _, _, err := openWrtDNSConditionsFor(analysis, c.Model.NodeID, mixed); err == nil {
						return requireOpenWrtDNSPreparation(c.Model.NodeID)
					}
				}
				return validation
			}
			if profile != nil && c.Model.RemovalOf == "" && len(analysis.DNSConditions) != 0 && validOpenWrtDNSResolverProfile(c.Model, profile) {
				if _, _, err := openWrtDNSConditionsFor(analysis, c.Model.NodeID, mixed); err != nil {
					return err
				}
				return requireOpenWrtDNSPreparation(c.Model.NodeID)
			}
		}
	}
	return ValidateDNSPolicyTarget(analysis, version, "")
}

func requireOpenWrtDNSPreparation(node string) error {
	return CompileDiagnostic{Code: "native-preparation-required", Field: dnsPolicyTargetField, NodeID: node,
		Details: "the verified OpenWrt DNS resolver requires a native preflight for this change"}
}
