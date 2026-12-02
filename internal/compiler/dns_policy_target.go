package compiler

import (
	"errors"
	"fmt"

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
	if version == OpenWrtPolicyReleaseCompiler {
		var c OpenWrtPolicyCapabilities
		if decodeCanonicalArtifact(capabilities.Content, &c) && c.Model.DNS != nil {
			return ValidateOpenWrtDNSIntent(analysis, c.Model)
		}
	}
	return ValidateDNSPolicyTarget(analysis, version, "")
}
