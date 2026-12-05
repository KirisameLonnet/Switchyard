package controller

import (
	"errors"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const PlanDiagnosticMeshTargetInUse = "mesh-native-target-in-use"

// PlanDiagnostic contains the public location and category of a rejection.
// Raw decoder text and observed network data stay in the compiler boundary.
type PlanDiagnostic struct {
	Code   string
	Field  string
	NodeID string
}

type planRejection struct{ diagnostic PlanDiagnostic }

func (p planRejection) Error() string { return ErrPlanRejected.Error() }
func (p planRejection) Unwrap() error { return ErrPlanRejected }

// RejectCompilation preserves only known categories and bounded identifiers.
func RejectCompilation(cause error) error {
	var diagnostic compiler.CompileDiagnostic
	if !errors.As(cause, &diagnostic) {
		var continuation domain.PFContinuationReason
		if errors.As(cause, &continuation) && domain.PFContinuationMessage(continuation) != "" {
			return planRejection{PlanDiagnostic{Code: string(continuation)}}
		}
		if errors.Is(cause, compiler.ErrPolicyClassLimit) {
			return planRejection{PlanDiagnostic{Code: "compile-limit-exceeded"}}
		}
		return ErrPlanRejected
	}
	switch diagnostic.Code {
	case "invalid-intent", "unsupported-capability", "ambiguous-identity", "unreachable-path",
		"ownership-conflict", "stale-input", "unknown-egress", "native-preparation-required",
		PlanDiagnosticMeshTargetInUse, domain.PolicyPreparationOpenWrtForwarding, compiler.OPNsenseDNSAliasExpiryUnsupported,
		compiler.MeshRetiredRole, compiler.MeshRebindRequired, compiler.MeshRetirementUnverified:
		return planRejection{PlanDiagnostic{
			Code:   diagnostic.Code,
			Field:  publicDiagnosticLocation(diagnostic.Field),
			NodeID: publicDiagnosticLocation(diagnostic.NodeID),
		}}
	}
	return ErrPlanRejected
}

func CompilationRejectionDiagnostic(err error) (PlanDiagnostic, bool) {
	var rejected planRejection
	if !onlyErrorCause(err, ErrPlanRejected) || !errors.As(err, &rejected) {
		return PlanDiagnostic{}, false
	}
	return rejected.diagnostic, true
}

func publicDiagnosticLocation(value string) string {
	if len(value) > 160 || strings.ContainsFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
	}) {
		return ""
	}
	return value
}
