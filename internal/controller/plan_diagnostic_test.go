package controller

import (
	"errors"
	"strings"
	"testing"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func TestPlanRejectionDisclosesOnlySafeDefiniteDiagnostics(t *testing.T) {
	const raw = "unexpected native output from another role"
	err := RejectCompilation(compiler.CompileDiagnostic{
		Code: "unreachable-path", Field: "inventory.witnesses", NodeID: "unsafe\nnode", Details: raw,
	})
	want := PlanDiagnostic{Code: "unreachable-path", Field: "inventory.witnesses"}
	if got, ok := CompilationRejectionDiagnostic(err); !ok || got != want ||
		!errors.Is(err, ErrPlanRejected) || strings.Contains(err.Error(), raw) {
		t.Fatalf("unexpected plan rejection: %+v, %v", got, err)
	}
	if _, ok := CompilationRejectionDiagnostic(errors.Join(err, ErrAuthorizationUnknown)); ok {
		t.Fatal("reported diagnostics for an uncertain authorization result")
	}
	if got, ok := CompilationRejectionDiagnostic(RejectCompilation(compiler.ErrPolicyClassLimit)); !ok || got.Code != "compile-limit-exceeded" {
		t.Fatal("compilation limit did not retain its stable category")
	}
	if _, ok := CompilationRejectionDiagnostic(RejectCompilation(errors.New(raw))); ok {
		t.Fatal("arbitrary errors must not be mapped to public diagnostics")
	}
}

func TestNativePreparationRejectionRetainsPublicCategory(t *testing.T) {
	for _, code := range []string{PlanDiagnosticMeshTargetInUse, domain.PolicyPreparationOpenWrtForwarding, compiler.OPNsenseDNSAliasExpiryUnsupported} {
		err := RejectCompilation(compiler.CompileDiagnostic{Code: code, Details: "private device details"})
		if got, ok := CompilationRejectionDiagnostic(err); !ok || got != (PlanDiagnostic{Code: code}) {
			t.Errorf("%s did not retain its category: %+v", code, got)
		}
	}
}

func TestPFContinuationRejectionDisclosesOnlyRegisteredReasons(t *testing.T) {
	for _, code := range []domain.PFContinuationReason{
		domain.ErrPFContinuationCapability, domain.ErrPFRetainedMeshChanged,
		domain.ErrPFContinuationInactive, domain.ErrPFRetainedPeerNotReady,
		domain.ErrPFPeerRefreshTimeout,
	} {
		if diagnostic, ok := CompilationRejectionDiagnostic(RejectCompilation(code)); !ok || diagnostic != (PlanDiagnostic{Code: string(code)}) {
			t.Errorf("%s did not retain its public reason: %+v", code, diagnostic)
		}
	}
	if _, ok := CompilationRejectionDiagnostic(RejectCompilation(domain.PFContinuationReason("private detail"))); ok {
		t.Fatal("unregistered continuation reason became public")
	}
}
