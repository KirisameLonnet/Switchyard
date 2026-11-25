package controller

import (
	"errors"
	"strings"
	"testing"

	"switchyard/internal/compiler"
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
