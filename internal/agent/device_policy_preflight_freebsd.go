//go:build freebsd

package agent

import (
	"context"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

// PrepareOPNsenseDevicePolicy checks the existing lease and preserves the
// last trusted owned and external group evidence when preparing replacement.
func PrepareOPNsenseDevicePolicy(ctx context.Context, intent domain.ResolvedPolicy, next compiler.OPNsenseDevicePolicyPreparation, priorInstalled bool) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	prior := next.Prior
	if !compiler.ValidOPNsensePolicyPreparation(prior) || prior.Program.Model.Lease != next.Model.Lease {
		return empty, opnsense.ErrPolicy
	}
	expectedGroup := prior.GroupBeforeDigest
	if priorInstalled {
		if _, err := opnsense.ObservePolicy(ctx, prior); err != nil {
			return empty, err
		}
		expectedGroup = prior.CandidateGroupDigest
	}
	var fresh domain.OPNsensePolicyPreparation
	var err error
	if next.Model.RemovalOf != "" {
		if !priorInstalled {
			return empty, opnsense.ErrPolicy
		}
		program, compileErr := compiler.CompileOPNsensePolicyProgram(intent.TenantID, intent.Policy, next.Model)
		if compileErr != nil {
			return empty, compileErr
		}
		fresh, err = opnsense.PreparePolicyRemoval(ctx, program, domain.OPNsensePolicyRemoval{Predecessor: prior.Program, AnchorRow: next.RemovalAnchor})
	} else {
		fresh, err = PrepareOPNsensePolicyCandidate(ctx, intent, next.Model)
	}
	if err != nil {
		return empty, err
	}
	if fresh.GroupBeforeDigest != expectedGroup || fresh.ExternalModelDigest != prior.ExternalModelDigest ||
		fresh.NativeUnmanagedDigest != prior.NativeUnmanagedDigest || !priorInstalled && !prior.SameNativeBaseline(fresh) {
		return empty, opnsense.ErrPolicy
	}
	return fresh, nil
}
