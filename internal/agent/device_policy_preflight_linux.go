//go:build linux

package agent

import (
	"context"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// PrepareOpenWrtDevicePolicy reads and validates the selected native input.
// priorInstalled must come from the controller's verified predecessor state;
// a stopped installation cannot be treated as the original pre-install state.
func PrepareOpenWrtDevicePolicy(ctx context.Context, intent domain.ResolvedPolicy, next compiler.OpenWrtDevicePolicyPreparation, priorInstalled bool) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	prior := next.Prior
	if !compiler.ValidOpenWrtPolicyPreparation(prior) || prior.Candidate.Program.Lease != next.Model.Lease {
		return empty, openwrt.ErrFW4RoutedPlan
	}
	removing := next.Model.RemovalOf != ""
	if removing && (!priorInstalled || len(prior.Candidate.Program.Routing.ManagedSources) == 0 ||
		next.Model.RemovalOf != compiler.OpenWrtPolicyProgramDigest(prior.Candidate.Program)) {
		return empty, openwrt.ErrFW4RoutedPlan
	}
	beforeDefinitions, beforeForward, beforeClassifier := prior.Expected.DefinitionsDigest, prior.PriorForwardDigest, prior.PriorClassifierDigest
	if priorInstalled {
		var observed openwrt.FW4RoutedInstallationObservation
		var err error
		if removing {
			observed, err = openwrt.ObserveInstalledPolicy(ctx, prior.Candidate.Program)
		} else {
			observed, err = openwrt.ObservePolicyTransition(ctx, prior)
		}
		if err != nil {
			return empty, err
		}
		beforeDefinitions, beforeForward, beforeClassifier = observed.DefinitionsDigest, observed.ForwardDigest, observed.ClassifierDigest
	}
	fresh, err := PrepareOpenWrtPolicyCandidate(ctx, intent, next.Model, next.Candidate.Paths, nil)
	if err != nil {
		return empty, err
	}
	p := fresh.Preparation
	if p.Expected.DefinitionsDigest != beforeDefinitions || p.PriorForwardDigest != beforeForward || p.PriorClassifierDigest != beforeClassifier ||
		p.Expected.NetworkDigest != prior.Expected.NetworkDigest || p.Expected.FirewallDigest != prior.Expected.FirewallDigest ||
		p.Expected.JumpDigest != prior.Expected.JumpDigest || p.ClassifierJumpDigest != prior.ClassifierJumpDigest {
		return empty, openwrt.ErrFW4FragmentConflict
	}
	return fresh, nil
}
