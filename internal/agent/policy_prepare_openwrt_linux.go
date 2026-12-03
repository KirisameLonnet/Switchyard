//go:build linux

package agent

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/openwrt"
)

// PrepareOpenWrtPolicyCandidate refreshes the owned fw4 base and proves every
// new route class against pre-authorized native declarations and live routing.
// It does not alter the network, reserve a permit, or persist an installation.
func PrepareOpenWrtPolicyCandidate(ctx context.Context, intent domain.ResolvedPolicy, model compiler.OpenWrtPolicyModel,
	nativeLeases []domain.OpenWrtPolicyRouteLease, previousDNS *domain.OpenWrtDNSPolicy,
) (compiler.OpenWrtPolicyCapabilities, error) {
	return prepareOpenWrtPolicyCandidate(ctx, intent, model, nativeLeases, previousDNS, nil)
}

func prepareOpenWrtPolicyCandidate(ctx context.Context, intent domain.ResolvedPolicy, model compiler.OpenWrtPolicyModel,
	nativeLeases []domain.OpenWrtPolicyRouteLease, previousDNS *domain.OpenWrtDNSPolicy, local *domain.OpenWrtPolicyCandidate,
) (compiler.OpenWrtPolicyCapabilities, error) {
	var empty compiler.OpenWrtPolicyCapabilities
	if ctx == nil || model.OwnerTenant != intent.TenantID || !model.Lease.Valid() {
		return empty, openwrt.ErrFW4RoutedPlan
	}
	anchor, err := openwrt.ObservePolicyAnchor(ctx, model.Lease)
	if err != nil {
		return empty, err
	}
	native := anchor.Forward.Native
	distribution := native.Distribution
	if distribution == "" {
		distribution = "OpenWrt"
	}
	if model.Distribution != distribution || model.SystemVersion != native.Version || model.Target != native.Target || model.NFTVersion != anchor.NFTVersion {
		return empty, openwrt.ErrPlatform
	}
	model.ForwardingBaseDigest = anchor.Forward.ActiveChainDigest
	model.ClassifierBaseDigest = anchor.ClassifierDigest
	program, err := compiler.CompileOpenWrtMeshPolicyProgram(intent.TenantID, intent.Policy, model, local)
	if err != nil {
		return empty, err
	}
	var namespace unix.Stat_t
	if err := unix.Stat("/proc/1/ns/net", &namespace); err != nil {
		return empty, domain.ErrNativeRouteScope
	}
	candidate, err := openWrtCandidateUsingLeases(program, uint64(namespace.Dev), namespace.Ino, nativeLeases, local)
	if err != nil {
		return empty, err
	}
	candidate.PreviousDNS = previousDNS
	preparation, err := openwrt.PreparePolicy(ctx, candidate)
	if err != nil {
		return empty, err
	}
	return compiler.OpenWrtPolicyCapabilities{SchemaVersion: compiler.OpenWrtPolicyCapabilitiesSchema, Model: model, Preparation: preparation}, nil
}

func openWrtCandidateUsingLeases(program domain.OpenWrtPolicyProgram, device, inode uint64,
	leases []domain.OpenWrtPolicyRouteLease, local *domain.OpenWrtPolicyCandidate,
) (domain.OpenWrtPolicyCandidate, error) {
	candidate, err := compiler.BuildOpenWrtMeshPolicyCandidateUsingLeases(program, device, inode, leases, local)
	switch {
	case errors.Is(err, compiler.ErrOpenWrtPolicyEgressLease):
		return candidate, errors.Join(openwrt.ErrRoutedLease, err)
	case errors.Is(err, compiler.ErrOpenWrtPolicyIngressLease):
		return candidate, errors.Join(openwrt.ErrRoutedReply, err)
	default:
		return candidate, err
	}
}
