//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

var ErrPolicyTargetOccupied = errors.New("the native policy anchor is already in use")

// ObserveBlankPolicyTarget compares the registered disabled anchor and the
// running PF rules around the read-only preflight. The caller holds the node
// execution journal lock.
func ObserveBlankPolicyTarget(ctx context.Context, probe domain.OPNsensePolicyProgram) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	before, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: probe})
	if err != nil {
		return empty, err
	}
	if !compiler.NeutralOPNsenseDevicePolicyAnchor(probe.Model.Lease, before.Rows) {
		return empty, ErrPolicyTargetOccupied
	}
	var p domain.OPNsensePolicyPreparation
	if probe.DNS != nil {
		p, err = PreparePolicyDNS(ctx, probe, nil)
	} else {
		p, err = PreparePolicy(ctx, probe)
	}
	if err != nil {
		return empty, err
	}
	if p.GroupBeforeDigest != before.GroupDigest || p.ExternalModelDigest != before.ExternalDigest {
		return empty, ErrPolicy
	}
	active, err := observeActiveRuleSet(ctx)
	if err != nil {
		return empty, err
	}
	baseline, err := policyBaselineFingerprint(ctx, active)
	if err != nil || baseline != p.NativeBaselineDigest {
		return empty, ErrPolicy
	}
	contains := func(uuid string) bool { return strings.Contains(active.root, `label "`+uuid+`"`) }
	if contains(probe.Model.Lease.AnchorUUID) {
		return empty, ErrPolicyTargetOccupied
	}
	for _, rule := range probe.Rules {
		if contains(rule.UUID) {
			return empty, ErrPolicyTargetOccupied
		}
	}
	return p, nil
}
