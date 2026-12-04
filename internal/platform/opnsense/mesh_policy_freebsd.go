//go:build freebsd

package opnsense

import (
	"context"
	"errors"
	"os"
	"reflect"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/telemetry/pfstage"
)

// ObserveMeshPolicyProtection verifies the exact protective rows on both the
// vendor model and active PF, including the preserved unmanaged state.
func ObserveMeshPolicyProtection(ctx context.Context, p domain.OPNsensePolicyPreparation) (string, error) {
	return observeMeshPolicyProtection(ctx, p, false)
}

func ObserveMeshPolicyTransition(ctx context.Context, p domain.OPNsensePolicyPreparation) (string, error) {
	return observeMeshPolicyProtection(ctx, p, true)
}

func observeMeshPolicyProtection(ctx context.Context, p domain.OPNsensePolicyPreparation, transition bool) (string, error) {
	defer pfstage.Step(ctx, pfstage.Readback)()
	if !compiler.ValidOPNsensePolicyPreparation(p) {
		return "", ErrPolicy
	}
	expected := p.ProtectionGroupDigest
	prepare := compiler.OPNsensePolicyProtectionProgram
	if transition {
		expected = p.IngressProtectionDigest()
		prepare = compiler.OPNsensePolicyTransitionProtection
	}
	state, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil || state.GroupDigest != expected || state.ExternalDigest != p.ExternalModelDigest {
		return "", errors.Join(ErrPolicy, err)
	}
	protect, err := prepare(p)
	if err != nil {
		return "", err
	}
	rules, err := observedPolicyRules(ctx, p, protect)
	if err != nil {
		return "", err
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return "", err
	}
	return rules, nil
}

// ProtectMeshPolicyTransition holds both retained and retiring ingress
// sources and drains their states before downstream rules can be changed.
func ProtectMeshPolicyTransition(ctx context.Context, lock *os.File, p domain.OPNsensePolicyPreparation, authorize func() error) error {
	if p.ContinuationProtection != nil {
		protection, affected, err := compiler.PFContinuationProtectionPrograms(p)
		if err != nil {
			return err
		}
		if !compiler.ValidOPNsensePolicyPreparation(p) || lock == nil || authorize == nil {
			return ErrPolicy
		}
		if err := verifyPolicyUnmanaged(ctx, p); err != nil {
			return err
		}
		aliases, err := plannedPolicyDNSAliases(p.Program, p.DNS)
		if err != nil {
			return err
		}
		if err := writePolicyRows(ctx, lock, p, protection, p.IngressProtectionDigest(), aliases, authorize); err != nil {
			return err
		}
		if len(affected.Model.Sources) == 0 {
			return nil
		}
		return KillPolicyStates(ctx, affected)
	}
	if p.WithdrawFrom == nil {
		if err := WritePolicy(ctx, lock, p, true, authorize); err != nil {
			return err
		}
		if p.Removal != nil {
			return WaitPolicyRemovalStates(ctx, p)
		}
		return KillMeshPolicyStates(ctx, p, p.Program)
	}
	if !compiler.ValidOPNsensePolicyPreparation(p) || lock == nil || authorize == nil {
		return ErrPolicy
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return err
	}
	protected, err := compiler.OPNsensePolicyTransitionProtection(p)
	if err != nil {
		return err
	}
	if err := writePolicyRows(ctx, lock, p, protected, p.TransitionGroupDigest, nil, authorize); err != nil {
		return err
	}
	return KillMeshPolicyStates(ctx, p, *p.WithdrawFrom)
}

// ObserveMeshPolicyForwarding proves the currently activated owned rows.
// Local ingress protection can still be observed after a route disappears.
func ObserveMeshPolicyForwarding(ctx context.Context, p domain.OPNsensePolicyPreparation) (string, error) {
	if !compiler.ValidOPNsensePolicyPreparation(p) {
		return "", ErrPolicy
	}
	if p.Removal != nil || p.DNS != nil {
		return ObservePolicy(ctx, p)
	}
	state, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil || state.GroupDigest != p.CandidateGroupDigest || state.ExternalDigest != p.ExternalModelDigest {
		return "", errors.Join(ErrPolicy, err)
	}
	if err := verifyPolicyUnmanaged(ctx, p); err != nil {
		return "", err
	}
	return observedPolicyRules(ctx, p, p.Program)
}

// ObserveMeshPolicyBase rereads either the original reservation, its
// protective block, or the exact published program. The observing caller
// cannot cause a native model change.
func ObserveMeshPolicyBase(ctx context.Context, p domain.OPNsensePolicyPreparation) error {
	if !compiler.ValidOPNsensePolicyPreparation(p) {
		return ErrPolicy
	}
	state, err := policyModel(ctx, nil, policyModelRequest{Operation: "read", Program: p.Program})
	if err != nil || state.ExternalDigest != p.ExternalModelDigest {
		return errors.Join(ErrPolicy, err)
	}
	switch state.GroupDigest {
	case p.CandidateGroupDigest:
		_, err := ObservePolicy(ctx, p)
		return err
	case p.ProtectionGroupDigest, p.IngressProtectionDigest():
		_, err := observeMeshPolicyProtection(ctx, p, state.GroupDigest == p.IngressProtectionDigest())
		if err != nil {
			return err
		}
		paths, err := observePolicyPaths(ctx, p.Program)
		if err != nil || paths != p.PathDigest {
			return errors.Join(ErrPolicy, err)
		}
		return nil
	case p.GroupBeforeDigest:
		fresh, err := PrepareMeshPolicy(ctx, p)
		if err != nil || !p.SameNativeBaseline(fresh) {
			return errors.Join(ErrPolicy, err)
		}
		fresh.NativeBeforeDigest = p.NativeBeforeDigest
		if !reflect.DeepEqual(fresh, p) {
			return ErrPolicy
		}
		return nil
	default:
		return ErrPolicy
	}
}

// ObservePreparedMeshOrigins proves the native route lookups for proposed
// exact passes. Neither the proposed passes nor a temporary block is applied.
func ObservePreparedMeshOrigins(ctx context.Context, p domain.OPNsensePolicyPreparation) []domain.InventoryOPNsensePreparedPath {
	if ObserveMeshPolicyBase(ctx, p) != nil {
		return nil
	}
	digest := p.Digest()
	var result []domain.InventoryOPNsensePreparedPath
	for _, rule := range compiler.OPNsensePolicyMeshAffectedProgram(p, p.Program).Rules {
		if ctx.Err() != nil || len(result) == domain.MaxInventoryForwardingSamples/2 {
			break
		}
		if rule.Action != domain.ActionRoute || rule.Gateway == nil || rule.Protocol == nil || rule.Ports == nil ||
			rule.Ports.First != rule.Ports.Last || len(rule.Destinations) != 1 ||
			rule.Destinations[0].Bits() != rule.Destinations[0].Addr().BitLen() {
			continue
		}
		facts, err := ObservePreparedMeshRoute(ctx, rule, digest)
		if err == nil {
			result = append(result, facts)
		}
	}
	if len(result) != 0 && ObserveMeshPolicyBase(ctx, p) != nil {
		return nil
	}
	return result
}

func ObservePreparedMeshRoute(ctx context.Context, rule domain.OPNsensePolicyRule, digest string) (domain.InventoryOPNsensePreparedPath, error) {
	var empty domain.InventoryOPNsensePreparedPath
	if rule.Gateway == nil || rule.Protocol == nil || rule.Ports == nil || len(rule.Destinations) != 1 {
		return empty, ErrPolicy
	}
	if err := VerifyMeshInterfaceUntranslated(ctx, rule.Device, rule.Source.Addr()); err != nil {
		return empty, err
	}
	if err := VerifyMeshInterfaceUntranslated(ctx, rule.Gateway.Device, rule.Source.Addr()); err != nil {
		return empty, err
	}
	if err := verifyMeshForwardingEnabled(rule.Source.Addr().Is6(), rule.Device, rule.Gateway.Device); err != nil {
		return empty, err
	}
	target := rule.Gateway.NextHop
	if target.Is6() && target.IsLinkLocalUnicast() {
		target = target.WithZone(rule.Gateway.Device)
	}
	next, err := ObserveReturnRoute(ctx, target)
	if err != nil || next.Device != rule.Gateway.Device || next.Destination != rule.Gateway.NextHop {
		return empty, errors.Join(ErrReturnRoute, err)
	}
	reply, err := ObserveReturnRoute(ctx, rule.Source.Addr())
	if err != nil || reply.Device != rule.Device {
		return empty, errors.Join(ErrReturnRoute, err)
	}
	facts := domain.InventoryOPNsensePreparedPath{PreparationDigest: digest, RuleUUID: rule.UUID, Protocol: *rule.Protocol,
		DestinationPort: rule.Ports.First, Destination: rule.Destinations[0].Addr(), NextHop: next, Return: reply}
	if !facts.Valid() {
		return empty, ErrReturnRoute
	}
	return facts, nil
}
