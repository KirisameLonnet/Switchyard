//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ActivatePolicy is called with the node mutation lock held and the full
// preparation durably journaled. Only the leased definitions file changes;
// fw4 activates classification and forwarding together in its transaction.
func ActivatePolicy(ctx context.Context, p PolicyPreparation, authorize func() error) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	if ctx == nil || os.Geteuid() != 0 || authorize == nil || !validPolicyPreparation(p) {
		return empty, ErrFW4RoutedPlan
	}
	if err := authorize(); err != nil {
		return empty, err
	}
	fragment, _ := compiler.RenderOpenWrtPolicy(p.Candidate.Program)
	if unchangedOpenWrtPolicy(p, fragment) {
		return confirmUnchangedOpenWrtPolicy(ctx, p, authorize)
	}
	if p.DNS == nil {
		// Recheck the frozen candidate against the exact live baseline.
		// Its verified ruleset digest already binds the native syntax check.
		anchor, err := ObservePolicyAnchor(ctx, p.Candidate.Program.Lease)
		if err != nil {
			return empty, fmt.Errorf("policy activation anchor: %w", err)
		}
		if _, err := observeStagedPolicyBaseline(ctx, p, anchor); err != nil {
			return empty, fmt.Errorf("policy activation preflight: %w", err)
		}
	} else {
		fresh, err := PreparePolicy(ctx, p.Candidate)
		if err != nil {
			return empty, fmt.Errorf("policy activation preflight: %w", errors.Join(ErrChanged, err))
		}
		if !reflect.DeepEqual(fresh, p) {
			return empty, fmt.Errorf("policy activation preflight: %w (routing=%t, forward=%t, classifier=%t, fw4=%t)", ErrChanged,
				fresh.RoutingDigest == p.RoutingDigest, fresh.Expected == p.Expected, fresh.ClassifierDigest == p.ClassifierDigest,
				fresh.CandidateFW4Digest == p.CandidateFW4Digest)
		}
	}
	previous := previousDNSClassSink(p)
	sink, marks, err := nextDNSClassSink(p)
	if err != nil {
		return empty, err
	}
	var result FW4RoutedInstallationObservation
	err = activateWithDNSClassSink(ctx, sink, marks, previous, func() error {
		dir, err := openFW4FragmentDirectory()
		if err != nil {
			return err
		}
		defer dir.Close()
		if err := authorize(); err != nil {
			return err
		}
		if err := swapFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename("swy_"+p.Candidate.Program.Lease.LeaseID), p.OriginalDefinitions, fragment); err != nil {
			return err
		}
		if err := reloadFW4(ctx); err != nil {
			return err
		}
		if err := activateOpenWrtPolicyDNS(ctx, p, authorize); err != nil {
			return err
		}
		result, err = ObservePolicyTransition(ctx, p)
		if err != nil {
			return fmt.Errorf("policy activation readback: %w", err)
		}
		return authorize()
	})
	if err != nil {
		return empty, err
	}
	return result, nil
}

func unchangedOpenWrtPolicy(p PolicyPreparation, fragment []byte) bool {
	return p.Candidate.PreviousDNS == nil && p.Candidate.Program.DNS == nil && bytes.Equal(p.OriginalDefinitions, fragment)
}

func confirmUnchangedOpenWrtPolicy(ctx context.Context, p PolicyPreparation, authorize func() error) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	result, err := ObservePolicyTransition(ctx, p)
	if err != nil {
		return empty, err
	}
	if result.ForwardDigest != p.PriorForwardDigest || result.ClassifierDigest != p.PriorClassifierDigest {
		return empty, ErrFW4RoutedReadback
	}
	if err := authorize(); err != nil {
		return empty, err
	}
	return result, nil
}

func validPolicyPreparation(p PolicyPreparation) bool {
	fragment, err := compiler.RenderOpenWrtPolicy(p.Candidate.Program)
	if err != nil || p.SchemaVersion != PolicyPreparationVersion || !p.Expected.Valid() || !compiler.ValidOpenWrtDNSPreparation(p) ||
		len(p.Candidate.Paths) != len(p.Candidate.Program.Routing.Routes) ||
		len(p.OriginalDefinitions) == 0 || len(p.OriginalDefinitions) > maxFW4Fragment || observationDigest(p.OriginalDefinitions) != p.Expected.DefinitionsDigest ||
		observationDigest(fragment) != p.CandidateDefinitionsDigest {
		return false
	}
	for _, digest := range []string{p.ClassifierJumpDigest, p.ClassifierDigest, p.RoutingDigest, p.CandidateDefinitionsDigest, p.CandidateFW4Digest, p.PriorForwardDigest, p.PriorClassifierDigest} {
		if len(digest) != 64 {
			return false
		}
	}
	return true
}

func ObserveInstalledPolicy(ctx context.Context, program domain.OpenWrtPolicyProgram) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	if err != nil {
		return empty, err
	}
	state, err := observeRoutedChains(ctx, program.Lease)
	if err != nil {
		return empty, err
	}
	if state.result.DefinitionsDigest != observationDigest(fragment) {
		return empty, ErrFW4RoutedReadback
	}
	if err := verifyPolicyProgram(program, state.forward, state.classifier); err != nil {
		return empty, err
	}
	if marks, err := compiler.OpenWrtDNSClassMarks(program); err != nil {
		return empty, err
	} else if len(marks) != 0 {
		if err := ObserveDNSClassSink(ctx, *program.DNS.Gate.UpstreamSink, marks); err != nil {
			return empty, errors.Join(ErrFW4RoutedReadback, err)
		}
	}
	return state.result, nil
}

// RestorePolicy preserves a concurrent operator edit. Both the saved file and
// active chain semantics must still belong to the before/candidate batch.
func RestorePolicy(ctx context.Context, p PolicyPreparation) error {
	if ctx == nil || os.Geteuid() != 0 || !validPolicyPreparation(p) {
		return ErrFW4RoutedPlan
	}
	state, err := observeRoutedChains(ctx, p.Candidate.Program.Lease)
	if err != nil {
		return err
	}
	if state.result.ForwardJumpDigest != p.Expected.JumpDigest || state.result.ClassifierJumpDigest != p.ClassifierJumpDigest {
		return ErrFW4FragmentConflict
	}
	before := state.result.ForwardDigest == p.PriorForwardDigest && state.result.ClassifierDigest == p.PriorClassifierDigest
	candidate := matchesPolicyProgram(p.Candidate.Program, state.forward, state.classifier)
	if !before && !candidate {
		return ErrFW4FragmentConflict
	}
	fragment, _ := compiler.RenderOpenWrtPolicy(p.Candidate.Program)
	if before && state.result.DefinitionsDigest == p.Expected.DefinitionsDigest && p.DNS == nil &&
		p.Candidate.PreviousDNS == nil && p.Candidate.Program.DNS == nil {
		return nil
	}
	switch state.result.DefinitionsDigest {
	case p.Expected.DefinitionsDigest:
	case p.CandidateDefinitionsDigest:
		dir, err := openFW4FragmentDirectory()
		if err != nil {
			return err
		}
		defer dir.Close()
		if err := swapFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename("swy_"+p.Candidate.Program.Lease.LeaseID), fragment, p.OriginalDefinitions); err != nil {
			return err
		}
	default:
		return ErrFW4FragmentConflict
	}
	if err := recoverFW4Reload(ctx); err != nil {
		return err
	}
	final, err := observeRoutedChains(ctx, p.Candidate.Program.Lease)
	if err != nil || final.result.DefinitionsDigest != p.Expected.DefinitionsDigest || final.result.ForwardDigest != p.PriorForwardDigest || final.result.ClassifierDigest != p.PriorClassifierDigest {
		return errors.Join(ErrFW4Readback, err)
	}
	if err := restoreOpenWrtPolicyDNS(ctx, p); err != nil {
		return err
	}
	// The class chain is gone; only now may the candidate's sink go.
	if sink := dnsClassSinkOf(candidateGate(p)); sink != nil {
		if previous := previousDNSClassSink(p); previous == nil || *previous != *sink {
			return removeDNSClassSink(ctx, *sink, nil)
		}
	}
	return nil
}

// ObservePolicyTransition repeats native path and rule checks for the exact
// frozen installation; it does not repair an external change.
func ObservePolicyTransition(ctx context.Context, p PolicyPreparation) (FW4RoutedInstallationObservation, error) {
	return observePolicyState(ctx, p, true)
}

// ObservePolicyRuntime verifies an already-installed policy at runtime for
// long-lived daemons (DNS gate, egress switch, watch). It re-proves all live
// fw4/nft rules, DNS bindings, UCI declarations, RPDB rules, forward/return
// FIB routes, and interface status/MTU without failing solely because a
// dynamic interface (such as tun* on proxy restart or pppoe-wan on redial)
// received a new ephemeral kernel ifindex.
func ObservePolicyRuntime(ctx context.Context, p PolicyPreparation) (FW4RoutedInstallationObservation, error) {
	var result FW4RoutedInstallationObservation
	if ctx == nil || !validPolicyPreparation(p) {
		return result, ErrFW4RoutedPlan
	}
	err := retryObservation(ctx, func() error {
		return observeBetweenSnapshots(ctx, p.Candidate.Program.Lease, func(shared context.Context) (err error) {
			result, err = observePolicyState(shared, p, false)
			return err
		})
	})
	if err != nil {
		return FW4RoutedInstallationObservation{}, err
	}
	return result, nil
}

// retryObservation allows one more complete attempt when something moved while
// it was being read. A retry only succeeds if the whole new state verifies, so
// this never relaxes what is accepted.
func retryObservation(ctx context.Context, observe func() error) error {
	err := observe()
	if err != nil && ctx.Err() == nil && IsObservationRace(err) {
		return observe()
	}
	return err
}

func observePolicyState(ctx context.Context, p PolicyPreparation, requireExactRoutingDigest bool) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	if !validPolicyPreparation(p) {
		return empty, ErrFW4RoutedPlan
	}
	result, err := ObserveInstalledPolicy(ctx, p.Candidate.Program)
	if err != nil {
		return empty, err
	}
	if err := observePreparedPolicyRoutingMode(ctx, p, requireExactRoutingDigest); err != nil {
		return empty, err
	}
	if result.ForwardJumpDigest != p.Expected.JumpDigest || result.ClassifierJumpDigest != p.ClassifierJumpDigest {
		return empty, fmt.Errorf("installed fw4 hooks: %w", ErrChanged)
	}
	if _, err := ObserveOpenWrtPolicyDNS(ctx, p); err != nil {
		return empty, err
	}
	return result, nil
}

func observePreparedPolicyRouting(ctx context.Context, p PolicyPreparation) error {
	return observePreparedPolicyRoutingMode(ctx, p, true)
}

func observePreparedPolicyRoutingMode(ctx context.Context, p PolicyPreparation, requireExactDigest bool) error {
	native, digest, err := observePolicyPaths(ctx, p.Candidate)
	if err != nil {
		return fmt.Errorf("installed routing evidence: %w", errors.Join(ErrChanged, err))
	}
	if requireExactDigest && digest != p.RoutingDigest {
		return fmt.Errorf("installed forward and return routes: %w", ErrChanged)
	}
	if native.Native.NetworkConfigDigest != p.Expected.NetworkDigest || native.Native.FirewallConfigDigest != p.Expected.FirewallDigest {
		return fmt.Errorf("installed UCI declarations: %w", ErrChanged)
	}
	return nil
}

// ObserveStagedPolicy verifies the existing netifd declarations and kernel
// routes before the candidate activates. After activation it accepts only the
// exact candidate, including live rules and resolver ownership. The digest of
// the bounded routing lease is stable across that expected transition.
func ObserveStagedPolicy(ctx context.Context, p PolicyPreparation) (string, error) {
	if !validPolicyPreparation(p) {
		return "", ErrFW4RoutedPlan
	}
	anchor, err := ObservePolicyAnchor(ctx, p.Candidate.Program.Lease)
	if err != nil {
		return "", err
	}
	if anchor.Forward.DefinitionsDigest == p.CandidateDefinitionsDigest {
		// A successor can retain the exact owned rules while updating its
		// native routing evidence. Read back those rules and the new paths
		// directly instead of recompiling the same fw4 program on every poll.
		if _, err := ObservePolicyTransition(ctx, p); err == nil {
			return p.RoutingDigest, nil
		} else if p.CandidateDefinitionsDigest != p.Expected.DefinitionsDigest {
			return "", err
		}
	}
	if anchor.Forward.DefinitionsDigest != p.Expected.DefinitionsDigest {
		return "", ErrFW4FragmentConflict
	}
	if p.DNS == nil {
		return observeStagedPolicyBaseline(ctx, p, anchor)
	}
	fresh, err := PreparePolicy(ctx, p.Candidate)
	if err != nil || !reflect.DeepEqual(fresh, p) {
		return "", errors.Join(ErrChanged, err)
	}
	return p.RoutingDigest, nil
}

func observeStagedPolicyBaseline(ctx context.Context, p PolicyPreparation, anchor PolicyAnchor) (string, error) {
	program := p.Candidate.Program
	live, expected := priorFW4BlockState(anchor.Forward), p.Expected
	// A reload can allocate new nft handles for the same rules. The
	// signed ordered-rule digests below bind both chains without handles.
	live.ActiveChainDigest, expected.ActiveChainDigest = "", ""
	if live != expected || anchor.ClassifierJumpDigest != p.ClassifierJumpDigest || anchor.NFTVersion != program.Routing.NFTVersion {
		return "", ErrChanged
	}
	if err := observePreparedPolicyRouting(ctx, p); err != nil {
		return "", err
	}
	// The deployment already passed native syntax checking. Reconfirm
	// exactly the same candidate bytes against the current full fw4 rules.
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != anchor.Forward.Native.FW4GeneratedDigest {
		return "", changedBetweenReads(err)
	}
	fragment, err := compiler.RenderOpenWrtPolicy(program)
	rules, ok := substituteFW4Definitions(generated, fragment, anchor.Forward.Chain)
	if err != nil || !ok || observationDigest(rules) != p.CandidateFW4Digest {
		return "", errors.Join(ErrChanged, err)
	}
	chains, err := observeRoutedChains(ctx, program.Lease)
	if err != nil || chains.result.DefinitionsDigest != p.Expected.DefinitionsDigest ||
		chains.result.ForwardJumpDigest != p.Expected.JumpDigest || chains.result.ClassifierJumpDigest != p.ClassifierJumpDigest ||
		chains.result.ForwardDigest != p.PriorForwardDigest || chains.result.ClassifierDigest != p.PriorClassifierDigest {
		return "", errors.Join(ErrChanged, err)
	}
	return p.RoutingDigest, nil
}
