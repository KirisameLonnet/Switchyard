//go:build linux

package openwrt

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

func ObserveOpenWrtPFRetirement(ctx context.Context, programs compiler.OpenWrtPFRetirementPrograms) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	fragment, err := openWrtRetirementFragment(programs.Withdrawal, programs.Sources)
	if err != nil {
		return empty, err
	}
	program := programs.Withdrawal.Program
	state, err := observeRoutedChains(ctx, program.Lease)
	if err != nil || state.result.DefinitionsDigest != observationDigest(fragment) ||
		verifyPFRetirementRules(program, programs.Sources, state.forward, state.classifier) != nil {
		return empty, errors.Join(ErrFW4RoutedReadback, err)
	}
	return state.result, nil
}

// ApplyPFScopeRetirement changes only the leased OpenWrt fw4 fragment. The
// caller holds the native policy execution lock and journals the exact
// application before invoking this function. Withdrawal must be authorized
// separately after the first signed protection readback is persistent.
func ApplyPFScopeRetirement(ctx context.Context, programs compiler.OpenWrtPFRetirementPrograms,
	installed FW4RoutedInstallationObservation, withdraw bool, expectedDigest string, authorize func() error,
) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	if ctx == nil || authorize == nil || len(programs.Sources) == 0 ||
		programs.Protection.Program.Lease != programs.Withdrawal.Program.Lease {
		return empty, ErrFW4RoutedPlan
	}
	before, after := programs.Protection, programs.Protection
	priorSources := []domain.LinuxForwardBlock(nil)
	if withdraw {
		after = programs.Withdrawal
		priorSources = programs.Sources
	}
	oldFragment, err := openWrtRetirementFragment(before, priorSources)
	if err != nil {
		return empty, err
	}
	newFragment, err := openWrtRetirementFragment(after, programs.Sources)
	if err != nil || observationDigest(newFragment) != expectedDigest || observationDigest(oldFragment) != installed.DefinitionsDigest {
		return empty, ErrFW4RoutedPlan
	}
	lease := before.Program.Lease
	if err := authorize(); err != nil {
		return empty, err
	}
	anchor, err := observeRoutedChains(ctx, lease)
	if err != nil {
		return empty, err
	}
	boundHooks := func(state FW4RoutedInstallationObservation) bool {
		return state.ForwardJumpDigest == installed.ForwardJumpDigest && state.ClassifierJumpDigest == installed.ClassifierJumpDigest
	}
	confirmed := func(state routedChains) bool {
		return boundHooks(state.result) && state.result.DefinitionsDigest == expectedDigest &&
			verifyPFRetirementRules(after.Program, programs.Sources, state.forward, state.classifier) == nil
	}
	if confirmed(anchor) {
		if err := authorize(); err != nil {
			return empty, err
		}
		return anchor.result, nil
	}
	if !boundHooks(anchor.result) || anchor.result.ForwardDigest != installed.ForwardDigest ||
		anchor.result.ClassifierDigest != installed.ClassifierDigest ||
		verifyPFRetirementRules(before.Program, priorSources, anchor.forward, anchor.classifier) != nil {
		return empty, ErrFW4FragmentConflict
	}
	if anchor.result.DefinitionsDigest == installed.DefinitionsDigest {
		if _, _, err := observePolicyPaths(ctx, after); err != nil {
			return empty, err
		}
		generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
		if err != nil {
			return empty, err
		}
		ruleset, ok := substituteFW4Definitions(generated, newFragment, "swy_"+lease.LeaseID)
		if !ok {
			return empty, ErrFW4Lease
		}
		if err := checkFW4Candidate(ctx, ruleset); err != nil {
			return empty, err
		}
		if err := authorize(); err != nil {
			return empty, err
		}
		dir, err := openFW4FragmentDirectory()
		if err != nil {
			return empty, err
		}
		defer dir.Close()
		if err := swapFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename("swy_"+lease.LeaseID), oldFragment, newFragment); err != nil {
			return empty, err
		}
	} else if anchor.result.DefinitionsDigest != expectedDigest {
		return empty, ErrFW4FragmentConflict
	}
	// An interrupted reload may have left the desired file with the old
	// active rules. Resume only the exact armed candidate in that case.
	if err := authorize(); err != nil {
		return empty, err
	}
	if err := reloadFW4(ctx); err != nil {
		return empty, err
	}
	result, err := observeRoutedChains(ctx, lease)
	if err != nil || !confirmed(result) {
		return empty, errors.Join(ErrFW4RoutedReadback, err)
	}
	if err := authorize(); err != nil {
		return empty, err
	}
	return result.result, nil
}

func openWrtRetirementFragment(candidate domain.OpenWrtPolicyCandidate, sources []domain.LinuxForwardBlock) ([]byte, error) {
	if len(sources) == 0 {
		return compiler.RenderOpenWrtPolicy(candidate.Program)
	}
	return compiler.RenderOpenWrtPFRetirement(candidate, sources)
}

func verifyPFRetirementRules(program domain.OpenWrtPolicyProgram, sources []domain.LinuxForwardBlock, forward, classifier fw4ChainDump) error {
	if len(sources) == 0 {
		return verifyPolicyProgram(program, forward, classifier)
	}
	position := 2 // Metainfo and the managed chain declaration.
	for i, rule := range compiler.OpenWrtPolicyScopeRules(program, false) {
		if !slices.ContainsFunc(sources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface == rule.Interface && source.Source == rule.Source
		}) {
			continue
		}
		if position >= len(forward.Entries) {
			return ErrFW4RoutedReadback
		}
		actual := forward.Entries[position].Rule
		want := append(compiler.OpenWrtPolicyScopeExpressions(rule), map[string]any{"counter": nil}, map[string]any{"drop": nil})
		if actual == nil || actual.Chain != "swy_"+program.Lease.LeaseID ||
			actual.Comment != fmt.Sprintf("switchyard:%s:retirement:%d", program.Lease.LeaseID, i) || !matchFW4Expressions(actual.Expr, want) {
			return ErrFW4RoutedReadback
		}
		position++
	}
	if position == 2 {
		return ErrFW4RoutedReadback
	}
	forward.Entries = append(slices.Clone(forward.Entries[:2]), forward.Entries[position:]...)
	return verifyPolicyProgram(program, forward, classifier)
}
