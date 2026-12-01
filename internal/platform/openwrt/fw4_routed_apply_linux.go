//go:build linux

package openwrt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

// ActivateFW4Routed replaces the one signed blocking declaration. The caller
// holds the native mutation lock and has durably recorded the transition.
func ActivateFW4Routed(ctx context.Context, p domain.OpenWrtRoutedPreparation, lease RoutedLease, authorize func() error) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	if ctx == nil || os.Geteuid() != 0 || authorize == nil || !compiler.ValidOpenWrtRoutedPreparation(p) {
		return empty, ErrFW4RoutedPlan
	}
	if err := authorize(); err != nil {
		return empty, err
	}
	current, err := ObserveRoutedLease(ctx, lease)
	if err != nil {
		return empty, fmt.Errorf("routed path observation: %w", err)
	}
	fresh, err := PrepareFW4Routed(ctx, FW4RoutedCandidate{Lease: lease, PathDigest: current.PathDigest, Sources: p.Program.Sources})
	if err != nil {
		return empty, fmt.Errorf("routed authorization preflight: %w", errors.Join(ErrChanged, err))
	}
	if err := matchRoutedPreparation(fresh, p); err != nil {
		return empty, err
	}
	if err := authorize(); err != nil {
		return empty, err
	}
	path, err := ObserveRoutedLease(ctx, lease)
	if err != nil || path.PathDigest != current.PathDigest {
		return empty, fmt.Errorf("routed path before activation: %w", errors.Join(ErrChanged, err))
	}
	forward := path.Forward
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != forward.Native.FW4GeneratedDigest {
		return empty, fmt.Errorf("fw4 generation before routed activation: %w", errors.Join(ErrChanged, err))
	}
	classifier, err := observeFW4Classifier(ctx, forward.Chain, p.Program.Lease.LeaseID, string(generated))
	if err != nil || classifier.JumpDigest != p.ClassifierJumpDigest || classifier.ActiveDigest != fresh.ActiveClassifierDigest {
		return empty, fmt.Errorf("fw4 classification before routed activation: %w", errors.Join(ErrChanged, err))
	}
	prior := compiler.OpenWrtRoutedBlockingBase(p)
	active, err := readActiveFW4Chain(ctx, forward.Chain)
	block, _, parseErr := parseManagedFW4Chain(active, forward.Chain)
	if err != nil || parseErr != nil || observationDigest(active) != forward.ActiveChainDigest || !matchesFW4BlockPlan(block, prior) {
		return empty, errors.Join(ErrFW4FragmentConflict, err, parseErr)
	}
	raw, err := readActiveFW4Chain(ctx, forward.Chain+"_cls")
	dump, _, parseErr := parseManagedFW4Chain(raw, forward.Chain+"_cls")
	if err != nil || parseErr != nil || observationDigest(raw) != classifier.ActiveDigest || len(dump.Entries) != 2 {
		return empty, errors.Join(ErrFW4FragmentConflict, err, parseErr)
	}
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	if err := swapFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename(forward.Chain), compiler.RenderOpenWrtFW4Block(prior),
		compiler.RenderOpenWrtFW4Routed(p.Program)); err != nil {
		return empty, err
	}
	if err := reloadFW4(ctx); err != nil {
		return empty, err
	}
	return ObserveFW4RoutedTransition(ctx, p, lease)
}

func matchRoutedPreparation(fresh, expected domain.OpenWrtRoutedPreparation) error {
	// Rule handles may change on a native reload. Activation verifies both
	// chains against the signed blocking semantics and pins the current reads.
	fresh.PathDigest = expected.PathDigest
	fresh.Expected.ActiveChainDigest = expected.Expected.ActiveChainDigest
	fresh.ActiveClassifierDigest = expected.ActiveClassifierDigest
	var changed string
	switch {
	case !reflect.DeepEqual(fresh.Program, expected.Program):
		changed = "routed program"
	case fresh.RoutingDigest != expected.RoutingDigest || fresh.ReplyDigest != expected.ReplyDigest:
		changed = "forward and reply FIB evidence"
	case fresh.Expected.NetworkDigest != expected.Expected.NetworkDigest:
		changed = "native network configuration"
	case fresh.Expected.FirewallDigest != expected.Expected.FirewallDigest:
		changed = "native firewall configuration"
	case fresh.Expected != expected.Expected:
		changed = "blocking declaration or forward attachment"
	case fresh.ClassifierJumpDigest != expected.ClassifierJumpDigest:
		changed = "classifier attachment"
	case fresh.CandidateDefinitionsDigest != expected.CandidateDefinitionsDigest || fresh.CandidateFW4Digest != expected.CandidateFW4Digest:
		changed = "fw4 candidate"
	case !reflect.DeepEqual(fresh, expected):
		changed = "routed preparation"
	default:
		return nil
	}
	return fmt.Errorf("%w: %s differs from the published native evidence", ErrChanged, changed)
}

func ObserveFW4RoutedTransition(ctx context.Context, p domain.OpenWrtRoutedPreparation, lease RoutedLease) (FW4RoutedInstallationObservation, error) {
	var empty FW4RoutedInstallationObservation
	if lease.Forward != p.Program.Lease {
		return empty, ErrFW4RoutedPlan
	}
	result, err := ObserveInstalledFW4Routed(ctx, p.Program)
	if err != nil || result.ForwardJumpDigest != p.Expected.JumpDigest || result.ClassifierJumpDigest != p.ClassifierJumpDigest {
		return empty, errors.Join(ErrFW4RoutedReadback, err)
	}
	path, err := ObserveRoutedLease(ctx, lease)
	if err != nil || path.RoutingDigest != p.RoutingDigest || path.ReplyDigest != p.ReplyDigest ||
		path.Forward.DefinitionsDigest != result.DefinitionsDigest || path.Forward.JumpDigest != result.ForwardJumpDigest {
		return empty, errors.Join(ErrRoutedLease, err)
	}
	return result, nil
}

// RestoreFW4Routed only replaces this batch's exact file and recognizes both
// possible atomic fw4 states. Recovery does not depend on the failed egress.
func RestoreFW4Routed(ctx context.Context, p domain.OpenWrtRoutedPreparation) error {
	if ctx == nil || os.Geteuid() != 0 || !compiler.ValidOpenWrtRoutedPreparation(p) {
		return ErrFW4RoutedPlan
	}
	prior := compiler.OpenWrtRoutedBlockingBase(p)
	state, err := observeRoutedChains(ctx, p.Program.Lease)
	if errors.Is(err, ErrFW4RoutedAttachment) || errors.Is(err, ErrFW4Readback) {
		return errors.Join(ErrFW4FragmentConflict, err)
	}
	if err != nil {
		return err
	}
	if state.ingress != p.Program.Ingress || state.result.ForwardJumpDigest != p.Expected.JumpDigest ||
		state.result.ClassifierJumpDigest != p.ClassifierJumpDigest {
		return ErrFW4FragmentConflict
	}
	blocked := len(state.classifier.Entries) == 2 && matchesFW4BlockPlan(state.forward, prior)
	if !blocked && !matchesFW4RoutedProgram(p.Program, state.forward, state.classifier) {
		return ErrFW4FragmentConflict
	}
	switch state.result.DefinitionsDigest {
	case p.Expected.DefinitionsDigest:
		if blocked {
			if _, err := os.Lstat(nativeFW4State); err == nil {
				return nil
			}
		}
	case p.CandidateDefinitionsDigest:
		dir, err := openFW4FragmentDirectory()
		if err != nil {
			return err
		}
		defer dir.Close()
		if err := swapFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename("swy_"+p.Program.Lease.LeaseID), compiler.RenderOpenWrtFW4Routed(p.Program),
			compiler.RenderOpenWrtFW4Block(prior)); err != nil {
			return err
		}
	default:
		return ErrFW4FragmentConflict
	}
	if err := recoverFW4Reload(ctx); err != nil {
		return err
	}
	final, err := observeRoutedChains(ctx, p.Program.Lease)
	if err != nil || final.ingress != p.Program.Ingress || final.result.DefinitionsDigest != p.Expected.DefinitionsDigest ||
		final.result.ForwardJumpDigest != p.Expected.JumpDigest || final.result.ClassifierJumpDigest != p.ClassifierJumpDigest ||
		len(final.classifier.Entries) != 2 || !matchesFW4BlockPlan(final.forward, prior) {
		return errors.Join(ErrFW4RoutedReadback, err)
	}
	return nil
}
