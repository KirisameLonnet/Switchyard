//go:build linux

package linuxnft

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mdlayher/netlink"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const routedTransitionCommentPrefix = "switchyard:transition:"

func validRoutedTransitionComment(comment string) bool {
	id, ok := strings.CutPrefix(comment, routedTransitionCommentPrefix)
	return ok && validRoutedActivationComment(routedActivationCommentPrefix+id)
}

// RoutedStagePair can retain an installed classifier while a separately
// labeled forwarding guard protects the old/new policy intersection.
type RoutedStagePair struct {
	Prerouting        domain.LinuxRoutedProgram `json:"prerouting"`
	Forwarding        domain.LinuxRoutedProgram `json:"forwarding"`
	PreroutingComment string                    `json:"preroutingComment"`
	ForwardingComment string                    `json:"forwardingComment"`
}

func ActiveRoutedStagePair(program domain.LinuxRoutedProgram, batch string) RoutedStagePair {
	comment := routedActivationCommentPrefix + batch
	return RoutedStagePair{program, program, comment, comment}
}

func TransitionRoutedStagePair(before RoutedStagePair, guard domain.LinuxRoutedProgram, batch string) RoutedStagePair {
	return RoutedStagePair{before.Prerouting, guard, before.PreroutingComment, routedTransitionCommentPrefix + batch}
}

func stagePairAttachments(nftPath, tenant string, lease RoutedLease, pair RoutedStagePair) ([2]routedAttachment, error) {
	var empty [2]routedAttachment
	if pair.Prerouting.NFTVersion != pair.Forwarding.NFTVersion || !pair.Prerouting.GuardNextHop || !pair.Forwarding.GuardNextHop ||
		!validRoutedActivationComment(pair.PreroutingComment) && (pair.PreroutingComment != "" || len(pair.Prerouting.Routes) != 0) ||
		!validRoutedActivationComment(pair.ForwardingComment) && !validRoutedTransitionComment(pair.ForwardingComment) &&
			(len(pair.Forwarding.Routes) != 0 || !validRoutedProtectionComment(pair.ForwardingComment)) {
		return empty, ErrRoutedProgram
	}
	pre, err := routedAttachments(nftPath, tenant, lease, pair.Prerouting)
	if err != nil {
		return empty, err
	}
	forward, err := routedAttachments(nftPath, tenant, lease, pair.Forwarding)
	if err != nil {
		return empty, err
	}
	result := [2]routedAttachment{pre[0], forward[1]}
	result[0].comment, result[1].comment = pair.PreroutingComment, pair.ForwardingComment
	return result, nil
}

func ObserveRoutedStagePair(ctx context.Context, nftPath, tenant string, lease RoutedLease, pair RoutedStagePair) (RoutedNFTObservation, error) {
	attachments, err := stagePairAttachments(nftPath, tenant, lease, pair)
	if ctx == nil || err != nil {
		return RoutedNFTObservation{}, errors.Join(ErrRoutedProgram, err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return RoutedNFTObservation{}, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return RoutedNFTObservation{}, err
	}
	defer conn.Close()
	return observeRouted(ctx, conn, nftPath, pair.Prerouting.NFTVersion, attachments)
}

// PrepareRoutedStageTransition accepts only the exact labeled prior rules.
// Unknown comments or different native pre-state cannot enter the intersection.
func PrepareRoutedStageTransition(ctx context.Context, nftPath, tenant string, lease RoutedLease,
	before RoutedStagePair, target domain.LinuxRoutedProgram,
) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	prior, err := ObserveRoutedStagePair(ctx, nftPath, tenant, lease, before)
	if err != nil || !prior.Prerouting.Installed || !prior.Forwarding.Installed ||
		prior.Prerouting.Digest != target.Prerouting.BaseDigest || prior.Forwarding.Digest != target.Forwarding.BaseDigest {
		return empty, errors.Join(ErrDrift, err)
	}
	prepared, err := PrepareRouted(ctx, nftPath, tenant, lease, target)
	if err != nil {
		return empty, err
	}
	if len(target.Selectors) != 0 {
		// Preparing the selector structures commits an additive ruleset, so the
		// generation legitimately advances. The persisted pair must still be
		// the exact installed one.
		current, err := ObserveRoutedStagePair(ctx, nftPath, tenant, lease, before)
		if err != nil || !current.Prerouting.Installed || !current.Forwarding.Installed ||
			current.Prerouting.Digest != prior.Prerouting.Digest || current.Forwarding.Digest != prior.Forwarding.Digest {
			return empty, errors.Join(ErrDrift, err)
		}
	} else if prepared.Generation != prior.Generation {
		return empty, ErrDrift
	}
	if target.DevicePolicy != nil || before.Prerouting.DevicePolicy != nil || before.Forwarding.DevicePolicy != nil {
		return scopedRoutedTransition(before, target)
	}
	if before.Prerouting.MeshRetirementOf != "" && reflect.DeepEqual(before.Prerouting, before.Forwarding) {
		// Both attached chains were verified empty above. Hold only the
		// newly requested sources until downstream preparation is confirmed.
		target.Routes = nil
		if _, _, err := compiler.RenderLinuxHostRouteNFT(target); err != nil {
			return empty, ErrRoutedProgram
		}
		return target, nil
	}
	attachments, err := routedAttachments(nftPath, tenant, lease, target)
	if err != nil {
		return empty, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Forwarding); err != nil {
		return empty, err
	}
	raw, err := listRoutedChain(ctx, nftPath, lease.Forwarding)
	if err != nil || routedChainDigest(raw) != prior.Forwarding.Digest {
		return empty, errors.Join(ErrDrift, err)
	}
	if err := ConfirmRoutedGeneration(ctx, lease, prior.Generation); err != nil {
		return empty, err
	}
	return intersectRoutedGuardsWithComment(target, attachments[1], raw, before.ForwardingComment)
}

// The persisted before pair has been independently verified against the
// kernel. Keep the unchanged routes and hold changed/removed classifiers
// inside the same destination scope until the atomic final replacement.
func scopedRoutedTransition(before RoutedStagePair, target domain.LinuxRoutedProgram) (domain.LinuxRoutedProgram, error) {
	var empty domain.LinuxRoutedProgram
	pre, fwd, next := before.Prerouting.DevicePolicy, before.Forwarding.DevicePolicy, target.DevicePolicy
	if pre == nil || fwd == nil || next == nil || !reflect.DeepEqual(pre.Scope, fwd.Scope) || !reflect.DeepEqual(pre.Scope, next.Scope) {
		return empty, ErrRoutedProgram
	}
	if digest := next.WithdrawalOf; digest != "" &&
		(pre.WithdrawalOf != "" || digest != compiler.LinuxRoutedProgramDigest(before.Prerouting)) {
		return empty, ErrDrift
	}
	program := target
	program.DevicePolicy = &domain.LinuxRoutedDevicePolicy{Scope: next.Scope}
	program.ManagedSources = slices.Clone(target.ManagedSources)
	for _, prior := range before.Forwarding.ManagedSources {
		if !slices.ContainsFunc(program.ManagedSources, func(source domain.LinuxForwardBlock) bool {
			return source.Interface == prior.Interface && source.Source == prior.Source
		}) {
			program.ManagedSources = append(program.ManagedSources, prior)
		}
	}
	program.Routes = slices.DeleteFunc(slices.Clone(target.Routes), func(route domain.LinuxRouteSelection) bool {
		return !slices.ContainsFunc(before.Forwarding.Routes, func(prior domain.LinuxRouteSelection) bool {
			return reflect.DeepEqual(prior, route)
		})
	})
	if _, _, err := compiler.RenderLinuxHostRouteNFT(program); err != nil {
		return empty, ErrRoutedProgram
	}
	return program, nil
}

// ReplaceRoutedStagePair performs one generation-conditional native batch.
// Recovery uses the separately persisted signed inverse; callers must supply
// that exact before/after pair and still verify ownership before invoking it.
func ReplaceRoutedStagePair(ctx context.Context, nftPath, tenant string, lease RoutedLease, before, after RoutedStagePair,
	expected RoutedNFTObservation, expiry time.Time, forwardingOnly, recovery bool,
) (RoutedNFTObservation, error) {
	var empty RoutedNFTObservation
	from, err := stagePairAttachments(nftPath, tenant, lease, before)
	if ctx == nil || err != nil {
		return empty, errors.Join(ErrRoutedProgram, err)
	}
	// A replaced set is removed in the same batch that installs its successor.
	after.Forwarding.StaleAddressSets = staleAddressSets(before.Forwarding, after.Forwarding)
	to, err := stagePairAttachments(nftPath, tenant, lease, after)
	if err != nil || before.Prerouting.NFTVersion != after.Prerouting.NFTVersion || forwardingOnly &&
		(!reflect.DeepEqual(before.Prerouting, after.Prerouting) || before.PreroutingComment != after.PreroutingComment) {
		return empty, errors.Join(ErrRoutedProgram, err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := verifyNamespace(lease.Prerouting); err != nil {
		return empty, err
	}
	conn, err := openNFT(ctx)
	if err != nil {
		return empty, err
	}
	defer conn.Close()
	current, err := observeRouted(ctx, conn, nftPath, before.Prerouting.NFTVersion, from)
	if err != nil || !current.Prerouting.Installed || !current.Forwarding.Installed || current.Generation != expected.Generation ||
		current.Prerouting.Digest != expected.Prerouting.Digest || current.Forwarding.Digest != expected.Forwarding.Digest {
		return empty, errors.Join(ErrDrift, err)
	}
	batch, err := stagePairBatch(current.Generation, after, to, forwardingOnly)
	if err != nil {
		return empty, err
	}
	if err := validateNFTBatch(conn, batch); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !recovery && !time.Now().Before(expiry) {
		return empty, context.DeadlineExceeded
	}
	if err := sendBatch(conn, batch); err != nil {
		return empty, err
	}
	native, err := observeRouted(ctx, conn, nftPath, after.Prerouting.NFTVersion, to)
	if err != nil || !native.Prerouting.Installed || !native.Forwarding.Installed {
		return empty, errors.Join(ErrDrift, err)
	}
	return native, nil
}

// staleAddressSets names the owned sets the previous program installed and the
// new one no longer references. Both are content-addressed, so a member change
// installs a new set and the old one would otherwise leak.
func staleAddressSets(before, after domain.LinuxRoutedProgram) []string {
	if len(before.AddressSets) == 0 {
		return nil
	}
	stale := make([]string, 0, len(before.AddressSets))
	for _, set := range before.AddressSets {
		if _, kept := after.AddressSet(set.Name); kept {
			continue
		}
		stale = append(stale, set.Name)
	}
	return stale
}

func stagePairBatch(generation uint32, pair RoutedStagePair, attachments [2]routedAttachment, forwardingOnly bool) ([]netlink.Message, error) {
	guard, err := routedBatchWithComment(generation, pair.Forwarding, installForwarding, attachments[1].comment)
	if err != nil || forwardingOnly {
		return guard, err
	}
	classifier, err := routedBatchWithComment(generation, pair.Prerouting, installPrerouting, attachments[0].comment)
	if err != nil {
		return nil, err
	}
	return append(guard[:len(guard)-1], classifier[1:]...), nil
}
