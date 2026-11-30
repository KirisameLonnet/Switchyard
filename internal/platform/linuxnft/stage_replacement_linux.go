//go:build linux

package linuxnft

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/mdlayher/netlink"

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
	if err != nil || prepared.Generation != prior.Generation {
		return empty, errors.Join(ErrDrift, err)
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
