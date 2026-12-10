//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"runtime"
	"strings"
	"time"

	"github.com/mdlayher/netlink"

	"switchyard/internal/domain"
)

const routedActivationCommentPrefix = "switchyard:activate:"

func validRoutedActivationComment(comment string) bool {
	id, ok := strings.CutPrefix(comment, routedActivationCommentPrefix)
	raw, err := hex.DecodeString(id)
	return ok && err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == id
}

// ObserveRoutedActivation proves the exact two labeled chains in a stable
// kernel generation, including attachment order, selectors and native guards.
func ObserveRoutedActivation(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	batchID string,
) (RoutedNFTObservation, error) {
	comment := routedActivationCommentPrefix + batchID
	attachments, err := stagedActivationAttachments(nftPath, tenant, lease, program, comment)
	if ctx == nil || err != nil {
		return RoutedNFTObservation{}, ErrRoutedProgram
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
	return observeRouted(ctx, conn, nftPath, program.NFTVersion, attachments)
}

// ActivateRoutedStage atomically moves from the exact staged drop guard and
// empty classifier to both active chains. Expected is the WAL's recent native
// readback. The write is conditional on that same kernel generation.
func ActivateRoutedStage(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	holdID, activationID string, expected RoutedNFTObservation, expiry time.Time,
) (RoutedNFTObservation, error) {
	if !expected.Prerouting.Installed || !expected.Forwarding.Installed ||
		expected.Prerouting.Digest != program.Prerouting.BaseDigest {
		return RoutedNFTObservation{}, ErrDrift
	}
	return replaceActivatedRoutedPair(ctx, nftPath, tenant, lease, program, holdID, activationID, expected, expiry, false)
}

// RestoreRoutedStageProtection restores the original no-grant semantics only
// while both owned chains still match this activation's exact readback.
func RestoreRoutedStageProtection(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	holdID, activationID string, expected RoutedNFTObservation,
) (RoutedNFTObservation, error) {
	if !expected.Prerouting.Installed || !expected.Forwarding.Installed {
		return RoutedNFTObservation{}, ErrDrift
	}
	return replaceActivatedRoutedPair(ctx, nftPath, tenant, lease, program, holdID, activationID, expected, time.Time{}, true)
}

func replaceActivatedRoutedPair(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	holdID, activationID string, expected RoutedNFTObservation, expiry time.Time, restore bool,
) (RoutedNFTObservation, error) {
	var empty RoutedNFTObservation
	activationComment, holdComment := routedActivationCommentPrefix+activationID, routedProtectionCommentPrefix+holdID
	if ctx == nil || !validRoutedProtectionComment(holdComment) {
		return empty, ErrRoutedProgram
	}
	held := routedProtectionProgram(program)
	// A replaced set is removed in the same batch that installs its successor.
	held.StaleAddressSets = staleAddressSets(program, held)
	hold, err := routedAttachments(nftPath, tenant, lease, held)
	if err != nil {
		return empty, err
	}
	hold[1].comment = holdComment
	active, err := stagedActivationAttachments(nftPath, tenant, lease, program, activationComment)
	if err != nil {
		return empty, err
	}
	before, after, target := hold, active, program
	if restore {
		before, after, target = active, hold, held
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
	current, err := observeRouted(ctx, conn, nftPath, program.NFTVersion, before)
	if err != nil || current != expected || !current.Prerouting.Installed || !current.Forwarding.Installed {
		return empty, errors.Join(ErrDrift, err)
	}
	batch, err := routedPairBatch(current.Generation, target, after)
	if err != nil {
		return empty, err
	}
	if err := validateNFTBatch(conn, batch); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if !restore && !time.Now().Before(expiry) {
		return empty, context.DeadlineExceeded
	}
	if err := sendBatch(conn, batch); err != nil {
		return empty, err
	}
	native, err := observeRouted(ctx, conn, nftPath, program.NFTVersion, after)
	if err != nil || !native.Forwarding.Installed || !native.Prerouting.Installed ||
		restore && native.Prerouting.Digest != program.Prerouting.BaseDigest {
		return empty, errors.Join(ErrDrift, err)
	}
	return native, nil
}

func stagedActivationAttachments(nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	comment string,
) ([2]routedAttachment, error) {
	var empty [2]routedAttachment
	if !program.GuardNextHop || len(program.Routes) == 0 && program.DevicePolicy == nil && program.MeshRetirementOf == "" ||
		!validRoutedActivationComment(comment) {
		return empty, ErrRoutedProgram
	}
	attachments, err := routedAttachments(nftPath, tenant, lease, program)
	if err == nil {
		attachments[0].comment, attachments[1].comment = comment, comment
	}
	return attachments, err
}

func routedPairBatch(generation uint32, program domain.LinuxRoutedProgram, attachments [2]routedAttachment) ([]netlink.Message, error) {
	guard, err := routedBatchWithComment(generation, program, installForwarding, attachments[1].comment)
	if err != nil {
		return nil, err
	}
	classifier, err := routedBatchWithComment(generation, program, installPrerouting, attachments[0].comment)
	if err != nil {
		return nil, err
	}
	// Both leased chains share one compare generation, begin and end.
	return append(guard[:len(guard)-1], classifier[1:]...), nil
}
