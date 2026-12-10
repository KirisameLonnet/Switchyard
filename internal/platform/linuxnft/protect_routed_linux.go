//go:build linux

package linuxnft

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"switchyard/internal/domain"
)

const routedProtectionCommentPrefix = "switchyard:protect:"

func validRoutedProtectionComment(comment string) bool {
	id, ok := strings.CutPrefix(comment, routedProtectionCommentPrefix)
	raw, err := hex.DecodeString(id)
	return ok && err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == id
}

func routedProtectionProgram(program domain.LinuxRoutedProgram) domain.LinuxRoutedProgram {
	program.Routes, program.UnavailableEgresses, program.Selectors = nil, nil, nil
	return program
}

// PrepareRoutedProtection checks the exact leased base and the drop-only
// program derived from the chosen plan, leaving both chains untouched.
func PrepareRoutedProtection(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram) (RoutedPreparation, error) {
	if !program.GuardNextHop {
		return RoutedPreparation{}, ErrRoutedProgram
	}
	return PrepareRouted(ctx, nftPath, tenant, lease, routedProtectionProgram(program))
}

// ObserveRoutedProtection checks each exact source drop, its operation
// comment and both owned attachment points in one nftables generation.
func ObserveRoutedProtection(ctx context.Context, nftPath, tenant string, lease RoutedLease,
	program domain.LinuxRoutedProgram, batchID string,
) (RoutedNFTObservation, error) {
	comment := routedProtectionCommentPrefix + batchID
	if !program.GuardNextHop || !validRoutedProtectionComment(comment) {
		return RoutedNFTObservation{}, ErrRoutedProgram
	}
	return observeRoutedWithComment(ctx, nftPath, tenant, lease, routedProtectionProgram(program), comment)
}

// ActivateRoutedProtection atomically replaces only the exact forwarding
// base with this batch's source drops. Prerouting remains at its known base.
func ActivateRoutedProtection(ctx context.Context, nftPath, tenant string, lease RoutedLease, program domain.LinuxRoutedProgram,
	observed RoutedNFTObservation, expiry time.Time, batchID string,
) (RoutedNFTObservation, error) {
	if !program.GuardNextHop || observed.Prerouting.Digest != program.Prerouting.BaseDigest ||
		observed.Forwarding.Digest != program.Forwarding.BaseDigest || observed.Forwarding.Installed {
		return RoutedNFTObservation{}, ErrDrift
	}
	comment := routedProtectionCommentPrefix + batchID
	if !validRoutedProtectionComment(comment) {
		return RoutedNFTObservation{}, ErrRoutedProgram
	}
	return activateRoutedChain(ctx, nftPath, tenant, lease, routedProtectionProgram(program), observed, expiry, installForwarding, comment)
}
