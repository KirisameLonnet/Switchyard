//go:build freebsd

package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/opnsense"
)

// ReportableOPNsenseDevicePolicyTarget signs a read-only observation of the
// node's privately configured capabilities. A missing lease or an occupied
// anchor is reported without returning any originating native bytes.
func ReportableOPNsenseDevicePolicyTarget(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, model domain.OPNsensePolicyModel, key ed25519.PrivateKey) (domain.SignedDevicePolicyTargetResult, error) {
	if !challenge.LiveAt(time.Now()) {
		return domain.SignedDevicePolicyTargetResult{}, domain.ErrDevicePolicyTargetProof
	}
	preparation, err := observeOPNsenseDevicePolicyTarget(ctx, challenge, model)
	result := domain.DevicePolicyTargetResult{Challenge: challenge, ObservedAt: time.Now().UTC()}
	switch {
	case errors.Is(err, opnsense.ErrPolicyTargetOccupied):
		result.FailureCode = "occupied"
	case err != nil:
		result.FailureCode = "unsupported"
	default:
		result.OPNsense = &preparation
	}
	return domain.SignDevicePolicyTargetResult(result, key)
}

func observeOPNsenseDevicePolicyTarget(ctx context.Context, challenge domain.DevicePolicyTargetChallenge, model domain.OPNsensePolicyModel) (domain.OPNsensePolicyPreparation, error) {
	var empty domain.OPNsensePolicyPreparation
	probe, err := compiler.CompileOPNsenseDevicePolicyTargetProbe(challenge, model)
	if err != nil {
		return empty, err
	}
	journal, err := openNodeJournal(opnsense.GatewayJournalDirectory)
	if err != nil {
		return empty, err
	}
	defer journal.close()
	for _, name := range []string{opnsenseJournalName, opnsensePolicyJournal, opnsenseReceiptJournalFile} {
		_, err := os.Lstat(filepath.Join(opnsense.GatewayJournalDirectory, name))
		if err == nil {
			return empty, opnsense.ErrPolicyTargetOccupied
		}
		if !errors.Is(err, os.ErrNotExist) {
			return empty, err
		}
	}
	return opnsense.ObserveBlankPolicyTarget(ctx, probe)
}
